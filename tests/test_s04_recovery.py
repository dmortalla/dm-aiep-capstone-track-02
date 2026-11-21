"""S04: dispatch intent, bounded retries, and real process-restart recovery.

REL-01 cases run in separate operating-system processes that exit abruptly
(``os._exit``) mid-workflow; recovery runs in another fresh process. The
simulator's side-effect ledger is a separate SQLite file, so "exactly one
side effect" is read from durable storage. Deterministic (E2) evidence only.
"""

import json
import sqlite3
from pathlib import Path
from time import monotonic

import pytest

from track2.adapters.fixture_lifecycle import TO_APPROVED
from track2.composition import WorkflowRuntime, compose_workflow_runtime
from track2.dispatch import RetryPolicy, dispatch_key
from track2.ports import (
    ActionTimeout,
    DispatchReceipt,
    DispatchRequest,
    PermanentActionError,
)
from track2.workflow import (
    Actor,
    ActorKind,
    IdempotencyRequest,
    InvalidTransition,
    WorkflowState,
)
from track2.workflow_demo import INTERRUPTED_EXIT, run, run_child

S = WorkflowState
SIGNAL = {
    "kind": "alert",
    "source": "pagerduty-fixture",
    "source_event_id": "ALR-0009",
    "title": "Worker queue depth rising",
    "severity": "medium",
    "service": "svc-a-web",
}


def runtime(tmp_path: Path, **kwargs: object) -> WorkflowRuntime:
    return compose_workflow_runtime(
        tmp_path / "wf.sqlite3",
        tmp_path / "ledger.sqlite3",
        **kwargs,  # type: ignore[arg-type]
    )


def new_workflow(rt: WorkflowRuntime, event_id: str = "ALR-0009") -> str:
    principal = rt.security.verifier.authenticate("Bearer local-fixture.svc-signal-a")
    body = {**SIGNAL, "source_event_id": event_id}
    result = rt.security.operations.submit_signal(
        principal, body, IdempotencyRequest(f"key-{event_id}", "0" * 64)
    )
    return str(result.payload["workflow_id"])


def child(tmp_path: Path, command: str, *extra: str) -> tuple[int, str]:
    result = run_child(
        command, tmp_path / "wf.sqlite3", tmp_path / "ledger.sqlite3", *extra
    )
    assert result.returncode in (0, INTERRUPTED_EXIT), result.stderr
    return result.returncode, result.stdout.strip()


def inspect(tmp_path: Path, workflow_id: str) -> dict[str, object]:
    code, out = child(tmp_path, "inspect", "--workflow", workflow_id)
    assert code == 0
    data: dict[str, object] = json.loads(out)
    return data


def sql(tmp_path: Path, statement: str, params: tuple[object, ...] = ()) -> None:
    db = sqlite3.connect(tmp_path / "wf.sqlite3")
    try:
        db.execute(statement, params)
        db.commit()
    finally:
        db.close()


@pytest.mark.parametrize("checkpoint_name", ["after_intent", "backoff"])
def test_escalation_before_attempt_prevents_new_simulator_call(
    tmp_path: Path, checkpoint_name: str
) -> None:
    def escalate() -> None:
        current = rt.service.get("tenant-a", wf)
        rt.service.escalate(
            Actor(ActorKind.HUMAN, "alice"),
            "tenant-a",
            wf,
            current.version,
            IdempotencyRequest("escalate-key-1", "1" * 64),
        )

    def checkpoint(name: str) -> None:
        if name == checkpoint_name == "after_intent":
            escalate()

    rt = runtime(
        tmp_path,
        checkpoint=checkpoint,
        faults=["transient"] if checkpoint_name == "backoff" else [],
        sleep=lambda _: escalate(),
    )
    wf = new_workflow(rt)
    rt.fixture.advance("tenant-a", wf, TO_APPROVED)
    outcome = rt.coordinator.dispatch("tenant-a", wf)
    assert outcome.state is S.ESCALATED
    assert rt.simulator.effect_count() == 0
    key = outcome.dispatch_key
    assert key is not None
    assert rt.simulator.calls(key) == (
        [] if checkpoint_name == "after_intent" else [("transient", False)]
    )


# --- REL-01: real process interruption and fresh-process recovery ------------


def test_simulator_timeout_and_key_identity(tmp_path: Path) -> None:
    rt = runtime(tmp_path)
    key = "review-dispatch-key"
    request = DispatchRequest(
        key, "tenant-a", "review-workflow", "step-1", "remediation"
    )
    db = sqlite3.connect(tmp_path / "ledger.sqlite3", isolation_level=None)
    try:
        db.execute("BEGIN IMMEDIATE")
        started = monotonic()
        with pytest.raises(ActionTimeout):
            rt.simulator.execute(request, timeout_seconds=0.05)
        assert monotonic() - started < 2
    finally:
        db.close()
    assert rt.simulator.execute(request, timeout_seconds=2).applied_now
    with pytest.raises(PermanentActionError):
        rt.simulator.execute(
            DispatchRequest(
                key, "tenant-b", "another-workflow", "step-1", "remediation"
            ),
            timeout_seconds=2,
        )
    assert rt.simulator.effect_count(key) == 1


def test_integrated_s04_demo_reports_all_25_checks(tmp_path: Path) -> None:
    output = tmp_path / "report.json"
    workdir = tmp_path / "demo"
    assert run(output, workdir)
    summary = json.loads(output.read_text(encoding="utf-8"))
    assert summary["mode"] == "deterministic"
    assert len(summary["checks"]) == 25 and all(c["passed"] for c in summary["checks"])
    assert summary["final_audit_trail"][-1]["to_state"] == "VERIFYING"
    db = sqlite3.connect(workdir / "simulator-ledger.sqlite3")
    try:
        assert db.execute("SELECT count(*) FROM effects").fetchone() == (3,)
    finally:
        db.close()
    with pytest.raises(FileExistsError):
        run(output, workdir)
    assert (workdir / "simulator-ledger.sqlite3").is_file()


def test_rel_01_case_a_interrupted_after_approved(tmp_path: Path) -> None:
    wf = new_workflow(runtime(tmp_path))
    code, _ = child(
        tmp_path,
        "advance-approved",
        "--workflow",
        wf,
        "--interrupt-at",
        "after_approved",
    )
    assert code == INTERRUPTED_EXIT
    assert inspect(tmp_path, wf)["state"] == "APPROVED"
    _, out = child(tmp_path, "recover")
    assert json.loads(out) == [
        {"workflow_id": wf, "state": "VERIFYING", "attempts": 1, "reason": None}
    ]
    after = inspect(tmp_path, wf)
    assert (after["state"], after["effects"]) == ("VERIFYING", 1)
    _, again = child(tmp_path, "recover")
    assert json.loads(again) == [] and inspect(tmp_path, wf)["effects"] == 1


@pytest.mark.parametrize(
    ("point", "attempts_before", "calls"),
    [
        ("after_intent", 0, [["ok", True]]),  # Killed before the external call.
        ("after_effect", 1, [["ok", True], ["ok", False]]),  # Effect not recorded.
    ],
)
def test_rel_01_case_b_interrupted_while_executing(
    tmp_path: Path, point: str, attempts_before: int, calls: list[list[object]]
) -> None:
    wf = new_workflow(runtime(tmp_path))
    child(tmp_path, "advance-approved", "--workflow", wf)
    code, _ = child(tmp_path, "dispatch", "--workflow", wf, "--interrupt-at", point)
    assert code == INTERRUPTED_EXIT
    interrupted = inspect(tmp_path, wf)
    assert interrupted["state"] == "EXECUTING"
    rt = runtime(tmp_path)
    snapshot = rt.service.get("tenant-a", wf)
    assert snapshot.plan_hash is not None
    with rt.store.transaction() as tx:
        intent = tx.intent_for("tenant-a", wf)
    assert intent is not None and intent.status == "pending"
    assert intent.attempts == attempts_before
    assert intent.dispatch_key == dispatch_key(wf, "step-1", snapshot.plan_hash)
    _, out = child(tmp_path, "recover")
    assert json.loads(out)[0]["state"] == "VERIFYING"
    after = inspect(tmp_path, wf)
    assert after["state"] == "VERIFYING"
    assert after["effects"] == 1 and after["calls"] == calls
    kinds = [
        e.event_type.value for e in runtime(tmp_path).service.audit("tenant-a", wf)
    ]
    assert kinds.count("dispatch_intent_recorded") == 1
    assert kinds.count("dispatch_recovered") == 1


# --- REL-05: bounded timeouts and retries -------------------------------------


@pytest.mark.parametrize(
    ("faults", "state", "attempts", "reason", "effects", "sleeps"),
    [
        ((), S.VERIFYING, 1, None, 1, []),
        (("timeout", "transient"), S.VERIFYING, 3, None, 1, [0.05, 0.1]),
        (("apply_then_timeout",), S.VERIFYING, 2, None, 1, [0.05]),
        (("permanent",), S.ESCALATED, 1, "permanent_failure", 0, []),
        (("transient", "permanent"), S.ESCALATED, 2, "permanent_failure", 0, [0.05]),
        (("timeout", "timeout", "timeout"), S.ESCALATED, 3, "retries_exhausted", 0, [0.05, 0.1]),
    ],
)  # fmt: skip
def test_rel_05_fault_injection(
    tmp_path: Path,
    faults: tuple[str, ...],
    state: WorkflowState,
    attempts: int,
    reason: str | None,
    effects: int,
    sleeps: list[float],
) -> None:
    slept: list[float] = []
    rt = runtime(tmp_path, faults=faults, sleep=slept.append)
    wf = new_workflow(rt)
    rt.fixture.advance("tenant-a", wf, TO_APPROVED)
    outcome = rt.coordinator.dispatch("tenant-a", wf)
    assert (outcome.state, outcome.attempts, outcome.reason) == (
        state,
        attempts,
        reason,
    )
    assert rt.simulator.effect_count() == effects
    assert slept == sleeps
    assert rt.service.get("tenant-a", wf).state is state
    failures = [
        e.reason.value
        for e in rt.service.audit("tenant-a", wf)
        if e.event_type.value == "dispatch_attempt_failed" and e.reason
    ]
    assert len(failures) == len([f for f in faults if f != "permanent"][:attempts])


def test_rel_05_retry_bound_holds_across_restarts(tmp_path: Path) -> None:
    rt = runtime(tmp_path)
    wf = new_workflow(rt)
    child(tmp_path, "advance-approved", "--workflow", wf)
    child(tmp_path, "dispatch", "--workflow", wf, "--interrupt-at", "after_intent")
    sql(tmp_path, "UPDATE dispatch_intents SET attempts = 3")
    _, out = child(tmp_path, "recover")
    assert json.loads(out)[0] == {
        "workflow_id": wf,
        "state": "ESCALATED",
        "attempts": 3,
        "reason": "retries_exhausted",
    }
    assert inspect(tmp_path, wf)["effects"] == 0


def test_rel_05_policy_and_key_contracts() -> None:
    policy = RetryPolicy()
    assert [policy.delay(n) for n in (1, 2, 3, 10)] == [0.05, 0.1, 0.2, 0.5]
    for bad in (
        {"max_attempts": 0},
        {"max_attempts": 11},
        {"max_attempts": True},
        {"timeout_seconds": 0},
        {"backoff_seconds": 1.0, "max_backoff_seconds": 0.5},
    ):
        with pytest.raises(ValueError):
            RetryPolicy(**bad)
    plan = "a" * 64
    key = dispatch_key("wf-1", "step-1", plan)
    assert key == dispatch_key("wf-1", "step-1", plan)
    assert key != dispatch_key("wf-1", "step-1", "b" * 64)
    assert key != dispatch_key("wf-2", "step-1", plan)
    assert key != dispatch_key("wf-1", "step-2", plan)


# --- Missing, conflicting, or corrupted recovery information fails safe -------


@pytest.mark.parametrize(
    ("statement", "reason"),
    [
        ("DELETE FROM dispatch_intents", "recovery_intent_missing"),
        ("UPDATE dispatch_intents SET plan_hash = 'f' || substr(plan_hash, 2)", "recovery_intent_conflict"),
        ("UPDATE dispatch_intents SET dispatch_key = 'dispatch-forged'", "recovery_intent_conflict"),
        ("UPDATE dispatch_intents SET status = 'completed'", "recovery_intent_conflict"),
        ("UPDATE dispatch_intents SET step_id = 'step-9'", "recovery_intent_conflict"),
    ],
)  # fmt: skip
def test_invalid_recovery_information_escalates_without_dispatch(
    tmp_path: Path, statement: str, reason: str
) -> None:
    wf = new_workflow(runtime(tmp_path))
    child(tmp_path, "advance-approved", "--workflow", wf)
    child(tmp_path, "dispatch", "--workflow", wf, "--interrupt-at", "after_intent")
    sql(tmp_path, statement)
    _, out = child(tmp_path, "recover")
    assert json.loads(out)[0]["state"] == "ESCALATED"
    assert json.loads(out)[0]["reason"] == reason
    assert inspect(tmp_path, wf)["effects"] == 0


def test_dispatch_refuses_unapproved_or_planless_workflows(tmp_path: Path) -> None:
    rt = runtime(tmp_path)
    wf = new_workflow(rt)
    with pytest.raises(InvalidTransition):
        rt.coordinator.dispatch("tenant-a", wf)
    rt.fixture.advance("tenant-a", wf, TO_APPROVED)
    sql(tmp_path, "UPDATE workflows SET plan_hash = NULL")
    outcome = rt.coordinator.dispatch("tenant-a", wf)
    assert (outcome.state, outcome.reason) == (S.ESCALATED, "plan_missing")
    assert rt.simulator.effect_count() == 0


class _Unexpected:
    def __init__(self, receipt: object = None) -> None:
        self.receipt = receipt

    def execute(
        self, request: DispatchRequest, *, timeout_seconds: float
    ) -> DispatchReceipt:
        if self.receipt is None:
            raise RuntimeError("adapter bug")
        return self.receipt  # type: ignore[return-value]


@pytest.mark.parametrize(
    "receipt",
    [None, DispatchReceipt("dispatch-someone-else", True, "x"), {"ok": True}],
)
def test_unknown_adapter_errors_and_mismatched_receipts_escalate(
    tmp_path: Path, receipt: object
) -> None:
    from track2.dispatch import DispatchCoordinator

    rt = runtime(tmp_path)
    wf = new_workflow(rt)
    rt.fixture.advance("tenant-a", wf, TO_APPROVED)
    coordinator = DispatchCoordinator(
        rt.service, _Unexpected(receipt), sleep=lambda s: None
    )
    outcome = coordinator.dispatch("tenant-a", wf)
    assert (outcome.state, outcome.reason) == (S.ESCALATED, "adapter_error")
