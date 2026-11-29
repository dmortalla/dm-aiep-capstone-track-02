"""S09 approved dispatch: gate, idempotency, recovery, schema v4, bypass closure.

Deterministic (E2). DETERMINISTIC — SIMULATED POWER AUTOMATE — NOT A LIVE
PROVIDER. Identities are SYNTHETIC local fixture principals; the approval MAC
key and the simulated flow token are synthetic and generated per test.
"""

import ast
import sqlite3
import threading
from collections.abc import Iterator
from dataclasses import replace
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from test_s08_approvals import binding, call

import track2.adapters.sqlite_store as sqlite_module
from track2.action_dispatch import (
    ApprovedDispatcher,
    DispatchOutcome,
    StepStatus,
    compensation_dispatch_key,
)
from track2.adapters.action_simulator import SqliteActionSimulator
from track2.adapters.deterministic import EnvironmentSecrets
from track2.adapters.fixture_lifecycle import TO_APPROVED
from track2.adapters.fixture_policy import FIXTURE_RULES, FixtureDecisionPolicy
from track2.adapters.fixture_security import FIXTURE_NOW
from track2.composition import (
    DispatchRuntime,
    compose_dispatch_runtime,
    compose_workflow_runtime,
    synthetic_dispatch_secrets,
)
from track2.dispatch import DispatchCoordinator, dispatch_key
from track2.orchestration_demo import submit
from track2.policy import APPROVAL_MAC_KEY
from track2.ports import SecretsPort, StoreCorrupted, StoreUnavailable
from track2.workflow import (
    DISPATCH_ACTOR,
    EVENT_PERMISSIONS,
    Actor,
    ActorKind,
    AuditEventType,
    EventNotPermitted,
    IdempotencyRequest,
    InvalidTransition,
    PlanKind,
    WorkflowEvent,
    WorkflowNotFound,
    WorkflowState,
    snapshot_from_row,
)

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src" / "track2"
TENANT = "tenant-a"


class Clock:
    """Mutable deterministic clock."""

    def __init__(self) -> None:
        self.now = FIXTURE_NOW

    def __call__(self) -> datetime:
        return self.now

    def advance(self, **delta: float) -> None:
        self.now = self.now + timedelta(**delta)


class Crash(Exception):
    """Simulated process interruption at a checkpoint."""


@pytest.fixture
def clock() -> Clock:
    return Clock()


@pytest.fixture
def secrets() -> SecretsPort:
    return synthetic_dispatch_secrets()


def compose(
    tmp_path: Path, secrets: SecretsPort, clock: Clock, **kwargs: Any
) -> DispatchRuntime:
    tmp_path.mkdir(parents=True, exist_ok=True)
    return compose_dispatch_runtime(
        tmp_path / "wf.sqlite3",
        tmp_path / "ledger.sqlite3",
        secrets=secrets,
        clock=clock,
        **kwargs,
    )


@pytest.fixture
def rt(tmp_path: Path, secrets: SecretsPort, clock: Clock) -> Iterator[DispatchRuntime]:
    runtime = compose(tmp_path, secrets, clock)
    yield runtime
    runtime.close()


def awaiting(rt: DispatchRuntime, scenario_id: str = "s08-restart") -> tuple[str, str]:
    orchestration = rt.policy_runtime.orchestration
    scenario = orchestration.scenarios.get(scenario_id)
    signal = dict(scenario.signal)
    if scenario.tenant_id == "tenant-b":
        # Submit through a real tenant-B fixture principal in the directory.
        # The S07 demo's synthetic svc-signal-b is not an approver-authority input.
        principal = rt.security.verifier.authenticate("Bearer local-fixture.bob")
        result = rt.security.operations.submit_signal(
            principal, signal, IdempotencyRequest("s09-tenant-b-submit", "0" * 64)
        )
        workflow_id = str(result.payload["workflow_id"])
    else:
        workflow_id = submit(orchestration, scenario.tenant_id, signal)
    orchestration.orchestrator.advance(scenario.tenant_id, workflow_id)
    rt.policy_runtime.policy.evaluate(scenario.tenant_id, workflow_id)
    return scenario.tenant_id, workflow_id


APPROVERS = {"tenant-a": ("avery", "ari"), "tenant-b": ("bree",)}


def approved(rt: DispatchRuntime, scenario_id: str = "s08-restart") -> str:
    """Drive a scenario to ``APPROVED`` through the real S07/S08 API path."""
    tenant, workflow_id = awaiting(rt, scenario_id)
    assert rt.service.get(tenant, workflow_id).state is WorkflowState.AWAITING_APPROVAL
    for handle in APPROVERS[tenant]:
        if rt.service.get(tenant, workflow_id).state is WorkflowState.APPROVED:
            break
        status, payload = call(
            rt.security.api,
            "POST",
            f"/v1/workflows/{workflow_id}/approvals",
            handle,
            binding(rt.policy_runtime, workflow_id, tenant=tenant),
        )
        assert status == 200, payload
    assert rt.service.get(tenant, workflow_id).state is WorkflowState.APPROVED
    return workflow_id


def state(rt: DispatchRuntime, workflow_id: str, tenant: str = TENANT) -> WorkflowState:
    return rt.service.get(tenant, workflow_id).state


def steps(rt: DispatchRuntime, workflow_id: str, tenant: str = TENANT) -> list[Any]:
    return list(rt.service.store.dispatch_steps(tenant, workflow_id))


def last_reason(rt: DispatchRuntime, workflow_id: str, tenant: str = TENANT) -> str:
    events = [
        e
        for e in rt.service.audit(tenant, workflow_id)
        if e.event_type is AuditEventType.TRANSITION_APPLIED
    ]
    reason = events[-1].reason
    return reason.value if reason is not None else ""


def plan_hash_of(rt: DispatchRuntime, workflow_id: str, tenant: str = TENANT) -> str:
    value = rt.service.get(tenant, workflow_id).plan_hash
    assert value is not None
    return value


# --- DSP-01..05 approved dispatch, replay, keys ------------------------------------------


def test_dsp01_approved_dispatch_has_one_effect_and_stops_at_verifying(
    rt: DispatchRuntime,
) -> None:
    workflow_id = approved(rt)
    outcome = rt.dispatcher.dispatch(TENANT, workflow_id)
    assert outcome.state is WorkflowState.VERIFYING
    key = dispatch_key(workflow_id, "s1", plan_hash_of(rt, workflow_id))
    assert [s.dispatch_key for s in steps(rt, workflow_id)] == [key]
    assert rt.transport.effect_count() == 1 and rt.transport.effect_count(key) == 1
    timeline = [e.event_type for e in rt.service.audit(TENANT, workflow_id)]
    assert AuditEventType.DISPATCH_AUTHORIZED in timeline
    assert AuditEventType.DISPATCH_STEP_COMPLETED in timeline
    assert all(
        e.to_state is not WorkflowState.VERIFIED
        for e in rt.service.audit(TENANT, workflow_id)
    )
    started = [
        e
        for e in rt.service.audit(TENANT, workflow_id)
        if e.workflow_event is WorkflowEvent.DISPATCH_STARTED
    ]
    assert [(e.actor_kind, e.actor_id) for e in started] == [
        (ActorKind.DISPATCH, "dispatch-service")
    ]


def test_dsp02_replayed_dispatch_and_recovery_add_no_effect(
    rt: DispatchRuntime,
) -> None:
    workflow_id = approved(rt)
    rt.dispatcher.dispatch(TENANT, workflow_id)
    with pytest.raises(InvalidTransition):
        rt.dispatcher.dispatch(TENANT, workflow_id)
    assert rt.dispatcher.recover() == []
    assert rt.transport.effect_count() == 1


def test_dsp03_ambiguous_timeout_retried_with_same_key(
    tmp_path: Path, secrets: SecretsPort, clock: Clock
) -> None:
    runtime = compose(tmp_path, secrets, clock, faults=["apply_then_timeout"])
    try:
        workflow_id = approved(runtime)
        outcome = runtime.dispatcher.dispatch(TENANT, workflow_id)
        assert outcome.state is WorkflowState.VERIFYING
        key = steps(runtime, workflow_id)[0].dispatch_key
        assert runtime.transport.calls(key) == [
            ("apply_then_timeout", True),
            ("ok_sync", False),
        ]
        assert runtime.transport.effect_count() == 1
        assert steps(runtime, workflow_id)[0].attempts == 2
    finally:
        runtime.close()


def test_dsp04_multi_step_plan_dispatches_in_order_with_distinct_keys(
    rt: DispatchRuntime,
) -> None:
    workflow_id = approved(rt, "s08-multi-step")
    outcome = rt.dispatcher.dispatch(TENANT, workflow_id)
    assert outcome.state is WorkflowState.VERIFYING
    rows = steps(rt, workflow_id)
    assert [(r.step_index, r.step_id, r.action) for r in rows] == [
        (1, "s1", "restart_service"),
        (2, "s2", "scale_service"),
    ]
    assert len({r.dispatch_key for r in rows}) == 2
    assert rt.transport.effect_count() == 2
    started = [
        r.dispatch_key
        for r in rt.service.store.dispatch_records(TENANT, workflow_id)
        if r.kind == "attempt_started"
    ]
    assert started == [rows[0].dispatch_key, rows[1].dispatch_key]


def test_dsp05_compensation_keys_never_collide_and_compensation_is_refused(
    rt: DispatchRuntime, monkeypatch: pytest.MonkeyPatch
) -> None:
    for workflow in ("wf-1", "wf-2"):
        for step in ("s1", "s2"):
            for plan in ("a" * 64, "b" * 64):
                action = dispatch_key(workflow, step, plan)
                compensation = compensation_dispatch_key(workflow, step, plan)
                assert action != compensation
                assert action.startswith("dispatch-")
                assert compensation.startswith("compensation-")
    workflow_id = approved(rt)
    original = rt.service.current_decision

    def compensation_kind(tenant: str, workflow: str) -> Any:
        snapshot, decision = original(tenant, workflow)
        assert decision is not None
        return snapshot, replace(decision, plan_kind=PlanKind.COMPENSATION)

    monkeypatch.setattr(rt.service, "current_decision", compensation_kind)
    outcome = rt.dispatcher.dispatch(TENANT, workflow_id)
    assert outcome.reason == "dispatch_compensation_not_supported"
    assert outcome.state is WorkflowState.ESCALATED
    assert rt.transport.effect_count() == 0


# --- DSP-06..15 pre-dispatch re-checks ---------------------------------------------------


def test_dsp06_expired_approval_before_dispatch_expires(
    rt: DispatchRuntime, clock: Clock
) -> None:
    workflow_id = approved(rt)
    clock.advance(hours=25)
    outcome = rt.dispatcher.dispatch(TENANT, workflow_id)
    assert outcome.state is WorkflowState.EXPIRED
    assert rt.transport.effect_count() == 0 and steps(rt, workflow_id) == []


def test_dsp07_expiry_between_steps_and_before_retry_escalates(
    tmp_path: Path, secrets: SecretsPort, clock: Clock
) -> None:
    expire = {"armed": True}

    def checkpoint(point: str) -> None:
        if point == "after_effect" and expire["armed"]:
            expire["armed"] = False
            clock.advance(hours=25)

    runtime = compose(tmp_path / "a", secrets, clock, checkpoint=checkpoint)
    try:
        workflow_id = approved(runtime, "s08-multi-step")
        outcome = runtime.dispatcher.dispatch(TENANT, workflow_id)
        assert outcome.state is WorkflowState.ESCALATED
        assert outcome.reason == "approval_expired"
        assert runtime.transport.effect_count() == 1
    finally:
        runtime.close()
    second = Clock()
    retry = compose(
        tmp_path / "b",
        synthetic_dispatch_secrets(),
        second,
        faults=["transient_503"],
        sleep=lambda seconds: second.advance(hours=25),
    )
    try:
        workflow_id = approved(retry)
        outcome = retry.dispatcher.dispatch(TENANT, workflow_id)
        assert (outcome.state, outcome.reason) == (
            WorkflowState.ESCALATED,
            "approval_expired",
        )
        assert retry.transport.effect_count() == 0
    finally:
        retry.close()


@pytest.mark.parametrize("change", ["owner", "version"])
def test_dsp08_dsp09_target_change_after_approval_refuses_dispatch(
    rt: DispatchRuntime, change: str
) -> None:
    workflow_id = approved(rt)
    if change == "owner":
        rt.policy_runtime.inventory.change_owner(TENANT, "svc-a-web", "tenant-b")
    else:
        rt.policy_runtime.inventory.bump_version(TENANT, "svc-a-web")
    outcome = rt.dispatcher.dispatch(TENANT, workflow_id)
    assert outcome.state is WorkflowState.ESCALATED
    assert last_reason(rt, workflow_id) == "approval_target_changed"
    assert rt.transport.effect_count() == 0


def test_dsp10_target_change_after_first_step_stops_second(
    tmp_path: Path, secrets: SecretsPort, clock: Clock
) -> None:
    holder: list[DispatchRuntime] = []

    def checkpoint(point: str) -> None:
        if point == "after_effect" and holder:
            holder.pop().policy_runtime.inventory.change_owner(
                TENANT, "svc-a-api", "tenant-b"
            )

    runtime = compose(tmp_path, secrets, clock, checkpoint=checkpoint)
    try:
        workflow_id = approved(runtime, "s08-multi-step")
        holder.append(runtime)
        outcome = runtime.dispatcher.dispatch(TENANT, workflow_id)
        assert (outcome.state, outcome.reason) == (
            WorkflowState.ESCALATED,
            "dispatch_target_rejected",
        )
        assert runtime.transport.effect_count() == 1
        assert [s.status for s in steps(runtime, workflow_id)] == [
            "completed",
            "failed",
        ]
    finally:
        runtime.close()


def _tamper(path: Path, table: str, trigger: str, sql: str) -> None:
    db = sqlite3.connect(path)
    try:
        db.execute(f"DROP TRIGGER {trigger}")
        db.execute(sql)
        db.commit()
    finally:
        db.close()


@pytest.mark.parametrize(
    ("table", "trigger", "sql", "reason"),
    [
        (
            "policy_decisions",
            "policy_decisions_no_update",
            "UPDATE policy_decisions SET plan_risk = 'low'",
            "decision_integrity_failed",
        ),
        (
            "approvals",
            "approvals_no_update",
            "UPDATE approvals SET recorded_at = '2026-11-19T12:00:01+00:00'",
            "approval_integrity_failed",
        ),
    ],
)
def test_dsp11_dsp12_tampered_records_escalate_without_dispatch(
    rt: DispatchRuntime, tmp_path: Path, table: str, trigger: str, sql: str, reason: str
) -> None:
    workflow_id = approved(rt)
    _tamper(tmp_path / "wf.sqlite3", table, trigger, sql)
    outcome = rt.dispatcher.dispatch(TENANT, workflow_id)
    assert outcome.state is WorkflowState.ESCALATED
    assert last_reason(rt, workflow_id) == reason
    assert rt.transport.effect_count() == 0


def test_dsp13_revoked_approver_escalates(rt: DispatchRuntime) -> None:
    workflow_id = approved(rt)
    rt.security.roles.revoke("avery", TENANT, "approver")  # type: ignore[attr-defined]
    outcome = rt.dispatcher.dispatch(TENANT, workflow_id)
    assert outcome.state is WorkflowState.ESCALATED
    assert last_reason(rt, workflow_id) == "approver_ineligible"
    assert rt.transport.effect_count() == 0


@pytest.mark.parametrize("which", ["decision", "scope"])
def test_dsp14_policy_change_escalates(rt: DispatchRuntime, which: str) -> None:
    workflow_id = approved(rt)
    if which == "decision":
        rules = rt.policy_runtime.decision_policy
        assert isinstance(rules, FixtureDecisionPolicy)
        rules.set_rules(
            TENANT, replace(FIXTURE_RULES[TENANT], version="s08-decision-policy-v2")
        )
    else:
        rt.policy_runtime.scope_policy.set_version("s03-fixture-policy-2")
    outcome = rt.dispatcher.dispatch(TENANT, workflow_id)
    assert outcome.state is WorkflowState.ESCALATED
    assert last_reason(rt, workflow_id) == "approval_policy_changed"
    assert rt.transport.effect_count() == 0


def test_dsp15_tampered_plan_parameters_escalate(
    rt: DispatchRuntime, tmp_path: Path
) -> None:
    workflow_id = approved(rt)
    _tamper(
        tmp_path / "wf.sqlite3",
        "agent_steps",
        "agent_steps_no_update",
        "UPDATE agent_steps SET output_json = replace(output_json, "
        '\'"reason_code":"unhealthy"\', \'"reason_code":"deadlock"\') '
        "WHERE agent_role = 'planning'",
    )
    outcome = rt.dispatcher.dispatch(TENANT, workflow_id)
    assert (outcome.state, outcome.reason) == (
        WorkflowState.ESCALATED,
        "dispatch_plan_invalid",
    )
    assert rt.transport.effect_count() == 0


# --- DSP-16..24 concurrency, recovery, faults, partial failure, cancellation ----------------


def test_dsp16_concurrent_dispatch_has_one_winner(rt: DispatchRuntime) -> None:
    workflow_id = approved(rt)
    barrier = threading.Barrier(2)
    results: list[object] = []

    def run() -> None:
        barrier.wait(timeout=10)
        try:
            results.append(rt.dispatcher.dispatch(TENANT, workflow_id))
        except Exception as error:  # noqa: BLE001 - the loser's refusal is the result.
            results.append(error)

    threads = [threading.Thread(target=run) for _ in range(2)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=30)
    assert len(results) == 2
    assert rt.transport.effect_count() == 1
    assert len(steps(rt, workflow_id)) == 1
    assert state(rt, workflow_id) is WorkflowState.VERIFYING
    authorized = [
        r
        for r in rt.service.store.dispatch_records(TENANT, workflow_id)
        if r.kind == "authorized"
    ]
    assert len(authorized) == 1


def _crash_at(point: str) -> Any:
    def checkpoint(reached: str) -> None:
        if reached == point:
            raise Crash(point)

    return checkpoint


@pytest.mark.parametrize("point", ["after_claim", "after_effect"])
def test_dsp17_dsp18_interrupted_attempt_recovers_with_one_effect(
    tmp_path: Path, secrets: SecretsPort, clock: Clock, point: str
) -> None:
    first = compose(tmp_path, secrets, clock, checkpoint=_crash_at(point))
    try:
        workflow_id = approved(first)
        with pytest.raises(Crash):
            first.dispatcher.dispatch(TENANT, workflow_id)
        assert first.transport.effect_count() == (1 if point == "after_effect" else 0)
    finally:
        first.close()
    second = compose(tmp_path, secrets, clock)
    try:
        early = second.dispatcher.recover()
        assert [o.reason for o in early] == ["in_flight_elsewhere"]
        clock.advance(seconds=31)
        outcomes = second.dispatcher.recover()
        assert [o.state for o in outcomes] == [WorkflowState.VERIFYING]
        assert second.transport.effect_count() == 1
        kinds = [
            r.kind for r in second.service.store.dispatch_records(TENANT, workflow_id)
        ]
        assert "recovered" in kinds
    finally:
        second.close()


def test_reclaimed_attempt_cannot_submit_from_stale_worker(
    tmp_path: Path, secrets: SecretsPort, clock: Clock
) -> None:
    recovery = compose(tmp_path, secrets, clock)
    workflow_id = approved(recovery)

    def recover_at_checkpoint(point: str) -> None:
        if point == "after_claim":
            clock.advance(seconds=31)
            assert recovery.dispatcher.recover()[0].state is WorkflowState.VERIFYING

    worker = compose(tmp_path, secrets, clock, checkpoint=recover_at_checkpoint)
    try:
        outcome = worker.dispatcher.dispatch(TENANT, workflow_id)
        step = steps(recovery, workflow_id)[0]
        assert outcome.state is WorkflowState.VERIFYING
        assert step.attempts == 2
        assert len(recovery.transport.calls(step.dispatch_key)) == 1
        assert recovery.transport.effect_count() == 1
    finally:
        worker.close()
        recovery.close()


def test_dsp19_transient_failures_then_success(
    tmp_path: Path, secrets: SecretsPort, clock: Clock
) -> None:
    runtime = compose(
        tmp_path, secrets, clock, faults=["transient_503", "throttled_429"]
    )
    try:
        workflow_id = approved(runtime)
        assert runtime.dispatcher.dispatch(TENANT, workflow_id).state is (
            WorkflowState.VERIFYING
        )
        assert steps(runtime, workflow_id)[0].attempts == 3
        assert runtime.transport.effect_count() == 1
    finally:
        runtime.close()


def test_dsp20_attempts_are_bounded_including_across_restarts(
    tmp_path: Path, secrets: SecretsPort, clock: Clock
) -> None:
    runtime = compose(tmp_path / "a", secrets, clock, faults=["transient_503"] * 3)
    try:
        workflow_id = approved(runtime)
        outcome = runtime.dispatcher.dispatch(TENANT, workflow_id)
        assert (outcome.state, outcome.reason) == (
            WorkflowState.ESCALATED,
            "retries_exhausted",
        )
        assert steps(runtime, workflow_id)[0].attempts == 3
    finally:
        runtime.close()
    keys = synthetic_dispatch_secrets()
    crashing = compose(tmp_path / "b", keys, clock, checkpoint=_crash_at("after_claim"))
    try:
        workflow_id = approved(crashing)
        with pytest.raises(Crash):
            crashing.dispatcher.dispatch(TENANT, workflow_id)
    finally:
        crashing.close()
    for _ in range(2):
        clock.advance(seconds=31)
        again = compose(
            tmp_path / "b", keys, clock, checkpoint=_crash_at("after_claim")
        )
        try:
            with pytest.raises(Crash):
                again.dispatcher.recover()
        finally:
            again.close()
    clock.advance(seconds=31)
    final = compose(tmp_path / "b", keys, clock)
    try:
        outcomes = final.dispatcher.recover()
        assert [(o.state, o.reason) for o in outcomes] == [
            (WorkflowState.ESCALATED, "retries_exhausted")
        ]
        assert last_reason(final, workflow_id) == "retries_exhausted"
        assert steps(final, workflow_id)[0].attempts == 3
        assert final.transport.effect_count() == 0
    finally:
        final.close()


@pytest.mark.parametrize(
    ("fault", "reason"),
    [
        ("permanent_400", "provider_rejected"),
        ("auth_401", "flow_auth_failed"),
        ("redirect_302", "provider_redirect_refused"),
        ("malformed_response", "provider_response_invalid"),
        ("oversized_response", "provider_response_invalid"),
        ("wrong_dispatch_ref", "provider_response_invalid"),
    ],
)
def test_dsp21_permanent_outcomes_escalate_without_retry(
    tmp_path: Path, secrets: SecretsPort, clock: Clock, fault: str, reason: str
) -> None:
    runtime = compose(tmp_path, secrets, clock, faults=[fault])
    try:
        workflow_id = approved(runtime)
        outcome = runtime.dispatcher.dispatch(TENANT, workflow_id)
        assert outcome.state is WorkflowState.ESCALATED
        assert last_reason(runtime, workflow_id) == reason
        key = steps(runtime, workflow_id)[0].dispatch_key
        assert len(runtime.transport.calls(key)) == 1
    finally:
        runtime.close()


def test_dsp22_false_success_never_reaches_verified(
    tmp_path: Path, secrets: SecretsPort, clock: Clock
) -> None:
    runtime = compose(tmp_path, secrets, clock, faults=["false_success"])
    try:
        workflow_id = approved(runtime)
        assert runtime.dispatcher.dispatch(TENANT, workflow_id).state is (
            WorkflowState.VERIFYING
        )
        assert runtime.transport.effect_count() == 0
        assert state(runtime, workflow_id) is not WorkflowState.VERIFIED
    finally:
        runtime.close()


def test_dsp23_partial_failure_escalates_without_compensation(
    tmp_path: Path, secrets: SecretsPort, clock: Clock
) -> None:
    runtime = compose(tmp_path, secrets, clock, faults=["ok_sync", "permanent_400"])
    try:
        workflow_id = approved(runtime, "s08-multi-step")
        outcome = runtime.dispatcher.dispatch(TENANT, workflow_id)
        assert outcome.state is WorkflowState.ESCALATED
        assert (outcome.steps_completed, outcome.steps_total) == (1, 2)
        assert [s.status for s in steps(runtime, workflow_id)] == [
            "completed",
            "failed",
        ]
        assert runtime.transport.effect_count() == 1
        assert all(s.plan_kind == "action" for s in steps(runtime, workflow_id))
    finally:
        runtime.close()


@pytest.mark.parametrize("checkpoint_name", ["after_claim", "after_effect"])
def test_dsp24_cancellation_stops_dispatch_and_records_late_result(
    tmp_path: Path, secrets: SecretsPort, clock: Clock, checkpoint_name: str
) -> None:
    holder: list[tuple[DispatchRuntime, str]] = []

    def checkpoint(point: str) -> None:
        if point == checkpoint_name and holder:
            runtime, workflow_id = holder.pop()
            version = runtime.service.get(TENANT, workflow_id).version
            status, _ = call(
                runtime.security.api,
                "POST",
                f"/v1/workflows/{workflow_id}/escalations",
                "alice",
                {"expected_version": version},
            )
            assert status == 200

    runtime = compose(tmp_path, secrets, clock, checkpoint=checkpoint)
    try:
        workflow_id = approved(runtime, "s08-multi-step")
        holder.append((runtime, workflow_id))
        outcome = runtime.dispatcher.dispatch(TENANT, workflow_id)
        assert outcome.state is WorkflowState.ESCALATED
        effect_count = int(checkpoint_name == "after_effect")
        assert runtime.transport.effect_count() == effect_count
        kinds = [
            r.kind for r in runtime.service.store.dispatch_records(TENANT, workflow_id)
        ]
        assert kinds.count("attempt_started") == 1
        assert ("late_result" in kinds) == bool(effect_count)
        assert runtime.dispatcher.resume(TENANT, workflow_id).state is (
            WorkflowState.ESCALATED
        )
        assert runtime.transport.effect_count() == effect_count
    finally:
        runtime.close()


# --- DSP-25..27 authority and bypass closure ---------------------------------------------


def test_dsp25_legacy_system_coordinator_cannot_dispatch_governed_workflow(
    rt: DispatchRuntime, tmp_path: Path
) -> None:
    workflow_id = approved(rt)
    legacy = SqliteActionSimulator(tmp_path / "legacy-ledger.sqlite3")
    coordinator = DispatchCoordinator(rt.service, legacy, sleep=lambda s: None)
    with pytest.raises(EventNotPermitted):
        coordinator.dispatch(TENANT, workflow_id)
    assert state(rt, workflow_id) is WorkflowState.APPROVED
    assert legacy.effect_count() == 0 and rt.transport.effect_count() == 0
    with rt.service.store.transaction() as tx:
        assert tx.intent_for(TENANT, workflow_id) is None
    assert rt.dispatcher.dispatch(TENANT, workflow_id).state is WorkflowState.VERIFYING


def test_dsp26_dispatch_actor_refused_for_ungoverned_workflow(tmp_path: Path) -> None:
    runtime = compose_workflow_runtime(
        tmp_path / "wf.sqlite3", tmp_path / "led.sqlite3"
    )
    principal = runtime.security.verifier.authenticate(
        "Bearer local-fixture.svc-signal-a"
    )
    signal = {
        "kind": "alert",
        "source": "fixture",
        "source_event_id": "S09-UNGOVERNED-1",
        "title": "Fixture workflow",
        "severity": "low",
        "service": "svc-a-web",
    }
    result = runtime.security.operations.submit_signal(
        principal, signal, IdempotencyRequest("key-s09-ungoverned", "0" * 64)
    )
    workflow_id = str(result.payload["workflow_id"])
    runtime.fixture.advance(TENANT, workflow_id, TO_APPROVED)
    with pytest.raises(EventNotPermitted), runtime.service.store.transaction() as tx:
        row = tx.workflow(TENANT, workflow_id)
        assert row is not None
        runtime.service.dispatch_transition(
            tx,
            snapshot_from_row(row),
            WorkflowEvent.DISPATCH_STARTED,
            now=runtime.service.now(),
        )
    assert runtime.service.get(TENANT, workflow_id).state is WorkflowState.APPROVED
    outcome = runtime.coordinator.dispatch(TENANT, workflow_id)
    assert outcome.state is WorkflowState.VERIFYING  # S04 fixture lifecycle preserved


def test_direct_dispatch_start_requires_atomic_intent(rt: DispatchRuntime) -> None:
    workflow_id = approved(rt)
    with pytest.raises(EventNotPermitted), rt.service.store.transaction() as tx:
        row = tx.workflow(TENANT, workflow_id)
        assert row is not None
        rt.service.dispatch_transition(
            tx,
            snapshot_from_row(row),
            WorkflowEvent.DISPATCH_STARTED,
            now=rt.service.now(),
        )
    assert state(rt, workflow_id) is WorkflowState.APPROVED
    assert not steps(rt, workflow_id)


def test_dsp27_dispatch_actor_holds_exactly_dispatch_events() -> None:
    assert EVENT_PERMISSIONS[ActorKind.DISPATCH] == {
        WorkflowEvent.DISPATCH_STARTED,
        WorkflowEvent.DISPATCH_COMPLETED,
        WorkflowEvent.DISPATCH_FAILED,
        WorkflowEvent.ESCALATE,
    }
    assert DISPATCH_ACTOR == Actor(ActorKind.DISPATCH, "dispatch-service")


def test_dsp27_impostor_dispatch_actor_and_apply_event_are_refused(
    rt: DispatchRuntime,
) -> None:
    workflow_id = approved(rt)
    version = rt.service.get(TENANT, workflow_id).version
    for actor in (DISPATCH_ACTOR, Actor(ActorKind.DISPATCH, "impostor")):
        with pytest.raises(EventNotPermitted):
            rt.service.apply_event(
                actor, TENANT, workflow_id, WorkflowEvent.DISPATCH_STARTED, version
            )
    assert state(rt, workflow_id) is WorkflowState.APPROVED


# --- DSP-28..29 durable records and schema v4 ---------------------------------------------


def test_dsp28_dispatch_records_are_append_only_and_bindings_immutable(
    rt: DispatchRuntime, tmp_path: Path
) -> None:
    workflow_id = approved(rt)
    rt.dispatcher.dispatch(TENANT, workflow_id)
    other_tenant, other_workflow = awaiting(rt, "s08-b-restart")
    (dispatch_step,) = steps(rt, workflow_id)
    db = sqlite3.connect(tmp_path / "wf.sqlite3")
    try:
        for statement in (
            "UPDATE dispatch_records SET outcome = 'x'",
            "DELETE FROM dispatch_records",
            "UPDATE dispatch_steps SET target = 'svc-b-web'",
            "UPDATE dispatch_steps SET parameters_sha256 = 'x'",
            "UPDATE dispatch_steps SET attempts = 0",
            "DELETE FROM dispatch_steps",
            (
                "INSERT INTO dispatch_records (tenant_id, workflow_id, kind, outcome, "
                "attempt, mode, recorded_at) VALUES ('tenant-b', 'wf-x', 'k', 'o', 0, "
                "'deterministic', 'now')"
            ),
        ):
            with pytest.raises(sqlite3.DatabaseError):
                db.execute(statement)
        row = db.execute("SELECT * FROM dispatch_steps").fetchone()
        with pytest.raises(sqlite3.DatabaseError):
            db.execute(
                "INSERT INTO dispatch_steps SELECT 'dispatch-' || hex(randomblob(32)), "
                "'tenant-b', workflow_id, plan_kind, plan_hash, decision_id, 's9', 5, "
                "action, target, target_version, parameters_sha256, flow_id, "
                "flow_version, status, attempts, last_error, provider_ref, "
                "callback_token_sha256, callback_deadline, mode, created_at, "
                "updated_at FROM dispatch_steps"
            )
        with pytest.raises(sqlite3.IntegrityError):
            db.execute(
                "INSERT INTO dispatch_records (tenant_id, workflow_id, dispatch_key, "
                "kind, outcome, attempt, mode, recorded_at) "
                "VALUES (?, ?, ?, 'attempt_result', 'completed', 1, 'deterministic', ?)",
                (
                    other_tenant,
                    other_workflow,
                    dispatch_step.dispatch_key,
                    rt.service.now(),
                ),
            )
        assert row is not None
    finally:
        db.close()
    records = rt.service.store.dispatch_records(TENANT, workflow_id)
    with pytest.raises(StoreUnavailable), rt.service.store.transaction() as tx:
        tx.append_dispatch_record(
            replace(records[-1], tenant_id=other_tenant, workflow_id=other_workflow)
        )
    assert all(r.mode == "deterministic" for r in records)
    assert [r.kind for r in records] == [
        "authorized",
        "attempt_started",
        "attempt_result",
    ]


def _objects(path: Path) -> set[str]:
    db = sqlite3.connect(path)
    try:
        return {name for (name,) in db.execute("SELECT name FROM sqlite_master")}
    finally:
        db.close()


def _make_v3(path: Path) -> None:
    db = sqlite3.connect(path)
    db.executescript(
        sqlite_module._SCHEMA
        + sqlite_module._AGENT_STEPS_DDL
        + sqlite_module._POLICY_DDL
        + "INSERT INTO schema_info (singleton, version) VALUES (1, 3);\n"
    )
    db.close()


def test_dsp29_fresh_v4_and_v3_v2_v1_migrations(tmp_path: Path) -> None:
    fresh = tmp_path / "fresh.sqlite3"
    sqlite_module.SqliteWorkflowStore(fresh)
    assert set(sqlite_module._SCHEMA_V4_OBJECTS) <= _objects(fresh)
    v3 = tmp_path / "v3.sqlite3"
    _make_v3(v3)
    db = sqlite3.connect(v3)
    db.execute(
        "INSERT INTO workflows VALUES ('wf-keep', 'tenant-a', 'RECEIVED', 1, 'alert', "
        "'low', 'src', 'e1', 'svc-a-web', 't', 'svc-signal-a', 'service', NULL, "
        "'2026-11-19T12:00:00+00:00', '2026-11-19T12:00:00+00:00')"
    )
    db.commit()
    db.close()
    sqlite_module.SqliteWorkflowStore(v3)
    db = sqlite3.connect(v3)
    try:
        assert db.execute("SELECT version FROM schema_info").fetchone() == (4,)
        assert db.execute("SELECT count(*) FROM workflows").fetchone() == (1,)
    finally:
        db.close()
    assert set(sqlite_module._SCHEMA_V4_OBJECTS) <= _objects(v3)
    v1 = tmp_path / "v1.sqlite3"
    db = sqlite3.connect(v1)
    db.executescript(
        sqlite_module._SCHEMA
        + "INSERT INTO schema_info (singleton, version) VALUES (1, 1);\n"
    )
    db.close()
    sqlite_module.SqliteWorkflowStore(v1)
    assert set(
        sqlite_module._SCHEMA_V2_OBJECTS
        + sqlite_module._SCHEMA_V3_OBJECTS
        + sqlite_module._SCHEMA_V4_OBJECTS
    ) <= _objects(v1)


def test_dsp29_failed_v3_migration_rolls_back_and_incomplete_fails_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "v3.sqlite3"
    _make_v3(path)
    monkeypatch.setattr(
        sqlite_module,
        "_MIGRATION_V3_TO_V4",
        sqlite_module._MIGRATION_V3_TO_V4 + "INSERT INTO no_such_table VALUES (1);\n",
    )
    with pytest.raises(StoreUnavailable):
        sqlite_module.SqliteWorkflowStore(path)
    db = sqlite3.connect(path)
    try:
        assert db.execute("SELECT version FROM schema_info").fetchone() == (3,)
        assert db.execute(
            "SELECT count(*) FROM sqlite_master WHERE name LIKE 'dispatch_steps%' "
            "OR name LIKE 'dispatch_records%' OR name LIKE 'callback_nonces%'"
        ).fetchone() == (0,)
    finally:
        db.close()
    monkeypatch.undo()
    sqlite_module.SqliteWorkflowStore(path)
    db = sqlite3.connect(path)
    db.execute("DROP TRIGGER callback_nonces_bound_step")
    db.commit()
    db.close()
    with pytest.raises(StoreCorrupted):
        sqlite_module.SqliteWorkflowStore(path)
    incomplete = tmp_path / "v3-incomplete.sqlite3"
    _make_v3(incomplete)
    db = sqlite3.connect(incomplete)
    db.execute("DROP TRIGGER approvals_bound_decision")
    db.commit()
    db.close()
    with pytest.raises(StoreCorrupted):
        sqlite_module.SqliteWorkflowStore(incomplete)


# --- signing keys, configuration, and approval prerequisites ------------------------------


def test_restart_with_changed_or_missing_key_fails_closed(
    tmp_path: Path, secrets: SecretsPort, clock: Clock
) -> None:
    first = compose(tmp_path, secrets, clock, checkpoint=_crash_at("after_claim"))
    try:
        workflow_id = approved(first)
        with pytest.raises(Crash):
            first.dispatcher.dispatch(TENANT, workflow_id)
    finally:
        first.close()
    clock.advance(seconds=31)
    other = compose(tmp_path, synthetic_dispatch_secrets(), clock)
    try:
        outcomes = other.dispatcher.recover()
        assert [o.state for o in outcomes] == [WorkflowState.ESCALATED]
        assert other.transport.effect_count() == 0
        assert last_reason(other, workflow_id) == "decision_integrity_failed"
    finally:
        other.close()
    with pytest.raises(ValueError):
        compose(tmp_path, EnvironmentSecrets({}), clock)


def test_missing_flow_token_fails_closed(tmp_path: Path, clock: Clock) -> None:
    keys = synthetic_dispatch_secrets()
    mac_only = EnvironmentSecrets({APPROVAL_MAC_KEY: keys.get(APPROVAL_MAC_KEY) or ""})
    runtime = compose(tmp_path, mac_only, clock)
    try:
        workflow_id = approved(runtime)
        outcome = runtime.dispatcher.dispatch(TENANT, workflow_id)
        assert outcome.state is WorkflowState.ESCALATED
        assert last_reason(runtime, workflow_id) == "flow_config_unavailable"
        assert runtime.transport.effect_count() == 0
    finally:
        runtime.close()


@pytest.mark.parametrize(
    ("scenario_id", "expected"),
    [
        ("s08-restart", WorkflowState.AWAITING_APPROVAL),
        ("s08-no-action", WorkflowState.CLOSED_NO_ACTION),
        ("s08-b-clear-cache", WorkflowState.DENIED),
    ],
)
def test_pa1_02_dispatch_without_approval_is_refused(
    rt: DispatchRuntime, scenario_id: str, expected: WorkflowState
) -> None:
    tenant, workflow_id = awaiting(rt, scenario_id)
    assert rt.service.get(tenant, workflow_id).state is expected
    with pytest.raises(InvalidTransition):
        rt.dispatcher.dispatch(tenant, workflow_id)
    assert rt.transport.effect_count() == 0
    assert list(rt.service.store.dispatch_steps(tenant, workflow_id)) == []


def test_dispatch_and_records_are_tenant_isolated(rt: DispatchRuntime) -> None:
    workflow_id = approved(rt)
    with pytest.raises(WorkflowNotFound):
        rt.dispatcher.dispatch("tenant-b", workflow_id)
    assert rt.transport.effect_count() == 0
    rt.dispatcher.dispatch(TENANT, workflow_id)
    assert list(rt.service.store.dispatch_steps("tenant-b", workflow_id)) == []
    assert list(rt.service.store.dispatch_records("tenant-b", workflow_id)) == []
    key = steps(rt, workflow_id)[0].dispatch_key
    with rt.service.store.transaction() as tx:
        assert tx.dispatch_step("tenant-b", key) is None


# --- PA1-01 architecture -------------------------------------------------------------------


def _imports(path: Path) -> set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    names: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            names.add(node.module)
    return names


def test_pa1_01_adapter_is_called_only_from_dispatch_code() -> None:
    callers = {
        path.relative_to(SRC).as_posix()
        for path in SRC.rglob("*.py")
        if "._action.execute(" in path.read_text(encoding="utf-8")
    }
    assert callers == {"action_dispatch.py", "dispatch.py"}
    for name in ("power_automate.py", "adapters/power_automate_simulator.py"):
        for imported in _imports(SRC / name):
            assert not imported.startswith(
                (
                    "track2.authorization",
                    "track2.approvals",
                    "track2.policy",
                    "track2.workflow",
                    "track2.operations",
                    "track2.orchestrator",
                    "track2.agents",
                    "urllib",
                    "http",
                    "socket",
                    "ssl",
                    "requests",
                )
            ), (name, imported)
    for imported in _imports(SRC / "action_dispatch.py"):
        assert not imported.startswith(
            (
                "track2.approvals",
                "track2.policy",
                "track2.authorization",
                "track2.agents",
                "track2.orchestrator",
                "track2.adapters",
                "socket",
                "urllib",
                "http",
            )
        ), imported
    banned = (
        "track2.action_dispatch",
        "track2.power_automate",
        "track2.adapters.power_automate_simulator",
        "track2.adapters.live",
        "track2.dispatch",
    )
    paths = [*(SRC / "agents").glob("*.py")] + [
        SRC / n
        for n in ("orchestrator.py", "tool_harness.py", "mcp_client.py", "rag.py")
    ]
    for path in paths:
        assert not any(n.startswith(banned) for n in _imports(path)), path.name


def test_outcome_view_is_sanitized(rt: DispatchRuntime) -> None:
    workflow_id = approved(rt)
    outcome = rt.dispatcher.dispatch(TENANT, workflow_id)
    assert isinstance(outcome, DispatchOutcome)
    assert set(outcome.as_view()) == {
        "workflow_id",
        "state",
        "reason",
        "steps_completed",
        "steps_total",
    }
    assert StepStatus.COMPLETED.value == steps(rt, workflow_id)[0].status
    assert "redacted" in repr(rt.dispatcher) and isinstance(
        rt.dispatcher, ApprovedDispatcher
    )
