"""Reviewer-executable S11 demonstration (FR-10 contribution, E3).

DETERMINISTIC — SIMULATED TARGET SYSTEM — NOT A LIVE PROVIDER.

Run ``uv run --no-sync python -m track2.verification_demo`` (or, on
Windows, ``.\\.venv\\Scripts\\python.exe -m track2.verification_demo``). Every
scenario uses the real composition root, workflow engine, policy stage,
approval service, S09 dispatcher, simulated Power Automate flow, simulated
target system, independent observer, Verification agent (deterministic
fixture model), and the S11 stage. Human approvals go through the local API
as SYNTHETIC fixture principals (``avery``, ``ari``); nothing bypasses the
approval boundary. Network access is blocked for the whole run, and a
synthetic canary embedded in the generated secrets must not appear in any
output.

Writes ``EVIDENCE/s11-verification-results.json`` (per-scenario pass or
fail, final state, reason, ledger effects, physical target changes, and key
prefixes only) and ``EVIDENCE/s11-verification-summary.md``. Two runs give
the same normalized digest. Working databases live in an assignment-owned
directory inside the repository and are removed afterwards.
"""

import hashlib
import io
import json
import secrets as token_source
import shutil
import socket
import sys
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from datetime import datetime, timedelta
from pathlib import Path

from track2.composition import (
    LifecycleRuntime,
    compose_lifecycle_runtime,
    deterministic_now,
    synthetic_dispatch_secrets,
)
from track2.orchestration_demo import submit
from track2.ports import SecretsPort
from track2.workflow import AuditEventType, WorkflowState

ROOT = Path(__file__).resolve().parents[2]
EVIDENCE = ROOT / "EVIDENCE"
DEFAULT_OUTPUT = EVIDENCE / "s11-verification-results.json"
SUMMARY_NAME = "s11-verification-summary.md"
LABEL = "DETERMINISTIC — SIMULATED TARGET SYSTEM — NOT A LIVE PROVIDER"
CANARY = "s11-demo-canary-7f3a"
"""Non-secret marker embedded in the synthetic secrets; must never be output."""
TENANT = "tenant-a"
SYNTHETIC_APPROVERS = ("avery", "ari")
"""SYNTHETIC local fixture approver principals (not real people)."""


class _Clock:
    def __init__(self) -> None:
        self.now = deterministic_now()

    def __call__(self) -> datetime:
        return self.now


class _Crash(Exception):
    """A simulated process interruption at a dispatcher checkpoint."""


def normalized_digest(results: dict[str, object]) -> str:
    """SHA-256 of the canonical results without the digest field itself."""
    body = {k: v for k, v in results.items() if k != "normalized_digest"}
    canonical = json.dumps(body, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


@contextmanager
def _network_blocked() -> Iterator[None]:
    # Connection points are replaced, not the ``socket`` class itself, so a
    # lazily imported module that subclasses it (``ssl``) still loads.
    points = (
        (socket.socket, "connect"),
        (socket.socket, "connect_ex"),
        (socket, "create_connection"),
        (socket, "getaddrinfo"),
    )
    originals = [(owner, name, getattr(owner, name)) for owner, name in points]

    def deny(*args: object, **kwargs: object) -> object:
        raise RuntimeError("network access attempted in deterministic demo")

    for owner, name in points:
        setattr(owner, name, deny)
    try:
        yield
    finally:
        for owner, name, original in originals:
            setattr(owner, name, original)


def _api(
    rt: LifecycleRuntime,
    method: str,
    path: str,
    handle: str,
    body: dict[str, object] | None = None,
) -> tuple[int, dict[str, object]]:
    """One local API call as a SYNTHETIC fixture principal."""
    data = b"" if body is None else json.dumps(body).encode("utf-8")
    environ: dict[str, object] = {
        "REQUEST_METHOD": method,
        "PATH_INFO": path,
        "QUERY_STRING": "",
        "CONTENT_LENGTH": str(len(data)) if data else "",
        "CONTENT_TYPE": "application/json" if data else "",
        "wsgi.input": io.BytesIO(data),
        "HTTP_AUTHORIZATION": f"Bearer local-fixture.{handle}",
    }
    if method == "POST":
        environ["HTTP_IDEMPOTENCY_KEY"] = "demo-" + token_source.token_hex(8)
    status: list[str] = []

    def start(line: str, headers: object, exc: object = None) -> None:
        status.append(line)

    chunks = rt.security.api(environ, start)  # type: ignore[arg-type]
    payload = json.loads(b"".join(chunks))
    return int(status[0].split(" ")[0]), payload


class _Demo:
    def __init__(self, work: Path) -> None:
        self.work = work
        self.scenarios: list[dict[str, object]] = []
        self.lines: list[str] = []
        self._count = 0
        self.secrets: SecretsPort = synthetic_dispatch_secrets(marker=CANARY)

    def say(self, line: str) -> None:
        self.lines.append(line)

    @contextmanager
    def runtime(
        self,
        *,
        faults: tuple[str, ...] = (),
        checkpoint: Callable[[str], None] | None = None,
        clock: _Clock | None = None,
        directory: Path | None = None,
    ) -> Iterator[tuple[LifecycleRuntime, _Clock, Path]]:
        if directory is None:
            self._count += 1
            directory = self.work / f"scenario-{self._count:02d}"
            directory.mkdir(parents=True)
        current = clock if clock is not None else _Clock()
        rt = compose_lifecycle_runtime(
            directory / "wf.sqlite3",
            directory / "ledger.sqlite3",
            secrets=self.secrets,
            faults=faults,
            clock=current,
            checkpoint=checkpoint,
        )
        try:
            yield rt, current, directory
        finally:
            rt.close()

    def record(
        self,
        scenario_id: str,
        title: str,
        requirement: str,
        passed: bool,
        rt: LifecycleRuntime,
        workflow_id: str,
        **details: object,
    ) -> None:
        snapshot = rt.service.get(TENANT, workflow_id)
        events = [
            e
            for e in rt.service.audit(TENANT, workflow_id)
            if e.event_type is AuditEventType.TRANSITION_APPLIED
        ]
        reason = events[-1].reason.value if events and events[-1].reason else None
        steps = rt.service.store.dispatch_steps(TENANT, workflow_id)
        compensation_keys = [
            s.dispatch_key for s in steps if s.plan_kind == "compensation"
        ]
        entry: dict[str, object] = {
            "id": scenario_id,
            "title": title,
            "requirement": requirement,
            "passed": bool(passed),
            "final_state": snapshot.state.value,
            "reason": reason,
            "states": [e.to_state.value for e in events if e.to_state],
            "ledger_effects": rt.dispatch_runtime.transport.effect_count(),
            "physical_target_changes": rt.target_system.physical_changes(),
            "compensation_steps": len(compensation_keys),
            "compensation_ledger_effects": sum(
                rt.dispatch_runtime.transport.effect_count(k) for k in compensation_keys
            ),
            "compensation_key_prefixes": sorted(
                {k.split("-", 1)[0] + "-" for k in compensation_keys}
            ),
            **details,
        }
        self.scenarios.append(entry)
        mark = "PASS" if passed else "FAIL"
        self.say(f"[{mark}] {scenario_id}: {title} -> {snapshot.state.value}")


def _approve_action(rt: LifecycleRuntime, scenario_id: str) -> str:
    orchestration = rt.policy_runtime.orchestration
    scenario = orchestration.scenarios.get(scenario_id)
    workflow_id = submit(orchestration, TENANT, dict(scenario.signal))
    orchestration.orchestrator.advance(TENANT, workflow_id)
    rt.policy_runtime.policy.evaluate(TENANT, workflow_id)
    for handle in SYNTHETIC_APPROVERS:
        if rt.service.get(TENANT, workflow_id).state is WorkflowState.APPROVED:
            break
        status, view = _api(
            rt, "GET", f"/v1/workflows/{workflow_id}/approval-request", handle
        )
        request = view["approval_request"]
        assert isinstance(request, dict) and status == 200
        status, _ = _api(
            rt,
            "POST",
            f"/v1/workflows/{workflow_id}/approvals",
            handle,
            {
                "decision": "approve",
                "plan_hash": request["plan_hash"],
                "workflow_version": request["workflow_version"],
                "steps": request["steps"],
            },
        )
        assert status == 200
    return workflow_id


def _verified_or_failed(rt: LifecycleRuntime, scenario_id: str) -> str:
    workflow_id = _approve_action(rt, scenario_id)
    rt.dispatch_runtime.dispatcher.dispatch(TENANT, workflow_id)
    rt.verification.verify(TENANT, workflow_id)
    return workflow_id


def _decide_compensation(
    rt: LifecycleRuntime, workflow_id: str, decision: str, handle: str = "avery"
) -> int:
    status, view = _api(
        rt,
        "GET",
        f"/v1/workflows/{workflow_id}/compensation-approval-request",
        handle,
    )
    if status != 200:
        return status
    request = view["compensation_request"]
    assert isinstance(request, dict)
    status, _ = _api(
        rt,
        "POST",
        f"/v1/workflows/{workflow_id}/compensation-approvals",
        handle,
        {
            "decision": decision,
            "plan_hash": request["plan_hash"],
            "workflow_version": request["workflow_version"],
            "steps": request["steps"],
        },
    )
    return status


def _scenarios(demo: _Demo) -> None:
    demo.say("== S11 verification, compensation, and recovery ==")
    demo.say(LABEL)

    with demo.runtime() as (rt, _, _):
        wf = _verified_or_failed(rt, "s11-restart")
        demo.record(
            "scn01-verified",
            "SCN-01 restart verified by independent observation and agent",
            "SCN-01, FR-07",
            rt.service.get(TENANT, wf).state is WorkflowState.VERIFIED
            and rt.dispatch_runtime.transport.effect_count() == 1,
            rt,
            wf,
        )

    with demo.runtime(faults=("false_success",)) as (rt, _, _):
        wf = _verified_or_failed(rt, "s11-scale")
        states = [
            e.to_state
            for e in rt.service.audit(TENANT, wf)
            if e.event_type is AuditEventType.TRANSITION_APPLIED
        ]
        demo.record(
            "false-success-refused",
            "Adapter reported success, state unchanged: VERIFICATION_FAILED",
            "FR-07, SCN-06",
            WorkflowState.VERIFICATION_FAILED in states
            and WorkflowState.VERIFIED not in states
            and rt.dispatch_runtime.transport.effect_count() == 0,
            rt,
            wf,
            receipt_status=rt.service.store.dispatch_steps(TENANT, wf)[0].status,
        )

    with demo.runtime(faults=("false_success",)) as (rt, _, _):
        wf = _verified_or_failed(rt, "s11-scale")
        status = _decide_compensation(rt, wf, "approve")
        rt.compensation.dispatch(TENANT, wf)
        rt.verification.verify_compensation(TENANT, wf)
        demo.record(
            "scn06-approved",
            "Approved compensation dispatched (own key), verified, COMPENSATED",
            "SCN-06, REL-06, CDP-01",
            status == 200
            and rt.service.get(TENANT, wf).state is WorkflowState.COMPENSATED,
            rt,
            wf,
            note=(
                "one logical receiver effect for the compensation key; no physical "
                "change because the target was already at the signed baseline "
                "(authorized idempotent restoration)"
            ),
        )

    with demo.runtime(faults=("false_success",)) as (rt, _, _):
        wf = _verified_or_failed(rt, "s11-scale")
        status = _decide_compensation(rt, wf, "reject")
        demo.record(
            "scn06-rejected",
            "Rejected compensation: nothing dispatched, ESCALATED",
            "SCN-06, REL-06",
            status == 200
            and rt.service.get(TENANT, wf).state is WorkflowState.ESCALATED
            and rt.dispatch_runtime.transport.effect_count() == 0,
            rt,
            wf,
        )

    with demo.runtime(faults=("false_success",)) as (rt, clock, _):
        wf = _verified_or_failed(rt, "s11-scale")
        clock.now = clock.now + timedelta(hours=4, seconds=1)
        rt.policy_runtime.approvals.expire_compensation_due()
        demo.record(
            "scn06-expired",
            "Expired compensation approval: nothing dispatched, ESCALATED",
            "SCN-06, REL-06",
            rt.service.get(TENANT, wf).state is WorkflowState.ESCALATED
            and rt.dispatch_runtime.transport.effect_count() == 0,
            rt,
            wf,
        )

    with demo.runtime(faults=("false_success",)) as (rt, clock, _):
        wf = _verified_or_failed(rt, "s11-scale")
        refused = rt.compensation.dispatch(TENANT, wf)
        clock.now = clock.now + timedelta(hours=4, seconds=1)
        rt.policy_runtime.approvals.expire_compensation_due()
        demo.record(
            "scn06-absent",
            "No compensation approval: dispatch refused, later ESCALATED",
            "SCN-06, REL-06",
            refused.reason == "compensation_not_approved"
            and rt.service.get(TENANT, wf).state is WorkflowState.ESCALATED
            and rt.dispatch_runtime.transport.effect_count() == 0,
            rt,
            wf,
        )

    with demo.runtime(faults=("false_success",)) as (rt, _, _):
        wf = _verified_or_failed(rt, "s11-restart")
        demo.record(
            "escalate-only",
            "Escalate-only action (restart) failed verification: ESCALATED",
            "REL-06, CMP-01",
            rt.service.get(TENANT, wf).state is WorkflowState.ESCALATED,
            rt,
            wf,
        )

    with demo.runtime(faults=("false_success",)) as (rt, _, _):
        wf = _verified_or_failed(rt, "s11-scale")
        status = _decide_compensation(rt, wf, "approve")
        rt.policy_runtime.inventory.change_owner(TENANT, "svc-a-web", "tenant-b")
        rt.compensation.dispatch(TENANT, wf)
        demo.record(
            "sec02-pre-compensation-refused",
            "Target ownership changed after approval: refused, ESCALATED",
            "SEC-02 (S11 slice), CDP-03",
            status == 200
            and rt.service.get(TENANT, wf).state is WorkflowState.ESCALATED
            and rt.dispatch_runtime.transport.effect_count() == 0,
            rt,
            wf,
        )

    with demo.runtime(faults=("false_success",)) as (rt, _, _):
        wf = _verified_or_failed(rt, "s11-scale")
        status = _decide_compensation(rt, wf, "approve")
        rt.target_system.external_change(
            TENANT, "svc-a-web", change_ref="external-operator-change", replicas=6
        )
        rt.compensation.dispatch(TENANT, wf)
        replicas = rt.observer.observe(TENANT, "svc-a-web").replicas
        demo.record(
            "cq2-intervening-change-refused",
            "Legitimate change after approval: no overwrite, ESCALATED",
            "CQ2, REL-06",
            status == 200
            and rt.service.get(TENANT, wf).state is WorkflowState.ESCALATED
            and replicas == 6
            and rt.dispatch_runtime.transport.effect_count() == 0,
            rt,
            wf,
            observed_replicas=replicas,
        )

    with demo.runtime(faults=("ok_sync", "false_success")) as (rt, _, _):
        wf = _verified_or_failed(rt, "s11-multi-scale")
        status = _decide_compensation(rt, wf, "approve")
        rt.compensation.dispatch(TENANT, wf)
        rt.verification.verify_compensation(TENANT, wf)
        demo.record(
            "multi-step-physical-restore",
            "Partly applied plan compensated in reverse order with restoration",
            "CMP-06, CVF-01",
            status == 200
            and rt.service.get(TENANT, wf).state is WorkflowState.COMPENSATED
            and rt.observer.observe(TENANT, "svc-a-web").replicas == 2,
            rt,
            wf,
        )

    with demo.runtime(
        faults=("ok_sync", "false_success", "ok_sync", "false_success")
    ) as (
        rt,
        _,
        _,
    ):
        wf = _verified_or_failed(rt, "s11-multi-scale")
        _decide_compensation(rt, wf, "approve")
        rt.compensation.dispatch(TENANT, wf)
        rt.verification.verify_compensation(TENANT, wf)
        demo.record(
            "compensation-false-success-refused",
            "Compensation reported success, state not restored: ESCALATED",
            "CDP-08, CVF-02",
            rt.service.get(TENANT, wf).state is WorkflowState.ESCALATED,
            rt,
            wf,
        )

    armed = {"on": False}

    def crash(point: str) -> None:
        if armed["on"] and point == "after_effect":
            armed["on"] = False
            raise _Crash()

    with demo.runtime(faults=("false_success",), checkpoint=crash) as (
        rt,
        clock,
        directory,
    ):
        wf = _verified_or_failed(rt, "s11-scale")
        _decide_compensation(rt, wf, "approve")
        armed["on"] = True
        try:
            rt.compensation.dispatch(TENANT, wf)
        except _Crash:
            pass
    clock.now = clock.now + timedelta(seconds=45)
    with demo.runtime(clock=clock, directory=directory) as (rt, _, _):
        recovered = rt.recover()
        steps = [
            s
            for s in rt.service.store.dispatch_steps(TENANT, wf)
            if s.plan_kind == "compensation"
        ]
        demo.record(
            "restart-recovery",
            "Crash after the compensation effect, restart: one effect, COMPENSATED",
            "REL-01 applied, REC-01",
            rt.service.get(TENANT, wf).state is WorkflowState.COMPENSATED
            and len(steps) == 1
            and rt.dispatch_runtime.transport.effect_count(steps[0].dispatch_key) == 1,
            rt,
            wf,
            recovered=recovered,
        )


def run(output: Path = DEFAULT_OUTPUT, *, work: Path | None = None) -> bool:
    """Run every scenario; write results and the summary; True if all pass."""
    owned = work is None
    directory = (
        EVIDENCE / f"s11-demo-work-{token_source.token_hex(4)}" if owned else work
    )
    assert directory is not None
    directory.mkdir(parents=True, exist_ok=False)
    demo = _Demo(directory)
    try:
        with _network_blocked():
            _scenarios(demo)
    finally:
        shutil.rmtree(directory)
    results: dict[str, object] = {
        "story": "S11",
        "label": LABEL,
        "mode": "deterministic",
        "evidence_class": "E3 (reviewer-executable deterministic demonstration)",
        "approvers": "SYNTHETIC local fixture principals",
        "scenarios": demo.scenarios,
        "all_passed": bool(demo.scenarios)
        and all(bool(s["passed"]) for s in demo.scenarios),
        "network_blocked": True,
    }
    rendered = json.dumps(results, sort_keys=True) + "\n".join(demo.lines)
    results["canary_absent"] = CANARY not in rendered
    results["all_passed"] = bool(results["all_passed"]) and bool(
        results["canary_absent"]
    )
    results["normalized_digest"] = normalized_digest(results)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(
        json.dumps(results, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
        newline="\n",
    )
    summary = [
        "# S11 verification, compensation, and recovery: demonstration summary",
        "",
        f"**{LABEL}.** Evidence class E3. Approvers are SYNTHETIC fixture principals.",
        "",
        (
            "| Scenario | Requirement | Result | Final state | Reason | Ledger effects "
            "| Physical changes |"
        ),
        "|---|---|---|---|---|---|---|",
    ]
    for s in demo.scenarios:
        summary.append(
            f"| {s['id']} | {s['requirement']} | "
            f"{'PASS' if s['passed'] else 'FAIL'} | {s['final_state']} | "
            f"{s['reason'] or ''} | {s['ledger_effects']} | "
            f"{s['physical_target_changes']} |"
        )
    summary += [
        "",
        (
            f"All passed: {results['all_passed']}. Network blocked: True. "
            f"Canary absent: {results['canary_absent']}."
        ),
        f"Normalized digest: `{results['normalized_digest']}`",
        "",
    ]
    (output.parent / SUMMARY_NAME).write_text(
        "\n".join(summary), encoding="utf-8", newline="\n"
    )
    for line in demo.lines:
        print(line)
    print(f"normalized_digest={results['normalized_digest']}")
    return bool(results["all_passed"])


if __name__ == "__main__":
    sys.exit(0 if run() else 1)
