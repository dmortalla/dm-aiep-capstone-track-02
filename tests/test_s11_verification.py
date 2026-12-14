"""S11 verification: independent read path, verdicts, governance, SCN-01, demo.

Deterministic (E2). DETERMINISTIC — SIMULATED TARGET SYSTEM — NOT A LIVE
PROVIDER. Identities are SYNTHETIC local fixture principals; the approval MAC
key and the simulated flow token are synthetic and generated per test.
Acceptance IDs (Step 139 §9): VER-01..11, SCN01-01, DEMO-01..02, plus the
CQ1 observation-boundary cases and the architecture boundaries.
"""

import ast
import json
import sqlite3
import threading
from collections.abc import Callable, Iterator
from dataclasses import replace
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from test_s08_approvals import call

from track2 import verification_demo
from track2.action_dispatch import CompensationDispatcher
from track2.adapters.fixture_security import FIXTURE_NOW
from track2.adapters.power_automate_simulator import SimulatedFlowTransport
from track2.adapters.simulated_target_system import TARGET_SOURCE
from track2.composition import (
    LifecycleRuntime,
    compose_lifecycle_runtime,
    compose_workflow_runtime,
    synthetic_dispatch_secrets,
)
from track2.contracts import Mode
from track2.dispatch import dispatch_key
from track2.orchestration_demo import submit
from track2.ports import ObservationUnavailable, SecretsPort, TargetObservation
from track2.verification import VerificationStage
from track2.workflow import (
    APPROVAL_ACTOR,
    COMPENSATION_APPROVAL_ACTOR,
    DISPATCH_ACTOR,
    EVENT_PERMISSIONS,
    ORCHESTRATOR_ACTOR,
    POLICY_ACTOR,
    S11_EVENTS,
    SYSTEM_ACTOR,
    TRANSITIONS,
    VERIFICATION_ACTOR,
    Actor,
    ActorKind,
    AgentStepOutcome,
    AuditEventType,
    EventNotPermitted,
    IdempotencyRequest,
    InvalidTransition,
    PlanKind,
    PolicyOutcome,
    WorkflowEvent,
    WorkflowState,
)

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src" / "track2"
TENANT = "tenant-a"
APPROVERS = {"tenant-a": ("avery", "ari"), "tenant-b": ("bree",)}


class Clock:
    """Mutable deterministic clock."""

    def __init__(self) -> None:
        self.now = FIXTURE_NOW

    def __call__(self) -> datetime:
        return self.now

    def advance(self, **delta: float) -> None:
        self.now = self.now + timedelta(**delta)


@pytest.fixture
def clock() -> Clock:
    return Clock()


@pytest.fixture
def secrets() -> SecretsPort:
    return synthetic_dispatch_secrets()


Make = Callable[..., LifecycleRuntime]


@pytest.fixture
def make(tmp_path: Path, secrets: SecretsPort, clock: Clock) -> Iterator[Make]:
    """Compose S11 runtimes over the same files (restart and races)."""
    built: list[LifecycleRuntime] = []

    def build(**kwargs: Any) -> LifecycleRuntime:
        kwargs.setdefault("secrets", secrets)
        kwargs.setdefault("clock", clock)
        runtime = compose_lifecycle_runtime(
            tmp_path / "wf.sqlite3", tmp_path / "ledger.sqlite3", **kwargs
        )
        built.append(runtime)
        return runtime

    yield build
    for runtime in built:
        runtime.close()


def awaiting(rt: LifecycleRuntime, scenario_id: str) -> tuple[str, str]:
    """Drive a scenario through S07 and S08 to ``AWAITING_APPROVAL``."""
    orchestration = rt.policy_runtime.orchestration
    scenario = orchestration.scenarios.get(scenario_id)
    signal = dict(scenario.signal)
    if scenario.tenant_id == "tenant-b":
        principal = rt.security.verifier.authenticate("Bearer local-fixture.bob")
        result = rt.security.operations.submit_signal(
            principal, signal, IdempotencyRequest("s11-tenant-b-submit", "0" * 64)
        )
        workflow_id = str(result.payload["workflow_id"])
    else:
        workflow_id = submit(orchestration, scenario.tenant_id, signal)
    orchestration.orchestrator.advance(scenario.tenant_id, workflow_id)
    rt.policy_runtime.policy.evaluate(scenario.tenant_id, workflow_id)
    assert state(rt, workflow_id, scenario.tenant_id) is (
        WorkflowState.AWAITING_APPROVAL
    )
    return scenario.tenant_id, workflow_id


def action_body(rt: LifecycleRuntime, tenant: str, workflow_id: str) -> dict[str, Any]:
    _, record = rt.service.current_decision(tenant, workflow_id)
    assert record is not None
    return {
        "decision": "approve",
        "plan_hash": record.plan_hash,
        "workflow_version": record.plan_version,
        "steps": [step.binding().as_record() for step in record.steps],
    }


def approved(rt: LifecycleRuntime, scenario_id: str) -> tuple[str, str]:
    """``APPROVED`` through the real S08 API path."""
    tenant, workflow_id = awaiting(rt, scenario_id)
    for handle in APPROVERS[tenant]:
        if state(rt, workflow_id, tenant) is WorkflowState.APPROVED:
            break
        status, payload = call(
            rt.security.api,
            "POST",
            f"/v1/workflows/{workflow_id}/approvals",
            handle,
            action_body(rt, tenant, workflow_id),
        )
        assert status == 200, payload
    assert state(rt, workflow_id, tenant) is WorkflowState.APPROVED
    return tenant, workflow_id


def dispatched(rt: LifecycleRuntime, scenario_id: str) -> tuple[str, str]:
    """``VERIFYING`` after the S09 dispatcher ran (adapter reported success)."""
    tenant, workflow_id = approved(rt, scenario_id)
    outcome = rt.dispatch_runtime.dispatcher.dispatch(tenant, workflow_id)
    assert outcome.state is WorkflowState.VERIFYING, outcome
    return tenant, workflow_id


def state(
    rt: LifecycleRuntime, workflow_id: str, tenant: str = TENANT
) -> WorkflowState:
    return rt.service.get(tenant, workflow_id).state


def transitions(
    rt: LifecycleRuntime, workflow_id: str, tenant: str = TENANT
) -> list[tuple[str, str, str, str | None]]:
    return [
        (
            e.from_state.value if e.from_state else "",
            e.to_state.value if e.to_state else "",
            e.actor_kind.value,
            e.reason.value if e.reason else None,
        )
        for e in rt.service.audit(tenant, workflow_id)
        if e.event_type is AuditEventType.TRANSITION_APPLIED
    ]


def verification_steps(
    rt: LifecycleRuntime, workflow_id: str, tenant: str = TENANT
) -> list[Any]:
    return [
        s
        for s in rt.service.agent_steps(tenant, workflow_id)
        if s.agent_role == "verification"
    ]


def records(
    rt: LifecycleRuntime, workflow_id: str, kind: str, tenant: str = TENANT
) -> list[Any]:
    return [
        r
        for r in rt.service.store.dispatch_records(tenant, workflow_id)
        if r.kind == kind
    ]


def action_key(rt: LifecycleRuntime, workflow_id: str, tenant: str = TENANT) -> str:
    return dispatch_key(
        workflow_id, "s1", rt.service.get(tenant, workflow_id).plan_hash or ""
    )


# --- VER-01 SCN-01: verified by independent observation and agent -----------------------


def test_ver01_restart_is_verified_only_by_observation_and_agent(make: Make) -> None:
    rt = make()
    tenant, wf = dispatched(rt, "s11-restart")
    before = rt.observer.observe(tenant, "svc-a-web")
    assert before.status == "healthy" and before.restart_generation == 1
    outcome = rt.verification.verify(tenant, wf)
    assert outcome.state is WorkflowState.VERIFIED
    steps = verification_steps(rt, wf)
    assert len(steps) == 1 and steps[0].outcome is AgentStepOutcome.ACCEPTED
    assert steps[0].output["verdict"] == "verified"
    assert transitions(rt, wf)[-1] == ("VERIFYING", "VERIFIED", "verification", None)
    (result,) = records(rt, wf, "verification_result")
    fields = json.loads(result.binding_json)
    assert fields["checks"][0]["passed"] is True
    assert fields["checks"][0]["observed"] == {
        "status": "healthy",
        "restart_generation": 1,
    }
    assert rt.policy_runtime.signer.verify(
        "track2.verification-result.v1", fields, result.record_mac
    )
    assert rt.dispatch_runtime.transport.effect_count() == 1


# --- VER-02 false success never verifies --------------------------------------------------


@pytest.mark.parametrize(
    ("scenario_id", "final"),
    [
        ("s11-restart", WorkflowState.ESCALATED),
        ("s11-rollback", WorkflowState.ESCALATED),
        ("s11-clear-cache", WorkflowState.ESCALATED),
        ("s11-scale", WorkflowState.AWAITING_COMPENSATION_APPROVAL),
    ],
)
def test_ver02_false_success_never_verifies_for_every_catalog_action(
    make: Make, scenario_id: str, final: WorkflowState
) -> None:
    rt = make(faults=["false_success"])
    tenant, wf = dispatched(rt, scenario_id)
    (step,) = rt.service.store.dispatch_steps(tenant, wf)
    assert step.status == "completed"  # The receipt said it succeeded.
    assert rt.dispatch_runtime.transport.effect_count() == 0
    assert rt.target_system.physical_changes() == 0
    outcome = rt.verification.verify(tenant, wf)
    assert outcome.state is final
    history = transitions(rt, wf)
    assert (
        "VERIFYING",
        "VERIFICATION_FAILED",
        "verification",
        "verification_check_failed",
    ) in history
    assert all(to != "VERIFIED" for _, to, _, _ in history)


# --- VER-03 agent claims success against a mismatching observation ---------------------


def test_ver03_agent_success_claim_cannot_override_a_failed_check(make: Make) -> None:
    rt = make(faults=["false_success"])
    tenant, wf = dispatched(rt, "s11-scale")
    rt.verification.verify(tenant, wf)
    (step,) = verification_steps(rt, wf)
    assert step.output["verdict"] == "verified"  # The agent claimed success...
    assert state(rt, wf) is WorkflowState.AWAITING_COMPENSATION_APPROVAL
    assert transitions(rt, wf)[-2][1] == "VERIFICATION_FAILED"  # ...but lost.


def test_ver03_application_override_is_recorded_for_restart(make: Make) -> None:
    rt = make(faults=["false_success"])
    tenant, wf = dispatched(rt, "s11-restart")
    rt.verification.verify(tenant, wf)
    (step,) = verification_steps(rt, wf)
    assert step.output["verdict"] == "not_verified"
    assert step.output["reasons"] == ["observation_mismatch"]
    assert state(rt, wf) is WorkflowState.ESCALATED


# --- VER-04 agent disagreement with a passing check escalates ---------------------------


@pytest.mark.parametrize(
    "scenario_id", ["s11-agent-not-verified", "s11-agent-inconclusive"]
)
def test_ver04_agent_disagreement_escalates_never_verifies(
    make: Make, scenario_id: str
) -> None:
    rt = make()
    tenant, wf = dispatched(rt, scenario_id)
    outcome = rt.verification.verify(tenant, wf)
    assert outcome.state is WorkflowState.ESCALATED
    assert outcome.reason == "verification_agent_disagreed"
    assert transitions(rt, wf)[-1] == (
        "VERIFYING",
        "ESCALATED",
        "verification",
        "verification_agent_disagreed",
    )
    _, decision = rt.service.compensation_decision(tenant, wf)
    assert decision is None
    assert rt.dispatch_runtime.transport.effect_count() == 1


# --- VER-05 agent failures escalate with sanitized reasons ------------------------------


@pytest.mark.parametrize(
    ("scenario_id", "reasons", "budgets"),
    [
        ("s11-agent-invalid", {"agent_invalid_output"}, None),
        ("s11-agent-forged", {"agent_forged_authority", "agent_invalid_output"}, None),
        ("s11-agent-error", {"agent_error"}, None),
        (
            "s11-agent-slow",
            {"agent_timeout"},
            {"verification": {"timeout_seconds": 0.2}},
        ),
        ("s11-agent-over-budget", {"agent_budget_exceeded"}, None),
    ],
)
def test_ver05_agent_failures_escalate_with_sanitized_reason(
    make: Make,
    scenario_id: str,
    reasons: set[str],
    budgets: dict[str, dict[str, object]] | None,
) -> None:
    rt = make(budgets=budgets)
    tenant, wf = dispatched(rt, scenario_id)
    outcome = rt.verification.verify(tenant, wf)
    assert outcome.state is WorkflowState.ESCALATED
    assert outcome.reason in reasons
    (step,) = verification_steps(rt, wf)
    assert step.outcome is not AgentStepOutcome.ACCEPTED and step.output is None


def test_ver05_workflow_agent_step_cap_escalates(
    make: Make, monkeypatch: pytest.MonkeyPatch
) -> None:
    rt = make()
    tenant, wf = dispatched(rt, "s11-restart")
    orchestrator = rt.policy_runtime.orchestration.orchestrator
    monkeypatch.setattr(orchestrator, "_max_steps", 4)  # Four steps exist already.
    outcome = rt.verification.verify(tenant, wf)
    assert (outcome.state, outcome.reason) == (
        WorkflowState.ESCALATED,
        "workflow_budget_exceeded",
    )


# --- VER-06 / CQ1 observation boundary -----------------------------------------------------


def _forged(base: TargetObservation, case: str) -> object:
    stale = (FIXTURE_NOW - timedelta(minutes=5)).isoformat()
    future = (FIXTURE_NOW + timedelta(minutes=5)).isoformat()
    return {
        "foreign_tenant": replace(base, tenant_id="tenant-b"),
        "other_target": replace(base, target="svc-a-api"),
        "wrong_source": replace(base, source="adapter-receipt"),
        "stale": replace(base, observed_at=stale),
        "future": replace(base, observed_at=future),
        "naive_time": replace(base, observed_at="2026-11-19T12:00:00"),
        "bad_status": replace(base, status="on_fire"),
        "bool_counter": replace(base, replicas=True),
        "negative_counter": replace(base, generation=-1),
        "not_an_observation": base.as_record(),
    }[case]


@pytest.mark.parametrize(
    "case",
    [
        "foreign_tenant",
        "other_target",
        "wrong_source",
        "stale",
        "future",
        "naive_time",
        "bad_status",
        "bool_counter",
        "negative_counter",
        "not_an_observation",
    ],
)
def test_ver06_invalid_observations_never_verify(
    make: Make, monkeypatch: pytest.MonkeyPatch, case: str
) -> None:
    rt = make()
    tenant, wf = dispatched(rt, "s11-restart")
    real = rt.observer.observe(tenant, "svc-a-web")  # Would verify if trusted.
    forged = _forged(real, case)
    monkeypatch.setattr(rt.observer, "observe", lambda tenant_id, target: forged)
    outcome = rt.verification.verify(tenant, wf)
    assert outcome.state is WorkflowState.ESCALATED
    assert outcome.reason == "verification_observation_invalid"
    assert verification_steps(rt, wf) == []


@pytest.mark.parametrize("fault", ["unavailable", "not_found", "crash"])
def test_ver06_unavailable_observation_escalates(
    make: Make, monkeypatch: pytest.MonkeyPatch, fault: str
) -> None:
    rt = make()
    tenant, wf = dispatched(rt, "s11-restart")

    def observe(tenant_id: str, target: str) -> TargetObservation:
        if fault == "crash":
            raise RuntimeError("read path crashed")
        raise ObservationUnavailable(fault)

    monkeypatch.setattr(rt.observer, "observe", observe)
    outcome = rt.verification.verify(tenant, wf)
    assert (outcome.state, outcome.reason) == (
        WorkflowState.ESCALATED,
        "verification_observation_unavailable",
    )


def test_cq1_observer_is_tenant_scoped_and_read_only(make: Make) -> None:
    rt = make()
    with pytest.raises(ObservationUnavailable) as foreign:
        rt.observer.observe("tenant-b", "svc-a-web")
    assert foreign.value.reason == "not_found"
    observation = rt.observer.observe("tenant-a", "svc-a-web")
    assert observation.source == TARGET_SOURCE
    uri = (Path(rt.target_system.path).resolve().as_uri()) + "?mode=ro"
    db = sqlite3.connect(uri, uri=True)
    try:
        with pytest.raises(sqlite3.OperationalError):
            db.execute("UPDATE target_state SET replicas = 9")
    finally:
        db.close()


def test_cq1_patched_observer_dependency_control_experiment(
    make: Make, monkeypatch: pytest.MonkeyPatch
) -> None:
    """DEPENDENCY-CONTROL EXPERIMENT ONLY (CQ1): not security evidence.

    A trusted observer deliberately substituted to report the expected
    post-state on a false-success workflow makes it VERIFIED. This shows the
    independent observation (not the receipt, which is identical in both
    runs) is the input that governs the decision. It does not show that a
    fabricated provider observation is safe; the validation boundary itself
    is tested by the VER-06 cases.
    """
    rt = make(faults=["false_success"])
    tenant, wf = dispatched(rt, "s11-restart")
    real = rt.observer.observe(tenant, "svc-a-web")
    post = replace(
        real,
        status="healthy",
        restart_generation=real.restart_generation + 1,
        generation=real.generation + 1,
        last_change_ref=action_key(rt, wf),
    )
    monkeypatch.setattr(rt.observer, "observe", lambda tenant_id, target: post)
    assert rt.verification.verify(tenant, wf).state is WorkflowState.VERIFIED


# --- VER-07 no side effects, callbacks cannot verify ------------------------------------


def test_ver07_verification_calls_no_adapter_and_callbacks_cannot_verify(
    make: Make,
) -> None:
    rt = make()
    tenant, wf = dispatched(rt, "s11-restart")
    key = action_key(rt, wf)
    calls = rt.dispatch_runtime.transport.calls(key)
    body = SimulatedFlowTransport.build_callback(
        key,
        "t" * 43,
        "succeeded",
        timestamp=rt.service.now(),
        nonce="nonce-s11-forged-0001",
    )
    with pytest.raises(Exception) as refused:
        rt.dispatch_runtime.callbacks.report(tenant, "svc-callback-a", body)
    assert type(refused.value).__name__ == "CallbackRefused"
    assert state(rt, wf) is WorkflowState.VERIFYING
    rt.verification.verify(tenant, wf)
    assert rt.dispatch_runtime.transport.calls(key) == calls
    assert rt.dispatch_runtime.transport.effect_count() == 1


# --- VER-08 governance: only the dedicated S11 actors ------------------------------------


IMPOSTORS = [
    Actor(ActorKind.VERIFICATION, "verification-service-2"),
    Actor(ActorKind.COMPENSATION_APPROVAL, "approver-bot"),
]
OTHERS = [
    SYSTEM_ACTOR,
    DISPATCH_ACTOR,
    ORCHESTRATOR_ACTOR,
    POLICY_ACTOR,
    APPROVAL_ACTOR,
    Actor(ActorKind.HUMAN, "avery"),
    Actor(ActorKind.SERVICE, "svc-worker-a"),
    VERIFICATION_ACTOR,
    COMPENSATION_APPROVAL_ACTOR,
    *IMPOSTORS,
]


def _at_state(
    rt: LifecycleRuntime, monkeypatch: pytest.MonkeyPatch, target: WorkflowState
) -> str:
    """A governed workflow in ``target``, reached only through real S11 paths."""
    if target is WorkflowState.VERIFYING:
        return dispatched(rt, "s11-scale")[1]
    _, wf = dispatched(rt, "s11-scale")
    if target is WorkflowState.VERIFICATION_FAILED:
        with monkeypatch.context() as patch:
            patch.setattr(
                VerificationStage,
                "plan_compensation",
                lambda self, tenant, workflow: None,
            )
            rt.verification.verify(TENANT, wf)
        return wf
    rt.verification.verify(TENANT, wf)
    if target is WorkflowState.COMPENSATING:
        _, decision = rt.service.compensation_decision(TENANT, wf)
        assert decision is not None
        status, payload = call(
            rt.security.api,
            "POST",
            f"/v1/workflows/{wf}/compensation-approvals",
            "avery",
            {
                "decision": "approve",
                "plan_hash": decision.plan_hash,
                "workflow_version": decision.plan_version,
                "steps": [b.as_record() for b in decision.binding()],
            },
        )
        assert status == 200, payload
    return wf


@pytest.mark.parametrize(
    ("event", "at"),
    [
        (WorkflowEvent.VERIFICATION_PASSED, WorkflowState.VERIFYING),
        (WorkflowEvent.VERIFICATION_FAILED, WorkflowState.VERIFYING),
        (WorkflowEvent.COMPENSATION_REQUIRED, WorkflowState.VERIFICATION_FAILED),
        (
            WorkflowEvent.COMPENSATION_APPROVED,
            WorkflowState.AWAITING_COMPENSATION_APPROVAL,
        ),
        (WorkflowEvent.COMPENSATION_VERIFIED, WorkflowState.COMPENSATING),
    ],
)
def test_ver08_fixture_cannot_apply_s11_events_to_governed_workflow(
    make: Make,
    tmp_path: Path,
    clock: Clock,
    monkeypatch: pytest.MonkeyPatch,
    event: WorkflowEvent,
    at: WorkflowState,
) -> None:
    """Closes G2: the fixture actor, over the same database, is refused."""
    rt = make(faults=["false_success"])
    wf = _at_state(rt, monkeypatch, at)
    assert state(rt, wf) is at
    fixture_runtime = compose_workflow_runtime(
        tmp_path / "wf.sqlite3", tmp_path / "s04-ledger.sqlite3", clock=clock
    )
    fixture = Actor(ActorKind.FIXTURE, "lifecycle-fixture")
    assert event in EVENT_PERMISSIONS[ActorKind.FIXTURE]
    version = rt.service.get(TENANT, wf).version
    with pytest.raises(EventNotPermitted):
        fixture_runtime.service.apply_event(fixture, TENANT, wf, event, version)
    assert state(rt, wf) is at
    assert rt.service.get(TENANT, wf).version == version
    (refusal,) = [
        e
        for e in rt.service.audit(TENANT, wf)
        if e.event_type is AuditEventType.TRANSITION_REJECTED
        and e.actor_kind is ActorKind.FIXTURE
    ]
    assert refusal.reason is not None
    assert refusal.reason.value == "event_not_permitted"
    assert refusal.workflow_event is event


@pytest.mark.parametrize("actor", OTHERS, ids=lambda a: f"{a.kind.value}:{a.actor_id}")
def test_ver08_no_generic_path_applies_s11_events(make: Make, actor: Actor) -> None:
    rt = make()
    tenant, wf = dispatched(rt, "s11-restart")
    for event in (WorkflowEvent.VERIFICATION_PASSED, WorkflowEvent.VERIFICATION_FAILED):
        version = rt.service.get(tenant, wf).version
        with pytest.raises(EventNotPermitted):
            rt.service.apply_event(actor, tenant, wf, event, version)
    assert state(rt, wf) is WorkflowState.VERIFYING
    if actor.kind in (ActorKind.VERIFICATION, ActorKind.COMPENSATION_APPROVAL):
        with pytest.raises(EventNotPermitted):
            rt.service.escalate(
                actor,
                tenant,
                wf,
                rt.service.get(tenant, wf).version,
                IdempotencyRequest("s11-escalate-0001", "0" * 64),
            )


# --- VER-09 actor event table ------------------------------------------------------------


def test_ver09_dedicated_actor_event_sets_are_exact() -> None:
    assert EVENT_PERMISSIONS[ActorKind.VERIFICATION] == {
        WorkflowEvent.VERIFICATION_PASSED,
        WorkflowEvent.VERIFICATION_FAILED,
        WorkflowEvent.COMPENSATION_REQUIRED,
        WorkflowEvent.COMPENSATION_VERIFIED,
        WorkflowEvent.ESCALATE,
    }
    assert EVENT_PERMISSIONS[ActorKind.COMPENSATION_APPROVAL] == {
        WorkflowEvent.COMPENSATION_APPROVED,
        WorkflowEvent.ESCALATE,
    }
    assert VERIFICATION_ACTOR == Actor(ActorKind.VERIFICATION, "verification-service")
    assert COMPENSATION_APPROVAL_ACTOR == Actor(
        ActorKind.COMPENSATION_APPROVAL, "compensation-approval-service"
    )
    holders = {
        kind for kind, events in EVENT_PERMISSIONS.items() if events & S11_EVENTS
    }
    assert holders == {
        ActorKind.FIXTURE,
        ActorKind.VERIFICATION,
        ActorKind.COMPENSATION_APPROVAL,
    }
    assert EVENT_PERMISSIONS[ActorKind.HUMAN] == {WorkflowEvent.ESCALATE}
    assert len(EVENT_PERMISSIONS[ActorKind.ORCHESTRATOR]) == 4
    assert len(TRANSITIONS) == 33  # 21 declared + 12 escalations (unchanged).


# --- VER-10 refusals, terminal states, concurrent verification -------------------------


def test_ver10_verify_outside_verifying_writes_nothing(make: Make) -> None:
    rt = make()
    tenant, wf = awaiting(rt, "s11-restart")
    audit = len(rt.service.audit(tenant, wf))
    with pytest.raises(InvalidTransition):
        rt.verification.verify(tenant, wf)
    assert len(rt.service.audit(tenant, wf)) == audit
    assert verification_steps(rt, wf) == []


def test_ver10_terminal_workflow_is_never_reverified(make: Make) -> None:
    rt = make()
    tenant, wf = dispatched(rt, "s11-restart")
    rt.verification.verify(tenant, wf)
    audit = len(rt.service.audit(tenant, wf))
    steps = len(rt.service.agent_steps(tenant, wf))
    with pytest.raises(InvalidTransition):
        rt.verification.verify(tenant, wf)
    assert len(rt.service.audit(tenant, wf)) == audit
    assert len(rt.service.agent_steps(tenant, wf)) == steps
    assert rt.verification.recover() == ()


def test_ver10_concurrent_verification_one_winner_no_duplicate(make: Make) -> None:
    rt = make()
    tenant, wf = dispatched(rt, "s11-restart")
    other = make()
    barrier = threading.Barrier(2, timeout=10)
    stages = []
    for runtime in (rt, other):
        agent = runtime.policy_runtime.orchestration.orchestrator.verify

        def waiting(snapshot: Any, step: Any, agent: Any = agent) -> Any:
            draft = agent(snapshot, step)
            barrier.wait()
            return draft

        stages.append(
            VerificationStage(
                runtime.service,
                runtime.observer,
                verify_agent=waiting,
                compensation_policy=runtime.policy_runtime.policy.decide_compensation,
                mac=runtime.policy_runtime.signer.mac,
                verify_mac=runtime.policy_runtime.signer.verify,
                expected_source=TARGET_SOURCE,
            )
        )
    results: list[Any] = []
    threads = [
        threading.Thread(target=lambda s=s: results.append(s.verify(tenant, wf)))
        for s in stages
    ]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(30)
    assert sorted(r.reason or "" for r in results) == ["", "version_conflict"]
    assert state(rt, wf) is WorkflowState.VERIFIED
    assert [t[1] for t in transitions(rt, wf)].count("VERIFIED") == 1
    assert len(records(rt, wf, "verification_result")) == 1


# --- VER-11 multi-step plans are verified per step --------------------------------------


def test_ver11_multi_step_plan_is_verified_per_step(make: Make) -> None:
    rt = make()
    tenant, wf = dispatched(rt, "s11-multi-scale")
    assert rt.verification.verify(tenant, wf).state is WorkflowState.VERIFIED
    assert len(verification_steps(rt, wf)) == 2
    (result,) = records(rt, wf, "verification_result")
    checks = json.loads(result.binding_json)["checks"]
    assert [c["step_id"] for c in checks] == ["s1", "s2"]
    assert all(c["passed"] for c in checks)


def test_ver11_any_failing_step_fails_verification(make: Make) -> None:
    rt = make(faults=["ok_sync", "false_success"])
    tenant, wf = dispatched(rt, "s11-multi-scale")
    rt.verification.verify(tenant, wf)
    (result,) = records(rt, wf, "verification_result")
    checks = json.loads(result.binding_json)["checks"]
    assert [c["passed"] for c in checks] == [True, False]
    assert (
        "VERIFYING",
        "VERIFICATION_FAILED",
        "verification",
        "verification_check_failed",
    ) in transitions(rt, wf)


# --- SCN01-01 full deterministic lifecycle -----------------------------------------------


def test_scn01_full_lifecycle_from_intake_to_verified(
    make: Make, tmp_path: Path
) -> None:
    rt = make()
    scenario = rt.policy_runtime.orchestration.scenarios.get("s11-restart")
    signal = dict(scenario.signal)
    tenant, wf = dispatched(rt, "s11-restart")
    principal = rt.security.verifier.authenticate("Bearer local-fixture.svc-signal-a")
    duplicate = rt.security.operations.submit_signal(
        principal, signal, IdempotencyRequest("s11-duplicate-0001", "0" * 64)
    )
    assert duplicate.status == 200 and duplicate.payload["workflow_id"] == wf
    assert rt.verification.verify(tenant, wf).state is WorkflowState.VERIFIED
    events = rt.service.audit(tenant, wf)
    lifecycle = [
        e
        for e in events
        if e.event_type
        in (
            AuditEventType.WORKFLOW_CREATED,
            AuditEventType.TRANSITION_APPLIED,
        )
    ]
    assert [e.to_state.value for e in lifecycle if e.to_state] == [
        "RECEIVED",
        "TRIAGED",
        "CONTEXTUALIZED",
        "PLANNED",
        "POLICY_EVALUATED",
        "AWAITING_APPROVAL",
        "APPROVED",
        "EXECUTING",
        "VERIFYING",
        "VERIFIED",
    ]
    assert [e.actor_kind.value for e in lifecycle] == [
        "service",
        "orchestrator",
        "orchestrator",
        "orchestrator",
        "policy",
        "policy",
        "approval",
        "dispatch",
        "dispatch",
        "verification",
    ]
    assert {e.tenant_id for e in events} == {tenant}
    assert {e.mode for e in events} == {Mode.DETERMINISTIC}
    assert len({e.correlation_id for e in events}) == 1
    assert [s.agent_role for s in rt.service.agent_steps(tenant, wf)] == [
        "triage",
        "context",
        "planning",
        "risk_policy",
        "verification",
    ]
    (decision,) = rt.service.policy_decisions(tenant, wf)
    assert decision.plan_kind is PlanKind.ACTION
    assert decision.outcome is PolicyOutcome.APPROVAL_REQUIRED
    advisory = [
        s for s in rt.service.agent_steps(tenant, wf) if s.agent_role == "risk_policy"
    ]
    assert len(advisory) == 1 and advisory[0].outcome is AgentStepOutcome.ACCEPTED
    approvals = rt.service.approvals(tenant, wf)
    assert approvals and {a.plan_kind for a in approvals} == {PlanKind.ACTION}
    assert rt.dispatch_runtime.transport.effect_count(action_key(rt, wf)) == 1
    db = sqlite3.connect(tmp_path / "wf.sqlite3")
    try:
        for statement in (
            "UPDATE audit_events SET reason = 'x'",
            "DELETE FROM audit_events",
        ):
            with pytest.raises(sqlite3.DatabaseError):
                db.execute(statement)
    finally:
        db.close()


# --- deterministic-only and architecture boundaries ------------------------------------


def test_s11_components_refuse_live_mode(make: Make, tmp_path: Path) -> None:
    rt = make()
    with pytest.raises(ValueError):
        compose_lifecycle_runtime(
            tmp_path / "live.sqlite3", tmp_path / "live-ledger.sqlite3", mode=Mode.LIVE
        )
    with pytest.raises(ValueError):
        VerificationStage(
            rt.service,
            rt.observer,
            verify_agent=lambda s, i: None,  # type: ignore[arg-type,return-value]
            compensation_policy=lambda s, h, b: None,  # type: ignore[arg-type,return-value]
            mac=lambda t, f: "",
            verify_mac=lambda t, f, m: False,
            expected_source=TARGET_SOURCE,
            mode=Mode.LIVE,
        )
    x: Any = object()
    with pytest.raises(ValueError):
        CompensationDispatcher(
            x,
            x,
            verify_compensation=x,
            check_target=x,
            reconcile=x,
            mac=x,
            verify_mac=x,
            allowlist=x,
            mode=Mode.LIVE,
        )


def _imports(path: Path) -> set[str]:
    names: set[str] = set()
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        if isinstance(node, ast.Import):
            names.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            names.add(node.module)
    return names


def test_s11_module_import_boundaries() -> None:
    banned = (
        "track2.approvals",
        "track2.policy",
        "track2.orchestrator",
        "track2.adapters",
        "track2.authorization",
        "opentelemetry",
        "urllib",
        "http",
    )
    for imported in _imports(SRC / "verification.py"):
        assert not imported.startswith((*banned, "socket")), imported
    for imported in _imports(SRC / "verification_demo.py"):
        # The demo imports ``socket`` only to block it for the whole run.
        assert not imported.startswith(banned), imported
    target_system = SRC / "adapters" / "simulated_target_system.py"
    assert all(
        not n.startswith(("track2.workflow", "track2.approvals", "track2.policy"))
        for n in _imports(target_system)
    )
    for path in SRC.rglob("*.py"):
        text = path.read_text(encoding="utf-8")
        if "apply_compensation_approval(" in text:
            assert path.name in {"approvals.py", "workflow.py"}, path.name
        if "complete_verification(" in text or "record_compensation_decision(" in text:
            assert path.name in {"verification.py", "workflow.py"}, path.name


# --- DEMO-01/02 reviewer-executable results ----------------------------------------------


def test_demo_runs_twice_with_identical_normalized_results(tmp_path: Path) -> None:
    digests = []
    for run_number in (1, 2):
        output = tmp_path / f"run{run_number}" / "s11-verification-results.json"
        assert verification_demo.run(output, work=tmp_path / f"work{run_number}")
        results = json.loads(output.read_text(encoding="utf-8"))
        assert results["mode"] == "deterministic"
        assert results["label"] == verification_demo.LABEL
        assert results["all_passed"] is True
        assert results["network_blocked"] is True
        assert results["canary_absent"] is True
        ids = {s["id"] for s in results["scenarios"]}
        assert {
            "scn01-verified",
            "scn06-approved",
            "scn06-rejected",
            "scn06-expired",
            "scn06-absent",
            "escalate-only",
            "false-success-refused",
            "sec02-pre-compensation-refused",
        } <= ids
        assert all(s["passed"] for s in results["scenarios"])
        digest = results.pop("normalized_digest")
        assert verification_demo.normalized_digest(results) == digest
        digests.append(digest)
        assert verification_demo.CANARY not in output.read_text(encoding="utf-8")
        assert (output.parent / "s11-verification-summary.md").is_file()
        assert not (tmp_path / f"work{run_number}").exists()
    assert digests[0] == digests[1]


def test_demo_network_block_denies_connections_but_observation_still_reads(
    make: Make, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The demo's network block must not break the read-only observer.

    The observer builds its URI at composition, so observing never triggers
    a lazy ``urllib``/``ssl`` import under the block (Step 140.0.1 fix).
    """
    import socket

    rt = make()

    def no_uri(self: Path) -> str:
        raise AssertionError("as_uri called at observation time")

    monkeypatch.setattr(Path, "as_uri", no_uri)
    original = socket.socket.connect
    with verification_demo._network_blocked():
        with pytest.raises(RuntimeError, match="network access attempted"):
            socket.create_connection(("192.0.2.1", 9))
        probe = socket.socket()
        try:
            with pytest.raises(RuntimeError, match="network access attempted"):
                probe.connect(("192.0.2.1", 9))
        finally:
            probe.close()
        assert rt.observer.observe(TENANT, "svc-a-web").source == TARGET_SOURCE
    assert socket.socket.connect is original
