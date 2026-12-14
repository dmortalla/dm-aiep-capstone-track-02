"""S11 compensation: planning, approval, dispatch, verification, recovery, CQ2.

Deterministic (E2). DETERMINISTIC — SIMULATED TARGET SYSTEM — NOT A LIVE
PROVIDER. Identities are SYNTHETIC local fixture principals; keys are
synthetic and generated per test. Acceptance IDs (Step 139 §9): CMP-01..06,
APC-01..09, CDP-01..08, CVF-01..02, REC-01..03, plus the CQ2 cases.

Effect accounting (CQ2): ``ledger effects`` are logical receiver effects
(one per dispatch reference in the simulated flow's ledger); ``physical
changes`` are actual target state changes. An authorized idempotent
restoration of a target already at its signed baseline is one logical
effect and zero physical changes.
"""

import json
import sqlite3
import threading
from collections.abc import Iterator
from dataclasses import replace
from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest
from test_s08_approvals import call
from test_s11_verification import (
    Clock,
    Make,
    action_body,
    action_key,
    awaiting,
    dispatched,
    records,
    state,
    transitions,
    verification_steps,
)

import track2.approvals as approvals_module
from track2.action_catalog import RiskClass
from track2.action_dispatch import (
    CompensationDispatcher,
    compensation_dispatch_key,
)
from track2.adapters.fixture_policy import FIXTURE_RULES, FixtureDecisionPolicy
from track2.adapters.power_automate_simulator import SimulatedFlowTransport
from track2.composition import (
    LifecycleRuntime,
    compose_lifecycle_runtime,
    synthetic_dispatch_secrets,
)
from track2.ports import ObservationUnavailable, SecretsPort, TargetObservation
from track2.verification import VerificationStage
from track2.workflow import (
    ApprovalDecision,
    InvalidTransition,
    PlanKind,
    PolicyOutcome,
    WorkflowState,
)

TENANT = "tenant-a"


@pytest.fixture
def clock() -> Clock:
    return Clock()


@pytest.fixture
def secrets() -> SecretsPort:
    return synthetic_dispatch_secrets()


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


class Crash(Exception):
    """Simulated process interruption at a checkpoint."""


def failed(
    make: Make, scenario_id: str = "s11-scale", **kwargs: Any
) -> tuple[Any, str]:
    """A workflow whose verification failed and whose compensation is planned."""
    kwargs.setdefault("faults", ["false_success"])
    rt = make(**kwargs)
    _, wf = dispatched(rt, scenario_id)
    rt.verification.verify(TENANT, wf)
    return rt, wf


def comp_view(rt: Any, wf: str, handle: str = "avery") -> tuple[int, dict[str, Any]]:
    return call(
        rt.security.api,
        "GET",
        f"/v1/workflows/{wf}/compensation-approval-request",
        handle,
    )


def comp_body(rt: Any, wf: str, decision: str = "approve") -> dict[str, Any]:
    _, record = rt.service.compensation_decision(TENANT, wf)
    assert record is not None
    return {
        "decision": decision,
        "plan_hash": record.plan_hash,
        "workflow_version": record.plan_version,
        "steps": [step.binding().as_record() for step in record.steps],
    }


def comp_decide(
    rt: Any,
    wf: str,
    handle: str = "avery",
    body: dict[str, Any] | None = None,
    **kwargs: Any,
) -> tuple[int, dict[str, Any]]:
    return call(
        rt.security.api,
        "POST",
        f"/v1/workflows/{wf}/compensation-approvals",
        handle,
        body if body is not None else comp_body(rt, wf),
        **kwargs,
    )


def compensating(
    make: Make, scenario_id: str = "s11-scale", **kwargs: Any
) -> tuple[Any, str]:
    rt, wf = failed(make, scenario_id, **kwargs)
    status, payload = comp_decide(rt, wf)
    assert status == 200, payload
    assert state(rt, wf) is WorkflowState.COMPENSATING
    return rt, wf


def rules_of(rt: Any) -> FixtureDecisionPolicy:
    rules = rt.policy_runtime.decision_policy
    assert isinstance(rules, FixtureDecisionPolicy)
    return rules


def comp_steps(rt: Any, wf: str) -> list[Any]:
    return [
        s
        for s in rt.service.store.dispatch_steps(TENANT, wf)
        if s.plan_kind == "compensation"
    ]


def comp_effects(rt: Any, wf: str) -> int:
    return sum(
        rt.dispatch_runtime.transport.effect_count(s.dispatch_key)
        for s in comp_steps(rt, wf)
    )


def tamper(tmp_path: Path, trigger: str, sql: str, *params: Any) -> None:
    """Simulate storage tampering below the application (drops one guard)."""
    db = sqlite3.connect(tmp_path / "wf.sqlite3")
    try:
        db.execute(f"DROP TRIGGER {trigger}")
        db.execute(sql, params)
        db.commit()
    finally:
        db.close()


# --- CMP-01 escalate-only ------------------------------------------------------------------


@pytest.mark.parametrize(
    "scenario_id", ["s11-restart", "s11-rollback", "s11-clear-cache", "s11-multi-mixed"]
)
def test_cmp01_escalate_only_actions_escalate_without_compensation(
    make: Make, scenario_id: str
) -> None:
    faults = ["ok_sync", "false_success"] if scenario_id == "s11-multi-mixed" else None
    rt, wf = failed(make, scenario_id, faults=faults or ["false_success"])
    assert state(rt, wf) is WorkflowState.ESCALATED
    assert transitions(rt, wf)[-1] == (
        "VERIFICATION_FAILED",
        "ESCALATED",
        "verification",
        "compensation_escalate_only",
    )
    _, decision = rt.service.compensation_decision(TENANT, wf)
    assert decision is None and comp_steps(rt, wf) == []


# --- CMP-02 compensation plan and decision -------------------------------------------------


def test_cmp02_plan_from_signed_baseline_and_policy_decision(make: Make) -> None:
    rt, wf = failed(make)
    assert state(rt, wf) is WorkflowState.AWAITING_COMPENSATION_APPROVAL
    snapshot, decision = rt.service.compensation_decision(TENANT, wf)
    assert decision is not None
    assert decision.plan_kind is PlanKind.COMPENSATION
    assert decision.outcome is PolicyOutcome.APPROVAL_REQUIRED
    assert decision.required_approvals == 1
    assert decision.plan_hash != snapshot.plan_hash
    assert [b.as_record() for b in decision.binding()] == [
        {
            "step_id": "s1",
            "action": "scale_service",
            "target": "svc-a-web",
            "target_version": 3,
        }
    ]
    assert rt.policy_runtime.signer.verify_decision(decision)
    (plan,) = records(rt, wf, "compensation_plan")
    fields = json.loads(plan.binding_json)
    assert fields["steps"][0]["parameters"] == {"replicas": 2}  # Signed baseline.
    assert fields["steps"][0]["compensates_step_id"] == "s1"
    assert rt.policy_runtime.signer.verify(
        "track2.compensation-plan.v1", fields, plan.record_mac
    )
    _, action = rt.service.current_decision(TENANT, wf)
    assert action is not None and action.decision_id != decision.decision_id


# --- CMP-03 baseline missing, tampered, out of schema ---------------------------------------


def test_cmp03_tampered_baseline_escalates(make: Make, tmp_path: Path) -> None:
    rt = make(faults=["false_success"])
    _, wf = dispatched(rt, "s11-scale")
    (baseline,) = records(rt, wf, "baseline_observed")
    forged = json.loads(baseline.binding_json)
    forged["observation"]["replicas"] = 3
    tamper(
        tmp_path,
        "dispatch_records_no_update",
        "UPDATE dispatch_records SET binding_json = ? WHERE record_seq = ?",
        json.dumps(forged, sort_keys=True, separators=(",", ":")),
        baseline.record_seq,
    )
    outcome = rt.verification.verify(TENANT, wf)
    assert (outcome.state, outcome.reason) == (
        WorkflowState.ESCALATED,
        "baseline_invalid",
    )
    assert comp_steps(rt, wf) == []


def test_cmp03_missing_baseline_escalates(make: Make, tmp_path: Path) -> None:
    rt = make(faults=["false_success"])
    _, wf = dispatched(rt, "s11-scale")
    (baseline,) = records(rt, wf, "baseline_observed")
    tamper(
        tmp_path,
        "dispatch_records_no_delete",
        "DELETE FROM dispatch_records WHERE record_seq = ?",
        baseline.record_seq,
    )
    outcome = rt.verification.verify(TENANT, wf)
    assert (outcome.state, outcome.reason) == (
        WorkflowState.ESCALATED,
        "baseline_unavailable",
    )


def test_cmp03_out_of_schema_baseline_escalates(make: Make) -> None:
    rt = make(faults=["false_success"])
    rt.target_system.external_change(
        TENANT, "svc-a-web", change_ref="pre-existing-change", replicas=5
    )
    _, wf = dispatched(rt, "s11-scale")  # Baseline: 5 replicas (not in the enum).
    outcome = rt.verification.verify(TENANT, wf)
    assert (outcome.state, outcome.reason) == (
        WorkflowState.ESCALATED,
        "compensation_plan_invalid",
    )


# --- CMP-04 SEC-02 before compensation policy, policy deny and error -----------------------


@pytest.mark.parametrize(
    ("change", "reason"),
    [
        ("owner", "policy_target_rejected"),
        ("deny", "policy_denied_action"),
        ("rules_missing", "policy_error"),
    ],
)
def test_cmp04_compensation_policy_refusals_escalate(
    make: Make, change: str, reason: str
) -> None:
    rt = make(faults=["false_success"])
    _, wf = dispatched(rt, "s11-scale")
    policy = rt.policy_runtime
    if change == "owner":
        policy.inventory.change_owner(TENANT, "svc-a-web", "tenant-b")
    elif change == "deny":
        rules_of(rt).set_rules(
            TENANT,
            replace(FIXTURE_RULES[TENANT], denied_actions=frozenset({"scale_service"})),
        )
    else:
        rules_of(rt).set_rules(TENANT, None)
    outcome = rt.verification.verify(TENANT, wf)
    assert (outcome.state, outcome.reason) == (WorkflowState.ESCALATED, reason)
    _, decision = rt.service.compensation_decision(TENANT, wf)
    assert (
        decision is not None and decision.outcome is not PolicyOutcome.APPROVAL_REQUIRED
    )
    assert (
        comp_steps(rt, wf) == [] and rt.dispatch_runtime.transport.effect_count() == 0
    )


# --- CMP-05 plan independent of agents, receipts, request bodies -----------------------


def test_cmp05_plan_comes_only_from_catalog_records_and_baseline(
    make: Make, tmp_path: Path
) -> None:
    rt, wf = failed(make, "s11-scale-agent-not-verified")
    status, view = comp_view(rt, wf)
    assert status == 200
    details = view["compensation_request"]["step_details"]
    assert details == {
        "s1": {"parameters": {"replicas": 2}, "compensates_step_id": "s1"}
    }
    assert comp_decide(rt, wf)[0] == 200
    (plan,) = records(rt, wf, "compensation_plan")
    forged = json.loads(plan.binding_json)
    forged["steps"][0]["parameters"] = {"replicas": 8}
    tamper(
        tmp_path,
        "dispatch_records_no_update",
        "UPDATE dispatch_records SET binding_json = ? WHERE record_seq = ?",
        json.dumps(forged, sort_keys=True, separators=(",", ":")),
        plan.record_seq,
    )
    outcome = rt.compensation.dispatch(TENANT, wf)
    assert (outcome.state, outcome.reason) == (
        WorkflowState.ESCALATED,
        "compensation_plan_invalid",
    )
    assert rt.dispatch_runtime.transport.effect_count() == 0


# --- CMP-06 multi-step compensation -----------------------------------------------------------


def test_cmp06_multi_step_compensation_in_reverse_order(make: Make) -> None:
    rt, wf = failed(make, "s11-multi-scale", faults=["ok_sync", "false_success"])
    assert state(rt, wf) is WorkflowState.AWAITING_COMPENSATION_APPROVAL
    (plan,) = records(rt, wf, "compensation_plan")
    steps = json.loads(plan.binding_json)["steps"]
    assert [(s["step_id"], s["target"], s["compensates_step_id"]) for s in steps] == [
        ("s1", "svc-a-api", "s2"),
        ("s2", "svc-a-web", "s1"),
    ]
    assert [s["parameters"] for s in steps] == [{"replicas": 2}, {"replicas": 2}]


# --- APC-01..09 compensation approval ---------------------------------------------------


def test_apc01_approved_compensation_moves_to_compensating(make: Make) -> None:
    rt, wf = compensating(make)
    approvals = [
        a
        for a in rt.service.approvals(TENANT, wf)
        if a.plan_kind is PlanKind.COMPENSATION
    ]
    assert len(approvals) == 1 and approvals[0].approver_id == "avery"
    assert rt.policy_runtime.signer.verify_approval(approvals[0])
    assert transitions(rt, wf)[-1] == (
        "AWAITING_COMPENSATION_APPROVAL",
        "COMPENSATING",
        "compensation_approval",
        None,
    )
    # The same human approved the action plan: a separate, independent record.
    action = [
        a for a in rt.service.approvals(TENANT, wf) if a.plan_kind is PlanKind.ACTION
    ]
    assert [a.approver_id for a in action] == ["avery"]


def test_apc02_rejected_compensation_escalates_without_dispatch(make: Make) -> None:
    rt, wf = failed(make)
    status, payload = comp_decide(rt, wf, body=comp_body(rt, wf, "reject"))
    assert status == 200 and payload["approval"]["outcome"] == "rejected"
    assert transitions(rt, wf)[-1][1:] == (
        "ESCALATED",
        "compensation_approval",
        "compensation_rejected",
    )
    with pytest.raises(InvalidTransition):
        rt.compensation.dispatch(TENANT, wf)
    assert (
        comp_steps(rt, wf) == [] and rt.dispatch_runtime.transport.effect_count() == 0
    )


def test_apc03_expired_by_sweep(make: Make, clock: Clock) -> None:
    rt, wf = failed(make)
    clock.advance(hours=4)
    changed = rt.policy_runtime.approvals.expire_compensation_due()
    assert [s.workflow_id for s in changed] == [wf]
    assert transitions(rt, wf)[-1][1:] == (
        "ESCALATED",
        "compensation_approval",
        "compensation_approval_expired",
    )
    assert comp_steps(rt, wf) == []


def test_apc03_approval_exactly_at_expiry_is_refused(make: Make, clock: Clock) -> None:
    rt, wf = failed(make)
    _, decision = rt.service.compensation_decision(TENANT, wf)
    assert decision is not None and decision.expires_at is not None
    clock.now = clock.now + timedelta(hours=4)
    assert rt.service.now() == decision.expires_at
    status, payload = comp_decide(rt, wf)
    assert (status, payload["reason"]) == (409, "approval_expired")
    assert state(rt, wf) is WorkflowState.ESCALATED
    assert rt.dispatch_runtime.transport.effect_count() == 0


def test_apc04_absent_approval_refused_with_no_write_then_expires(
    make: Make, clock: Clock
) -> None:
    rt, wf = failed(make)
    audit = len(rt.service.audit(TENANT, wf))
    dispatch_records = len(rt.service.store.dispatch_records(TENANT, wf))
    outcome = rt.compensation.dispatch(TENANT, wf)
    assert outcome.reason == "compensation_not_approved"
    assert outcome.state is WorkflowState.AWAITING_COMPENSATION_APPROVAL
    assert len(rt.service.audit(TENANT, wf)) == audit
    assert len(rt.service.store.dispatch_records(TENANT, wf)) == dispatch_records
    assert rt.compensation.recover() == []
    clock.advance(hours=4, seconds=1)
    rt.policy_runtime.approvals.expire_compensation_due()
    assert state(rt, wf) is WorkflowState.ESCALATED
    assert rt.dispatch_runtime.transport.effect_count() == 0


def test_apc05_action_approval_never_covers_compensation(make: Make) -> None:
    rt, wf = failed(make)
    action = [
        a for a in rt.service.approvals(TENANT, wf) if a.plan_kind is PlanKind.ACTION
    ]
    assert action and all(a.decision is ApprovalDecision.APPROVE for a in action)
    assert rt.compensation.dispatch(TENANT, wf).reason == "compensation_not_approved"
    assert rt.policy_runtime.approvals.verify_compensation_stored(TENANT, wf) is None
    # The original action binding sent to the compensation endpoint mismatches.
    status, payload = comp_decide(rt, wf, body=action_body(rt, TENANT, wf))
    assert (status, payload["reason"]) == (409, "approval_binding_mismatch")
    # A compensation binding sent to the S08 endpoint is refused.
    status, payload = call(
        rt.security.api,
        "POST",
        f"/v1/workflows/{wf}/approvals",
        "ari",
        comp_body(rt, wf),
    )
    assert (status, payload["reason"]) == (409, "approval_not_pending")
    # A client-supplied plan kind is never accepted.
    status, payload = comp_decide(
        rt, wf, body={**comp_body(rt, wf), "plan_kind": "compensation"}
    )
    assert (status, payload["error"]) == (400, "unexpected_field")
    assert state(rt, wf) is WorkflowState.AWAITING_COMPENSATION_APPROVAL
    assert not [
        a
        for a in rt.service.approvals(TENANT, wf)
        if a.plan_kind is PlanKind.COMPENSATION
    ]


@pytest.mark.parametrize(
    ("handle", "status"),
    [
        ("svc-signal-a", 403),  # The machine submitter (self-approval).
        ("svc-worker-a", 403),  # A service principal.
        ("vera", 403),  # Viewer.
        ("alice", 403),  # Operator.
        ("abel", 403),  # Separation-of-duties conflict.
        ("bree", 404),  # Another tenant's approver: looks like not-found.
    ],
)
def test_apc06_ineligible_principals_are_refused_and_audited(
    make: Make, handle: str, status: int
) -> None:
    rt, wf = failed(make)
    before = len(rt.service.audit(TENANT, wf))
    code, _ = comp_decide(rt, wf, handle=handle)
    assert code == status
    assert state(rt, wf) is WorkflowState.AWAITING_COMPENSATION_APPROVAL
    refusals = rt.service.audit(TENANT, wf)[before:]
    if handle == "bree":
        assert refusals == ()
    else:
        assert [e.event_type.value for e in refusals] == ["approval_refused"]


def test_apc07_tampered_decision_mac_escalates(make: Make, tmp_path: Path) -> None:
    rt, wf = failed(make)
    _, decision = rt.service.compensation_decision(TENANT, wf)
    assert decision is not None
    tamper(
        tmp_path,
        "policy_decisions_no_update",
        "UPDATE policy_decisions SET decision_mac = ? WHERE decision_id = ?",
        "0" * 64,
        decision.decision_id,
    )
    status, payload = comp_decide(rt, wf)
    assert (status, payload["reason"]) == (409, "decision_integrity_failed")
    assert state(rt, wf) is WorkflowState.ESCALATED


def test_apc07_tampered_approval_mac_blocks_dispatch(
    make: Make, tmp_path: Path
) -> None:
    rt, wf = compensating(make)
    tamper(
        tmp_path,
        "approvals_no_update",
        "UPDATE approvals SET approval_mac = ? WHERE plan_kind = 'compensation'",
        "0" * 64,
    )
    outcome = rt.compensation.dispatch(TENANT, wf)
    assert (outcome.state, outcome.reason) == (
        WorkflowState.ESCALATED,
        "approval_integrity_failed",
    )
    assert rt.dispatch_runtime.transport.effect_count() == 0


def test_apc08_duplicate_replay_and_idempotency_conflict(make: Make) -> None:
    rules = FIXTURE_RULES[TENANT]
    rt = make(faults=["false_success"])
    rules_of(rt).set_rules(
        TENANT, replace(rules, approvals={**rules.approvals, RiskClass.MEDIUM: 2})
    )
    _, wf = awaiting(rt, "s11-scale")
    for handle in ("avery", "ari"):
        assert (
            call(
                rt.security.api,
                "POST",
                f"/v1/workflows/{wf}/approvals",
                handle,
                action_body(rt, TENANT, wf),
            )[0]
            == 200
        )
    rt.dispatch_runtime.dispatcher.dispatch(TENANT, wf)
    rt.verification.verify(TENANT, wf)
    first = comp_decide(rt, wf, key="comp-key-0001")
    assert first[0] == 200 and first[1]["approval"]["outcome"] == "recorded"
    replayed = comp_decide(rt, wf, key="comp-key-0001")
    assert replayed[0] == 200 and replayed[1].get("replayed") is True
    conflict = comp_decide(
        rt, wf, body=comp_body(rt, wf, "reject"), key="comp-key-0001"
    )
    assert (conflict[0], conflict[1]["error"]) == (409, "idempotency_key_conflict")
    duplicate = comp_decide(rt, wf, key="comp-key-0002")
    assert (duplicate[0], duplicate[1]["reason"]) == (409, "approval_duplicate")
    assert comp_decide(rt, wf, handle="ari")[1]["approval"]["outcome"] == "granted"
    assert state(rt, wf) is WorkflowState.COMPENSATING


def test_apc09_request_view_for_eligible_approvers_only(make: Make) -> None:
    rt, wf = failed(make)
    status, payload = comp_view(rt, wf)
    assert status == 200
    request = payload["compensation_request"]
    assert request["plan_kind"] == "compensation"
    assert request["required_approvals"] == 1 and request["integrity_verified"] is True
    assert request["expires_at"] and request["steps"][0]["action"] == "scale_service"
    assert "mac" not in json.dumps(payload).lower()
    assert comp_view(rt, wf, "bree")[0] == 404
    assert comp_view(rt, wf, "vera")[0] == 403
    assert (
        call(rt.security.api, "GET", f"/v1/workflows/{wf}/compensation-extra", "avery")[
            0
        ]
        == 404
    )


# --- CDP-01..08 compensation dispatch -------------------------------------------------------


def test_cdp01_dispatch_uses_compensation_key_and_one_effect(make: Make) -> None:
    rt, wf = compensating(make)
    outcome = rt.compensation.dispatch(TENANT, wf)
    assert outcome.state is WorkflowState.COMPENSATING and outcome.steps_completed == 1
    (step,) = comp_steps(rt, wf)
    _, decision = rt.service.compensation_decision(TENANT, wf)
    assert decision is not None
    assert step.dispatch_key == compensation_dispatch_key(wf, "s1", decision.plan_hash)
    assert step.dispatch_key.startswith("compensation-")
    assert step.dispatch_key != action_key(rt, wf)
    assert step.plan_kind == "compensation"
    assert rt.dispatch_runtime.transport.effect_count(step.dispatch_key) == 1
    # Logical receiver effect without a physical change (already at baseline).
    assert rt.target_system.physical_changes(step.dispatch_key) == 0
    assert rt.target_system.logical_effects(step.dispatch_key) == 1


def test_cdp02_replay_and_concurrent_dispatchers_give_one_effect(make: Make) -> None:
    rt, wf = compensating(make)
    other = make()
    barrier = threading.Barrier(2, timeout=10)
    results: list[Any] = []

    def run(dispatcher: CompensationDispatcher) -> None:
        barrier.wait()
        results.append(dispatcher.dispatch(TENANT, wf))

    threads = [
        threading.Thread(target=run, args=(d,))
        for d in (rt.compensation, other.compensation)
    ]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(30)
    assert len(results) == 2
    assert comp_effects(rt, wf) == 1 and len(comp_steps(rt, wf)) == 1
    assert len(records(rt, wf, "compensation_authorized")) == 1
    rt.compensation.dispatch(TENANT, wf)
    assert rt.compensation.recover() == []
    rt.verification.verify_compensation(TENANT, wf)
    assert state(rt, wf) is WorkflowState.COMPENSATED
    with pytest.raises(InvalidTransition):
        rt.compensation.dispatch(TENANT, wf)
    assert comp_effects(rt, wf) == 1


@pytest.mark.parametrize("change", ["owner", "scope", "version", "missing", "fault"])
def test_cdp03_target_rechecked_before_compensation_dispatch(
    make: Make, change: str
) -> None:
    rt, wf = compensating(make)
    inventory = rt.policy_runtime.inventory
    if change == "owner":
        inventory.change_owner(TENANT, "svc-a-web", "tenant-b")
    elif change == "scope":
        (record,) = inventory.resolve(TENANT, "svc-a-web")
        inventory.set_records(
            TENANT, "svc-a-web", [replace(record, environment="sandbox")]
        )
    elif change == "version":
        inventory.bump_version(TENANT, "svc-a-web")
    elif change == "missing":
        inventory.set_records(TENANT, "svc-a-web", [])
    else:
        inventory.set_fault(True)
    outcome = rt.compensation.dispatch(TENANT, wf)
    assert (outcome.state, outcome.reason) == (
        WorkflowState.ESCALATED,
        "dispatch_target_rejected",
    )
    assert (
        comp_effects(rt, wf) == 0 and rt.dispatch_runtime.transport.effect_count() == 0
    )


def test_cdp04_expiry_between_approval_and_dispatch(make: Make, clock: Clock) -> None:
    rt, wf = compensating(make)
    clock.advance(hours=4)
    outcome = rt.compensation.dispatch(TENANT, wf)
    assert (outcome.state, outcome.reason) == (
        WorkflowState.ESCALATED,
        "compensation_approval_expired",
    )
    assert rt.dispatch_runtime.transport.effect_count() == 0


def test_cdp04_policy_version_drift_is_refused(make: Make) -> None:
    rt, wf = compensating(make)
    rules_of(rt).set_rules(
        TENANT, replace(FIXTURE_RULES[TENANT], version="s08-decision-policy-v2")
    )
    outcome = rt.compensation.dispatch(TENANT, wf)
    assert (outcome.state, outcome.reason) == (
        WorkflowState.ESCALATED,
        "approval_policy_changed",
    )
    assert rt.dispatch_runtime.transport.effect_count() == 0


def test_cdp05_approved_dispatcher_still_refuses_compensation(make: Make) -> None:
    rt, wf = compensating(make)
    with pytest.raises(InvalidTransition):
        rt.dispatch_runtime.dispatcher.dispatch(TENANT, wf)
    assert comp_steps(rt, wf) == []


@pytest.mark.parametrize(
    ("fault", "state_after", "reason", "attempts"),
    [
        ("transient_503", WorkflowState.COMPENSATED, None, 2),
        ("throttled_429", WorkflowState.COMPENSATED, None, 2),
        ("timeout", WorkflowState.COMPENSATED, None, 2),
        ("permanent_400", WorkflowState.ESCALATED, "provider_rejected", 1),
        ("auth_401", WorkflowState.ESCALATED, "flow_auth_failed", 1),
        ("redirect_302", WorkflowState.ESCALATED, "provider_redirect_refused", 1),
        ("malformed_response", WorkflowState.ESCALATED, "provider_response_invalid", 1),
        ("wrong_dispatch_ref", WorkflowState.ESCALATED, "provider_response_invalid", 1),
        ("ok_async", WorkflowState.ESCALATED, "compensation_sync_required", 1),
    ],
)
def test_cdp06_provider_outcomes(
    make: Make,
    fault: str,
    state_after: WorkflowState,
    reason: str | None,
    attempts: int,
) -> None:
    rt, wf = compensating(make, faults=["false_success", fault])
    rt.compensation.dispatch(TENANT, wf)
    if state(rt, wf) is WorkflowState.COMPENSATING:
        rt.verification.verify_compensation(TENANT, wf)
    assert state(rt, wf) is state_after
    if reason is not None:
        assert transitions(rt, wf)[-1][3] == reason
    (step,) = comp_steps(rt, wf)
    assert step.attempts == attempts
    assert comp_effects(rt, wf) <= 1


def test_cdp06_callback_naming_a_compensation_ref_is_refused(make: Make) -> None:
    rt, wf = compensating(make)
    rt.compensation.dispatch(TENANT, wf)
    (step,) = comp_steps(rt, wf)
    body = SimulatedFlowTransport.build_callback(
        step.dispatch_key,
        "t" * 43,
        "succeeded",
        timestamp=rt.service.now(),
        nonce="nonce-s11-compensation-1",
    )
    with pytest.raises(Exception) as refused:
        rt.dispatch_runtime.callbacks.report(TENANT, "svc-callback-a", body)
    assert getattr(refused.value, "status", None) == 400
    assert state(rt, wf) is WorkflowState.COMPENSATING


def test_cdp07_partial_compensation_failure_escalates(make: Make) -> None:
    rt, wf = compensating(
        make,
        "s11-multi-scale",
        faults=["ok_sync", "false_success", "ok_sync", "permanent_400"],
    )
    outcome = rt.compensation.dispatch(TENANT, wf)
    assert (outcome.state, outcome.reason) == (
        WorkflowState.ESCALATED,
        "provider_rejected",
    )
    assert [s.status for s in comp_steps(rt, wf)] == ["completed", "failed"]
    with pytest.raises(InvalidTransition):
        rt.compensation.dispatch(TENANT, wf)


def test_cdp08_compensation_false_success_never_compensates(make: Make) -> None:
    rt, wf = compensating(
        make,
        "s11-multi-scale",
        faults=["ok_sync", "false_success", "ok_sync", "false_success"],
    )
    rt.compensation.dispatch(TENANT, wf)
    assert [s.status for s in comp_steps(rt, wf)] == ["completed", "completed"]
    outcome = rt.verification.verify_compensation(TENANT, wf)
    assert (outcome.state, outcome.reason) == (
        WorkflowState.ESCALATED,
        "compensation_verification_failed",
    )
    assert rt.observer.observe(TENANT, "svc-a-web").replicas == 4
    assert all(to != "COMPENSATED" for _, to, _, _ in transitions(rt, wf))


# --- CVF-01..02 compensation verification ----------------------------------------------


def test_cvf01_restored_state_and_agent_agreement_compensate(make: Make) -> None:
    rt, wf = compensating(make, "s11-multi-scale", faults=["ok_sync", "false_success"])
    rt.compensation.dispatch(TENANT, wf)
    outcome = rt.verification.verify_compensation(TENANT, wf)
    assert outcome.state is WorkflowState.COMPENSATED
    assert rt.observer.observe(TENANT, "svc-a-web").replicas == 2  # Baseline.
    assert rt.observer.observe(TENANT, "svc-a-api").replicas == 2
    assert rt.target_system.physical_changes() == 2  # Applied, then restored.
    assert transitions(rt, wf)[-1] == (
        "COMPENSATING",
        "COMPENSATED",
        "verification",
        None,
    )
    assert len(verification_steps(rt, wf)) == 4  # Two steps, two phases.


def test_cvf02_agent_disagreement_on_compensation_escalates(make: Make) -> None:
    rt, wf = compensating(make, "s11-scale-agent-not-verified")
    rt.compensation.dispatch(TENANT, wf)
    outcome = rt.verification.verify_compensation(TENANT, wf)
    assert (outcome.state, outcome.reason) == (
        WorkflowState.ESCALATED,
        "verification_agent_disagreed",
    )


def test_cvf02_observer_fault_on_compensation_escalates(
    make: Make, monkeypatch: pytest.MonkeyPatch
) -> None:
    rt, wf = compensating(make)
    rt.compensation.dispatch(TENANT, wf)

    def observe(tenant_id: str, target: str) -> TargetObservation:
        raise ObservationUnavailable("unavailable")

    monkeypatch.setattr(rt.observer, "observe", observe)
    outcome = rt.verification.verify_compensation(TENANT, wf)
    assert (outcome.state, outcome.reason) == (
        WorkflowState.ESCALATED,
        "verification_observation_unavailable",
    )


def test_cvf_not_dispatched_compensation_is_not_verified(make: Make) -> None:
    rt, wf = compensating(make)
    outcome = rt.verification.verify_compensation(TENANT, wf)
    assert outcome.state is WorkflowState.COMPENSATING
    assert outcome.reason == "compensation_not_dispatched"


# --- REC-01..03 crash and recovery ----------------------------------------------------------


@pytest.mark.parametrize("point", ["after_claim", "after_effect"])
def test_rec01_interrupted_compensation_recovers_with_one_effect(
    make: Make, clock: Clock, point: str
) -> None:
    armed = {"on": False}

    def checkpoint(name: str) -> None:
        if armed["on"] and name == point:
            armed["on"] = False
            raise Crash()

    rt, wf = compensating(make, checkpoint=checkpoint)
    armed["on"] = True
    with pytest.raises(Crash):
        rt.compensation.dispatch(TENANT, wf)
    (step,) = comp_steps(rt, wf)
    assert step.status == "in_flight"
    clock.advance(seconds=45)  # Past the attempt lease.
    restarted = make()
    summary = restarted.recover()
    assert summary["compensation"] == 1
    assert state(restarted, wf) is WorkflowState.COMPENSATED
    assert comp_effects(restarted, wf) == 1
    assert restarted.recover() == {
        "dispatch": 0,
        "verification": 0,
        "compensation": 0,
        "compensation_verification": 0,
    }


def test_rec02_restart_in_verifying_and_verification_failed(
    make: Make, monkeypatch: pytest.MonkeyPatch
) -> None:
    rt = make(faults=["false_success"])
    _, wf = dispatched(rt, "s11-scale")
    effects = rt.dispatch_runtime.transport.effect_count()
    restarted = make()
    assert restarted.recover()["verification"] == 1
    assert state(restarted, wf) is WorkflowState.AWAITING_COMPENSATION_APPROVAL
    assert len([d for d in restarted.service.policy_decisions(TENANT, wf)]) == 2
    assert restarted.recover()["verification"] == 0
    assert len(restarted.service.policy_decisions(TENANT, wf)) == 2
    assert restarted.dispatch_runtime.transport.effect_count() == effects

    # A crash between the failed verification and the planning commit.
    rt3 = make(faults=["false_success"])
    _, wf3 = dispatched(rt3, "s11-multi-scale")

    def interrupted(self: VerificationStage, tenant: str, workflow: str) -> Any:
        raise Crash()

    monkeypatch.setattr(VerificationStage, "plan_compensation", interrupted)
    with pytest.raises(Crash):
        rt3.verification.verify(TENANT, wf3)
    monkeypatch.undo()
    assert state(rt3, wf3) is WorkflowState.VERIFICATION_FAILED
    fresh = make()
    fresh.recover()
    assert state(fresh, wf3) is WorkflowState.AWAITING_COMPENSATION_APPROVAL
    compensation = [
        d
        for d in fresh.service.policy_decisions(TENANT, wf3)
        if d.plan_kind is PlanKind.COMPENSATION
    ]
    assert len(compensation) == 1


def test_rec03_restart_while_awaiting_compensation_approval(make: Make) -> None:
    _, wf = failed(make)
    restarted = make()
    restarted.recover()
    assert state(restarted, wf) is WorkflowState.AWAITING_COMPENSATION_APPROVAL
    assert comp_decide(restarted, wf)[0] == 200
    restarted.compensation.dispatch(TENANT, wf)
    restarted.verification.verify_compensation(TENANT, wf)
    assert state(restarted, wf) is WorkflowState.COMPENSATED


def test_rec03_different_mac_key_fails_closed(make: Make) -> None:
    _, wf = failed(make)
    other: SecretsPort = synthetic_dispatch_secrets()
    wrong = make(secrets=other)
    status, payload = comp_decide(wrong, wf)
    assert (status, payload["reason"]) == (409, "decision_integrity_failed")
    assert state(wrong, wf) is WorkflowState.ESCALATED
    assert wrong.dispatch_runtime.transport.effect_count() == 0


# --- CQ2 safe compensation and intervening state ----------------------------------------


def test_cq2_intervening_change_before_planning_escalates(make: Make) -> None:
    rt = make(faults=["false_success"])
    _, wf = dispatched(rt, "s11-scale")
    rt.target_system.external_change(
        TENANT, "svc-a-web", change_ref="operator-change-1", replicas=6
    )
    outcome = rt.verification.verify(TENANT, wf)
    assert (outcome.state, outcome.reason) == (
        WorkflowState.ESCALATED,
        "compensation_state_conflict",
    )
    _, decision = rt.service.compensation_decision(TENANT, wf)
    assert decision is None
    assert rt.observer.observe(TENANT, "svc-a-web").replicas == 6


def test_cq2_intervening_change_after_approval_is_never_overwritten(make: Make) -> None:
    rt, wf = compensating(make)
    rt.target_system.external_change(
        TENANT, "svc-a-web", change_ref="operator-change-2", replicas=6
    )
    outcome = rt.compensation.dispatch(TENANT, wf)
    assert (outcome.state, outcome.reason) == (
        WorkflowState.ESCALATED,
        "compensation_state_conflict",
    )
    assert comp_effects(rt, wf) == 0
    assert rt.observer.observe(TENANT, "svc-a-web").replicas == 6


def test_cq2_intervening_change_after_partial_compensation_stops_the_rest(
    make: Make, monkeypatch: pytest.MonkeyPatch
) -> None:
    rt, wf = compensating(make, "s11-multi-scale", faults=["ok_sync", "false_success"])
    original = rt.compensation._mark

    def after_first(point: str) -> None:
        original(point)
        steps = comp_steps(rt, wf)
        if point == "after_effect" and steps[0].status == "in_flight":
            rt.target_system.external_change(
                TENANT, "svc-a-web", change_ref="operator-change-3", replicas=8
            )

    monkeypatch.setattr(rt.compensation, "_mark", after_first)
    outcome = rt.compensation.dispatch(TENANT, wf)
    assert (outcome.state, outcome.reason) == (
        WorkflowState.ESCALATED,
        "compensation_state_conflict",
    )
    assert [s.status for s in comp_steps(rt, wf)] == ["completed", "failed"]
    assert rt.observer.observe(TENANT, "svc-a-web").replicas == 8


def test_cq2_change_after_final_reconcile_is_refused_atomically(
    make: Make, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A change in the check-to-effect window is refused in the ledger tx."""
    rt, wf = compensating(make)
    checked = rt.compensation._reconcile
    passed: list[str] = []

    def stale_check(tenant: str, workflow: str, step_id: str) -> Any:
        # The real check passes once; the change then lands in the window,
        # so every later check (simulating the race) reports the stale pass.
        if not passed:
            assert checked(tenant, workflow, step_id) is None
            passed.append(step_id)
            rt.target_system.external_change(
                TENANT, "svc-a-web", change_ref="operator-change-4", replicas=7
            )
        return None

    monkeypatch.setattr(rt.compensation, "_reconcile", stale_check)
    outcome = rt.compensation.dispatch(TENANT, wf)
    assert outcome.state is WorkflowState.COMPENSATING
    (step,) = comp_steps(rt, wf)
    assert rt.target_system.physical_changes(step.dispatch_key) == 0
    assert rt.observer.observe(TENANT, "svc-a-web").replicas == 7
    monkeypatch.undo()
    outcome = rt.verification.verify_compensation(TENANT, wf)
    assert outcome.state is WorkflowState.ESCALATED
    assert rt.observer.observe(TENANT, "svc-a-web").replicas == 7


def test_cq2_simulated_target_refuses_overwrite_of_out_of_band_change(
    make: Make,
) -> None:
    rt = make()
    target = rt.target_system
    target.external_change(TENANT, "svc-a-web", change_ref="operator-5", replicas=5)
    db = sqlite3.connect(target.path, isolation_level=None)
    try:
        db.execute("BEGIN IMMEDIATE")
        changed = target.apply_in(
            db,
            dispatch_ref="compensation-" + "0" * 64,
            action="scale_service",
            target="svc-a-web",
            parameters={"replicas": 2},
        )
        db.execute("COMMIT")
    finally:
        db.close()
    assert changed is False
    assert rt.observer.observe(TENANT, "svc-a-web").replicas == 5


def test_cq2_already_restored_retry_is_idempotent(make: Make) -> None:
    rt, wf = compensating(
        make,
        "s11-multi-scale",
        faults=["ok_sync", "false_success", "ok_sync", "apply_then_timeout"],
    )
    rt.compensation.dispatch(TENANT, wf)
    steps = comp_steps(rt, wf)
    assert [s.attempts for s in steps] == [1, 2]
    assert rt.verification.verify_compensation(TENANT, wf).state is (
        WorkflowState.COMPENSATED
    )
    assert rt.dispatch_runtime.transport.effect_count(steps[1].dispatch_key) == 1
    assert rt.target_system.physical_changes(steps[1].dispatch_key) == 1


def test_cq2_idempotent_baseline_restoration_vs_physical_counts(make: Make) -> None:
    rt, wf = compensating(make)
    rt.compensation.dispatch(TENANT, wf)
    rt.verification.verify_compensation(TENANT, wf)
    assert state(rt, wf) is WorkflowState.COMPENSATED
    assert rt.dispatch_runtime.transport.effect_count() == 1  # Logical effect.
    assert rt.target_system.physical_changes() == 0  # Already at baseline.


def test_negative_control_hooks_exist() -> None:
    """The temporary negative controls patch these exact seams (Step 140)."""
    assert callable(approvals_module.binding_mismatch)
    assert hasattr(CompensationDispatcher, "_expired")
    assert hasattr(VerificationStage, "_check_step")
    assert hasattr(VerificationStage, "_combine")
    assert hasattr(VerificationStage, "_baseline_authentic")
