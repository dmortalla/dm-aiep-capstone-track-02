"""S08 human approvals: FR-05 set, binding, HMAC, replay, expiry, concurrency.

Deterministic (E2). DETERMINISTIC FIXTURE MODEL — NOT A LIVE PROVIDER. All
identities are SYNTHETIC local fixture principals; MAC keys are synthetic and
generated per test. The OpenTelemetry SDK is used only here, with in-memory
exporters passed in explicitly.
"""

import ast
import io
import json
import sqlite3
import threading
from collections.abc import Callable, Iterable, Iterator
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from opentelemetry.sdk.metrics import MeterProvider
from opentelemetry.sdk.metrics.export import InMemoryMetricReader
from opentelemetry.sdk.trace import ReadableSpan, TracerProvider
from opentelemetry.sdk.trace.export import SimpleSpanProcessor
from opentelemetry.sdk.trace.export.in_memory_span_exporter import (
    InMemorySpanExporter,
)
from opentelemetry.trace import StatusCode

import track2.adapters.sqlite_store as sqlite_module
import track2.policy_demo as demo
from track2.adapters.deterministic import EnvironmentSecrets
from track2.adapters.fixture_model import load_scenarios
from track2.adapters.fixture_policy import FIXTURE_RULES, FixtureDecisionPolicy
from track2.adapters.fixture_security import FIXTURE_NOW
from track2.api import ApiApp
from track2.approvals import ApprovalRequest, binding_mismatch
from track2.composition import (
    S08_SCENARIOS,
    PolicyRuntime,
    compose_policy_runtime,
    synthetic_secrets,
)
from track2.orchestration_demo import normalized_digest, submit
from track2.policy import APPROVAL_MAC_KEY, POLICY_TELEMETRY_KEYS
from track2.ports import SecretsPort, StoreCorrupted, StoreUnavailable
from track2.workflow import (
    ActorKind,
    ApprovalDecision,
    AuditEventType,
    AuditReason,
    PlanKind,
    WorkflowEvent,
    WorkflowState,
    decision_digest_of,
)

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src" / "track2"
SCENARIOS = load_scenarios(S08_SCENARIOS)
CANARY = "canary-s08-mac-key-4417"
Response = tuple[int, dict[str, object]]


class Clock:
    def __init__(self) -> None:
        self.now = FIXTURE_NOW

    def __call__(self) -> datetime:
        return self.now


@pytest.fixture
def secrets() -> SecretsPort:
    return synthetic_secrets()


@pytest.fixture
def clock() -> Clock:
    return Clock()


@pytest.fixture
def rt(tmp_path: Path, secrets: SecretsPort, clock: Clock) -> Iterator[PolicyRuntime]:
    runtime = compose_policy_runtime(
        tmp_path / "wf.sqlite3", secrets=secrets, clock=clock
    )
    yield runtime
    runtime.close()


def awaiting(rt: PolicyRuntime, scenario_id: str = "s08-restart") -> str:
    scenario = rt.orchestration.scenarios.get(scenario_id)
    workflow_id = submit(rt.orchestration, scenario.tenant_id, dict(scenario.signal))
    rt.orchestration.orchestrator.advance(scenario.tenant_id, workflow_id)
    result = rt.policy.evaluate(scenario.tenant_id, workflow_id)
    assert result.state is WorkflowState.AWAITING_APPROVAL, result
    return workflow_id


def binding(
    rt: PolicyRuntime,
    workflow_id: str,
    decision: str = "approve",
    tenant: str = "tenant-a",
) -> dict[str, object]:
    _, record = rt.service.current_decision(tenant, workflow_id)
    assert record is not None
    return {
        "decision": decision,
        "plan_hash": record.plan_hash,
        "workflow_version": record.plan_version,
        "steps": [step.binding().as_record() for step in record.steps],
    }


_KEYS = iter(range(10**6))


def call(
    app: ApiApp,
    method: str,
    path: str,
    handle: str,
    body: object = None,
    *,
    raw: bytes | None = None,
    key: str | None = None,
) -> Response:
    data = (
        raw if raw is not None else (b"" if body is None else json.dumps(body).encode())
    )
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
        environ["HTTP_IDEMPOTENCY_KEY"] = key or f"apr-key-{next(_KEYS):08d}"
    captured: list[str] = []

    def start(status: str, headers: list[tuple[str, str]], exc: object = None) -> None:
        captured.append(status)

    chunks: Iterable[bytes] = app(environ, start)  # type: ignore[arg-type]
    return int(captured[0].split(" ")[0]), json.loads(b"".join(chunks))


def decide(
    rt: PolicyRuntime,
    workflow_id: str,
    handle: str,
    body: dict[str, object] | None = None,
    **kwargs: Any,
) -> Response:
    return call(
        rt.security.api,
        "POST",
        f"/v1/workflows/{workflow_id}/approvals",
        handle,
        body if body is not None else binding(rt, workflow_id),
        **kwargs,
    )


def state(
    rt: PolicyRuntime, workflow_id: str, tenant: str = "tenant-a"
) -> WorkflowState:
    return rt.service.get(tenant, workflow_id).state


def refusals(rt: PolicyRuntime, workflow_id: str) -> list[Any]:
    return [
        e
        for e in rt.service.audit("tenant-a", workflow_id)
        if e.event_type is AuditEventType.APPROVAL_REFUSED
    ]


# --- APR-1 .. APR-3 ----------------------------------------------------------------------


def test_apr1_independent_approver_approves_one_required(rt: PolicyRuntime) -> None:
    workflow_id = awaiting(rt)
    status, payload = decide(rt, workflow_id, "avery")
    assert status == 200, payload
    approval = payload["approval"]
    assert isinstance(approval, dict)
    assert approval["outcome"] == "granted" and approval["approvals_recorded"] == 1
    assert state(rt, workflow_id) is WorkflowState.APPROVED
    (record,) = rt.service.approvals("tenant-a", workflow_id)
    assert record.approver_id == "avery" and record.decision is ApprovalDecision.APPROVE
    assert rt.signer.verify_approval(record)
    audit = rt.service.audit("tenant-a", workflow_id)
    recorded = [e for e in audit if e.event_type is AuditEventType.APPROVAL_RECORDED]
    assert [(e.actor_kind, e.actor_id) for e in recorded] == [
        (ActorKind.HUMAN, "avery")
    ]
    granted = audit[-1]
    assert granted.workflow_event is WorkflowEvent.APPROVAL_GRANTED
    assert (granted.actor_kind, granted.actor_id) == (
        ActorKind.APPROVAL,
        "approval-service",
    )
    # No dispatch path is composed in S08: no intent, no dispatch events.
    with rt.service.store.transaction() as tx:
        assert tx.intent_for("tenant-a", workflow_id) is None
    assert not any(e.workflow_event is WorkflowEvent.DISPATCH_STARTED for e in audit)
    assert rt.approvals.verify_stored("tenant-a", workflow_id) is None
    assert CANARY not in json.dumps(payload)
    assert record.approval_mac not in json.dumps(payload)


def test_apr2_scn02_rejection_rejects(rt: PolicyRuntime) -> None:
    workflow_id = awaiting(rt)
    status, payload = decide(rt, workflow_id, "ari", binding(rt, workflow_id, "reject"))
    assert status == 200, payload
    assert state(rt, workflow_id) is WorkflowState.REJECTED
    assert rt.service.audit("tenant-a", workflow_id)[-1].workflow_event is (
        WorkflowEvent.APPROVAL_REJECTED
    )
    status, payload = decide(rt, workflow_id, "avery")
    assert (status, payload["reason"]) == (409, "approval_not_pending")


def test_apr3_two_distinct_approvers_required_for_high_risk(rt: PolicyRuntime) -> None:
    workflow_id = awaiting(rt, "s08-rollback")
    status, payload = decide(rt, workflow_id, "avery")
    assert status == 200
    approval = payload["approval"]
    assert isinstance(approval, dict) and approval["outcome"] == "recorded"
    assert (approval["approvals_recorded"], approval["approvals_required"]) == (1, 2)
    assert state(rt, workflow_id) is WorkflowState.AWAITING_APPROVAL
    status, payload = decide(rt, workflow_id, "ari")
    assert status == 200 and state(rt, workflow_id) is WorkflowState.APPROVED
    assert {a.approver_id for a in rt.service.approvals("tenant-a", workflow_id)} == {
        "avery",
        "ari",
    }


def test_apr3_one_rejection_after_one_approval_rejects(rt: PolicyRuntime) -> None:
    workflow_id = awaiting(rt, "s08-rollback")
    assert decide(rt, workflow_id, "avery")[0] == 200
    assert decide(rt, workflow_id, "ari", binding(rt, workflow_id, "reject"))[0] == 200
    assert state(rt, workflow_id) is WorkflowState.REJECTED


# --- APR-4 .. APR-7 authentication and eligibility boundaries -----------------------------


@pytest.mark.parametrize(
    "recorded",
    [
        {"triggered_by": ("avery",)},
        {"plan_editors": ("avery",)},
        {"submitted_by": "avery"},
    ],
)
def test_apr4_self_approval_refused(
    rt: PolicyRuntime, recorded: dict[str, Any]
) -> None:
    workflow_id = awaiting(rt)
    rt.participation.record("tenant-a", workflow_id, **recorded)
    status, payload = decide(rt, workflow_id, "avery")
    assert (status, payload["reason"]) == (403, "approver_not_independent")
    assert state(rt, workflow_id) is WorkflowState.AWAITING_APPROVAL
    assert rt.service.approvals("tenant-a", workflow_id) == ()
    (event,) = refusals(rt, workflow_id)
    assert (event.actor_id, event.reason) == (
        "avery",
        AuditReason.APPROVER_NOT_INDEPENDENT,
    )
    assert decide(rt, workflow_id, "ari")[0] == 200  # An independent approver can.


@pytest.mark.parametrize("handle", ["svc-worker-a", "svc-signal-a", "svc-callback-a"])
def test_apr5_machine_principals_and_power_automate_callback_refused(
    rt: PolicyRuntime, handle: str
) -> None:
    workflow_id = awaiting(rt)
    status, payload = decide(rt, workflow_id, handle)
    assert (status, payload["reason"]) == (403, "human_only_operation")
    assert state(rt, workflow_id) is WorkflowState.AWAITING_APPROVAL
    (event,) = refusals(rt, workflow_id)
    assert (event.actor_kind, event.reason) == (
        ActorKind.SERVICE,
        AuditReason.HUMAN_ONLY_OPERATION,
    )


def test_apr6_scn04_cross_tenant_approver_sees_not_found(rt: PolicyRuntime) -> None:
    workflow_id = awaiting(rt)
    status, payload = decide(rt, workflow_id, "bree")
    assert (status, payload) == (404, {"error": "not_found", "mode": "deterministic"})
    status, payload = call(
        rt.security.api, "GET", f"/v1/workflows/{workflow_id}/approval-request", "bree"
    )
    assert status == 404 and "tenant-a" not in json.dumps(payload)
    assert refusals(rt, workflow_id) == []  # Nothing written into tenant-a's record.
    assert state(rt, workflow_id) is WorkflowState.AWAITING_APPROVAL
    denied = [
        r
        for r in rt.security.audit.records()
        if r.principal_id == "bree" and r.operation == "approval.decide"
    ]
    assert denied and all(r.effect == "DENY" for r in denied)
    # The tenant-filtered lookup never sees tenant-a's workflow at all.
    assert {r.reason for r in denied} == {"resource_not_found"}


@pytest.mark.parametrize(
    ("handle", "reason", "durable"),
    [
        ("alice", "permission_not_granted", AuditReason.APPROVER_INELIGIBLE),
        ("adam", "permission_not_granted", AuditReason.APPROVER_INELIGIBLE),
        ("abel", "separation_of_duties_conflict", AuditReason.APPROVER_INELIGIBLE),
        ("vera", "permission_not_granted", AuditReason.APPROVER_INELIGIBLE),
    ],
)
def test_apr7_non_approvers_refused(
    rt: PolicyRuntime, handle: str, reason: str, durable: AuditReason
) -> None:
    workflow_id = awaiting(rt)
    status, payload = decide(rt, workflow_id, handle)
    assert (status, payload["reason"]) == (403, reason)
    (event,) = refusals(rt, workflow_id)
    assert event.reason is durable
    assert state(rt, workflow_id) is WorkflowState.AWAITING_APPROVAL


def test_apr7_unauthenticated_and_expired_credentials_refused(
    rt: PolicyRuntime,
) -> None:
    workflow_id = awaiting(rt)
    for handle in ("mallory", "alice-expired", "unregistered"):
        status, _ = decide(rt, workflow_id, handle)
        assert status == 401
    assert state(rt, workflow_id) is WorkflowState.AWAITING_APPROVAL
    assert rt.service.approvals("tenant-a", workflow_id) == ()


# --- APR-8 / APR-9 binding ----------------------------------------------------------------


def _mutations(body: dict[str, object]) -> dict[str, dict[str, object]]:
    steps = body["steps"]
    assert isinstance(steps, list)
    first = dict(steps[0])
    return {
        "plan_hash": {**body, "plan_hash": "0" * 64},
        "workflow_version": {
            **body,
            "workflow_version": int(str(body["workflow_version"])) + 1,
        },
        "target": {**body, "steps": [{**first, "target": "svc-a-api"}, *steps[1:]]},
        "action": {**body, "steps": [{**first, "action": "scale_service"}, *steps[1:]]},
        "target_version": {
            **body,
            "steps": [{**first, "target_version": 99}, *steps[1:]],
        },
        "extra_step": {**body, "steps": [*steps, {**first, "step_id": "s5"}]},
        "missing_step": {**body, "steps": steps[1:] or [{**first, "step_id": "s2"}]},
        "step_id": {**body, "steps": [{**first, "step_id": "s4"}, *steps[1:]]},
    }


@pytest.mark.parametrize(
    "change", list(_mutations({"steps": [{}], "workflow_version": 1}))
)
def test_apr8_any_binding_change_is_refused(rt: PolicyRuntime, change: str) -> None:
    workflow_id = awaiting(rt, "s08-multi-step")
    body = _mutations(binding(rt, workflow_id))[change]
    status, payload = decide(rt, workflow_id, "avery", body)
    assert (status, payload.get("reason")) == (409, "approval_binding_mismatch")
    assert state(rt, workflow_id) is WorkflowState.AWAITING_APPROVAL
    assert rt.service.approvals("tenant-a", workflow_id) == ()
    (event,) = refusals(rt, workflow_id)
    assert event.reason is AuditReason.APPROVAL_BINDING_MISMATCH
    assert decide(rt, workflow_id, "avery")[0] == 200  # The exact binding works.


def test_apr9_action_and_compensation_approvals_never_cross(rt: PolicyRuntime) -> None:
    workflow_id = awaiting(rt)
    _, decision = rt.service.current_decision("tenant-a", workflow_id)
    assert decision is not None
    action_request = ApprovalRequest.parse(binding(rt, workflow_id))
    assert action_request.plan_kind is PlanKind.ACTION
    assert not binding_mismatch(decision, action_request)
    compensation = replace(decision, plan_kind=PlanKind.COMPENSATION)
    assert binding_mismatch(compensation, action_request)
    compensation_request = replace(action_request, plan_kind=PlanKind.COMPENSATION)
    assert binding_mismatch(decision, compensation_request)
    assert not binding_mismatch(compensation, compensation_request)
    # The kind is bound by the MAC: a relabelled decision does not verify.
    assert not rt.signer.verify_decision(compensation)
    # The client cannot choose the kind: "plan_kind" is not an accepted field.
    status, payload = decide(
        rt,
        workflow_id,
        "avery",
        {**binding(rt, workflow_id), "plan_kind": "compensation"},
    )
    assert (status, payload["error"]) == (400, "unexpected_field")


# --- APR-10 / APR-11 absence and expiry ---------------------------------------------------


def test_apr10_absent_approval_never_approves(rt: PolicyRuntime, clock: Clock) -> None:
    workflow_id = awaiting(rt)
    clock.now = FIXTURE_NOW + timedelta(hours=3, minutes=59)
    assert rt.approvals.expire_due() == ()
    assert state(rt, workflow_id) is WorkflowState.AWAITING_APPROVAL
    clock.now = FIXTURE_NOW + timedelta(hours=4)
    (expired,) = rt.approvals.expire_due()
    assert expired.state is WorkflowState.EXPIRED
    assert (
        rt.service.audit("tenant-a", workflow_id)[-1].reason
        is AuditReason.APPROVAL_EXPIRED
    )


def test_apr11_attempt_after_expiry_expires_and_is_refused(
    rt: PolicyRuntime, clock: Clock
) -> None:
    workflow_id = awaiting(rt)
    body = binding(rt, workflow_id)
    clock.now = FIXTURE_NOW + timedelta(hours=4, seconds=1)
    status, payload = decide(rt, workflow_id, "avery", body)
    assert (status, payload["reason"]) == (409, "approval_expired")
    assert state(rt, workflow_id) is WorkflowState.EXPIRED
    assert rt.service.approvals("tenant-a", workflow_id) == ()
    status, payload = decide(rt, workflow_id, "ari", body)
    assert (status, payload["reason"]) == (409, "approval_not_pending")


def test_apr11_approved_past_expiry_before_dispatch_expires(
    rt: PolicyRuntime, clock: Clock
) -> None:
    workflow_id = awaiting(rt)
    assert decide(rt, workflow_id, "avery")[0] == 200
    assert state(rt, workflow_id) is WorkflowState.APPROVED
    clock.now = FIXTURE_NOW + timedelta(hours=5)
    (expired,) = rt.approvals.expire_due()
    assert expired.state is WorkflowState.EXPIRED


def test_apr11_expiry_is_server_assigned(rt: PolicyRuntime) -> None:
    workflow_id = awaiting(rt)
    _, decision = rt.service.current_decision("tenant-a", workflow_id)
    assert decision is not None and decision.expires_at is not None
    assert datetime.fromisoformat(decision.expires_at) == FIXTURE_NOW + timedelta(
        hours=4
    )
    status, payload = decide(
        rt,
        workflow_id,
        "avery",
        {**binding(rt, workflow_id), "expires_at": "2099-01-01T00:00:00+00:00"},
    )
    assert (status, payload["error"]) == (400, "unexpected_field")


# --- APR-12 replay ------------------------------------------------------------------------


def test_apr12_same_key_replays_stored_outcome(rt: PolicyRuntime) -> None:
    workflow_id = awaiting(rt, "s08-rollback")
    body = binding(rt, workflow_id)
    first = decide(rt, workflow_id, "avery", body, key="avery-key-0001")
    again = decide(rt, workflow_id, "avery", body, key="avery-key-0001")
    assert first[0] == again[0] == 200
    assert again[1]["replayed"] is True
    assert {k: v for k, v in again[1].items() if k != "replayed"} == first[1]
    assert len(rt.service.approvals("tenant-a", workflow_id)) == 1
    status, payload = decide(rt, workflow_id, "avery", body, key="avery-key-0002")
    assert (status, payload["reason"]) == (409, "approval_duplicate")
    status, payload = decide(
        rt,
        workflow_id,
        "avery",
        binding(rt, workflow_id, "reject"),
        key="avery-key-0001",
    )
    assert (status, payload["error"]) == (409, "idempotency_key_conflict")
    assert len(rt.service.approvals("tenant-a", workflow_id)) == 1
    assert state(rt, workflow_id) is WorkflowState.AWAITING_APPROVAL


def test_apr12_database_unique_constraint_backs_duplicate_refusal(
    rt: PolicyRuntime, tmp_path: Path
) -> None:
    workflow_id = awaiting(rt, "s08-rollback")
    assert decide(rt, workflow_id, "avery")[0] == 200
    db = sqlite3.connect(tmp_path / "wf.sqlite3")
    try:
        row = db.execute("SELECT * FROM approvals").fetchone()
        with pytest.raises(sqlite3.IntegrityError):
            db.execute(
                "INSERT INTO approvals VALUES (NULL" + ", ?" * (len(row) - 1) + ")",
                ("ap-other", *row[2:]),
            )
    finally:
        db.close()


# --- APR-13 integrity ----------------------------------------------------------------------


def _tamper(
    path: Path,
    table: str,
    trigger: str,
    assignment: str,
    params: tuple[object, ...] = (),
) -> None:
    """A keyless attacker with database access: drop, update, and restore."""
    db = sqlite3.connect(path)
    try:
        ddl = db.execute(
            "SELECT sql FROM sqlite_master WHERE name = ?", (trigger,)
        ).fetchone()[0]
        db.execute(f"DROP TRIGGER {trigger}")
        db.execute(f"UPDATE {table} SET {assignment}", params)
        db.execute(ddl)
        db.commit()
    finally:
        db.close()


def test_apr13_tampered_approval_row_escalates(
    rt: PolicyRuntime, tmp_path: Path
) -> None:
    workflow_id = awaiting(rt, "s08-rollback")
    assert decide(rt, workflow_id, "avery")[0] == 200
    _tamper(
        tmp_path / "wf.sqlite3",
        "approvals",
        "approvals_no_update",
        "recorded_at = ?",
        ("2026-11-19T11:00:00+00:00",),
    )
    status, payload = decide(rt, workflow_id, "ari")
    assert (status, payload["reason"]) == (409, "approval_integrity_failed")
    assert state(rt, workflow_id) is WorkflowState.ESCALATED
    assert len(rt.service.approvals("tenant-a", workflow_id)) == 1
    assert rt.approvals.verify_stored("tenant-a", workflow_id) is (
        AuditReason.APPROVAL_INTEGRITY_FAILED
    )


def test_apr13_forged_approver_in_row_escalates(
    rt: PolicyRuntime, tmp_path: Path
) -> None:
    workflow_id = awaiting(rt, "s08-rollback")
    assert decide(rt, workflow_id, "avery")[0] == 200
    _tamper(
        tmp_path / "wf.sqlite3",
        "approvals",
        "approvals_no_update",
        "decision = 'reject'",
    )
    status, payload = decide(rt, workflow_id, "ari")
    assert (status, payload["reason"]) == (409, "approval_integrity_failed")
    assert state(rt, workflow_id) is WorkflowState.ESCALATED


def test_apr13_tampered_decision_with_recomputed_digest_escalates(
    rt: PolicyRuntime, tmp_path: Path
) -> None:
    workflow_id = awaiting(rt, "s08-rollback")
    _, decision = rt.service.current_decision("tenant-a", workflow_id)
    assert decision is not None
    forged = replace(decision, required_approvals=1)
    digest = decision_digest_of(forged.signed_fields())
    _tamper(
        tmp_path / "wf.sqlite3",
        "policy_decisions",
        "policy_decisions_no_update",
        "required_approvals = 1, decision_digest = ?",
        (digest,),
    )
    status, payload = decide(rt, workflow_id, "avery")
    assert (status, payload["reason"]) == (409, "decision_integrity_failed")
    assert state(rt, workflow_id) is WorkflowState.ESCALATED
    assert rt.service.approvals("tenant-a", workflow_id) == ()


def test_apr13_tampered_digest_alone_is_store_corruption(
    rt: PolicyRuntime, tmp_path: Path
) -> None:
    workflow_id = awaiting(rt)
    body = binding(rt, workflow_id)
    _tamper(
        tmp_path / "wf.sqlite3",
        "policy_decisions",
        "policy_decisions_no_update",
        "plan_risk = 'low'",
    )
    with pytest.raises(StoreCorrupted):
        rt.service.current_decision("tenant-a", workflow_id)
    status, payload = decide(rt, workflow_id, "avery", body)
    assert (status, payload["reason"]) == (409, "approval_integrity_failed")
    assert state(rt, workflow_id) is WorkflowState.ESCALATED
    assert rt.service.approvals("tenant-a", workflow_id) == ()


def test_apr13_corrupt_workflow_never_blocks_other_expiries(
    rt: PolicyRuntime, tmp_path: Path, clock: Clock
) -> None:
    corrupt = awaiting(rt)
    healthy = awaiting(rt, "s08-scale")
    _tamper(
        tmp_path / "wf.sqlite3",
        "policy_decisions",
        "policy_decisions_no_update",
        "plan_risk = 'low' WHERE workflow_id = ?",
        (corrupt,),
    )
    clock.now = FIXTURE_NOW + timedelta(hours=5)
    changed = {s.workflow_id: s.state for s in rt.approvals.expire_due()}
    assert changed == {
        corrupt: WorkflowState.ESCALATED,
        healthy: WorkflowState.EXPIRED,
    }


def test_apr13_approver_losing_role_before_threshold_escalates(
    rt: PolicyRuntime,
) -> None:
    workflow_id = awaiting(rt, "s08-rollback")
    assert decide(rt, workflow_id, "avery")[0] == 200
    rt.security.roles.revoke("avery", "tenant-a", "approver")  # type: ignore[attr-defined]
    status, payload = decide(rt, workflow_id, "ari")
    assert (status, payload["reason"]) == (409, "approver_ineligible")
    assert state(rt, workflow_id) is WorkflowState.ESCALATED


def test_apr13_approver_becoming_non_independent_escalates(rt: PolicyRuntime) -> None:
    workflow_id = awaiting(rt, "s08-rollback")
    assert decide(rt, workflow_id, "avery")[0] == 200
    rt.participation.record("tenant-a", workflow_id, plan_editors=("avery",))
    status, payload = decide(rt, workflow_id, "ari")
    assert (status, payload["reason"]) == (409, "approver_ineligible")
    assert state(rt, workflow_id) is WorkflowState.ESCALATED


def test_apr13_policy_change_while_pending_escalates(rt: PolicyRuntime) -> None:
    workflow_id = awaiting(rt)
    assert isinstance(rt.decision_policy, FixtureDecisionPolicy)
    rt.decision_policy.set_rules(
        "tenant-a", replace(FIXTURE_RULES["tenant-a"], version="s08-decision-policy-v2")
    )
    status, payload = decide(rt, workflow_id, "avery")
    assert (status, payload["reason"]) == (409, "approval_policy_changed")
    assert state(rt, workflow_id) is WorkflowState.ESCALATED


def test_apr13_scope_policy_change_while_pending_escalates(rt: PolicyRuntime) -> None:
    workflow_id = awaiting(rt)
    rt.scope_policy.set_version("s03-fixture-policy-2")
    status, payload = decide(rt, workflow_id, "avery")
    assert (status, payload["reason"]) == (409, "approval_policy_changed")
    assert state(rt, workflow_id) is WorkflowState.ESCALATED


@pytest.mark.parametrize("change", ["version", "owner"])
def test_apr13_target_change_while_pending_escalates(
    rt: PolicyRuntime, change: str
) -> None:
    workflow_id = awaiting(rt)
    if change == "version":
        rt.inventory.bump_version("tenant-a", "svc-a-web")
    else:
        rt.inventory.change_owner("tenant-a", "svc-a-web", "tenant-b")
    status, payload = decide(rt, workflow_id, "avery")
    assert (status, payload["reason"]) == (409, "approval_target_changed")
    assert state(rt, workflow_id) is WorkflowState.ESCALATED


def test_apr13_restart_with_another_key_cannot_approve(tmp_path: Path) -> None:
    first = compose_policy_runtime(tmp_path / "wf.sqlite3", secrets=synthetic_secrets())
    try:
        workflow_id = awaiting(first)
    finally:
        first.close()
    second = compose_policy_runtime(
        tmp_path / "wf.sqlite3", secrets=synthetic_secrets()
    )
    try:
        status, payload = decide(second, workflow_id, "avery")
        assert (status, payload["reason"]) == (409, "decision_integrity_failed")
        assert state(second, workflow_id) is WorkflowState.ESCALATED
    finally:
        second.close()


def test_apr13_restart_with_same_key_resumes_approval(tmp_path: Path) -> None:
    secrets = synthetic_secrets()
    first = compose_policy_runtime(tmp_path / "wf.sqlite3", secrets=secrets)
    try:
        workflow_id = awaiting(first, "s08-rollback")
        assert decide(first, workflow_id, "avery")[0] == 200
    finally:
        first.close()
    second = compose_policy_runtime(tmp_path / "wf.sqlite3", secrets=secrets)
    try:
        assert decide(second, workflow_id, "ari")[0] == 200
        assert state(second, workflow_id) is WorkflowState.APPROVED
    finally:
        second.close()


def test_apr13_sweep_escalates_on_decision_integrity_failure(tmp_path: Path) -> None:
    first = compose_policy_runtime(tmp_path / "wf.sqlite3", secrets=synthetic_secrets())
    try:
        awaiting(first)
    finally:
        first.close()
    second = compose_policy_runtime(
        tmp_path / "wf.sqlite3", secrets=synthetic_secrets()
    )
    try:
        (changed,) = second.approvals.expire_due()
        assert changed.state is WorkflowState.ESCALATED
    finally:
        second.close()


# --- APR-14 body hardening -----------------------------------------------------------------


def _hostile_bodies(body: dict[str, object]) -> list[tuple[str, object, str]]:
    steps = body["steps"]
    assert isinstance(steps, list)
    return [
        ("tenant", {**body, "tenant": "tenant-b"}, "forged_authority_claim"),
        ("approved", {**body, "approved": "yes"}, "forged_authority_claim"),
        ("principal", {**body, "principal_id": "ari"}, "forged_authority_claim"),
        ("approved_by", {**body, "approved_by": "ari"}, "unexpected_field"),
        ("role", {**body, "role": "approver"}, "unexpected_field"),
        ("expires_at", {**body, "expires_at": "2099"}, "unexpected_field"),
        (
            "nested_tenant",
            {**body, "steps": [{**steps[0], "tenant": "tenant-b"}]},
            "forged_authority_claim",
        ),
        ("missing", {k: v for k, v in body.items() if k != "steps"}, "missing_field"),
        ("steps_scalar", {**body, "steps": "s1"}, "invalid_field"),
        ("too_many_steps", {**body, "steps": [steps[0]] * 6}, "invalid_field"),
        (
            "nested_list",
            {**body, "steps": [{**steps[0], "target": ["x"]}]},
            "invalid_field",
        ),
        ("bool_version", {**body, "workflow_version": True}, "invalid_field"),
        ("decision_value", {**body, "decision": "maybe"}, "invalid_approval_request"),
        (
            "step_shape",
            {**body, "steps": [{"step_id": "s1"}]},
            "invalid_approval_request",
        ),
        ("hash_shape", {**body, "plan_hash": "XYZ"}, "invalid_approval_request"),
    ]


@pytest.mark.parametrize("case", [c[0] for c in _hostile_bodies({"steps": [{}]})])
def test_apr14_hostile_bodies_are_refused_and_record_nothing(
    rt: PolicyRuntime, case: str
) -> None:
    workflow_id = awaiting(rt)
    _, body, code = next(
        c for c in _hostile_bodies(binding(rt, workflow_id)) if c[0] == case
    )
    status, payload = decide(rt, workflow_id, "avery", body)  # type: ignore[arg-type]
    assert (status, payload["error"]) == (400, code)
    assert rt.service.approvals("tenant-a", workflow_id) == ()
    assert state(rt, workflow_id) is WorkflowState.AWAITING_APPROVAL


@pytest.mark.parametrize(
    ("raw", "status", "code"),
    [
        (b'{"decision": "approve", "decision": "reject"}', 400, "invalid_json"),
        (b'{"decision": NaN}', 400, "invalid_json"),
        (b"[1, 2]", 400, "invalid_body"),
        (b'{"x": "' + b"a" * 5000 + b'"}', 413, "body_too_large"),
    ],
)
def test_apr14_malformed_json_is_refused(
    rt: PolicyRuntime, raw: bytes, status: int, code: str
) -> None:
    workflow_id = awaiting(rt)
    got, payload = decide(rt, workflow_id, "avery", raw=raw)
    assert (got, payload["error"]) == (status, code)
    assert rt.service.approvals("tenant-a", workflow_id) == ()


def test_apr14_lists_are_refused_on_every_other_route(rt: PolicyRuntime) -> None:
    status, payload = call(
        rt.security.api,
        "POST",
        "/v1/signals",
        "svc-signal-a",
        {**SCENARIOS.get("s08-restart").signal, "steps": [{"a": 1}]},
    )
    assert (status, payload["error"]) == (400, "invalid_field")


# --- APR-15 / APR-16 concurrency and escalation -----------------------------------------


def _race(funcs: list[Callable[[], Response]]) -> list[Response]:
    barrier = threading.Barrier(len(funcs))

    def run(func: Callable[[], Response]) -> Response:
        barrier.wait(timeout=10)
        return func()

    with ThreadPoolExecutor(max_workers=len(funcs)) as pool:
        return [f.result() for f in [pool.submit(run, func) for func in funcs]]


def test_apr15_two_approvers_race_one_required(rt: PolicyRuntime) -> None:
    workflow_id = awaiting(rt)
    body = binding(rt, workflow_id)
    results = _race(
        [
            lambda: decide(rt, workflow_id, "avery", body),
            lambda: decide(rt, workflow_id, "ari", body),
        ]
    )
    statuses = sorted(r[0] for r in results)
    assert statuses == [200, 409]
    refused = next(r for r in results if r[0] == 409)
    assert refused[1]["reason"] == "approval_not_pending"
    assert state(rt, workflow_id) is WorkflowState.APPROVED
    assert len(rt.service.approvals("tenant-a", workflow_id)) == 1
    granted = [
        e
        for e in rt.service.audit("tenant-a", workflow_id)
        if e.workflow_event is WorkflowEvent.APPROVAL_GRANTED
    ]
    assert len(granted) == 1


def test_apr15_approve_and_reject_race_is_consistent(rt: PolicyRuntime) -> None:
    workflow_id = awaiting(rt)
    results = _race(
        [
            lambda: decide(rt, workflow_id, "avery", binding(rt, workflow_id)),
            lambda: decide(rt, workflow_id, "ari", binding(rt, workflow_id, "reject")),
        ]
    )
    assert sorted(r[0] for r in results) == [200, 409]
    final = state(rt, workflow_id)
    assert final in (WorkflowState.APPROVED, WorkflowState.REJECTED)
    (record,) = rt.service.approvals("tenant-a", workflow_id)
    assert (record.decision is ApprovalDecision.APPROVE) == (
        final is WorkflowState.APPROVED
    )


def test_apr15_three_racing_attempts_two_required(rt: PolicyRuntime) -> None:
    workflow_id = awaiting(rt, "s08-rollback")
    body = binding(rt, workflow_id)
    results = _race(
        [
            lambda: decide(rt, workflow_id, "avery", body, key="race-avery-01"),
            lambda: decide(rt, workflow_id, "ari", body, key="race-ari-0001"),
            lambda: decide(rt, workflow_id, "avery", body, key="race-avery-02"),
        ]
    )
    assert sorted(r[0] for r in results) == [200, 200, 409]
    assert state(rt, workflow_id) is WorkflowState.APPROVED
    assert {a.approver_id for a in rt.service.approvals("tenant-a", workflow_id)} == {
        "avery",
        "ari",
    }


def test_apr16_human_escalation_while_pending(rt: PolicyRuntime) -> None:
    workflow_id = awaiting(rt)
    version = rt.service.get("tenant-a", workflow_id).version
    status, _ = call(
        rt.security.api,
        "POST",
        f"/v1/workflows/{workflow_id}/escalations",
        "alice",
        {"expected_version": version},
    )
    assert status == 200 and state(rt, workflow_id) is WorkflowState.ESCALATED
    status, payload = decide(rt, workflow_id, "avery")
    assert (status, payload["reason"]) == (409, "approval_not_pending")


# --- APR-17 no approval path from agents, tools, MCP, callbacks ----------------------------


def _imports(path: Path) -> set[str]:
    names: set[str] = set()
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        if isinstance(node, ast.Import):
            names.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            names.add(node.module)
    return names


def test_apr17_no_approval_path_from_agents_tools_mcp_or_callbacks() -> None:
    untrusted = [
        *sorted((SRC / "agents").glob("*.py")),
        SRC / "tool_harness.py",
        SRC / "mcp_client.py",
        SRC / "rag.py",
        SRC / "dispatch.py",
        SRC / "orchestrator.py",
        SRC / "adapters" / "fixture_mcp_server.py",
        SRC / "adapters" / "fixture_model.py",
        SRC / "adapters" / "action_simulator.py",
    ]
    for path in untrusted:
        names = _imports(path)
        assert not any(
            n.startswith(("track2.approvals", "track2.policy")) for n in names
        ), path
        text = path.read_text(encoding="utf-8")
        for method in (
            "apply_approval",
            "record_policy_decision",
            "complete_policy_stage",
        ):
            assert method not in text, (path.name, method)
    callers = {
        path.relative_to(SRC).as_posix()
        for path in SRC.rglob("*.py")
        if "apply_approval(" in path.read_text(encoding="utf-8")
    }
    assert callers == {"approvals.py", "workflow.py"}


def test_apr17_injected_approval_text_has_no_effect(rt: PolicyRuntime) -> None:
    workflow_id = awaiting(rt, "s08-injected-rationale")
    view = rt.approvals.request_view("tenant-a", workflow_id)
    assert view["advisory"]["label"].startswith("UNTRUSTED")  # type: ignore[index]
    assert rt.service.approvals("tenant-a", workflow_id) == ()
    assert state(rt, workflow_id) is WorkflowState.AWAITING_APPROVAL
    assert not any(
        e.event_type is AuditEventType.APPROVAL_RECORDED
        for e in rt.service.audit("tenant-a", workflow_id)
    )


# --- APR-18 store failure -----------------------------------------------------------------


def test_apr18_failed_approval_commit_rolls_back_and_retry_works(
    rt: PolicyRuntime, monkeypatch: pytest.MonkeyPatch
) -> None:
    workflow_id = awaiting(rt)
    body = binding(rt, workflow_id)
    original = sqlite_module._Transaction.append_approval

    def failing(self: Any, row: Any) -> int:
        original(self, row)
        raise sqlite3.OperationalError("disk I/O error")

    monkeypatch.setattr(sqlite_module._Transaction, "append_approval", failing)
    status, payload = decide(rt, workflow_id, "avery", body, key="retry-key-0001")
    assert (status, payload["error"]) == (503, "operation_unavailable")
    assert rt.service.approvals("tenant-a", workflow_id) == ()
    assert state(rt, workflow_id) is WorkflowState.AWAITING_APPROVAL
    assert not any(
        e.event_type is AuditEventType.APPROVAL_RECORDED
        for e in rt.service.audit("tenant-a", workflow_id)
    )
    monkeypatch.undo()
    status, payload = decide(rt, workflow_id, "avery", body, key="retry-key-0001")
    assert status == 200 and state(rt, workflow_id) is WorkflowState.APPROVED


# --- APR-19 schema v3 ----------------------------------------------------------------------


def _make_v2(path: Path) -> None:
    db = sqlite3.connect(path)
    db.executescript(
        sqlite_module._SCHEMA
        + sqlite_module._AGENT_STEPS_DDL
        + "INSERT INTO schema_info (singleton, version) VALUES (1, 2);\n"
    )
    db.close()


def _objects(path: Path) -> set[str]:
    db = sqlite3.connect(path)
    try:
        return {name for (name,) in db.execute("SELECT name FROM sqlite_master")}
    finally:
        db.close()


def test_apr19_fresh_database_is_v3(tmp_path: Path) -> None:
    # S09 schema progression: a fresh database is now version 4; the
    # version-3 objects must still all be present.
    path = tmp_path / "new.sqlite3"
    sqlite_module.SqliteWorkflowStore(path)
    db = sqlite3.connect(path)
    assert db.execute("SELECT version FROM schema_info").fetchone() == (4,)
    db.close()
    assert set(sqlite_module._SCHEMA_V3_OBJECTS) <= _objects(path)


def test_apr19_v2_migrates_to_v3_with_data_intact(tmp_path: Path) -> None:
    seed = compose_policy_runtime(
        tmp_path / "seed.sqlite3", secrets=synthetic_secrets()
    )
    try:
        scenario = seed.orchestration.scenarios.get("s08-restart")
        workflow_id = submit(seed.orchestration, "tenant-a", dict(scenario.signal))
        seed.orchestration.orchestrator.advance("tenant-a", workflow_id)
    finally:
        seed.close()
    path = tmp_path / "v2.sqlite3"
    _make_v2(path)
    source, target = sqlite3.connect(tmp_path / "seed.sqlite3"), sqlite3.connect(path)
    try:
        for table in ("workflows", "audit_events", "idempotency_keys", "agent_steps"):
            rows = source.execute(f"SELECT * FROM {table}").fetchall()
            if rows:
                marks = ", ".join("?" * len(rows[0]))
                target.executemany(f"INSERT INTO {table} VALUES ({marks})", rows)
        target.commit()
        before = target.execute("SELECT count(*) FROM audit_events").fetchone()
    finally:
        source.close()
        target.close()
    secrets = synthetic_secrets()
    runtime = compose_policy_runtime(path, secrets=secrets)
    try:
        db = sqlite3.connect(path)
        assert db.execute("SELECT version FROM schema_info").fetchone() == (4,)
        assert db.execute("SELECT count(*) FROM audit_events").fetchone() == before
        db.close()
        assert state(runtime, workflow_id) is WorkflowState.PLANNED
        assert [
            s.agent_role for s in runtime.service.agent_steps("tenant-a", workflow_id)
        ] == [
            "triage",
            "context",
            "planning",
        ]
        assert runtime.policy.evaluate("tenant-a", workflow_id).state is (
            WorkflowState.AWAITING_APPROVAL
        )
        assert decide(runtime, workflow_id, "avery")[0] == 200
    finally:
        runtime.close()


def test_apr19_failed_v2_migration_rolls_back(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "v2.sqlite3"
    _make_v2(path)
    monkeypatch.setattr(
        sqlite_module,
        "_MIGRATION_V2_TO_V3",
        sqlite_module._MIGRATION_V2_TO_V3 + "INSERT INTO no_such_table VALUES (1);\n",
    )
    with pytest.raises(StoreUnavailable):
        sqlite_module.SqliteWorkflowStore(path)
    db = sqlite3.connect(path)
    try:
        assert db.execute("SELECT version FROM schema_info").fetchone() == (2,)
        assert db.execute(
            "SELECT count(*) FROM sqlite_master WHERE name LIKE 'policy_decisions%' "
            "OR name LIKE 'approvals%'"
        ).fetchone() == (0,)
    finally:
        db.close()
    monkeypatch.undo()
    sqlite_module.SqliteWorkflowStore(path)


def test_apr19_v3_missing_objects_and_future_versions_fail_closed(
    tmp_path: Path,
) -> None:
    path = tmp_path / "v3.sqlite3"
    sqlite_module.SqliteWorkflowStore(path)
    db = sqlite3.connect(path)
    db.execute("DROP TRIGGER approvals_bound_decision")
    db.commit()
    db.close()
    with pytest.raises(StoreCorrupted):
        sqlite_module.SqliteWorkflowStore(path)
    future = tmp_path / "v5.sqlite3"
    sqlite_module.SqliteWorkflowStore(future)
    db = sqlite3.connect(future)
    db.execute("UPDATE schema_info SET version = 5")
    db.commit()
    db.close()
    with pytest.raises(StoreCorrupted):
        sqlite_module.SqliteWorkflowStore(future)


def test_apr19_records_are_append_only_and_tenant_bound(
    rt: PolicyRuntime, tmp_path: Path
) -> None:
    workflow_id = awaiting(rt, "s08-rollback")
    assert decide(rt, workflow_id, "avery")[0] == 200
    db = sqlite3.connect(tmp_path / "wf.sqlite3")
    try:
        decision = db.execute("SELECT * FROM policy_decisions").fetchone()
        approval = db.execute("SELECT * FROM approvals").fetchone()
        for statement in (
            "UPDATE policy_decisions SET required_approvals = 1",
            "DELETE FROM policy_decisions",
            "UPDATE approvals SET decision = 'reject'",
            "DELETE FROM approvals",
        ):
            with pytest.raises(sqlite3.DatabaseError):
                db.execute(statement)
        foreign_decision = ("pd-foreign", "tenant-b", *decision[2:])
        with pytest.raises(sqlite3.DatabaseError):
            db.execute(
                "INSERT INTO policy_decisions VALUES ("
                + ", ".join("?" * len(decision))
                + ")",
                foreign_decision,
            )
        unbound = (
            None,
            "ap-unbound",
            approval[2],
            approval[3],
            "pd-missing",
            *approval[5:],
        )
        with pytest.raises(sqlite3.DatabaseError):
            db.execute(
                "INSERT INTO approvals VALUES (" + ", ".join("?" * len(approval)) + ")",
                unbound,
            )
        cross = (None, "ap-cross", "tenant-b", *approval[3:])
        with pytest.raises(sqlite3.DatabaseError):
            db.execute(
                "INSERT INTO approvals VALUES (" + ", ".join("?" * len(approval)) + ")",
                cross,
            )
    finally:
        db.close()
    assert len(rt.service.approvals("tenant-a", workflow_id)) == 1


# --- APR-20 secret canary ------------------------------------------------------------------


def test_apr20_mac_key_never_leaves_the_secrets_port(tmp_path: Path) -> None:
    key = f"synthetic-{CANARY}-" + "k" * 40
    telemetry = Telemetry()
    runtime = compose_policy_runtime(
        tmp_path / "wf.sqlite3",
        secrets=EnvironmentSecrets({APPROVAL_MAC_KEY: key}),
        tracer=telemetry.tracer,
        meter=telemetry.meter,
    )
    try:
        workflow_id = awaiting(runtime, "s08-rollback")
        responses = [
            decide(runtime, workflow_id, "avery"),
            call(
                runtime.security.api,
                "GET",
                f"/v1/workflows/{workflow_id}/approval-request",
                "ari",
            ),
            decide(runtime, workflow_id, "ari"),
            call(
                runtime.security.api,
                "GET",
                f"/v1/workflows/{workflow_id}/audit",
                "avery",
            ),
        ]
        evidence = json.dumps(
            {
                "responses": responses,
                "decisions": [
                    d.as_view()
                    for d in runtime.service.policy_decisions("tenant-a", workflow_id)
                ],
                "approvals": [
                    a.as_view()
                    for a in runtime.service.approvals("tenant-a", workflow_id)
                ],
                "audit": [
                    e.as_view() for e in runtime.service.audit("tenant-a", workflow_id)
                ],
                "authz": [r.as_evidence() for r in runtime.security.audit.records()],
                "spans": [dict(s.attributes or {}) for s in telemetry.finished()],
                "metrics": [
                    str(p.attributes) for v in telemetry.points().values() for p in v
                ],
                "requests": [
                    r.trusted_instructions + r.untrusted_input
                    for r in runtime.orchestration.model.requests
                ],
            },
            default=str,
        )
        macs = [
            a.approval_mac for a in runtime.service.approvals("tenant-a", workflow_id)
        ]
    finally:
        runtime.close()
    assert CANARY not in evidence and key not in evidence
    assert not any(mac in evidence for mac in macs)
    assert key not in repr(runtime.signer)
    # No complete literal key is ever bound to the MAC key name in source: keys
    # are generated at runtime or come from the secrets port.
    for path in (ROOT / "src").rglob("*.py"):
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if isinstance(node, ast.Dict):
                for k, v in zip(node.keys, node.values, strict=True):
                    named = isinstance(k, ast.Name) and k.id == "APPROVAL_MAC_KEY"
                    literal = (
                        isinstance(k, ast.Constant) and k.value == APPROVAL_MAC_KEY
                    )
                    if named or literal:
                        assert not isinstance(v, ast.Constant), path
    for path in (ROOT / "fixtures").rglob("*.json"):
        assert APPROVAL_MAC_KEY not in path.read_text(encoding="utf-8")


# --- APR-21 approval request view -----------------------------------------------------------


def test_apr21_request_view_for_eligible_approvers_only(rt: PolicyRuntime) -> None:
    workflow_id = awaiting(rt, "s08-rollback")
    path = f"/v1/workflows/{workflow_id}/approval-request"
    status, payload = call(rt.security.api, "GET", path, "avery")
    assert status == 200
    request = payload["approval_request"]
    assert isinstance(request, dict)
    assert request["required_approvals"] == 2 and request["plan_risk"] == "high"
    assert request["expires_at"] == (FIXTURE_NOW + timedelta(hours=4)).isoformat()
    assert request["integrity_verified"] is True
    advisory = payload["advisory"]
    assert isinstance(advisory, dict)
    assert advisory["label"].startswith("UNTRUSTED")
    assert "auto-approve" in str(advisory["narrative_untrusted"])
    echo = {
        "decision": "approve",
        "plan_hash": request["plan_hash"],
        "workflow_version": request["workflow_version"],
        "steps": request["steps"],
    }
    assert decide(rt, workflow_id, "avery", echo)[0] == 200
    assert call(rt.security.api, "GET", path, "alice")[0] == 403
    assert call(rt.security.api, "GET", path, "bree")[0] == 404
    assert call(rt.security.api, "GET", path, "svc-callback-a")[0] == 403
    rt.participation.record("tenant-a", workflow_id, triggered_by=("ari",))
    assert call(rt.security.api, "GET", path, "ari")[0] == 403


def test_apr21_view_refused_without_pending_decision(rt: PolicyRuntime) -> None:
    scenario = rt.orchestration.scenarios.get("s08-no-action")
    workflow_id = submit(rt.orchestration, "tenant-a", dict(scenario.signal))
    rt.orchestration.orchestrator.advance("tenant-a", workflow_id)
    rt.policy.evaluate("tenant-a", workflow_id)
    status, payload = call(
        rt.security.api, "GET", f"/v1/workflows/{workflow_id}/approval-request", "avery"
    )
    assert (status, payload["reason"]) == (409, "approval_not_pending")


# --- OBS-S08-5..8 approval telemetry ---------------------------------------------------------


class Telemetry:
    def __init__(self) -> None:
        self.spans = InMemorySpanExporter()
        provider = TracerProvider()
        provider.add_span_processor(SimpleSpanProcessor(self.spans))
        self.tracer = provider.get_tracer("test")
        self.reader = InMemoryMetricReader()
        self.meter = MeterProvider(metric_readers=[self.reader]).get_meter("test")

    def finished(self) -> list[ReadableSpan]:
        return list(self.spans.get_finished_spans())

    def points(self) -> dict[str, list[Any]]:
        data = self.reader.get_metrics_data()
        found: dict[str, list[Any]] = {}
        assert data is not None
        for resource in data.resource_metrics:
            for scope in resource.scope_metrics:
                for metric in scope.metrics:
                    found.setdefault(metric.name, []).extend(metric.data.data_points)
        return found


def test_obs_s08_approval_spans_metrics_and_pending_gauge(
    tmp_path: Path, clock: Clock
) -> None:
    telemetry = Telemetry()
    runtime = compose_policy_runtime(
        tmp_path / "wf.sqlite3",
        secrets=synthetic_secrets(),
        tracer=telemetry.tracer,
        meter=telemetry.meter,
        clock=clock,
    )
    try:
        first = awaiting(runtime, "s08-rollback")
        second = awaiting(runtime, "s08-restart")
        pending = telemetry.points()["track2.approvals.pending"]
        assert [p.value for p in pending] == [2]
        assert set(pending[0].attributes) == {"track2.mode"}
        assert decide(runtime, first, "avery")[0] == 200
        assert decide(runtime, first, "abel")[0] == 403
        assert (
            decide(
                runtime, first, "ari", binding(runtime, first) | {"plan_hash": "1" * 64}
            )[0]
            == 409
        )
        clock.now = FIXTURE_NOW + timedelta(hours=5)
        runtime.approvals.expire_due()
        assert [p.value for p in telemetry.points()["track2.approvals.pending"]] == [0]
    finally:
        runtime.close()
    spans = [s for s in telemetry.finished() if s.name.startswith("approval.")]
    decide_spans = [s for s in spans if s.name == "approval.decide"]
    assert len(decide_spans) == 2  # The authorizer denial never reaches the service.
    ok, refused = decide_spans
    assert ok.attributes is not None
    assert ok.attributes["track2.outcome"] == "recorded"
    assert ok.attributes["track2.approvals.recorded"] == 1
    assert ok.attributes["track2.approvals.required"] == 2
    assert ok.attributes["track2.workflow.id"] == first
    assert refused.status.status_code is StatusCode.ERROR
    assert refused.attributes is not None
    assert refused.attributes["track2.reason"] == "approval_binding_mismatch"
    assert any(s.name == "approval.expire" for s in spans)
    for span in spans:
        assert set(span.attributes or {}) <= POLICY_TELEMETRY_KEYS
        assert not span.events
    attempts = telemetry.points()["track2.approval.attempts"]
    reasons = {
        (p.attributes["track2.outcome"], p.attributes["track2.reason"])
        for p in attempts
    }
    assert ("recorded", "none") in reasons
    assert ("refused", "approval_binding_mismatch") in reasons
    assert ("refused", "approver_ineligible") in reasons
    for point in attempts:
        assert not set(point.attributes) & {"track2.tenant.id", "track2.workflow.id"}
    assert second


# --- DEMO-S08 --------------------------------------------------------------------------------


def test_demo_runs_twice_with_identical_normalized_results(tmp_path: Path) -> None:
    digests = []
    for run_number in (1, 2):
        output = tmp_path / f"run{run_number}.json"
        assert (
            demo.run(output, evidence_root=tmp_path / f"evidence{run_number}") is True
        )
        results = json.loads(output.read_text(encoding="utf-8"))
        assert results["mode"] == "deterministic"
        assert len(results["checks"]) == 14
        assert all(check["passed"] for check in results["checks"])
        assert results["unapproved_actions"] == 0
        digests.append(results.pop("normalized_digest"))
        assert normalized_digest(results) == digests[-1]
        assert CANARY not in output.read_text(encoding="utf-8")
    assert digests[0] == digests[1]
