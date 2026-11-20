"""S03 chunk 2: separation of duties, authorization audit, adversarial checks.

Deterministic (E2) tests through the real composition, operation boundary,
and WSGI API. They do not establish acceptance and claim nothing live.
"""

import dataclasses
import io
import json
import threading
from collections.abc import Callable, Sequence
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta
from pathlib import Path

import pytest

from track2.adapters.fixture_security import (
    FIXTURE_NOW,
    FixtureParticipationSource,
    FixturePolicySource,
    FixturePrincipalDirectory,
    FixtureResourceInventory,
    FixtureRoleDirectory,
    FixtureWorkflowReader,
    fixture_clock,
)
from track2.api import ApiApp
from track2.audit import (
    AuditStage,
    AuditUnavailable,
    AuthorizationAuditLog,
)
from track2.authorization import (
    PERMISSION_MATRIX,
    SOD_EXCLUSIVE_ROLES,
    AuthorizationDecision,
    Authorizer,
    Effect,
    Operation,
    Reason,
    ResourceRef,
    ResourceType,
    Role,
    check_matrix_invariants,
)
from track2.authz_demo import run
from track2.composition import SecurityRuntime, compose_security
from track2.contracts import Mode
from track2.identity import VerifiedPrincipal
from track2.operations import AccessDenied, OperationUnavailable, SecureOperations
from track2.ports import WorkflowParticipation

Response = tuple[int, dict[str, str], dict[str, object]]


def login(rt: SecurityRuntime, handle: str) -> VerifiedPrincipal:
    return rt.verifier.authenticate(f"Bearer local-fixture.{handle}")


def call(
    app: ApiApp,
    method: str,
    path: str,
    handle: str | None = None,
    body: object = None,
    *,
    authorization: str | None = None,
    extra: dict[str, str] | None = None,
) -> Response:
    data = b"" if body is None else json.dumps(body).encode("utf-8")
    environ: dict[str, object] = {
        "REQUEST_METHOD": method,
        "PATH_INFO": path,
        "QUERY_STRING": "",
        "CONTENT_LENGTH": str(len(data)) if data else "",
        "CONTENT_TYPE": "application/json" if data else "",
        "wsgi.input": io.BytesIO(data),
    }
    if handle is not None:
        environ["HTTP_AUTHORIZATION"] = f"Bearer local-fixture.{handle}"
    if authorization is not None:
        environ["HTTP_AUTHORIZATION"] = authorization
    environ.update(extra or {})
    captured: list[tuple[str, list[tuple[str, str]]]] = []

    def start(status: str, headers: list[tuple[str, str]], exc: object = None) -> None:
        captured.append((status, headers))

    payload = json.loads(b"".join(app(environ, start)))  # type: ignore[arg-type]
    status, headers = captured[0]
    return int(status.split(" ")[0]), dict(headers), payload


def eligibility(
    rt: SecurityRuntime, handle: str, workflow_id: str
) -> tuple[int, dict[str, object]]:
    status, _, payload = call(
        rt.api,
        "POST",
        "/v1/approval-eligibility",
        handle,
        {"workflow_id": workflow_id},
    )
    return status, payload


def denial(action: Callable[[], object]) -> Reason:
    with pytest.raises(AccessDenied) as caught:
        action()
    return caught.value.decision.reason


@pytest.fixture
def rt() -> SecurityRuntime:
    return compose_security()


def authorizer_with(rt: SecurityRuntime, **overrides: object) -> Authorizer:
    parts: dict[str, object] = {
        "verifier": rt.verifier,
        "principals": FixturePrincipalDirectory(),
        "roles": FixtureRoleDirectory(),
        "workflows": FixtureWorkflowReader(),
        "inventory": FixtureResourceInventory(),
        "policy": FixturePolicySource(),
        "participation": FixtureParticipationSource(),
        "clock": fixture_clock,
    }
    parts.update(overrides)
    return Authorizer(**parts)  # type: ignore[arg-type]


WF_A_001 = ResourceRef(ResourceType.WORKFLOW, "wf-a-001")


# --- A. Separation of duties and approval authority ------------------------


def test_independent_approvers_hold_approval_authority(rt: SecurityRuntime) -> None:
    avery = rt.operations.check_approval_authority(login(rt, "avery"), "wf-a-001")
    ari = rt.operations.check_approval_authority(login(rt, "ari"), "wf-a-002")
    assert (avery.workflow_id, avery.tenant_id, avery.principal_id) == (
        "wf-a-001",
        "tenant-a",
        "avery",
    )
    assert (ari.workflow_id, ari.principal_id) == ("wf-a-002", "ari")


@pytest.mark.parametrize(
    ("handle", "workflow_id", "reason"),
    [
        ("avery", "wf-a-002", Reason.APPROVER_NOT_INDEPENDENT),  # submitter
        ("ari", "wf-a-001", Reason.APPROVER_NOT_INDEPENDENT),  # plan editor
        ("alice", "wf-a-001", Reason.PERMISSION_NOT_GRANTED),  # operator
        ("vera", "wf-a-001", Reason.PERMISSION_NOT_GRANTED),  # viewer, trigger
        ("adam", "wf-a-001", Reason.PERMISSION_NOT_GRANTED),  # bounded admin
        ("abel", "wf-a-001", Reason.SOD_CONFLICT),  # admin + approver
        ("nora", "wf-a-001", Reason.UNKNOWN_ROLE),
        ("noel", "wf-a-001", Reason.NO_ROLE_IN_TENANT),
        ("svc-worker-a", "wf-a-001", Reason.HUMAN_ONLY_OPERATION),
        ("svc-signal-a", "wf-a-001", Reason.HUMAN_ONLY_OPERATION),  # submitter
        ("svc-agent-a", "wf-a-001", Reason.HUMAN_ONLY_OPERATION),
        ("svc-callback-a", "wf-a-001", Reason.HUMAN_ONLY_OPERATION),
        ("svc-misrole-a", "wf-a-001", Reason.HUMAN_ONLY_OPERATION),
        ("bree", "wf-a-001", Reason.RESOURCE_NOT_FOUND),  # other tenant
        ("avery", "wf-b-001", Reason.RESOURCE_NOT_FOUND),
        ("avery", "wf-a-corrupt", Reason.CROSS_TENANT),
        ("avery", "wf-zz-999", Reason.RESOURCE_NOT_FOUND),
    ],
)
def test_unauthorized_actors_cannot_obtain_approval_authority(
    rt: SecurityRuntime, handle: str, workflow_id: str, reason: Reason
) -> None:
    principal = login(rt, handle)
    assert (
        denial(lambda: rt.operations.check_approval_authority(principal, workflow_id))
        is reason
    )


def test_role_manipulation_cannot_bypass_independence(rt: SecurityRuntime) -> None:
    adam = login(rt, "adam")
    rt.operations.assign_role(adam, "vera", "approver")  # vera triggered wf-a-001
    vera = login(rt, "vera")
    assert (
        denial(lambda: rt.operations.check_approval_authority(vera, "wf-a-001"))
        is Reason.APPROVER_NOT_INDEPENDENT
    )
    assert rt.operations.check_approval_authority(vera, "wf-a-002").principal_id == (
        "vera"
    )
    with pytest.raises(AccessDenied):
        rt.operations.assign_role(vera, "vera", "approver")  # no self-service


def test_separation_of_duties_blocks_conflicting_grants(rt: SecurityRuntime) -> None:
    adam = login(rt, "adam")
    before = rt.roles.roles_for("ada", "tenant-a")
    assert (
        denial(lambda: rt.operations.assign_role(adam, "ada", "approver"))
        is Reason.SOD_CONFLICT
    )
    assert (
        denial(lambda: rt.operations.assign_role(adam, "avery", "admin"))
        is Reason.PRIVILEGE_ESCALATION
    )
    assert rt.roles.roles_for("ada", "tenant-a") == before == ("admin",)
    assert rt.roles.roles_for("avery", "tenant-a") == ("approver",)


@pytest.mark.parametrize(
    "operation", [Operation.ROLE_ASSIGN, Operation.AUDIT_READ_TENANT]
)
def test_conflicted_principal_loses_every_human_only_power(
    rt: SecurityRuntime, operation: Operation
) -> None:
    abel = login(rt, "abel")
    resource = (
        ResourceRef(ResourceType.PRINCIPAL, "noel")
        if operation is Operation.ROLE_ASSIGN
        else None
    )
    decision = rt.authorizer.authorize(
        abel,
        operation,
        resource,
        requested_role="viewer" if operation is Operation.ROLE_ASSIGN else None,
    )
    assert decision.reason is Reason.SOD_CONFLICT
    assert rt.authorizer.authorize(abel, Operation.WORKFLOW_LIST).allowed


def test_sod_invariants_hold_in_matrix() -> None:
    assert frozenset({Role.ADMIN, Role.APPROVER}) in SOD_EXCLUSIVE_ROLES
    for pair in SOD_EXCLUSIVE_ROLES:
        assert len(pair) == 2
    merged = dict(PERMISSION_MATRIX)
    merged[Role.APPROVER] = merged[Role.APPROVER] | {Operation.ROLE_ASSIGN}
    with pytest.raises(ValueError, match="approve and administer"):
        check_matrix_invariants(merged)


class _Participation:
    def __init__(self, records: object) -> None:
        self.records = records

    def participation(
        self, tenant_id: str, workflow_id: str
    ) -> Sequence[WorkflowParticipation]:
        if isinstance(self.records, Exception):
            raise self.records
        return self.records  # type: ignore[return-value]


def _p(**changes: object) -> WorkflowParticipation:
    base = WorkflowParticipation(
        "wf-a-001", "tenant-a", "svc-signal-a", (), (), FIXTURE_NOW + timedelta(hours=1)
    )
    return dataclasses.replace(base, **changes)  # type: ignore[arg-type]


@pytest.mark.parametrize(
    ("records", "reason"),
    [
        ([], Reason.PARTICIPATION_UNKNOWN),
        ([_p(), _p()], Reason.PARTICIPATION_UNKNOWN),
        ([_p(workflow_id="wf-a-002")], Reason.AUTHORITY_SOURCE_UNAVAILABLE),
        ([_p(tenant_id="tenant-b")], Reason.AUTHORITY_SOURCE_UNAVAILABLE),
        ([_p(submitted_by="")], Reason.AUTHORITY_SOURCE_UNAVAILABLE),
        ([_p(plan_editors=["avery"])], Reason.AUTHORITY_SOURCE_UNAVAILABLE),
        ([_p(triggered_by=("Avery",))], Reason.AUTHORITY_SOURCE_UNAVAILABLE),
        ([_p(valid_until=None)], Reason.AUTHORITY_SOURCE_UNAVAILABLE),
        ([_p(valid_until=datetime(2026, 11, 19, 13))], Reason.AUTHORITY_SOURCE_UNAVAILABLE),
        ([_p(valid_until=FIXTURE_NOW)], Reason.PARTICIPATION_UNKNOWN),
        ([_p(triggered_by=("bob",))], Reason.AUTHORITY_SOURCE_UNAVAILABLE),
        ([_p(plan_editors=("svc-signal-a",))], Reason.AUTHORITY_SOURCE_UNAVAILABLE),
        ([_p(submitted_by="missing-person")], Reason.AUTHORITY_SOURCE_UNAVAILABLE),
        ([{"workflow_id": "wf-a-001"}], Reason.AUTHORITY_SOURCE_UNAVAILABLE),
        ("wf-a-001", Reason.AUTHORITY_SOURCE_UNAVAILABLE),
        (None, Reason.AUTHORITY_SOURCE_UNAVAILABLE),
        (RuntimeError("canary-participation"), Reason.AUTHORITY_SOURCE_UNAVAILABLE),
        ([_p(plan_editors=("avery",))], Reason.APPROVER_NOT_INDEPENDENT),
        ([_p(triggered_by=("ari", "avery"))], Reason.APPROVER_NOT_INDEPENDENT),
        ([_p()], Reason.ALLOWED),
    ],
)  # fmt: skip
def test_participation_source_failures_fail_closed(
    rt: SecurityRuntime, records: object, reason: Reason
) -> None:
    authorizer = authorizer_with(rt, participation=_Participation(records))
    decision = authorizer.authorize(
        login(rt, "avery"), Operation.APPROVAL_DECIDE, WF_A_001
    )
    assert decision.reason is reason
    assert decision.allowed is (reason is Reason.ALLOWED)
    assert "canary" not in repr(decision)


def test_forged_or_stale_principals_cannot_approve(rt: SecurityRuntime) -> None:
    avery = login(rt, "avery")
    other = compose_security()
    candidates: list[object] = [
        dataclasses.replace(avery),
        login(other, "avery"),
        {"principal_id": "avery", "tenant_id": "tenant-a"},
    ]
    tampered = login(rt, "alice")
    object.__setattr__(tampered, "principal_id", "avery")
    candidates.append(tampered)
    for candidate in candidates:
        decision = rt.authorizer.authorize(
            candidate, Operation.APPROVAL_DECIDE, WF_A_001
        )
        assert decision.reason is Reason.UNVERIFIED_PRINCIPAL
    clock = [FIXTURE_NOW]
    later = compose_security(clock=lambda: clock[0])
    principal = login(later, "avery")
    clock[0] = principal.expires_at
    decision = later.authorizer.authorize(
        principal, Operation.APPROVAL_DECIDE, WF_A_001
    )
    assert decision.reason is Reason.PRINCIPAL_EXPIRED


def test_revoked_approver_loses_authority_immediately(rt: SecurityRuntime) -> None:
    avery = login(rt, "avery")
    assert rt.operations.check_approval_authority(avery, "wf-a-001")
    roles = rt.roles
    assert isinstance(roles, FixtureRoleDirectory)
    roles.revoke("avery", "tenant-a", "approver")
    assert (
        denial(lambda: rt.operations.check_approval_authority(avery, "wf-a-001"))
        is Reason.NO_ROLE_IN_TENANT
    )


# --- B. Authorization audit evidence ---------------------------------------


def test_decisions_are_recorded_with_full_sanitized_context(
    rt: SecurityRuntime,
) -> None:
    rt.operations.check_approval_authority(login(rt, "avery"), "wf-a-001")
    with pytest.raises(AccessDenied):
        rt.operations.check_target(login(rt, "alice"), "svc-a-old")
    rt.operations.check_target(login(rt, "svc-worker-a"), "svc-a-web")
    allow, deny, target = rt.audit.records()
    assert allow.as_evidence() == {
        "sequence": 1,
        "mode": "deterministic",
        "stage": "authorization_decision",
        "principal_id": "avery",
        "tenant_id": "tenant-a",
        "operation": "approval.decide",
        "effect": "ALLOW",
        "reason": "allowed",
        "resource_type": "workflow",
        "resource_id": "wf-a-001",
        "resource_version": None,
        "policy_version": "s03-fixture-policy-1",
        "evaluated_at": FIXTURE_NOW.isoformat(),
    }
    assert (deny.effect, deny.reason, deny.resource_id) == (
        "DENY",
        "stale_resource",
        "svc-a-old",
    )
    assert deny.resource_version is None
    assert (target.effect, target.resource_version) == ("ALLOW", 3)


def test_pre_authorization_rejections_are_distinguished(rt: SecurityRuntime) -> None:
    call(rt.api, "GET", "/v1/workflows")
    call(rt.api, "GET", "/v1/workflows", "bob", extra={"HTTP_X_TENANT_ID": "tenant-a"})
    call(rt.api, "POST", "/v1/target-checks", "alice", {"resource_id": "BAD ID"})
    unauthenticated, forged, malformed = rt.audit.records()
    for record in (unauthenticated, forged, malformed):
        assert record.stage is AuditStage.REQUEST_REJECTED
        assert record.effect is None and record.operation is None
        assert record.policy_version is None and record.evaluated_at is None
    assert (unauthenticated.principal_id, unauthenticated.tenant_id) == (None, None)
    assert unauthenticated.reason == "unauthenticated"
    assert (forged.principal_id, forged.tenant_id, forged.reason) == (
        "bob",
        "tenant-b",
        "forged_authority_claim",
    )
    assert malformed.reason == "malformed_identifier"


def test_audit_evidence_is_not_contaminated(rt: SecurityRuntime) -> None:
    canaries = ["Canary_Token_9321", "Canary_Body_9321", "Canary_Header_9321"]
    call(rt.api, "GET", "/v1/me", authorization="Bearer " + canaries[0])
    call(
        rt.api, "GET", "/v1/me", authorization="Bearer local-fixture.Canary_Token_9321"
    )
    call(rt.api, "POST", "/v1/target-checks", "alice", {"resource_id": canaries[1]})
    call(
        rt.api,
        "POST",
        "/v1/target-checks",
        "alice",
        {"resource_id": "svc-a-web", "tool_result": canaries[1]},
    )
    call(rt.api, "GET", "/v1/workflows", "alice", extra={"HTTP_X_ROLES": canaries[2]})
    call(rt.api, "GET", "/v1/workflows/" + canaries[1], "alice")
    call(
        rt.api,
        "POST",
        "/v1/role-assignments",
        "adam",
        {"subject_principal_id": "noel", "role": canaries[1]},
    )
    decision = AuthorizationDecision(
        effect=Effect.DENY,
        reason=Reason.MALFORMED_CONTEXT,
        operation="Canary op 9321",
        principal_id="Canary Name 9321",
        tenant_id="tenant-a",
        resource_type="Canary_Type_9321",
        resource_id="../Canary_Body_9321",
        policy_version="Canary_Policy_9321" + "x" * 80,
        evaluated_at=None,
    )
    rt.audit.record_decision(decision)
    rt.audit.record_rejection("Canary_Code_9321")
    last_decision, last_rejection = rt.audit.records()[-2:]
    evidence = json.dumps([r.as_evidence() for r in rt.audit.records()])
    tenant_view = json.dumps(call(rt.api, "GET", "/v1/audit", "adam")[2])
    for text in (evidence, tenant_view):
        assert "Canary" not in text and "canary" not in text
        assert "local-fixture." not in text and "Bearer" not in text
    assert last_decision.operation == "unknown"
    assert last_decision.principal_id is None and last_decision.resource_id is None
    assert last_rejection.reason == "request_rejected"


def test_tenant_audit_read_is_isolated_and_redacted(rt: SecurityRuntime) -> None:
    alice, bob = login(rt, "alice"), login(rt, "bob")
    rt.operations.read_workflow(alice, "wf-a-001")
    with pytest.raises(AccessDenied):
        rt.operations.read_workflow(alice, "wf-a-corrupt")  # internal cross_tenant
    with pytest.raises(AccessDenied):
        rt.operations.read_workflow(bob, "wf-a-001")  # bob probes tenant A
    call(rt.api, "GET", "/v1/me")  # unauthenticated: attributable to no tenant
    tenant_a = rt.operations.read_audit(login(rt, "adam"))
    tenant_b = rt.operations.read_audit(login(rt, "beth"))
    assert {r.tenant_id for r in tenant_a} == {"tenant-a"}
    assert {r.tenant_id for r in tenant_b} == {"tenant-b"}
    assert not any(r.principal_id == "bob" for r in tenant_a)
    assert "tenant-a" not in json.dumps([r.as_tenant_view() for r in tenant_b])
    corrupt = next(r for r in rt.audit.records() if r.reason == "cross_tenant")
    assert corrupt.reason == "cross_tenant"  # full code kept for reviewers
    assert corrupt.resource_id is None
    assert corrupt.as_tenant_view()["reason"] == "resource_not_found"
    assert any(r.reason == "resource_not_found" for r in tenant_a)
    assert all(r.reason not in {"cross_tenant", "ownership_conflict"} for r in tenant_a)
    status, _, payload = call(rt.api, "GET", "/v1/audit", "adam")
    assert status == 200
    views = payload["records"]
    assert isinstance(views, list)
    assert all(view["tenant_id"] == "tenant-a" for view in views)
    assert [view["sequence"] for view in views] == list(range(1, len(views) + 1))
    assert not any(
        view["reason"] in {"cross_tenant", "ownership_conflict"} for view in views
    )


def test_unresolved_request_identifiers_are_absent_from_audit(
    rt: SecurityRuntime,
) -> None:
    submitted = "review-canary-9321"
    status, _, _ = call(
        rt.api, "POST", "/v1/target-checks", "alice", {"resource_id": submitted}
    )
    assert status == 404
    record = rt.audit.records()[-1]
    assert record.reason == "resource_not_found" and record.resource_id is None
    assert submitted not in json.dumps(record.as_evidence())


def test_audit_drops_nonlabel_policy_and_untyped_timestamp(rt: SecurityRuntime) -> None:
    decision = rt.authorizer.authorize(login(rt, "alice"), Operation.WORKFLOW_LIST)
    rt.audit.record_decision(
        dataclasses.replace(
            decision,
            policy_version="Bearer review-canary",
            evaluated_at="review-canary",  # type: ignore[arg-type]
        )
    )
    record = rt.audit.records()[-1]
    assert record.policy_version is None and record.evaluated_at is None
    with pytest.raises(AuditUnavailable):
        rt.audit.record_decision(dataclasses.replace(decision, effect=Effect.DENY))
    assert len(rt.audit) == 1


@pytest.mark.parametrize(
    ("handle", "status", "reason"),
    [
        ("alice", 403, "permission_not_granted"),
        ("avery", 403, "permission_not_granted"),
        ("abel", 403, "separation_of_duties_conflict"),
        ("svc-worker-a", 403, "human_only_operation"),
        ("svc-agent-a", 403, "human_only_operation"),
        (None, 401, None),
    ],
)
def test_only_unconflicted_admins_read_tenant_audit(
    rt: SecurityRuntime, handle: str | None, status: int, reason: str | None
) -> None:
    observed, _, payload = call(rt.api, "GET", "/v1/audit", handle)
    assert observed == status
    assert payload.get("reason") == reason
    assert "records" not in payload


def test_audit_log_is_append_only() -> None:
    log = AuthorizationAuditLog(Mode.DETERMINISTIC)
    public = {name for name in dir(log) if not name.startswith("_")}
    assert public == {"record_decision", "record_rejection", "records", "for_tenant"}
    log.record_rejection("unauthenticated")
    record = log.records()[0]
    with pytest.raises(dataclasses.FrozenInstanceError):
        record.reason = "allowed"  # type: ignore[misc]
    assert isinstance(log.records(), tuple) and len(log) == 1
    assert log.for_tenant("Tenant A") == () and log.for_tenant("../x") == ()
    with pytest.raises(AuditUnavailable):
        log.record_decision("ALLOW")  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        AuthorizationAuditLog("deterministic")  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        AuthorizationAuditLog(Mode.DETERMINISTIC, capacity=0)


def _bounded_runtime(
    capacity: int,
) -> tuple[SecurityRuntime, AuthorizationAuditLog, SecureOperations, ApiApp]:
    rt = compose_security()
    log = AuthorizationAuditLog(Mode.DETERMINISTIC, capacity=capacity)
    ops = SecureOperations(
        rt.authorizer,
        workflows=FixtureWorkflowReader(),
        roles=rt.roles,
        audit=log,
    )
    app = ApiApp(
        rt.verifier, ops, mode=Mode.DETERMINISTIC, clock=fixture_clock, audit=log
    )
    return rt, log, ops, app


def test_audit_failure_fails_closed_with_no_side_effect() -> None:
    rt, log, ops, app = _bounded_runtime(capacity=1)
    ops.read_workflow(login(rt, "alice"), "wf-a-001")  # fills the log
    with pytest.raises(OperationUnavailable):
        ops.assign_role(login(rt, "adam"), "noel", "viewer")
    assert rt.roles.roles_for("noel", "tenant-a") == ()
    body = {"subject_principal_id": "noel", "role": "viewer"}
    status, _, payload = call(app, "POST", "/v1/role-assignments", "adam", body)
    assert (status, payload["error"]) == (503, "operation_unavailable")
    status, _, payload = call(app, "GET", "/v1/me")
    assert (status, payload["error"]) == (503, "audit_unavailable")
    assert rt.roles.roles_for("noel", "tenant-a") == () and len(log) == 1


def test_unexpected_rejection_sink_failure_is_sanitized(
    rt: SecurityRuntime, monkeypatch: pytest.MonkeyPatch
) -> None:
    def broken(self: AuthorizationAuditLog, *args: object) -> None:
        raise OSError("review-canary")

    monkeypatch.setattr(AuthorizationAuditLog, "record_rejection", broken)
    status, _, payload = call(rt.api, "GET", "/v1/workflows")
    assert (status, payload) == (
        503,
        {"mode": "deterministic", "error": "audit_unavailable"},
    )
    assert len(rt.audit) == 0


# --- C. Concurrency ---------------------------------------------------------


def test_concurrent_decisions_get_unique_ordered_sequences(
    rt: SecurityRuntime,
) -> None:
    principals = [login(rt, h) for h in ("alice", "avery", "vera", "bob")]

    def work(principal: VerifiedPrincipal) -> None:
        for _ in range(50):
            try:
                rt.operations.read_workflow(principal, "wf-a-001")
            except AccessDenied:
                pass

    threads = [threading.Thread(target=work, args=(p,)) for p in principals * 2]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    records = rt.audit.records()
    assert [r.sequence for r in records] == list(range(1, 401))
    by_effect = {e: sum(1 for r in records if r.effect == e) for e in ("ALLOW", "DENY")}
    assert by_effect == {"ALLOW": 300, "DENY": 100}  # bob is denied every time


def test_concurrent_grants_are_idempotent_and_sod_holds(rt: SecurityRuntime) -> None:
    adam = login(rt, "adam")
    outcomes: list[str] = []
    lock = threading.Lock()

    def grant(subject: str) -> None:
        try:
            rt.operations.assign_role(adam, subject, "approver")
            result = "granted"
        except AccessDenied as denied:
            result = denied.decision.reason.value
        with lock:
            outcomes.append(f"{subject}:{result}")

    threads = [threading.Thread(target=grant, args=(s,)) for s in ["noel", "ada"] * 40]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert outcomes.count("noel:granted") == 40
    assert outcomes.count("ada:separation_of_duties_conflict") == 40
    assert rt.roles.roles_for("noel", "tenant-a") == ("approver",)
    assert rt.roles.roles_for("ada", "tenant-a") == ("admin",)


def test_conflicting_role_writes_share_one_atomic_fixture_guard() -> None:
    roles = FixtureRoleDirectory()
    barrier = threading.Barrier(2, timeout=5)

    def grant(role: str) -> bool:
        barrier.wait()
        try:
            roles.grant("noel", "tenant-a", role)
        except ValueError:
            return False
        return True

    with ThreadPoolExecutor(max_workers=2) as pool:
        assert sorted(pool.map(grant, ("admin", "approver"))) == [False, True]
    assert len(roles.roles_for("noel", "tenant-a")) == 1


@pytest.mark.parametrize(
    "intervening_change", ["subject_conflict", "actor_revoked", "actor_expired"]
)
def test_role_grant_rechecks_commit_preconditions_after_audit(
    intervening_change: str,
) -> None:
    clock = [FIXTURE_NOW]

    def change_authority(decision: AuthorizationDecision) -> None:
        if decision.allowed and decision.operation == Operation.ROLE_ASSIGN:
            roles = runtime.roles
            assert isinstance(roles, FixtureRoleDirectory)
            if intervening_change == "subject_conflict":
                roles.grant("noel", "tenant-a", "admin")
            elif intervening_change == "actor_revoked":
                roles.revoke("adam", "tenant-a", "admin")
            else:
                clock[0] = actor.expires_at

    runtime = compose_security(on_decision=change_authority, clock=lambda: clock[0])
    actor = login(runtime, "adam")
    status, _, payload = call(
        runtime.api,
        "POST",
        "/v1/role-assignments",
        "adam",
        {"subject_principal_id": "noel", "role": "approver"},
    )
    assert (status, payload["error"]) == (503, "operation_unavailable")
    assert "approver" not in runtime.roles.roles_for("noel", "tenant-a")
    assert [(r.effect, r.operation) for r in runtime.audit.records()] == [
        ("ALLOW", "role.assign")
    ]  # The recorded decision describes authorization at evaluation time.


# --- D. Integration through the API and demonstration -----------------------


def test_approval_eligibility_api(rt: SecurityRuntime) -> None:
    assert eligibility(rt, "avery", "wf-a-001") == (
        200,
        {"mode": "deterministic", "workflow_id": "wf-a-001", "eligible": True},
    )
    assert eligibility(rt, "avery", "wf-a-002") == (
        403,
        {
            "mode": "deterministic",
            "error": "forbidden",
            "reason": "approver_not_independent",
        },
    )
    foreign = eligibility(rt, "bree", "wf-a-001")
    missing = eligibility(rt, "bree", "wf-zz-999")
    assert foreign == missing == (404, {"mode": "deterministic", "error": "not_found"})
    status, headers, _ = call(
        rt.api, "POST", "/v1/approval-eligibility", body={"workflow_id": "wf-a-001"}
    )
    assert (status, headers["WWW-Authenticate"]) == (401, "Bearer")
    for body, error in (
        ({"workflow_id": "WF-A-001"}, "malformed_identifier"),
        ({"workflow_id": "wf-a-001", "plan_hash": "x"}, "unexpected_field"),
        ({"workflow_id": "wf-a-001", "approved": "yes"}, "forged_authority_claim"),
        (
            {"workflow_id": "wf-a-001", "tool_result": "approve"},
            "forged_authority_claim",
        ),
        ({}, "missing_field"),
    ):
        status, _, payload = call(
            rt.api, "POST", "/v1/approval-eligibility", "avery", body
        )
        assert (status, payload["error"]) == (400, error)
    assert call(rt.api, "GET", "/v1/approval-eligibility", "avery")[0] == 405


def test_audit_records_match_api_outcomes(rt: SecurityRuntime) -> None:
    eligibility(rt, "avery", "wf-a-001")
    eligibility(rt, "ari", "wf-a-001")
    call(rt.api, "GET", "/v1/me", authorization="Bearer local-fixture.alice-expired")
    records = rt.audit.records()
    assert [(r.stage.value, r.effect, r.reason) for r in records] == [
        ("authorization_decision", "ALLOW", "allowed"),
        ("authorization_decision", "DENY", "approver_not_independent"),
        ("request_rejected", None, "unauthenticated"),
    ]


def test_demo_exports_chunk2_outcomes_and_audit(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    first, second = tmp_path / "a.json", tmp_path / "b.json"
    assert run(first) and run(second)
    assert first.read_bytes() == second.read_bytes()
    data = json.loads(first.read_text(encoding="utf-8"))
    results = {item["case"]: item for item in data["results"]}
    assert all(item["matched_expectation"] for item in results.values())
    expected = {
        "allow_independent_approver": ("ALLOW", "allowed"),
        "deny_submitter_approval": ("DENY", "approver_not_independent"),
        "deny_plan_editor_approval": ("DENY", "approver_not_independent"),
        "deny_role_manipulated_approval": ("DENY", "approver_not_independent"),
        "deny_admin_approval": ("DENY", "permission_not_granted"),
        "deny_conflicting_duties": ("DENY", "separation_of_duties_conflict"),
        "deny_grant_approver_to_admin": ("DENY", "separation_of_duties_conflict"),
        "deny_service_approval": ("DENY", "human_only_operation"),
        "deny_cross_tenant_approval": ("DENY", "resource_not_found"),
        "deny_viewer_audit_read": ("DENY", "permission_not_granted"),
        "allow_admin_audit_read": ("ALLOW", "allowed"),
    }
    for case, (decision, reason) in expected.items():
        assert (results[case]["decision"], results[case]["reason"]) == (
            decision,
            reason,
        ), case
    audit = data["audit"]
    summary = data["audit_summary"]
    not_reached = sum(1 for r in results.values() if r["decision"] == "NOT_REACHED")
    assert summary == {
        "authorization_decision": len(results) - not_reached,
        "request_rejected": not_reached,
    }
    assert [r["sequence"] for r in audit] == list(range(1, len(audit) + 1))
    assert all(r["mode"] == "deterministic" for r in audit)
    exported = json.dumps(audit)
    assert "local-fixture." not in exported and "Bearer" not in exported
    out = capsys.readouterr().out
    assert "audit records=" in out and "overall=PASS" in out
