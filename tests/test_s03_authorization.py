"""S03 chunk 1: identity, tenant isolation, RBAC, and central authorization.

These are deterministic (E2) tests against the real identity verifier,
authorizer, and protected operation boundary. They do not establish acceptance.
"""

import ast
import dataclasses
import inspect
from collections.abc import Callable, Sequence
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import MappingProxyType

import pytest

from track2.adapters.fixture_security import (
    FIXTURE_ISSUER,
    FIXTURE_NOW,
    FixtureIdentityProvider,
    FixtureParticipationSource,
    FixturePolicySource,
    FixturePrincipalDirectory,
    FixtureResourceInventory,
    FixtureRoleDirectory,
    FixtureWorkflowReader,
)
from track2.authorization import (
    HUMAN_ONLY_OPERATIONS,
    HUMAN_ROLES,
    PERMISSION_MATRIX,
    SERVICE_ROLES,
    AuthorizationDecision,
    Authorizer,
    Effect,
    Operation,
    PolicyState,
    Reason,
    ResourceRef,
    ResourceType,
    Role,
    TargetScope,
    check_matrix_invariants,
)
from track2.composition import SecurityRuntime, compose_security
from track2.contracts import Mode, WorkflowRecord
from track2.identity import (
    AuthenticationError,
    AuthenticationReason,
    DeploymentProfile,
    IdentityVerifier,
    PrincipalKind,
    ProfileError,
    VerifiedPrincipal,
)
from track2.operations import AccessDenied, SecureOperations
from track2.ports import IdentityAssertion, InventoryRecord, PrincipalRecord

ROOT = Path(__file__).resolve().parents[1]

V = Operation
EXPECTED_MATRIX: dict[Role, frozenset[Operation]] = {
    Role.VIEWER: frozenset({V.WORKFLOW_READ, V.WORKFLOW_LIST, V.KNOWLEDGE_RETRIEVE}),
    Role.OPERATOR: frozenset(
        {
            V.WORKFLOW_READ,
            V.WORKFLOW_LIST,
            V.WORKFLOW_ESCALATE,
            V.SIGNAL_SUBMIT,
            V.TARGET_CHECK,
            V.KNOWLEDGE_RETRIEVE,
        }
    ),
    Role.APPROVER: frozenset(
        {V.WORKFLOW_READ, V.WORKFLOW_LIST, V.APPROVAL_DECIDE, V.KNOWLEDGE_RETRIEVE}
    ),
    Role.ADMIN: frozenset(
        {V.WORKFLOW_READ, V.WORKFLOW_LIST, V.ROLE_ASSIGN, V.AUDIT_READ_TENANT}
    ),
    Role.SIGNAL_SOURCE: frozenset({V.SIGNAL_SUBMIT}),
    Role.WORKFLOW_WORKER: frozenset({V.WORKFLOW_READ, V.TARGET_CHECK}),
    Role.AGENT_RUNTIME: frozenset(),
    Role.INTEGRATION_CALLBACK: frozenset({V.DISPATCH_STATUS_REPORT}),
}
"""The reviewed permission matrix; the code matrix must equal it exactly."""

RESOURCE_FOR: dict[Operation, ResourceRef | None] = {
    V.WORKFLOW_READ: ResourceRef(ResourceType.WORKFLOW, "wf-a-001"),
    V.WORKFLOW_LIST: None,
    V.WORKFLOW_ESCALATE: ResourceRef(ResourceType.WORKFLOW, "wf-a-001"),
    V.KNOWLEDGE_RETRIEVE: None,
    V.SIGNAL_SUBMIT: None,
    V.TARGET_CHECK: ResourceRef(ResourceType.TARGET, "svc-a-web"),
    V.APPROVAL_DECIDE: ResourceRef(ResourceType.WORKFLOW, "wf-a-001"),
    V.ROLE_ASSIGN: ResourceRef(ResourceType.PRINCIPAL, "vera"),
    V.AUDIT_READ_TENANT: None,
    V.LIVE_AUTHORIZATION_MANAGE: None,
    V.DISPATCH_STATUS_REPORT: None,
}


class Clock:
    """Mutable test clock."""

    def __init__(self, now: datetime = FIXTURE_NOW) -> None:
        self.now = now

    def __call__(self) -> datetime:
        return self.now


class StubRoles(FixtureRoleDirectory):
    """Role directory returning fixed roles for every principal."""

    def __init__(self, roles: Sequence[str] | object) -> None:
        super().__init__()
        self.fixed = roles

    def roles_for(self, principal_id: str, tenant_id: str) -> Sequence[str]:
        return self.fixed  # type: ignore[return-value]


def login(runtime: SecurityRuntime, handle: str) -> VerifiedPrincipal:
    return runtime.verifier.authenticate(f"Bearer local-fixture.{handle}")


def authorizer_with(rt: SecurityRuntime, **overrides: object) -> Authorizer:
    parts: dict[str, object] = {
        "verifier": rt.verifier,
        "principals": FixturePrincipalDirectory(),
        "roles": FixtureRoleDirectory(),
        "workflows": FixtureWorkflowReader(),
        "inventory": FixtureResourceInventory(),
        "policy": FixturePolicySource(),
        "participation": FixtureParticipationSource(),
        "clock": Clock(),
    }
    parts.update(overrides)
    return Authorizer(**parts)  # type: ignore[arg-type]


def ask(
    authorizer: Authorizer,
    principal: object,
    operation: object,
    resource: ResourceRef | None = None,
    **kwargs: object,
) -> AuthorizationDecision:
    return authorizer.authorize(principal, operation, resource, **kwargs)  # type: ignore[arg-type]


@pytest.fixture
def rt() -> SecurityRuntime:
    return compose_security()


# --- A. Trusted identity (AT-SEC-01) ---------------------------------------


def test_at_sec_01_verified_human_and_service_principals(rt: SecurityRuntime) -> None:
    alice = login(rt, "alice")
    worker = login(rt, "svc-worker-a")
    assert (alice.kind, alice.tenant_id, alice.issuer) == (
        PrincipalKind.HUMAN,
        "tenant-a",
        FIXTURE_ISSUER,
    )
    assert alice.fixture_identity is True
    assert worker.kind is PrincipalKind.SERVICE
    assert not hasattr(alice, "roles")


@pytest.mark.parametrize(
    ("header", "reason"),
    [
        (None, AuthenticationReason.MISSING_CREDENTIAL),
        ("", AuthenticationReason.MISSING_CREDENTIAL),
        ("Basic YWxpY2U6eA==", AuthenticationReason.MALFORMED_CREDENTIAL),
        ("Bearer short", AuthenticationReason.MALFORMED_CREDENTIAL),
        ("Bearer local-fixture.alice\n", AuthenticationReason.MALFORMED_CREDENTIAL),
        ("bearer local-fixture.alice", AuthenticationReason.MALFORMED_CREDENTIAL),
        ("Bearer local-fixture.anyone", AuthenticationReason.INVALID_CREDENTIAL),
        ("Bearer local-fixture.alice-expired", AuthenticationReason.EXPIRED_CREDENTIAL),
        ("Bearer local-fixture.untrusted-issuer", AuthenticationReason.UNTRUSTED_ISSUER),
        ("Bearer local-fixture.unregistered", AuthenticationReason.UNKNOWN_PRINCIPAL),
        ("Bearer local-fixture.dora", AuthenticationReason.UNKNOWN_PRINCIPAL),
    ],
)  # fmt: skip
def test_at_sec_01_rejects_untrusted_credentials(
    rt: SecurityRuntime, header: str | None, reason: AuthenticationReason
) -> None:
    with pytest.raises(AuthenticationError) as caught:
        rt.verifier.authenticate(header)
    assert caught.value.reason is reason
    assert str(caught.value) == f"Authentication failed: {reason.value}"


class _RaisingProvider(FixtureIdentityProvider):
    def verify(self, credential: str) -> IdentityAssertion | None:
        raise RuntimeError("canary-provider-detail")


class _GarbageProvider(FixtureIdentityProvider):
    def verify(self, credential: str) -> IdentityAssertion | None:
        return {"subject": "alice"}  # type: ignore[return-value]


class _NaiveProvider(FixtureIdentityProvider):
    def verify(self, credential: str) -> IdentityAssertion | None:
        return IdentityAssertion(
            "alice", FIXTURE_ISSUER, datetime(2026, 11, 19), datetime(2026, 11, 20)
        )


class _RaisingDirectory(FixturePrincipalDirectory):
    def lookup(self, issuer: str, subject: str) -> PrincipalRecord | None:
        raise RuntimeError("canary-directory-detail")


class _BadKindDirectory(FixturePrincipalDirectory):
    def lookup(self, issuer: str, subject: str) -> PrincipalRecord | None:
        return PrincipalRecord("alice", "superhuman", "tenant-a", True)


@pytest.mark.parametrize(
    ("provider", "directory", "reason"),
    [
        (
            _RaisingProvider(),
            FixturePrincipalDirectory(),
            AuthenticationReason.PROVIDER_UNAVAILABLE,
        ),
        (
            _GarbageProvider(),
            FixturePrincipalDirectory(),
            AuthenticationReason.PROVIDER_UNAVAILABLE,
        ),
        (
            _NaiveProvider(),
            FixturePrincipalDirectory(),
            AuthenticationReason.INVALID_CREDENTIAL,
        ),
        (
            FixtureIdentityProvider(),
            _RaisingDirectory(),
            AuthenticationReason.PROVIDER_UNAVAILABLE,
        ),
        (
            FixtureIdentityProvider(),
            _BadKindDirectory(),
            AuthenticationReason.PROVIDER_UNAVAILABLE,
        ),
    ],
)
def test_at_sec_01_identity_provider_errors_fail_closed(
    provider: FixtureIdentityProvider,
    directory: FixturePrincipalDirectory,
    reason: AuthenticationReason,
) -> None:
    verifier = IdentityVerifier(
        provider,
        directory,
        trusted_issuers=frozenset({FIXTURE_ISSUER}),
        profile=DeploymentProfile.LOCAL,
        clock=Clock(),
    )
    with pytest.raises(AuthenticationError) as caught:
        verifier.authenticate("Bearer local-fixture.alice")
    assert caught.value.reason is reason
    assert "canary" not in repr(caught.value)
    assert caught.value.__cause__ is None


def test_at_sec_01_naive_clock_fails_closed() -> None:
    verifier = IdentityVerifier(
        FixtureIdentityProvider(),
        FixturePrincipalDirectory(),
        trusted_issuers=frozenset({FIXTURE_ISSUER}),
        profile=DeploymentProfile.LOCAL,
        clock=lambda: datetime(2026, 11, 19, 12),
    )
    with pytest.raises(AuthenticationError) as caught:
        verifier.authenticate("Bearer local-fixture.alice")
    assert caught.value.reason is AuthenticationReason.PROVIDER_UNAVAILABLE


@pytest.mark.parametrize(
    "profile", [DeploymentProfile.STAGING, DeploymentProfile.PRODUCTION]
)
def test_at_sec_01_fixture_identity_refused_outside_local(
    profile: DeploymentProfile,
) -> None:
    with pytest.raises(ProfileError):
        compose_security(profile=profile)
    with pytest.raises(ProfileError):
        IdentityVerifier(
            FixtureIdentityProvider(),
            FixturePrincipalDirectory(),
            trusted_issuers=frozenset({FIXTURE_ISSUER}),
            profile=profile,
            clock=Clock(),
        )


def test_at_sec_01_profile_and_mode_must_be_typed() -> None:
    with pytest.raises(ProfileError):
        compose_security(profile="local")  # type: ignore[arg-type]
    with pytest.raises(ProfileError):
        IdentityVerifier(
            FixtureIdentityProvider(),
            FixturePrincipalDirectory(),
            trusted_issuers=frozenset({FIXTURE_ISSUER}),
            profile="local",  # type: ignore[arg-type]
            clock=Clock(),
        )
    with pytest.raises(ValueError, match="not implemented"):
        compose_security(Mode.LIVE)
    with pytest.raises(ValueError, match="trusted issuer"):
        IdentityVerifier(
            FixtureIdentityProvider(),
            FixturePrincipalDirectory(),
            trusted_issuers=frozenset(),
            profile=DeploymentProfile.LOCAL,
            clock=Clock(),
        )


def test_at_sec_01_forged_principals_are_not_authority(rt: SecurityRuntime) -> None:
    alice = login(rt, "alice")
    assert ask(rt.authorizer, alice, V.WORKFLOW_LIST).allowed
    forged = VerifiedPrincipal(
        "alice",
        PrincipalKind.HUMAN,
        "tenant-a",
        FIXTURE_ISSUER,
        FIXTURE_NOW,
        FIXTURE_NOW + timedelta(hours=1),
        True,
    )
    moved = dataclasses.replace(alice, tenant_id="tenant-b")
    tampered = login(rt, "alice")
    object.__setattr__(tampered, "tenant_id", "tenant-b")
    promoted = login(rt, "svc-worker-a")
    object.__setattr__(promoted, "kind", PrincipalKind.HUMAN)
    foreign = login(compose_security(), "alice")
    relabeled = login(rt, "alice")
    object.__setattr__(relabeled, "kind", "human")
    malformed = login(rt, "alice")
    object.__delattr__(malformed, "tenant_id")
    for candidate in (
        forged, moved, tampered, promoted, foreign, relabeled, malformed,
        None, "alice", {"id": 1},
    ):  # fmt: skip
        decision = ask(rt.authorizer, candidate, V.WORKFLOW_LIST)
        assert decision.effect is Effect.DENY
        assert decision.reason is Reason.UNVERIFIED_PRINCIPAL
        assert decision.principal_id is None and decision.tenant_id is None


@pytest.mark.parametrize(
    ("principal_id", "tenant"), [("alice", "tenant-b"), ("vera", "tenant-a")]
)
def test_at_sec_01_directory_change_invalidates_principal(
    rt: SecurityRuntime, principal_id: str, tenant: str
) -> None:
    alice = login(rt, "alice")

    class Moved(FixturePrincipalDirectory):
        def get(self, principal_id: str) -> PrincipalRecord | None:
            return PrincipalRecord(replacement_id, "human", tenant, True)

    replacement_id = principal_id
    decision = ask(authorizer_with(rt, principals=Moved()), alice, V.WORKFLOW_LIST)
    assert decision.reason is Reason.UNVERIFIED_PRINCIPAL


def test_authentication_is_separate_from_authorization(rt: SecurityRuntime) -> None:
    noel = login(rt, "noel")  # Authenticates, but holds no role.
    assert noel.tenant_id == "tenant-a"
    assert ask(rt.authorizer, noel, V.WORKFLOW_LIST).reason is Reason.NO_ROLE_IN_TENANT


# --- C. Least-privilege RBAC (AT-SEC-03) -----------------------------------


def test_at_sec_03_matrix_matches_reviewed_table() -> None:
    assert dict(PERMISSION_MATRIX) == EXPECTED_MATRIX
    assert set(PERMISSION_MATRIX) == set(Role)
    assert HUMAN_ROLES.isdisjoint(SERVICE_ROLES)
    for role in SERVICE_ROLES:
        assert not PERMISSION_MATRIX[role] & HUMAN_ONLY_OPERATIONS
    assert V.APPROVAL_DECIDE not in PERMISSION_MATRIX[Role.ADMIN]
    assert all(
        V.LIVE_AUTHORIZATION_MANAGE not in ops for ops in PERMISSION_MATRIX.values()
    )


@pytest.mark.parametrize("role", list(Role))
@pytest.mark.parametrize("operation", list(Operation))
def test_at_sec_03_every_role_operation_pair(
    rt: SecurityRuntime, role: Role, operation: Operation
) -> None:
    handle = "alice" if role in HUMAN_ROLES else "svc-worker-a"
    principal = login(rt, handle)
    authorizer = authorizer_with(rt, roles=StubRoles((role.value,)))
    decision = ask(
        authorizer,
        principal,
        operation,
        RESOURCE_FOR[operation],
        requested_role="viewer" if operation is V.ROLE_ASSIGN else None,
    )
    expected = operation in EXPECTED_MATRIX[role]
    assert decision.allowed is expected, (role, operation, decision.reason)
    if not expected:
        assert decision.effect is Effect.DENY
        assert decision.reason in {
            Reason.PERMISSION_NOT_GRANTED,
            Reason.HUMAN_ONLY_OPERATION,
            Reason.OUT_OF_BAND_ONLY,
        }


@pytest.mark.parametrize("role", list(Role))
def test_at_sec_03_roles_never_cross_principal_kinds(
    rt: SecurityRuntime, role: Role
) -> None:
    handle = "svc-worker-a" if role in HUMAN_ROLES else "alice"
    principal = login(rt, handle)
    authorizer = authorizer_with(rt, roles=StubRoles((role.value,)))
    for operation in (V.WORKFLOW_READ, V.TARGET_CHECK, V.SIGNAL_SUBMIT):
        decision = ask(authorizer, principal, operation, RESOURCE_FOR[operation])
        assert decision.reason is Reason.ROLE_KIND_MISMATCH


@pytest.mark.parametrize(
    "handle", ["svc-worker-a", "svc-agent-a", "svc-callback-a", "svc-misrole-a"]
)
def test_at_sec_03_machine_principals_never_approve_or_administer(
    rt: SecurityRuntime, handle: str
) -> None:
    principal = login(rt, handle)
    for operation in HUMAN_ONLY_OPERATIONS:
        decision = ask(
            rt.authorizer,
            principal,
            operation,
            RESOURCE_FOR[operation],
            requested_role="viewer" if operation is V.ROLE_ASSIGN else None,
        )
        assert decision.effect is Effect.DENY
        assert decision.reason in {
            Reason.HUMAN_ONLY_OPERATION,
            Reason.OUT_OF_BAND_ONLY,
        }


@pytest.mark.parametrize(
    "mutate",
    [
        lambda m: m.update({Role.ADMIN: m[Role.ADMIN] | {V.APPROVAL_DECIDE}}),
        lambda m: m.update({Role.AGENT_RUNTIME: frozenset({V.ROLE_ASSIGN})}),
        lambda m: m.update({Role.OPERATOR: frozenset({V.LIVE_AUTHORIZATION_MANAGE})}),
        lambda m: m.update({Role.VIEWER: {V.WORKFLOW_READ}}),
        lambda m: m.pop(Role.VIEWER),
    ],
)
def test_at_sec_03_unsafe_matrices_are_rejected(
    mutate: Callable[[dict[Role, frozenset[Operation]]], object],
) -> None:
    matrix = dict(PERMISSION_MATRIX)
    mutate(matrix)
    with pytest.raises(ValueError):
        check_matrix_invariants(matrix)


def test_unknown_roles_and_operations_are_denied(rt: SecurityRuntime) -> None:
    alice = login(rt, "alice")
    for operation in ("mcp.tool.restart_service", "WORKFLOW.READ", "*", "", 7, None):
        decision = ask(rt.authorizer, alice, operation)
        assert decision.reason is Reason.UNKNOWN_OPERATION
        assert decision.operation == "unknown"
    nora = login(rt, "nora")  # Holds only the unknown role "superuser".
    assert ask(rt.authorizer, nora, V.WORKFLOW_LIST).reason is Reason.UNKNOWN_ROLE
    misrole = login(rt, "svc-misrole-a")  # Service holding a human role.
    decision = ask(rt.authorizer, misrole, V.WORKFLOW_LIST)
    assert decision.reason is Reason.ROLE_KIND_MISMATCH


@pytest.mark.parametrize(
    "roles", [("operator", "superuser"), ("superuser", "operator")]
)
def test_unknown_assignment_fails_closed_with_valid_role(
    rt: SecurityRuntime, roles: tuple[str, ...]
) -> None:
    authorizer = authorizer_with(rt, roles=StubRoles(roles))
    assert (
        ask(authorizer, login(rt, "alice"), V.WORKFLOW_LIST).reason
        is Reason.UNKNOWN_ROLE
    )


def test_role_grant_requires_exact_subject_record(
    rt: SecurityRuntime, monkeypatch: pytest.MonkeyPatch
) -> None:
    admin = login(rt, "adam")

    def mismatched(
        directory: FixturePrincipalDirectory, principal_id: str
    ) -> PrincipalRecord | None:
        return original_get(
            directory, "vera" if principal_id == "noel" else principal_id
        )

    original_get = FixturePrincipalDirectory.get
    monkeypatch.setattr(FixturePrincipalDirectory, "get", mismatched)
    with pytest.raises(AccessDenied) as caught:
        rt.operations.assign_role(admin, "noel", "viewer")
    assert caught.value.decision.reason is Reason.OWNERSHIP_CONFLICT
    assert not rt.roles.roles_for("noel", "tenant-a")


def test_bounded_administrator(rt: SecurityRuntime) -> None:
    adam, beth = login(rt, "adam"), login(rt, "beth")
    ops = rt.operations

    def role_denial(actor: VerifiedPrincipal, subject: str, role: str) -> Reason:
        with pytest.raises(AccessDenied) as caught:
            ops.assign_role(actor, subject, role)
        return caught.value.decision.reason

    for role in ("viewer", "operator", "approver"):
        assert ops.assign_role(adam, "noel", role).role == role
    assert role_denial(adam, "vera", "admin") is Reason.PRIVILEGE_ESCALATION
    assert role_denial(adam, "vera", "workflow_worker") is Reason.PRIVILEGE_ESCALATION
    assert role_denial(adam, "vera", "root") is Reason.UNKNOWN_ROLE
    assert role_denial(adam, "adam", "approver") is Reason.SELF_ASSIGNMENT
    assert role_denial(adam, "svc-worker-a", "viewer") is Reason.ROLE_KIND_MISMATCH
    assert role_denial(adam, "ghost", "viewer") is Reason.RESOURCE_NOT_FOUND
    assert role_denial(adam, "dora", "viewer") is Reason.RESOURCE_NOT_FOUND
    assert role_denial(beth, "alice", "viewer") is Reason.CROSS_TENANT
    target = ResourceRef(ResourceType.TARGET, "svc-a-web")
    workflow = ResourceRef(ResourceType.WORKFLOW, "wf-a-001")
    assert ask(rt.authorizer, adam, V.APPROVAL_DECIDE, workflow).reason is (
        Reason.PERMISSION_NOT_GRANTED
    )
    assert ask(rt.authorizer, adam, V.TARGET_CHECK, target).reason is (
        Reason.PERMISSION_NOT_GRANTED
    )
    assert ask(rt.authorizer, adam, V.LIVE_AUTHORIZATION_MANAGE).reason is (
        Reason.OUT_OF_BAND_ONLY
    )
    assert ask(rt.authorizer, adam, V.AUDIT_READ_TENANT).allowed


# --- B. Tenant isolation (AT-SEC-02, SCN-04 part 1) ------------------------


def test_scn_04_cross_tenant_workflow_reads_denied(rt: SecurityRuntime) -> None:
    alice, bob = login(rt, "alice"), login(rt, "bob")
    assert rt.operations.read_workflow(alice, "wf-a-001").tenant_id == "tenant-a"
    for principal, workflow_id in ((bob, "wf-a-001"), (alice, "wf-b-001")):
        with pytest.raises(AccessDenied) as caught:
            rt.operations.read_workflow(principal, workflow_id)
        assert caught.value.decision.reason is Reason.RESOURCE_NOT_FOUND
    listed = {record.workflow_id for record in rt.operations.list_workflows(alice)}
    assert listed == {"wf-a-001", "wf-a-002"}  # Corrupt foreign record dropped.
    assert [r.tenant_id for r in rt.operations.list_workflows(bob)] == ["tenant-b"]


def test_at_sec_02_conflicting_workflow_ownership_denied(rt: SecurityRuntime) -> None:
    with pytest.raises(AccessDenied) as caught:
        rt.operations.read_workflow(login(rt, "alice"), "wf-a-corrupt")
    assert caught.value.decision.reason is Reason.CROSS_TENANT


@pytest.mark.parametrize(
    ("resource_id", "reason"),
    [
        ("svc-a-web", Reason.ALLOWED),
        ("svc-a-api", Reason.ALLOWED),
        ("svc-a-lab", Reason.OUT_OF_SCOPE),
        ("db-a-main", Reason.OUT_OF_SCOPE),
        ("svc-a-old", Reason.STALE_RESOURCE),
        ("svc-a-dup", Reason.OWNERSHIP_AMBIGUOUS),
        ("svc-a-conflict", Reason.CROSS_TENANT),
        ("svc-b-web", Reason.RESOURCE_NOT_FOUND),
        ("svc-unknown", Reason.RESOURCE_NOT_FOUND),
        ("../svc-b-web", Reason.MALFORMED_CONTEXT),
        ("SVC-A-WEB", Reason.MALFORMED_CONTEXT),
        ("svc-a-web ", Reason.MALFORMED_CONTEXT),
        ("svc-а-web", Reason.MALFORMED_CONTEXT),  # Cyrillic homoglyph.
        ("x" * 65, Reason.MALFORMED_CONTEXT),
    ],
)
def test_at_sec_02_target_authorizer(
    rt: SecurityRuntime, resource_id: str, reason: Reason
) -> None:
    decision = ask(
        rt.authorizer,
        login(rt, "alice"),
        V.TARGET_CHECK,
        ResourceRef(ResourceType.TARGET, resource_id),
    )
    assert decision.reason is reason
    assert decision.allowed is (reason is Reason.ALLOWED)
    if reason is Reason.MALFORMED_CONTEXT:
        assert decision.resource_id is None  # Never echo malformed identifiers.


def _record(**changes: object) -> InventoryRecord:
    base = InventoryRecord(
        "svc-a-web",
        "tenant-a",
        "service",
        "production",
        "test",
        3,
        FIXTURE_NOW - timedelta(hours=1),
    )
    return dataclasses.replace(base, **changes)  # type: ignore[arg-type]


class StubInventory:
    def __init__(self, records: object) -> None:
        self.records = records

    def resolve(self, tenant_id: str, resource_id: str) -> Sequence[InventoryRecord]:
        return self.records  # type: ignore[return-value]


@pytest.mark.parametrize(
    ("records", "reason"),
    [
        ([_record(), _record(owner_tenant_id="tenant-b")], Reason.OWNERSHIP_CONFLICT),
        ([_record(owner_tenant_id="")], Reason.OWNERSHIP_CONFLICT),
        ([_record(resource_id="svc-b-web")], Reason.OWNERSHIP_CONFLICT),
        ([_record(owner_tenant_id="tenant-b")], Reason.CROSS_TENANT),
        ([_record(as_of=FIXTURE_NOW + timedelta(hours=1))], Reason.STALE_RESOURCE),
        ([_record(as_of=datetime(2026, 11, 19))], Reason.AUTHORITY_SOURCE_UNAVAILABLE),
        ([_record(version=True)], Reason.AUTHORITY_SOURCE_UNAVAILABLE),
        ([_record(version=-1)], Reason.AUTHORITY_SOURCE_UNAVAILABLE),
        ([_record(source="")], Reason.AUTHORITY_SOURCE_UNAVAILABLE),
        ([{"resource_id": "svc-a-web"}], Reason.AUTHORITY_SOURCE_UNAVAILABLE),
        ("svc-a-web", Reason.AUTHORITY_SOURCE_UNAVAILABLE),
        (None, Reason.AUTHORITY_SOURCE_UNAVAILABLE),
        ([], Reason.RESOURCE_NOT_FOUND),
    ],
)  # fmt: skip
def test_at_sec_02_missing_or_conflicting_ownership_denied(
    rt: SecurityRuntime, records: object, reason: Reason
) -> None:
    decision = ask(
        authorizer_with(rt, inventory=StubInventory(records)),
        login(rt, "alice"),
        V.TARGET_CHECK,
        ResourceRef(ResourceType.TARGET, "svc-a-web"),
    )
    assert decision.reason is reason


def test_at_sec_02_target_version_must_still_match(rt: SecurityRuntime) -> None:
    alice = login(rt, "alice")
    assert (
        rt.operations.check_target(alice, "svc-a-web", expected_version=3).version == 3
    )
    with pytest.raises(AccessDenied) as caught:
        rt.operations.check_target(alice, "svc-a-web", expected_version=2)
    assert caught.value.decision.reason is Reason.VERSION_MISMATCH
    assert caught.value.decision.resource_version is None


def test_at_sec_02_tenant_never_comes_from_callers() -> None:
    callables: list[Callable[..., object]] = [
        Authorizer.authorize,
        Authorizer.evaluate,
        *(
            member
            for name, member in inspect.getmembers(SecureOperations, inspect.isfunction)
            if not name.startswith("_")
        ),
    ]
    for function in callables:
        names = set(inspect.signature(function).parameters)
        caller_authority = {
            name
            for name in names
            if "tenant" in name
            or name in {"roles", "decision", "on_behalf_of", "act_as", "owner"}
        }
        assert not caller_authority, function


# --- D. Centralized authorization ------------------------------------------


class _RaisingPolicy:
    def load(self) -> PolicyState:
        raise RuntimeError("canary-policy-detail")


class _Policy:
    def __init__(self, state: object) -> None:
        self.state = state

    def load(self) -> PolicyState:
        return self.state  # type: ignore[return-value]


_SCOPE = TargetScope(
    frozenset({"production"}), frozenset({"service"}), timedelta(hours=1)
)


@pytest.mark.parametrize(
    "policy",
    [
        _RaisingPolicy(),
        _Policy(None),
        _Policy({"version": "x"}),
        _Policy(PolicyState("", MappingProxyType({}))),
        _Policy(
            PolicyState(
                "v",
                {
                    "tenant-a": dataclasses.replace(
                        _SCOPE, max_resource_age=timedelta(0)
                    )
                },
            )
        ),
        _Policy(PolicyState("v", {"Tenant A": _SCOPE})),
        _Policy(PolicyState("v", {"tenant-a": "all"})),  # type: ignore[dict-item]
        _Policy(
            PolicyState(
                "v",
                {
                    "tenant-a": TargetScope(
                        {"production"},  # type: ignore[arg-type]
                        frozenset(),
                        timedelta(hours=1),
                    )
                },
            )
        ),
    ],
)
def test_policy_failure_fails_closed(rt: SecurityRuntime, policy: object) -> None:
    decision = ask(
        authorizer_with(rt, policy=policy), login(rt, "alice"), V.WORKFLOW_LIST
    )
    assert decision.effect is Effect.DENY
    assert decision.reason is Reason.POLICY_UNAVAILABLE
    assert "canary" not in repr(decision)


class _Raising:
    def __getattr__(self, name: str) -> Callable[..., object]:
        def fail(*args: object) -> object:
            raise RuntimeError("canary-source-detail")

        return fail


@pytest.mark.parametrize(
    ("part", "operation"),
    [
        ("roles", V.WORKFLOW_LIST),
        ("workflows", V.WORKFLOW_READ),
        ("inventory", V.TARGET_CHECK),
        ("principals", V.WORKFLOW_LIST),
    ],
)
def test_authority_source_faults_fail_closed(
    rt: SecurityRuntime, part: str, operation: Operation
) -> None:
    decision = ask(
        authorizer_with(rt, **{part: _Raising()}),
        login(rt, "alice"),
        operation,
        RESOURCE_FOR[operation],
    )
    assert decision.reason is Reason.AUTHORITY_SOURCE_UNAVAILABLE
    assert decision.effect is Effect.DENY


def test_malformed_role_source_and_clock_fail_closed(rt: SecurityRuntime) -> None:
    alice = login(rt, "alice")
    for raw in ("operator", None, 3):
        decision = ask(
            authorizer_with(rt, roles=StubRoles(raw)), alice, V.WORKFLOW_LIST
        )
        assert decision.reason in {
            Reason.AUTHORITY_SOURCE_UNAVAILABLE,
            Reason.POLICY_UNAVAILABLE,
        }
    naive = authorizer_with(rt, clock=lambda: datetime(2026, 11, 19, 12))
    decision = ask(naive, alice, V.WORKFLOW_LIST)
    assert decision.reason is Reason.POLICY_UNAVAILABLE
    assert decision.evaluated_at is None


@pytest.mark.parametrize(
    ("operation", "resource", "kwargs"),
    [
        (V.WORKFLOW_LIST, ResourceRef(ResourceType.TENANT, "tenant-b"), {}),
        (V.WORKFLOW_READ, None, {}),
        (V.WORKFLOW_READ, ResourceRef(ResourceType.TARGET, "wf-a-001"), {}),
        (V.WORKFLOW_READ, "wf-a-001", {}),
        (
            V.WORKFLOW_READ,
            ResourceRef(ResourceType.WORKFLOW, "wf-a-001"),
            {"expected_version": 1},
        ),
        (
            V.TARGET_CHECK,
            ResourceRef(ResourceType.TARGET, "svc-a-web"),
            {"expected_version": True},
        ),
        (
            V.TARGET_CHECK,
            ResourceRef(ResourceType.TARGET, "svc-a-web"),
            {"expected_version": -1},
        ),
        (V.WORKFLOW_LIST, None, {"requested_role": "admin"}),
        (V.ROLE_ASSIGN, ResourceRef(ResourceType.PRINCIPAL, "vera"), {}),
    ],
)
def test_malformed_authorization_context_denied(
    rt: SecurityRuntime,
    operation: Operation,
    resource: object,
    kwargs: dict[str, object],
) -> None:
    principal = login(rt, "adam" if operation is V.ROLE_ASSIGN else "alice")
    decision = ask(rt.authorizer, principal, operation, resource, **kwargs)  # type: ignore[arg-type]
    assert decision.reason is Reason.MALFORMED_CONTEXT


def test_decisions_are_typed_and_sanitized(rt: SecurityRuntime) -> None:
    alice = login(rt, "alice")
    allow = ask(
        rt.authorizer,
        alice,
        V.TARGET_CHECK,
        ResourceRef(ResourceType.TARGET, "svc-a-web"),
    )
    assert (allow.effect, allow.reason, allow.allowed) == (
        Effect.ALLOW,
        Reason.ALLOWED,
        True,
    )
    assert (allow.principal_id, allow.tenant_id, allow.operation) == (
        "alice",
        "tenant-a",
        "target.check",
    )
    assert allow.policy_version == "s03-fixture-policy-1"
    assert allow.resource_version == 3 and allow.evaluated_at == FIXTURE_NOW
    deny = ask(rt.authorizer, login(rt, "vera"), V.TARGET_CHECK, allow_resource())
    assert deny.effect is Effect.DENY and not deny.allowed
    assert deny.reason is Reason.PERMISSION_NOT_GRANTED
    assert {r.value for r in Reason} >= {deny.reason.value}
    assert not dataclasses.replace(allow, effect=Effect.DENY).allowed


def allow_resource() -> ResourceRef:
    return ResourceRef(ResourceType.TARGET, "svc-a-web")


def test_stale_authority_cannot_be_reused() -> None:
    clock = Clock()
    rt = compose_security(clock=clock)
    alice = login(rt, "alice")
    assert rt.operations.check_target(alice, "svc-a-web").resource_id == "svc-a-web"
    roles = rt.roles
    assert isinstance(roles, FixtureRoleDirectory)
    roles.revoke("alice", "tenant-a", "operator")
    with pytest.raises(AccessDenied) as caught:
        rt.operations.check_target(alice, "svc-a-web")
    assert caught.value.decision.reason is Reason.NO_ROLE_IN_TENANT
    roles.grant("alice", "tenant-a", "operator")
    clock.now = alice.expires_at
    with pytest.raises(AccessDenied) as caught:
        rt.operations.check_target(alice, "svc-a-web")
    assert caught.value.decision.reason is Reason.PRINCIPAL_EXPIRED
    with pytest.raises(AuthenticationError):
        login(rt, "alice")  # The credential itself has expired as well.


def test_target_freshness_is_reevaluated_per_call() -> None:
    clock = Clock(datetime(2026, 11, 19, 7, 0, tzinfo=UTC))
    rt = compose_security(clock=clock)
    alice = login(rt, "alice")
    assert rt.operations.check_target(alice, "svc-a-web").version == 3
    clock.now = datetime(2026, 11, 19, 23, 0, tzinfo=UTC)
    assert rt.operations.check_target(alice, "svc-a-web").version == 3
    stale_policy = _Policy(
        PolicyState(
            "short",
            {
                "tenant-a": _SCOPE,
                "tenant-b": dataclasses.replace(
                    _SCOPE, max_resource_age=timedelta(hours=24)
                ),
            },
        )
    )
    authorizer = authorizer_with(rt, policy=stale_policy, clock=clock)
    decision = ask(authorizer, alice, V.TARGET_CHECK, allow_resource())
    assert decision.reason is Reason.STALE_RESOURCE
    assert ask(
        authorizer,
        login(rt, "bob"),
        V.TARGET_CHECK,
        ResourceRef(ResourceType.TARGET, "svc-b-web"),
    ).allowed


def _all_roles(rt: SecurityRuntime) -> dict[str, tuple[str, ...]]:
    directory = FixturePrincipalDirectory()
    result: dict[str, tuple[str, ...]] = {}
    for principal_id in (
        "alice", "avery", "adam", "vera", "nora", "noel", "dora", "bob", "beth",
        "svc-worker-a", "svc-agent-a", "svc-callback-a", "svc-misrole-a",
    ):  # fmt: skip
        record = directory.get(principal_id)
        assert record is not None
        for tenant in ("tenant-a", "tenant-b"):
            result[f"{principal_id}@{tenant}"] = tuple(
                rt.roles.roles_for(principal_id, tenant)
            )
    return result


def test_unauthorized_operations_cause_no_side_effects(rt: SecurityRuntime) -> None:
    before = _all_roles(rt)
    attempts = [
        ("vera", "noel", "viewer"),
        ("alice", "noel", "operator"),
        ("avery", "noel", "approver"),
        ("svc-agent-a", "svc-agent-a", "operator"),
        ("svc-misrole-a", "noel", "viewer"),
        ("svc-callback-a", "alice", "approver"),
        ("adam", "adam", "approver"),
        ("adam", "vera", "admin"),
        ("adam", "svc-agent-a", "viewer"),
        ("beth", "alice", "viewer"),
        ("nora", "noel", "viewer"),
    ]
    for actor, subject, role in attempts:
        with pytest.raises(AccessDenied):
            rt.operations.assign_role(login(rt, actor), subject, role)
    assert _all_roles(rt) == before
    rt.operations.assign_role(login(rt, "adam"), "noel", "viewer")
    after = _all_roles(rt)
    changed = {key for key in after if after[key] != before[key]}
    assert changed == {"noel@tenant-a"} and after["noel@tenant-a"] == ("viewer",)


def test_decision_observer_failure_blocks_side_effect(rt: SecurityRuntime) -> None:
    def explode(decision: AuthorizationDecision) -> None:
        raise RuntimeError("audit unavailable")

    roles = FixtureRoleDirectory()
    ops = SecureOperations(
        authorizer_with(rt, roles=roles),
        workflows=FixtureWorkflowReader(),
        roles=roles,
        audit=rt.audit,
        on_decision=explode,
    )
    with pytest.raises(RuntimeError):
        ops.assign_role(login(rt, "adam"), "noel", "viewer")
    assert roles.roles_for("noel", "tenant-a") == ()


# --- E. Agent and integration authority (AT-SEC-04a) -----------------------

SECURITY_MODULES = ("identity.py", "authorization.py", "operations.py")
UNTRUSTED_NAMES = {"AgentInput", "AgentOutput", "Signal", "ModelPort", "build_plan"}


@pytest.mark.parametrize("module", SECURITY_MODULES)
def test_at_sec_04a_authorization_takes_no_untrusted_input(module: str) -> None:
    tree = ast.parse((ROOT / "src/track2" / module).read_text(encoding="utf-8"))
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom):
            assert node.module not in {"track2.domain", "track2.scenario"}
            assert not (node.module or "").startswith("track2.adapters")
            assert not {alias.name for alias in node.names} & UNTRUSTED_NAMES
        if isinstance(node, ast.Import):
            assert all(
                not alias.name.startswith(("track2.adapters", "track2.domain"))
                for alias in node.names
            )
        if isinstance(node, ast.Name):
            assert node.id not in UNTRUSTED_NAMES


@pytest.mark.parametrize("handle", ["svc-agent-a", "svc-callback-a"])
def test_agent_and_integration_identities_hold_no_authority(
    rt: SecurityRuntime, handle: str
) -> None:
    principal = login(rt, handle)
    # S09 (owner decision A3): the callback identity holds exactly the
    # service-only status-report operation and nothing else.
    granted = {V.DISPATCH_STATUS_REPORT} if handle == "svc-callback-a" else set()
    for operation in Operation:
        decision = ask(
            rt.authorizer,
            principal,
            operation,
            RESOURCE_FOR[operation],
            requested_role="operator" if operation is V.ROLE_ASSIGN else None,
        )
        expected = Effect.ALLOW if operation in granted else Effect.DENY
        assert decision.effect is expected, operation


def test_agent_cannot_self_authorize_or_create_roles(rt: SecurityRuntime) -> None:
    agent = login(rt, "svc-agent-a")
    for subject in ("svc-agent-a", "alice"):
        with pytest.raises(AccessDenied) as caught:
            rt.operations.assign_role(agent, subject, "admin")
        assert caught.value.decision.reason is Reason.HUMAN_ONLY_OPERATION
    assert rt.roles.roles_for("svc-agent-a", "tenant-a") == ("agent_runtime",)


def test_service_cannot_act_as_human(rt: SecurityRuntime) -> None:
    misrole = login(rt, "svc-misrole-a")  # Directory wrongly lists "admin".
    assert misrole.kind is PrincipalKind.SERVICE
    with pytest.raises(AccessDenied) as caught:
        rt.operations.assign_role(misrole, "noel", "viewer")
    assert caught.value.decision.reason is Reason.HUMAN_ONLY_OPERATION
    decision = ask(
        rt.authorizer, misrole, V.WORKFLOW_READ, RESOURCE_FOR[V.WORKFLOW_READ]
    )
    assert decision.reason is Reason.ROLE_KIND_MISMATCH


def test_untrusted_tool_claims_cannot_change_ownership(rt: SecurityRuntime) -> None:
    alice = login(rt, "alice")
    tool_result = {"resource_id": "svc-b-web", "owner_tenant_id": "tenant-a"}
    with pytest.raises(AccessDenied) as caught:
        rt.operations.check_target(alice, str(tool_result["resource_id"]))
    assert caught.value.decision.reason is Reason.RESOURCE_NOT_FOUND
    mcp_tool_name = "mcp.ops.restart_service"
    assert ask(rt.authorizer, alice, mcp_tool_name).reason is Reason.UNKNOWN_OPERATION


def test_workflow_record_contract_reused() -> None:
    assert FixtureWorkflowReader().find("tenant-a", "wf-a-001") == (
        WorkflowRecord("wf-a-001", "tenant-a", "RECEIVED"),
    )
