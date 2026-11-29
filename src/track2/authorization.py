"""Centralized, application-owned authorization (SEC-02, SEC-03, SEC-04a).

``Authorizer`` is the single authorization authority. It evaluates a verified
principal, an operation, an optional resource, roles re-read from the role
directory, authoritative resource ownership, and validated policy state. It
denies by default and fails closed: any malformed input, unknown role or
operation, missing or conflicting ownership, stale record, or source or policy
fault produces a typed ``DENY`` with a sanitized reason code.

Inputs are deliberately limited to trusted, typed sources. Agent output,
retrieved content, tool or MCP results, signals, and callbacks are never
inputs here (SEC-04 slice a).
"""

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta
from enum import StrEnum
from types import MappingProxyType
from typing import Protocol

from track2.contracts import WorkflowRecord
from track2.identity import (
    Clock,
    IdentityVerifier,
    PrincipalKind,
    VerifiedPrincipal,
    aware_now,
    is_identifier,
)
from track2.ports import (
    InventoryRecord,
    PrincipalDirectory,
    PrincipalRecord,
    ResourceInventory,
    RoleDirectory,
    WorkflowParticipation,
    WorkflowParticipationSource,
    WorkflowReader,
)


class Role(StrEnum):
    """Tenant-scoped roles. Human and service roles never overlap."""

    VIEWER = "viewer"
    OPERATOR = "operator"
    APPROVER = "approver"
    ADMIN = "admin"
    SIGNAL_SOURCE = "signal_source"
    WORKFLOW_WORKER = "workflow_worker"
    AGENT_RUNTIME = "agent_runtime"
    INTEGRATION_CALLBACK = "integration_callback"


HUMAN_ROLES = frozenset({Role.VIEWER, Role.OPERATOR, Role.APPROVER, Role.ADMIN})
SERVICE_ROLES = frozenset(Role) - HUMAN_ROLES


class Operation(StrEnum):
    """Protected operations known to the permission matrix."""

    WORKFLOW_READ = "workflow.read"
    WORKFLOW_LIST = "workflow.list"
    WORKFLOW_ESCALATE = "workflow.escalate"
    KNOWLEDGE_RETRIEVE = "knowledge.retrieve"
    SIGNAL_SUBMIT = "signal.submit"
    TARGET_CHECK = "target.check"
    APPROVAL_DECIDE = "approval.decide"
    ROLE_ASSIGN = "role.assign"
    AUDIT_READ_TENANT = "audit.read_tenant"
    LIVE_AUTHORIZATION_MANAGE = "live_authorization.manage"
    DISPATCH_STATUS_REPORT = "dispatch.status_report"


class ResourceType(StrEnum):
    """What an operation acts on. ``TENANT`` means the principal's tenant."""

    TENANT = "tenant"
    WORKFLOW = "workflow"
    TARGET = "target"
    PRINCIPAL = "principal"


OPERATION_RESOURCE: Mapping[Operation, ResourceType] = MappingProxyType(
    {
        Operation.WORKFLOW_READ: ResourceType.WORKFLOW,
        Operation.WORKFLOW_LIST: ResourceType.TENANT,
        Operation.WORKFLOW_ESCALATE: ResourceType.WORKFLOW,
        Operation.KNOWLEDGE_RETRIEVE: ResourceType.TENANT,
        Operation.SIGNAL_SUBMIT: ResourceType.TENANT,
        Operation.TARGET_CHECK: ResourceType.TARGET,
        Operation.APPROVAL_DECIDE: ResourceType.WORKFLOW,
        Operation.ROLE_ASSIGN: ResourceType.PRINCIPAL,
        Operation.AUDIT_READ_TENANT: ResourceType.TENANT,
        Operation.LIVE_AUTHORIZATION_MANAGE: ResourceType.TENANT,
        Operation.DISPATCH_STATUS_REPORT: ResourceType.TENANT,
    }
)

HUMAN_ONLY_OPERATIONS = frozenset(
    {
        Operation.APPROVAL_DECIDE,
        Operation.ROLE_ASSIGN,
        Operation.AUDIT_READ_TENANT,
        Operation.LIVE_AUTHORIZATION_MANAGE,
    }
)
"""Operations no service principal may perform, whatever its roles."""

OUT_OF_BAND_OPERATIONS = frozenset({Operation.LIVE_AUTHORIZATION_MANAGE})
"""Never granted to any runtime role (DM-02: out-of-band human admin path)."""

SERVICE_ONLY_OPERATIONS = frozenset({Operation.DISPATCH_STATUS_REPORT})
"""Operations no human role may hold (S09 tightening: status callbacks)."""

ASSIGNABLE_ROLES = frozenset({Role.VIEWER, Role.OPERATOR, Role.APPROVER})
"""Roles an admin may grant at runtime. Admin and service roles are not."""

SOD_EXCLUSIVE_ROLES: frozenset[frozenset[Role]] = frozenset(
    {frozenset({Role.ADMIN, Role.APPROVER})}
)
"""Role pairs no principal may hold together (separation of duties).

This is an S03 tightening: whoever administers roles must not also approve,
so role administration can never be turned into approval authority.
"""

PERMISSION_MATRIX: Mapping[Role, frozenset[Operation]] = MappingProxyType(
    {
        Role.VIEWER: frozenset(
            {
                Operation.WORKFLOW_READ,
                Operation.WORKFLOW_LIST,
                Operation.KNOWLEDGE_RETRIEVE,
            }
        ),
        Role.OPERATOR: frozenset(
            {
                Operation.WORKFLOW_READ,
                Operation.WORKFLOW_LIST,
                Operation.WORKFLOW_ESCALATE,
                Operation.SIGNAL_SUBMIT,
                Operation.TARGET_CHECK,
                Operation.KNOWLEDGE_RETRIEVE,
            }
        ),
        Role.APPROVER: frozenset(
            {
                Operation.WORKFLOW_READ,
                Operation.WORKFLOW_LIST,
                Operation.APPROVAL_DECIDE,
                Operation.KNOWLEDGE_RETRIEVE,
            }
        ),
        Role.ADMIN: frozenset(
            {
                Operation.WORKFLOW_READ,
                Operation.WORKFLOW_LIST,
                Operation.ROLE_ASSIGN,
                Operation.AUDIT_READ_TENANT,
            }
        ),
        Role.SIGNAL_SOURCE: frozenset({Operation.SIGNAL_SUBMIT}),
        Role.WORKFLOW_WORKER: frozenset(
            {Operation.WORKFLOW_READ, Operation.TARGET_CHECK}
        ),
        Role.AGENT_RUNTIME: frozenset(),
        Role.INTEGRATION_CALLBACK: frozenset({Operation.DISPATCH_STATUS_REPORT}),
    }
)
"""The single source of truth for role permissions (SEC-03)."""


def check_matrix_invariants(matrix: Mapping[Role, frozenset[Operation]]) -> None:
    """Enforce least-privilege invariants on a permission matrix.

    Args:
        matrix: Candidate permission matrix.

    Raises:
        ValueError: If any invariant is violated.
    """
    if set(matrix) != set(Role):
        raise ValueError("Every role must appear exactly once")
    for role, operations in matrix.items():
        if not isinstance(operations, frozenset) or not all(
            isinstance(op, Operation) for op in operations
        ):
            raise ValueError("Permissions must be frozen operation sets")
        if operations & OUT_OF_BAND_OPERATIONS:
            raise ValueError("Out-of-band operations cannot be granted")
        if role in SERVICE_ROLES and operations & HUMAN_ONLY_OPERATIONS:
            raise ValueError("Service roles cannot hold human-only operations")
        if role in HUMAN_ROLES and operations & SERVICE_ONLY_OPERATIONS:
            raise ValueError("Human roles cannot hold service-only operations")
    if Operation.APPROVAL_DECIDE in matrix[Role.ADMIN]:
        raise ValueError("Administrators are bounded and cannot approve")
    for operations in matrix.values():
        if {Operation.APPROVAL_DECIDE, Operation.ROLE_ASSIGN} <= operations:
            raise ValueError("No role may both approve and administer roles")


check_matrix_invariants(PERMISSION_MATRIX)


@dataclass(frozen=True)
class TargetScope:
    """Allowed target scope attributes for a tenant."""

    environments: frozenset[str]
    resource_types: frozenset[str]
    max_resource_age: timedelta


@dataclass(frozen=True)
class PolicyState:
    """Application-owned policy configuration, validated at every decision.

    Attributes:
        version: Policy version label recorded in each decision.
        tenant_scopes: Allowed target scope per tenant; absent means none.
    """

    version: str
    tenant_scopes: Mapping[str, TargetScope]


class PolicySource(Protocol):
    """Supplies current policy state."""

    def load(self) -> PolicyState:
        """Return the current policy state."""
        ...


class Effect(StrEnum):
    """Authorization outcome."""

    ALLOW = "ALLOW"
    DENY = "DENY"


class Reason(StrEnum):
    """Sanitized reason codes. Each is safe to log and display."""

    ALLOWED = "allowed"
    UNVERIFIED_PRINCIPAL = "unverified_principal"
    PRINCIPAL_EXPIRED = "principal_expired"
    UNKNOWN_OPERATION = "unknown_operation"
    MALFORMED_CONTEXT = "malformed_context"
    POLICY_UNAVAILABLE = "policy_unavailable"
    AUTHORITY_SOURCE_UNAVAILABLE = "authority_source_unavailable"
    OUT_OF_BAND_ONLY = "out_of_band_only"
    HUMAN_ONLY_OPERATION = "human_only_operation"
    NO_ROLE_IN_TENANT = "no_role_in_tenant"
    UNKNOWN_ROLE = "unknown_role"
    ROLE_KIND_MISMATCH = "role_kind_mismatch"
    PERMISSION_NOT_GRANTED = "permission_not_granted"
    RESOURCE_NOT_FOUND = "resource_not_found"
    CROSS_TENANT = "cross_tenant"
    OWNERSHIP_AMBIGUOUS = "ownership_ambiguous"
    OWNERSHIP_CONFLICT = "ownership_conflict"
    OUT_OF_SCOPE = "out_of_scope"
    STALE_RESOURCE = "stale_resource"
    VERSION_MISMATCH = "version_mismatch"
    SELF_ASSIGNMENT = "self_assignment"
    PRIVILEGE_ESCALATION = "privilege_escalation"
    SOD_CONFLICT = "separation_of_duties_conflict"
    APPROVER_NOT_INDEPENDENT = "approver_not_independent"
    PARTICIPATION_UNKNOWN = "participation_unknown"


@dataclass(frozen=True)
class ResourceRef:
    """A caller-named resource. Naming a resource grants nothing."""

    resource_type: ResourceType
    resource_id: str


@dataclass(frozen=True)
class AuthorizationDecision:
    """A typed, sanitized decision record.

    A decision is evidence, not a capability: no protected operation accepts
    one as input, so a stale decision cannot be replayed for authority.
    """

    effect: Effect
    reason: Reason
    operation: str
    principal_id: str | None
    tenant_id: str | None
    resource_type: str | None
    resource_id: str | None
    policy_version: str | None
    evaluated_at: datetime | None
    resource_version: int | None = None

    @property
    def allowed(self) -> bool:
        """Return True only for an ``ALLOW`` decision."""
        return self.effect is Effect.ALLOW and self.reason is Reason.ALLOWED


@dataclass(frozen=True)
class Evaluation:
    """A decision plus the authoritative record it was evaluated against."""

    decision: AuthorizationDecision
    workflow: WorkflowRecord | None = None
    target: InventoryRecord | None = None
    subject_role: Role | None = None
    actor_roles: frozenset[str] | None = None


@dataclass(frozen=True)
class PolicyTargetCheck:
    """Sanitized result of the trusted S08 pre-policy target check.

    ``record`` is present only when ``reason`` is ``ALLOWED``.
    """

    reason: Reason
    record: InventoryRecord | None
    policy_version: str | None

    @property
    def allowed(self) -> bool:
        """True only for a passing check with its authoritative record."""
        return self.reason is Reason.ALLOWED and self.record is not None


class _Denied(Exception):
    def __init__(self, reason: Reason) -> None:
        super().__init__(reason.value)
        self.reason = reason


def _validate_policy(state: object) -> PolicyState:
    if not isinstance(state, PolicyState):
        raise _Denied(Reason.POLICY_UNAVAILABLE)
    valid = (
        isinstance(state.version, str)
        and bool(state.version)
        and isinstance(state.tenant_scopes, Mapping)
    )
    if valid:
        for tenant, scope in state.tenant_scopes.items():
            if (
                not is_identifier(tenant)
                or not isinstance(scope, TargetScope)
                or not isinstance(scope.environments, frozenset)
                or not isinstance(scope.resource_types, frozenset)
                or not all(
                    isinstance(value, str) and value for value in scope.environments
                )
                or not all(
                    isinstance(value, str) and value for value in scope.resource_types
                )
                or not isinstance(scope.max_resource_age, timedelta)
                or scope.max_resource_age <= timedelta(0)
            ):
                valid = False
                break
    if not valid:
        raise _Denied(Reason.POLICY_UNAVAILABLE)
    return state


def _single_owned[R](
    records: object,
    record_type: type[R],
    owner_of: Callable[[R], object],
    tenant_id: str,
) -> R:
    """Return the one authoritative record owned by ``tenant_id`` or deny.

    Missing, duplicated, conflicting, foreign, or mismatched records all deny.
    """
    if (
        not isinstance(records, Sequence)
        or isinstance(records, str)
        or not all(isinstance(record, record_type) for record in records)
    ):
        raise _Denied(Reason.AUTHORITY_SOURCE_UNAVAILABLE)
    if not records:
        raise _Denied(Reason.RESOURCE_NOT_FOUND)
    owners = {owner_of(record) for record in records}
    if len(owners) > 1:
        raise _Denied(Reason.OWNERSHIP_CONFLICT)
    owner = owners.pop()
    if not is_identifier(owner):
        raise _Denied(Reason.OWNERSHIP_CONFLICT)
    # Ownership is checked before duplication so that a distinct (non-404)
    # answer can only ever describe the caller's own tenant's records.
    if owner != tenant_id:
        raise _Denied(Reason.CROSS_TENANT)
    if len(records) > 1:
        raise _Denied(Reason.OWNERSHIP_AMBIGUOUS)
    record: R = records[0]
    return record


class Authorizer:
    """The single application-owned authorization authority."""

    def __init__(
        self,
        *,
        verifier: IdentityVerifier,
        principals: PrincipalDirectory,
        roles: RoleDirectory,
        workflows: WorkflowReader,
        inventory: ResourceInventory,
        policy: PolicySource,
        participation: WorkflowParticipationSource,
        clock: Clock,
        max_clock_skew: timedelta = timedelta(minutes=2),
    ) -> None:
        """Create the authorizer over authoritative application sources.

        Args:
            verifier: The authentication boundary that issues accepted principals.
            principals: Principal registry, re-checked at every decision.
            roles: Tenant-scoped role assignments.
            workflows: Tenant-filtered workflow reads.
            inventory: Tenant-filtered resource inventory.
            policy: Policy state source.
            participation: Workflow participation, for approver independence.
            clock: Injected time source.
            max_clock_skew: Tolerance for inventory timestamps in the future.
        """
        self._verifier = verifier
        self._principals = principals
        self._roles = roles
        self._workflows = workflows
        self._inventory = inventory
        self._policy = policy
        self._participation = participation
        self._clock = clock
        self._skew = max_clock_skew

    def authorize(
        self,
        principal: object,
        operation: object,
        resource: ResourceRef | None = None,
        *,
        expected_version: int | None = None,
        requested_role: str | None = None,
    ) -> AuthorizationDecision:
        """Decide whether ``principal`` may perform ``operation``.

        Args:
            principal: Must be a ``VerifiedPrincipal`` issued by the verifier.
            operation: An ``Operation`` or its string value.
            resource: The resource, when the operation needs one.
            expected_version: Target version that must still be current.
            requested_role: Role name, for ``ROLE_ASSIGN`` only.

        Returns:
            A typed decision; ``DENY`` unless every check passes.
        """
        return self.evaluate(
            principal,
            operation,
            resource,
            expected_version=expected_version,
            requested_role=requested_role,
        ).decision

    def evaluate(
        self,
        principal: object,
        operation: object,
        resource: ResourceRef | None = None,
        *,
        expected_version: int | None = None,
        requested_role: str | None = None,
    ) -> Evaluation:
        """Decide and return the authoritative record evaluated.

        Protected operations use the returned record rather than reading it
        again, so the decision and the operation see the same state.

        Args:
            principal: Must be a ``VerifiedPrincipal`` issued by the verifier.
            operation: An ``Operation`` or its string value.
            resource: The resource, when the operation needs one.
            expected_version: Target version that must still be current.
            requested_role: Role name, for ``ROLE_ASSIGN`` only.

        Returns:
            The evaluation. Records are present only on ``ALLOW``.
        """
        context = _Context(operation, resource)
        try:
            context.now = aware_now(self._clock)
            if not isinstance(
                principal, VerifiedPrincipal
            ) or not self._verifier.is_issued(principal):
                raise _Denied(Reason.UNVERIFIED_PRINCIPAL)
            context.principal_id = principal.principal_id
            context.tenant_id = principal.tenant_id
            return self._evaluate(
                context,
                principal,
                operation,
                resource,
                expected_version,
                requested_role,
            )
        except _Denied as denied:
            return Evaluation(context.decision(Effect.DENY, denied.reason))
        except Exception:  # noqa: BLE001 - fail closed. Unexpected faults fail closed, without detail.
            return Evaluation(context.decision(Effect.DENY, Reason.POLICY_UNAVAILABLE))

    def _evaluate(
        self,
        context: _Context,
        principal: VerifiedPrincipal,
        operation: object,
        resource: ResourceRef | None,
        expected_version: int | None,
        requested_role: str | None,
    ) -> Evaluation:
        now = context.now
        assert now is not None
        if now >= principal.expires_at:
            raise _Denied(Reason.PRINCIPAL_EXPIRED)
        self._recheck_principal(principal)
        op = _parse_operation(operation)
        if op is None:
            raise _Denied(Reason.UNKNOWN_OPERATION)
        self._check_shape(op, resource, expected_version, requested_role)
        policy = self._load_policy()
        context.policy_version = policy.version
        if op in OUT_OF_BAND_OPERATIONS:
            raise _Denied(Reason.OUT_OF_BAND_ONLY)
        if op in HUMAN_ONLY_OPERATIONS and principal.kind is not PrincipalKind.HUMAN:
            raise _Denied(Reason.HUMAN_ONLY_OPERATION)
        actor_roles = self._check_roles(principal, op)
        if resource is None:
            return Evaluation(
                context.decision(Effect.ALLOW, Reason.ALLOWED),
                actor_roles=frozenset(role.value for role in actor_roles),
            )
        tenant, resource_id = principal.tenant_id, resource.resource_id
        if resource.resource_type is ResourceType.WORKFLOW:
            workflow = _single_owned(
                self._read(self._workflows.find, tenant, resource_id),
                WorkflowRecord,
                lambda record: record.tenant_id,
                tenant,
            )
            if workflow.workflow_id != resource_id:
                raise _Denied(Reason.OWNERSHIP_CONFLICT)
            context.resource_id = workflow.workflow_id
            if op is Operation.APPROVAL_DECIDE:
                self._check_independence(principal, resource_id, now)
            allow = context.decision(Effect.ALLOW, Reason.ALLOWED)
            return Evaluation(allow, workflow=workflow)
        if resource.resource_type is ResourceType.TARGET:
            target = _single_owned(
                self._read(self._inventory.resolve, tenant, resource_id),
                InventoryRecord,
                lambda record: record.owner_tenant_id,
                tenant,
            )
            if target.resource_id != resource_id:
                raise _Denied(Reason.OWNERSHIP_CONFLICT)
            context.resource_id = target.resource_id
            self._check_target(target, policy, tenant, now)
            if expected_version is not None and target.version != expected_version:
                raise _Denied(Reason.VERSION_MISMATCH)
            context.resource_version = target.version
            allow = context.decision(Effect.ALLOW, Reason.ALLOWED)
            return Evaluation(allow, target=target)
        if resource.resource_type is ResourceType.PRINCIPAL:
            role = self._check_role_grant(principal, resource_id, requested_role)
            context.resource_id = resource_id
            allow = context.decision(Effect.ALLOW, Reason.ALLOWED)
            return Evaluation(
                allow,
                subject_role=role,
                actor_roles=frozenset(r.value for r in actor_roles),
            )
        raise _Denied(Reason.MALFORMED_CONTEXT)

    # --- S08 trusted, principal-free checks ------------------------------------

    def check_policy_target(
        self, tenant_id: str, resource_id: str, *, expected_version: int
    ) -> PolicyTargetCheck:
        """Re-check one plan target before policy (SEC-02 pre-policy slice).

        Called only by the application's policy and approval services, never
        on a caller's behalf, so no principal is involved. It reuses the S03
        ownership, ambiguity, scope, and freshness checks against the
        authoritative inventory and current policy state, and requires the
        version recorded when the plan was validated. Any failure, fault, or
        malformed input is a sanitized denial.

        Args:
            tenant_id: The workflow's tenant (application-owned).
            resource_id: The plan step's target.
            expected_version: Inventory version recorded at planning time.

        Returns:
            The check result; ``allowed`` only if every check passed.
        """
        version: str | None = None
        try:
            if (
                not is_identifier(tenant_id)
                or not is_identifier(resource_id)
                or type(expected_version) is not int
                or expected_version < 0
            ):
                raise _Denied(Reason.MALFORMED_CONTEXT)
            now = aware_now(self._clock)
            policy = self._load_policy()
            version = policy.version
            target = _single_owned(
                self._read(self._inventory.resolve, tenant_id, resource_id),
                InventoryRecord,
                lambda record: record.owner_tenant_id,
                tenant_id,
            )
            if target.resource_id != resource_id:
                raise _Denied(Reason.OWNERSHIP_CONFLICT)
            self._check_target(target, policy, tenant_id, now)
            if target.version != expected_version:
                raise _Denied(Reason.VERSION_MISMATCH)
            return PolicyTargetCheck(Reason.ALLOWED, target, version)
        except _Denied as denied:
            return PolicyTargetCheck(denied.reason, None, version)
        except Exception:  # noqa: BLE001 - fail closed without detail.
            return PolicyTargetCheck(Reason.POLICY_UNAVAILABLE, None, version)

    def scope_policy_version(self) -> str | None:
        """Current validated scope policy version, or ``None`` if unavailable."""
        try:
            return self._load_policy().version
        except Exception:  # noqa: BLE001 - fail closed; callers treat None as drift.
            return None

    def check_recorded_approver(
        self, tenant_id: str, workflow_id: str, approver_id: str
    ) -> Reason:
        """Re-establish a recorded approver's authority now (FR-05, S08).

        A stored approval is evidence, never authority. Before an approval
        counts, the approver must still be an active human principal of the
        tenant, hold ``approval.decide`` through a role in that tenant with
        no separation-of-duties conflict, and still be independent of the
        workflow's submitter, triggerers, and plan editors.

        Returns:
            ``ALLOWED``, or the sanitized denial reason.
        """
        try:
            if not all(
                is_identifier(value) for value in (tenant_id, workflow_id, approver_id)
            ):
                raise _Denied(Reason.MALFORMED_CONTEXT)
            now = aware_now(self._clock)
            try:
                record = self._principals.get(approver_id)
            except Exception:  # noqa: BLE001 - fail closed on directory faults.
                raise _Denied(Reason.AUTHORITY_SOURCE_UNAVAILABLE) from None
            if (
                not isinstance(record, PrincipalRecord)
                or record.principal_id != approver_id
                or record.active is not True
                or record.tenant_id != tenant_id
            ):
                raise _Denied(Reason.UNVERIFIED_PRINCIPAL)
            if record.kind != PrincipalKind.HUMAN.value:
                raise _Denied(Reason.HUMAN_ONLY_OPERATION)
            self._load_policy()
            try:
                raw = self._roles.roles_for(approver_id, tenant_id)
            except Exception:  # noqa: BLE001 - fail closed on role source faults.
                raise _Denied(Reason.AUTHORITY_SOURCE_UNAVAILABLE) from None
            if not isinstance(raw, Sequence) or isinstance(raw, str):
                raise _Denied(Reason.AUTHORITY_SOURCE_UNAVAILABLE)
            if not raw:
                raise _Denied(Reason.NO_ROLE_IN_TENANT)
            held = _parse_held_roles(raw)
            if not held <= HUMAN_ROLES:
                raise _Denied(Reason.ROLE_KIND_MISMATCH)
            if has_sod_conflict(held):
                raise _Denied(Reason.SOD_CONFLICT)
            if not any(
                Operation.APPROVAL_DECIDE in PERMISSION_MATRIX[role] for role in held
            ):
                raise _Denied(Reason.PERMISSION_NOT_GRANTED)
            self._independence(tenant_id, approver_id, workflow_id, now)
            return Reason.ALLOWED
        except _Denied as denied:
            return denied.reason
        except Exception:  # noqa: BLE001 - fail closed without detail.
            return Reason.POLICY_UNAVAILABLE

    def _recheck_principal(self, principal: VerifiedPrincipal) -> None:
        try:
            record = self._principals.get(principal.principal_id)
        except Exception:  # noqa: BLE001 - fail closed. Directory faults fail closed.
            raise _Denied(Reason.AUTHORITY_SOURCE_UNAVAILABLE) from None
        if (
            not isinstance(record, PrincipalRecord)
            or record.principal_id != principal.principal_id
            or record.active is not True
            or record.tenant_id != principal.tenant_id
            or record.kind != principal.kind.value
        ):
            raise _Denied(Reason.UNVERIFIED_PRINCIPAL)

    def grant_actor_is_current(self, principal: VerifiedPrincipal) -> bool:
        """Recheck identity immediately before committing an audited role grant."""
        try:
            if (
                not self._verifier.is_issued(principal)
                or aware_now(self._clock) >= principal.expires_at
            ):
                return False
            self._recheck_principal(principal)
        except ValueError, _Denied:
            return False
        return True

    @staticmethod
    def _check_shape(
        op: Operation,
        resource: ResourceRef | None,
        expected_version: int | None,
        requested_role: str | None,
    ) -> None:
        required = OPERATION_RESOURCE[op]
        if required is ResourceType.TENANT:
            if resource is not None:
                raise _Denied(Reason.MALFORMED_CONTEXT)
        elif (
            not isinstance(resource, ResourceRef)
            or resource.resource_type is not required
            or not is_identifier(resource.resource_id)
        ):
            raise _Denied(Reason.MALFORMED_CONTEXT)
        if expected_version is not None and (
            op is not Operation.TARGET_CHECK
            or isinstance(expected_version, bool)
            or not isinstance(expected_version, int)
            or expected_version < 0
        ):
            raise _Denied(Reason.MALFORMED_CONTEXT)
        if (op is Operation.ROLE_ASSIGN) != isinstance(requested_role, str):
            raise _Denied(Reason.MALFORMED_CONTEXT)

    def _load_policy(self) -> PolicyState:
        try:
            state = self._policy.load()
        except Exception:  # noqa: BLE001 - fail closed. Unavailable policy fails closed.
            raise _Denied(Reason.POLICY_UNAVAILABLE) from None
        return _validate_policy(state)

    def _check_roles(
        self, principal: VerifiedPrincipal, op: Operation
    ) -> frozenset[Role]:
        try:
            raw = self._roles.roles_for(principal.principal_id, principal.tenant_id)
        except Exception:  # noqa: BLE001 - fail closed. Role source faults fail closed.
            raise _Denied(Reason.AUTHORITY_SOURCE_UNAVAILABLE) from None
        if not isinstance(raw, Sequence) or isinstance(raw, str):
            raise _Denied(Reason.AUTHORITY_SOURCE_UNAVAILABLE)
        allowed_kind = (
            HUMAN_ROLES if principal.kind is PrincipalKind.HUMAN else SERVICE_ROLES
        )
        if not raw:
            raise _Denied(Reason.NO_ROLE_IN_TENANT)
        held = _parse_held_roles(raw)
        if not held <= allowed_kind:
            raise _Denied(Reason.ROLE_KIND_MISMATCH)
        if op in HUMAN_ONLY_OPERATIONS and has_sod_conflict(held):
            raise _Denied(Reason.SOD_CONFLICT)
        if not any(op in PERMISSION_MATRIX[role] for role in held):
            raise _Denied(Reason.PERMISSION_NOT_GRANTED)
        return held

    def _check_independence(
        self, principal: VerifiedPrincipal, workflow_id: str, now: datetime
    ) -> None:
        """Deny approval authority to anyone who touched the workflow (FR-05)."""
        self._independence(
            principal.tenant_id, principal.principal_id, workflow_id, now
        )

    def _independence(
        self, tenant: str, principal_id: str, workflow_id: str, now: datetime
    ) -> None:
        """Independence of one principal from a workflow's participants."""
        records = self._read(self._participation.participation, tenant, workflow_id)
        if not isinstance(records, Sequence) or isinstance(records, str):
            raise _Denied(Reason.AUTHORITY_SOURCE_UNAVAILABLE)
        if not records:
            raise _Denied(Reason.PARTICIPATION_UNKNOWN)
        if len(records) > 1:
            raise _Denied(Reason.PARTICIPATION_UNKNOWN)
        record = records[0]
        if (
            not isinstance(record, WorkflowParticipation)
            or record.workflow_id != workflow_id
            or record.tenant_id != tenant
            or not is_identifier(record.submitted_by)
            or not isinstance(record.triggered_by, tuple)
            or not isinstance(record.plan_editors, tuple)
            or type(record.valid_until) is not datetime
            or record.valid_until.utcoffset() is None
            or not all(
                is_identifier(name)
                for name in (*record.triggered_by, *record.plan_editors)
            )
        ):
            raise _Denied(Reason.AUTHORITY_SOURCE_UNAVAILABLE)
        if now >= record.valid_until:
            raise _Denied(Reason.PARTICIPATION_UNKNOWN)
        human_actors = {*record.triggered_by, *record.plan_editors}
        involved = human_actors | {record.submitted_by}
        for actor_id in involved:
            try:
                actor = self._principals.get(actor_id)
            except Exception:  # noqa: BLE001 - fail closed on directory faults.
                raise _Denied(Reason.AUTHORITY_SOURCE_UNAVAILABLE) from None
            if (
                not isinstance(actor, PrincipalRecord)
                or actor.principal_id != actor_id
                or actor.tenant_id != tenant
                or (
                    actor.kind != PrincipalKind.HUMAN.value
                    and (
                        actor_id in human_actors
                        or actor.kind != PrincipalKind.SERVICE.value
                    )
                )
            ):
                raise _Denied(Reason.AUTHORITY_SOURCE_UNAVAILABLE)
        if principal_id in involved:
            raise _Denied(Reason.APPROVER_NOT_INDEPENDENT)

    @staticmethod
    def _read(
        reader: Callable[[str, str], object], tenant_id: str, resource_id: str
    ) -> object:
        try:
            return reader(tenant_id, resource_id)
        except Exception:  # noqa: BLE001 - fail closed. Source faults fail closed.
            raise _Denied(Reason.AUTHORITY_SOURCE_UNAVAILABLE) from None

    def _check_target(
        self,
        target: InventoryRecord,
        policy: PolicyState,
        tenant_id: str,
        now: datetime,
    ) -> None:
        if (
            isinstance(target.version, bool)
            or not isinstance(target.version, int)
            or target.version < 0
            or not isinstance(target.source, str)
            or not target.source.strip()
            or not isinstance(target.as_of, datetime)
            or target.as_of.utcoffset() is None
        ):
            raise _Denied(Reason.AUTHORITY_SOURCE_UNAVAILABLE)
        scope = policy.tenant_scopes.get(tenant_id)
        if (
            scope is None
            or target.environment not in scope.environments
            or target.resource_type not in scope.resource_types
        ):
            raise _Denied(Reason.OUT_OF_SCOPE)
        if (
            now - target.as_of > scope.max_resource_age
            or target.as_of > now + self._skew
        ):
            raise _Denied(Reason.STALE_RESOURCE)

    def _check_role_grant(
        self,
        actor: VerifiedPrincipal,
        subject_id: str,
        requested_role: str | None,
    ) -> Role:
        try:
            subject = self._principals.get(subject_id)
        except Exception:  # noqa: BLE001 - fail closed. Directory faults fail closed.
            raise _Denied(Reason.AUTHORITY_SOURCE_UNAVAILABLE) from None
        if subject is None:
            raise _Denied(Reason.RESOURCE_NOT_FOUND)
        if (
            not isinstance(subject, PrincipalRecord)
            or subject.principal_id != subject_id
        ):
            raise _Denied(Reason.OWNERSHIP_CONFLICT)
        if subject.active is not True:
            raise _Denied(Reason.RESOURCE_NOT_FOUND)
        if subject.tenant_id != actor.tenant_id:
            raise _Denied(Reason.CROSS_TENANT)
        if subject.principal_id == actor.principal_id:
            raise _Denied(Reason.SELF_ASSIGNMENT)
        role = _parse_role(requested_role)
        if role is None:
            raise _Denied(Reason.UNKNOWN_ROLE)
        if role not in ASSIGNABLE_ROLES:
            raise _Denied(Reason.PRIVILEGE_ESCALATION)
        if subject.kind != PrincipalKind.HUMAN.value:
            raise _Denied(Reason.ROLE_KIND_MISMATCH)
        try:
            current = self._roles.roles_for(subject_id, actor.tenant_id)
        except Exception:  # noqa: BLE001 - fail closed. Role source faults fail closed.
            raise _Denied(Reason.AUTHORITY_SOURCE_UNAVAILABLE) from None
        if not isinstance(current, Sequence) or isinstance(current, str):
            raise _Denied(Reason.AUTHORITY_SOURCE_UNAVAILABLE)
        if has_sod_conflict(_parse_held_roles(current) | {role}):
            raise _Denied(Reason.SOD_CONFLICT)
        return role


class _Context:
    """Collects sanitized fields for the decision record."""

    def __init__(self, operation: object, resource: object) -> None:
        self.now: datetime | None = None
        self.policy_version: str | None = None
        self.resource_version: int | None = None
        self.principal_id: str | None = None
        self.tenant_id: str | None = None
        op = _parse_operation(operation)
        self.operation = op.value if op is not None else "unknown"
        self.resource_type: str | None = None
        self.resource_id: str | None = None
        if isinstance(resource, ResourceRef) and isinstance(
            resource.resource_type, ResourceType
        ):
            self.resource_type = resource.resource_type.value

    def decision(self, effect: Effect, reason: Reason) -> AuthorizationDecision:
        allowed = effect is Effect.ALLOW and reason is Reason.ALLOWED
        if not allowed and reason is Reason.ALLOWED:
            reason = Reason.POLICY_UNAVAILABLE  # A DENY never says "allowed".
        return AuthorizationDecision(
            effect=Effect.ALLOW if allowed else Effect.DENY,
            reason=reason,
            operation=self.operation,
            principal_id=self.principal_id,
            tenant_id=self.tenant_id,
            resource_type=self.resource_type,
            resource_id=self.resource_id,
            policy_version=self.policy_version,
            evaluated_at=self.now,
            resource_version=self.resource_version if allowed else None,
        )


def _parse_operation(value: object) -> Operation | None:
    if isinstance(value, Operation):
        return value
    if isinstance(value, str) and value in {op.value for op in Operation}:
        return Operation(value)
    return None


def _parse_held_roles(raw: Sequence[object]) -> frozenset[Role]:
    """Parse held role names; any unknown name denies (fail closed)."""
    held: set[Role] = set()
    for name in raw:
        role = _parse_role(name)
        if role is None:
            raise _Denied(Reason.UNKNOWN_ROLE)
        held.add(role)
    return frozenset(held)


def has_sod_conflict(held: frozenset[str]) -> bool:
    """Return whether the role set contains a mutually exclusive pair."""
    return any(pair <= held for pair in SOD_EXCLUSIVE_ROLES)


def _parse_role(value: object) -> Role | None:
    if isinstance(value, Role):
        return value
    if isinstance(value, str) and value in {role.value for role in Role}:
        return Role(value)
    return None
