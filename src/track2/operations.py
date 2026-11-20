"""Protected operation boundary.

Every protected operation is reached only through ``SecureOperations``. Each
call is authorized by the central ``Authorizer`` immediately before it acts,
and the operation uses the authoritative record the authorizer evaluated. A
decision is never accepted as input, so no stale decision can be reused. A
denied call performs no side effect.
"""

from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass

from track2.audit import AuthorizationAuditLog, AuthorizationAuditRecord
from track2.authorization import (
    AuthorizationDecision,
    Authorizer,
    Evaluation,
    Operation,
    ResourceRef,
    ResourceType,
)
from track2.contracts import WorkflowRecord
from track2.identity import VerifiedPrincipal, is_identifier
from track2.ports import RoleDirectory, WorkflowReader

DecisionSink = Callable[[AuthorizationDecision], None]


class AccessDenied(Exception):
    """A protected operation was denied; carries the sanitized decision."""

    def __init__(self, decision: AuthorizationDecision) -> None:
        super().__init__(f"Access denied: {decision.reason.value}")
        self.decision = decision


class OperationUnavailable(RuntimeError):
    """A required source, audit write, or state operation was unavailable."""


@dataclass(frozen=True)
class TargetView:
    """Sanitized result of an allowed target-resource check."""

    resource_id: str
    resource_type: str
    environment: str
    version: int


@dataclass(frozen=True)
class ApprovalAuthority:
    """Confirms a principal may decide approvals for one workflow.

    This is an eligibility result only. It records no approval; binding an
    approval to a plan hash, version, target, action, and expiry is S08.
    """

    workflow_id: str
    tenant_id: str
    principal_id: str


@dataclass(frozen=True)
class RoleGrant:
    """A role assignment that was authorized and recorded."""

    tenant_id: str
    subject_principal_id: str
    role: str


class SecureOperations:
    """Application service exposing only authorized operations."""

    def __init__(
        self,
        authorizer: Authorizer,
        *,
        workflows: WorkflowReader,
        roles: RoleDirectory,
        audit: AuthorizationAuditLog,
        on_decision: DecisionSink | None = None,
    ) -> None:
        """Create the boundary.

        Args:
            authorizer: The central authorization authority.
            workflows: Tenant-filtered workflow reads.
            roles: Role directory written only after an ``ALLOW``.
            on_decision: Optional observer called with every decision before
                any side effect. If it raises, the operation does not proceed.
            audit: Required audit log for decisions and tenant reads.
        """
        self._authorizer = authorizer
        self._workflows = workflows
        self._roles = roles
        self._on_decision = on_decision
        self._audit = audit

    def read_workflow(
        self, principal: VerifiedPrincipal, workflow_id: str
    ) -> WorkflowRecord:
        """Read one workflow in the principal's tenant.

        Args:
            principal: The verified caller.
            workflow_id: Caller-named workflow identifier.

        Returns:
            The authoritative workflow record.

        Raises:
            AccessDenied: If authorization denies the read.
        """
        evaluation = self._require(
            principal,
            Operation.WORKFLOW_READ,
            ResourceRef(ResourceType.WORKFLOW, workflow_id),
        )
        if evaluation.workflow is None:
            raise OperationUnavailable("Authorized record missing")
        return evaluation.workflow

    def list_workflows(
        self, principal: VerifiedPrincipal
    ) -> tuple[WorkflowRecord, ...]:
        """List workflows in the principal's tenant only.

        Args:
            principal: The verified caller.

        Returns:
            Workflows whose tenant equals the principal's tenant.

        Raises:
            AccessDenied: If authorization denies the list.
            OperationUnavailable: If the workflow source fails.
        """
        evaluation = self._require(principal, Operation.WORKFLOW_LIST)
        tenant = evaluation.decision.tenant_id
        if tenant is None:
            raise OperationUnavailable("Authorized tenant missing")
        try:
            records = tuple(self._workflows.list_for_tenant(tenant))
        except Exception:  # noqa: BLE001 - fail closed. Source faults fail closed, without detail.
            raise OperationUnavailable("Workflow source unavailable") from None
        valid_records = tuple(
            record
            for record in records
            if isinstance(record, WorkflowRecord) and is_identifier(record.workflow_id)
        )
        counts = Counter(record.workflow_id for record in valid_records)
        return tuple(
            record
            for record in valid_records
            if record.tenant_id == tenant and counts[record.workflow_id] == 1
        )

    def check_target(
        self,
        principal: VerifiedPrincipal,
        resource_id: str,
        *,
        expected_version: int | None = None,
    ) -> TargetView:
        """Check tenant ownership, scope, and freshness of an action target.

        Args:
            principal: The verified caller.
            resource_id: Caller-named target resource identifier.
            expected_version: Version that must still be current, if known.

        Returns:
            A sanitized view of the authoritative inventory record.

        Raises:
            AccessDenied: If the target fails any check.
        """
        evaluation = self._require(
            principal,
            Operation.TARGET_CHECK,
            ResourceRef(ResourceType.TARGET, resource_id),
            expected_version=expected_version,
        )
        target = evaluation.target
        if target is None:
            raise OperationUnavailable("Authorized record missing")
        return TargetView(
            target.resource_id, target.resource_type, target.environment, target.version
        )

    def assign_role(
        self, actor: VerifiedPrincipal, subject_principal_id: str, role: str
    ) -> RoleGrant:
        """Grant a bounded role to another human in the actor's tenant.

        Args:
            actor: The verified caller; must be a human admin.
            subject_principal_id: The principal receiving the role.
            role: Requested role name.

        Returns:
            The recorded grant.

        Raises:
            AccessDenied: If authorization denies the grant. Nothing is written.
            OperationUnavailable: If the role directory write fails.
        """
        evaluation = self._require(
            actor,
            Operation.ROLE_ASSIGN,
            ResourceRef(ResourceType.PRINCIPAL, subject_principal_id),
            requested_role=role,
        )
        granted = evaluation.subject_role
        tenant = evaluation.decision.tenant_id
        actor_id = evaluation.decision.principal_id
        actor_roles = evaluation.actor_roles
        if granted is None or tenant is None or actor_id is None or actor_roles is None:
            raise OperationUnavailable("Authorized grant missing")
        try:
            if not self._authorizer.grant_actor_is_current(actor):
                raise OperationUnavailable("Role grant actor changed")
            recorded = self._roles.grant_if_current(
                subject_principal_id,
                tenant,
                granted.value,
                actor_id=actor_id,
                actor_roles=actor_roles,
            )
        except OperationUnavailable:
            raise
        except Exception:  # noqa: BLE001 - fail closed. Write faults fail closed, without detail.
            raise OperationUnavailable("Role directory unavailable") from None
        if not recorded:
            raise OperationUnavailable("Role grant preconditions changed")
        return RoleGrant(tenant, subject_principal_id, granted.value)

    def check_approval_authority(
        self, principal: VerifiedPrincipal, workflow_id: str
    ) -> ApprovalAuthority:
        """Check that the caller may decide approvals for a workflow.

        The caller must be a human approver in the workflow's tenant, hold no
        separation-of-duties conflicting role, and be independent of the
        workflow's submitter, triggers, and plan editors (FR-05).

        Args:
            principal: The verified caller.
            workflow_id: Caller-named workflow identifier.

        Returns:
            The eligibility result.

        Raises:
            AccessDenied: If the caller lacks approval authority.
        """
        evaluation = self._require(
            principal,
            Operation.APPROVAL_DECIDE,
            ResourceRef(ResourceType.WORKFLOW, workflow_id),
        )
        workflow, tenant = evaluation.workflow, evaluation.decision.tenant_id
        if workflow is None or tenant is None:
            raise OperationUnavailable("Authorized record missing")
        return ApprovalAuthority(workflow.workflow_id, tenant, principal.principal_id)

    def read_audit(
        self, principal: VerifiedPrincipal
    ) -> tuple[AuthorizationAuditRecord, ...]:
        """Read the caller's tenant's authorization audit records (GOV-05).

        Args:
            principal: The verified caller; must be a human admin.

        Returns:
            Records whose acting principal is in the caller's tenant.

        Raises:
            AccessDenied: If the caller may not read tenant audit.
            OperationUnavailable: If the audit log is unavailable.
        """
        evaluation = self._require(principal, Operation.AUDIT_READ_TENANT)
        tenant = evaluation.decision.tenant_id
        if tenant is None:
            raise OperationUnavailable("Audit unavailable")
        return self._audit.for_tenant(tenant)

    def _require(
        self,
        principal: VerifiedPrincipal,
        operation: Operation,
        resource: ResourceRef | None = None,
        *,
        expected_version: int | None = None,
        requested_role: str | None = None,
    ) -> Evaluation:
        evaluation = self._authorizer.evaluate(
            principal,
            operation,
            resource,
            expected_version=expected_version,
            requested_role=requested_role,
        )
        try:
            self._audit.record_decision(evaluation.decision)
            if self._on_decision is not None:
                self._on_decision(evaluation.decision)
        except Exception:  # noqa: BLE001 - fail closed on evidence or observer faults.
            raise OperationUnavailable("Decision evidence unavailable") from None
        if not evaluation.decision.allowed:
            raise AccessDenied(evaluation.decision)
        return evaluation
