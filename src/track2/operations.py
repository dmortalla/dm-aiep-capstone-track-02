"""Protected operation boundary.

Every protected operation is reached only through ``SecureOperations``. Each
call is authorized by the central ``Authorizer`` immediately before it acts,
and the operation uses the authoritative record the authorizer evaluated. A
decision is never accepted as input, so no stale decision can be reused. A
denied call performs no side effect.
"""

from collections import Counter
from collections.abc import Callable, Mapping
from dataclasses import dataclass

from track2.approvals import ApprovalRequest, ApprovalService
from track2.audit import AuthorizationAuditLog, AuthorizationAuditRecord
from track2.authorization import (
    AuthorizationDecision,
    Authorizer,
    Evaluation,
    Operation,
    Reason,
    ResourceRef,
    ResourceType,
)
from track2.contracts import WorkflowRecord
from track2.identity import PrincipalKind, VerifiedPrincipal, is_identifier
from track2.policy import reason_from_authorizer
from track2.ports import RoleDirectory, StoreUnavailable, WorkflowReader
from track2.rag import GroundedContext, KnowledgeService, RagError, clearance_for
from track2.workflow import (
    Actor,
    ActorKind,
    AuditEvent,
    IdempotencyRequest,
    IntakeSignal,
    MutationResult,
    WorkflowNotFound,
    WorkflowService,
    WorkflowSnapshot,
)

_NO_DURABLE_REFUSAL = frozenset(
    {
        Reason.RESOURCE_NOT_FOUND,
        Reason.CROSS_TENANT,
        Reason.OWNERSHIP_CONFLICT,
        Reason.OWNERSHIP_AMBIGUOUS,
        Reason.UNVERIFIED_PRINCIPAL,
        Reason.PRINCIPAL_EXPIRED,
        Reason.MALFORMED_CONTEXT,
    }
)
"""Denials that must not touch the workflow (it may not be the caller's)."""

DecisionSink = Callable[[AuthorizationDecision], None]
DispatchStatusHandler = Callable[[str, str, Mapping[str, object]], dict[str, object]]
"""(tenant, callback principal, body) -> sanitized acknowledgement (S09)."""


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
        workflow_service: WorkflowService | None = None,
        knowledge: KnowledgeService | None = None,
        approvals: ApprovalService | None = None,
    ) -> None:
        """Create the boundary.

        Args:
            authorizer: The central authorization authority.
            workflows: Tenant-filtered workflow reads.
            roles: Role directory written only after an ``ALLOW``.
            on_decision: Optional observer called with every decision before
                any side effect. If it raises, the operation does not proceed.
            audit: Required audit log for decisions and tenant reads.
            workflow_service: Durable workflow service (S04); absent in the
                fixture-only S03 composition.
            knowledge: Retrieval service (S05); absent unless composed.
            approvals: Human approval service (S08); absent unless composed.
        """
        self._authorizer = authorizer
        self._workflows = workflows
        self._roles = roles
        self._on_decision = on_decision
        self._audit = audit
        self._workflow_service = workflow_service
        self._knowledge = knowledge
        self._approvals = approvals
        self._dispatch_status: DispatchStatusHandler | None = None

    def bind_dispatch_status(self, handler: DispatchStatusHandler) -> None:
        """Attach the S09 callback intake (composition root only, once).

        Raises:
            ValueError: If a handler is already bound.
        """
        if self._dispatch_status is not None:
            raise ValueError("Dispatch status handler already bound")
        self._dispatch_status = handler

    def report_dispatch_status(
        self, principal: VerifiedPrincipal, body: Mapping[str, object]
    ) -> dict[str, object]:
        """Accept one status-only Power Automate callback (PA-02, S09).

        The S03 authorizer runs first (``dispatch.status_report``, held only by
        the ``integration_callback`` service role). The tenant comes only from
        the verified principal; the body can report status and nothing else.

        Raises:
            AccessDenied: Authorization denied.
            CallbackRefused: The callback was refused (sanitized reason).
            OperationUnavailable: No intake composed, or the store failed.
        """
        evaluation = self._require(principal, Operation.DISPATCH_STATUS_REPORT)
        tenant = self._tenant(evaluation)
        handler = self._dispatch_status
        if handler is None:
            raise OperationUnavailable("Dispatch callbacks unavailable")
        return self._stored(lambda: handler(tenant, principal.principal_id, body))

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

    # --- S04 durable workflow operations -------------------------------------

    def submit_signal(
        self,
        principal: VerifiedPrincipal,
        fields: Mapping[str, object],
        idempotency: IdempotencyRequest,
    ) -> MutationResult:
        """Accept an operational signal into a durable workflow (FR-01).

        The tenant comes from the verified principal, never from the request.

        Raises:
            AccessDenied: If the caller may not submit signals.
            SignalInvalid, IdempotencyConflict: Sanitized refusals.
            OperationUnavailable: If the store fails; nothing is committed.
        """
        evaluation = self._require(principal, Operation.SIGNAL_SUBMIT)
        tenant = self._tenant(evaluation)
        signal = IntakeSignal.parse(fields)
        kind = (
            ActorKind.HUMAN
            if principal.kind is PrincipalKind.HUMAN
            else ActorKind.SERVICE
        )
        actor = Actor(kind, principal.principal_id)
        service = self._service()
        return self._stored(
            lambda: service.submit_signal(actor, tenant, signal, idempotency)
        )

    def workflow_detail(
        self, principal: VerifiedPrincipal, workflow_id: str
    ) -> WorkflowSnapshot:
        """Read one durable workflow in the caller's tenant."""
        evaluation = self._require(
            principal,
            Operation.WORKFLOW_READ,
            ResourceRef(ResourceType.WORKFLOW, workflow_id),
        )
        owned = self._owned_workflow(evaluation)
        service = self._service()
        return self._stored(lambda: service.get(self._tenant(evaluation), owned))

    def workflow_audit(
        self, principal: VerifiedPrincipal, workflow_id: str
    ) -> tuple[AuditEvent, ...]:
        """Read one workflow's audit timeline in the caller's tenant."""
        evaluation = self._require(
            principal,
            Operation.WORKFLOW_READ,
            ResourceRef(ResourceType.WORKFLOW, workflow_id),
        )
        owned = self._owned_workflow(evaluation)
        service = self._service()
        return self._stored(lambda: service.audit(self._tenant(evaluation), owned))

    def review_view(
        self, principal: VerifiedPrincipal, workflow_id: str
    ) -> dict[str, object]:
        """Read-only reviewer view of one workflow in the caller's tenant (S13).

        Authorized as ``workflow.read``. Composes only existing sanitized
        ``as_view`` forms (agent steps, policy decisions) plus a minimal
        dispatch summary and the verification outcome. No MACs, keys,
        callback tokens, provider references, or free-text errors.
        """
        evaluation = self._require(
            principal,
            Operation.WORKFLOW_READ,
            ResourceRef(ResourceType.WORKFLOW, workflow_id),
        )
        owned = self._owned_workflow(evaluation)
        tenant = self._tenant(evaluation)
        service = self._service()

        def build() -> dict[str, object]:
            snapshot = service.get(tenant, owned)
            agent_steps = [s.as_view() for s in service.agent_steps(tenant, owned)]
            decisions = [d.as_view() for d in service.policy_decisions(tenant, owned)]
            steps = [
                {
                    "plan_kind": row.plan_kind,
                    "step_index": row.step_index,
                    "action": row.action,
                    "target": row.target,
                    "status": row.status,
                    "attempts": row.attempts,
                }
                for row in service.store.dispatch_steps(tenant, owned)
            ]
            outcome = None
            for event in service.audit(tenant, owned):
                if event.to_state is not None and event.to_state.value in (
                    "VERIFIED",
                    "VERIFICATION_FAILED",
                    "COMPENSATED",
                ):
                    outcome = {
                        "state": event.to_state.value,
                        "reason": event.reason.value if event.reason else None,
                        "recorded_at": event.recorded_at,
                    }
            return {
                "workflow": snapshot.as_view(),
                "agent_steps": agent_steps,
                "policy_decisions": decisions,
                "verification": {
                    "outcome": outcome,
                    "agent_steps": [
                        s for s in agent_steps if s["agent_role"] == "verification"
                    ],
                    "dispatch_steps": steps,
                },
            }

        return self._stored(build)

    def tenant_workflow_audit(
        self, principal: VerifiedPrincipal
    ) -> tuple[AuditEvent, ...]:
        """Read every workflow audit event in the caller's tenant (GOV-05: admin)."""
        evaluation = self._require(principal, Operation.AUDIT_READ_TENANT)
        service = self._service()
        return self._stored(lambda: service.audit(self._tenant(evaluation)))

    def escalate_workflow(
        self,
        principal: VerifiedPrincipal,
        workflow_id: str,
        expected_version: int,
        idempotency: IdempotencyRequest,
    ) -> MutationResult:
        """Hand a workflow to a human, version-checked and idempotent."""
        evaluation = self._require(
            principal,
            Operation.WORKFLOW_ESCALATE,
            ResourceRef(ResourceType.WORKFLOW, workflow_id),
        )
        owned = self._owned_workflow(evaluation)
        actor = Actor(ActorKind.HUMAN, principal.principal_id)
        service = self._service()
        return self._stored(
            lambda: service.escalate(
                actor, self._tenant(evaluation), owned, expected_version, idempotency
            )
        )

    # --- S08 human approvals -------------------------------------------------

    def decide_approval(
        self,
        principal: VerifiedPrincipal,
        workflow_id: str,
        body: Mapping[str, object],
        idempotency: IdempotencyRequest,
    ) -> MutationResult:
        """Record an authenticated human approver's decision (FR-05).

        The S03 authorizer runs first (``approval.decide``): human only,
        approver role in the tenant, no SoD conflict, the workflow owned by
        the caller's tenant, and independence. A denial is audited in the
        authorization log and, for the caller's own workflow, as a durable
        ``approval_refused`` event; the workflow keeps waiting. The approver
        identity comes only from the verified principal, never the body.

        Raises:
            AccessDenied: Authorization denied; nothing else happened.
            ApprovalRequestInvalid, ApprovalRefused, IdempotencyConflict:
                Sanitized refusals.
            OperationUnavailable: A required source or the store failed.
        """
        try:
            evaluation = self._require(
                principal,
                Operation.APPROVAL_DECIDE,
                ResourceRef(ResourceType.WORKFLOW, workflow_id),
            )
        except AccessDenied as denied:
            self._durable_refusal(principal, workflow_id, denied.decision.reason)
            raise
        owned = self._owned_workflow(evaluation)
        tenant = self._tenant(evaluation)
        request = ApprovalRequest.parse(body)
        approvals = self._approval_service()
        actor = Actor(ActorKind.HUMAN, principal.principal_id)
        return self._stored(
            lambda: approvals.decide(actor, tenant, owned, request, idempotency)
        )

    def approval_request_view(
        self, principal: VerifiedPrincipal, workflow_id: str
    ) -> dict[str, object]:
        """The approval request an eligible approver of the tenant may decide.

        Authorized as ``approval.decide`` so only eligible, independent human
        approvers of the workflow's tenant can read it. The advisory
        Risk/Policy narrative is included, labelled untrusted.
        """
        evaluation = self._require(
            principal,
            Operation.APPROVAL_DECIDE,
            ResourceRef(ResourceType.WORKFLOW, workflow_id),
        )
        owned = self._owned_workflow(evaluation)
        tenant = self._tenant(evaluation)
        approvals = self._approval_service()
        return self._stored(lambda: approvals.request_view(tenant, owned))

    # --- S11 compensation approvals -----------------------------------------

    def decide_compensation_approval(
        self,
        principal: VerifiedPrincipal,
        workflow_id: str,
        body: Mapping[str, object],
        idempotency: IdempotencyRequest,
    ) -> MutationResult:
        """Record an authenticated human's compensation decision (S11, REL-06).

        Authorized exactly as an S08 approval (``approval.decide``): human
        only, approver role in the tenant, no SoD conflict, the workflow owned
        by the caller's tenant (cross-tenant looks like not-found), and
        independence. Denials are audited and, for the caller's own workflow,
        recorded durably. Tenant and approver come only from the verified
        principal; the plan kind is set by the server, never the body.

        Raises:
            AccessDenied: Authorization denied; nothing else happened.
            ApprovalRequestInvalid, ApprovalRefused, IdempotencyConflict:
                Sanitized refusals.
            OperationUnavailable: A required source or the store failed.
        """
        try:
            evaluation = self._require(
                principal,
                Operation.APPROVAL_DECIDE,
                ResourceRef(ResourceType.WORKFLOW, workflow_id),
            )
        except AccessDenied as denied:
            self._durable_refusal(principal, workflow_id, denied.decision.reason)
            raise
        owned = self._owned_workflow(evaluation)
        tenant = self._tenant(evaluation)
        request = ApprovalRequest.parse(body)
        approvals = self._approval_service()
        actor = Actor(ActorKind.HUMAN, principal.principal_id)
        return self._stored(
            lambda: approvals.decide_compensation(
                actor, tenant, owned, request, idempotency
            )
        )

    def compensation_approval_request_view(
        self, principal: VerifiedPrincipal, workflow_id: str
    ) -> dict[str, object]:
        """The compensation request an eligible approver of the tenant may decide.

        Authorized as ``approval.decide`` (eligible, independent human
        approvers of the workflow's tenant only).
        """
        evaluation = self._require(
            principal,
            Operation.APPROVAL_DECIDE,
            ResourceRef(ResourceType.WORKFLOW, workflow_id),
        )
        owned = self._owned_workflow(evaluation)
        tenant = self._tenant(evaluation)
        approvals = self._approval_service()
        return self._stored(lambda: approvals.compensation_request_view(tenant, owned))

    def _durable_refusal(
        self, principal: VerifiedPrincipal, workflow_id: str, reason: Reason
    ) -> None:
        approvals, service = self._approvals, self._workflow_service
        audit_reason = reason_from_authorizer(reason)
        if approvals is not None:
            approvals.record_refused_attempt(audit_reason)
        if service is None or reason in _NO_DURABLE_REFUSAL:
            return
        kind = (
            ActorKind.HUMAN
            if principal.kind is PrincipalKind.HUMAN
            else ActorKind.SERVICE
        )
        try:
            service.record_approval_refusal(
                Actor(kind, principal.principal_id),
                principal.tenant_id,
                workflow_id,
                audit_reason,
            )
        except WorkflowNotFound:
            return  # Not the caller's workflow: nothing to record against.
        except StoreUnavailable:
            raise OperationUnavailable("Workflow store unavailable") from None

    def _approval_service(self) -> ApprovalService:
        if self._approvals is None:
            raise OperationUnavailable("Approval service unavailable")
        return self._approvals

    # --- S05 retrieval -------------------------------------------------------

    def retrieve_context(
        self,
        principal: VerifiedPrincipal,
        *,
        query: str | None = None,
        workflow_id: str | None = None,
        top_k: int = 3,
    ) -> GroundedContext:
        """Retrieve cited context for a query or for an S04 workflow (RAG-02/03).

        The tenant comes from the verified principal and the readable access
        labels from the caller's current roles, both on the server. With a
        ``workflow_id`` the query is derived from the authoritative workflow
        record, which must belong to the caller's tenant.

        Raises:
            AccessDenied: If the caller may not retrieve, or may not read the
                named workflow (foreign and missing look identical).
            RagError: Sanitized query refusal.
            OperationUnavailable: If a required source fails.
        """
        if (query is None) == (workflow_id is None):
            raise RagError("invalid_query")
        evaluation = self._require(principal, Operation.KNOWLEDGE_RETRIEVE)
        tenant = self._tenant(evaluation)
        if workflow_id is not None:
            read = self._require(
                principal,
                Operation.WORKFLOW_READ,
                ResourceRef(ResourceType.WORKFLOW, workflow_id),
            )
            owned = self._owned_workflow(read)
            service = self._service()
            snapshot = self._stored(lambda: service.get(tenant, owned))
            query = f"{snapshot.kind.value} {snapshot.service} {snapshot.title}"
        assert query is not None
        if self._knowledge is None:
            raise OperationUnavailable("Knowledge service unavailable")
        try:
            actor_id = evaluation.decision.principal_id
            roles = evaluation.actor_roles
            if (
                actor_id is None
                or roles is None
                or roles != frozenset(self._roles.roles_for(actor_id, tenant))
            ):
                raise OperationUnavailable(
                    "Retrieval roles changed during authorization"
                )
            labels = clearance_for(roles)
        except OperationUnavailable:
            raise
        except RagError:
            raise OperationUnavailable("Clearance unavailable") from None
        except Exception:  # noqa: BLE001 - role source faults fail closed.
            raise OperationUnavailable("Clearance unavailable") from None
        try:
            return self._knowledge.context(tenant, labels, query, top_k)
        except RagError as error:
            if error.code == "retrieval_unavailable":
                raise OperationUnavailable("Retrieval unavailable") from None
            raise

    def _service(self) -> WorkflowService:
        if self._workflow_service is None:
            raise OperationUnavailable("Workflow service unavailable")
        return self._workflow_service

    @staticmethod
    def _tenant(evaluation: Evaluation) -> str:
        tenant = evaluation.decision.tenant_id
        if tenant is None:
            raise OperationUnavailable("Authorized tenant missing")
        return tenant

    @staticmethod
    def _owned_workflow(evaluation: Evaluation) -> str:
        if evaluation.workflow is None:
            raise OperationUnavailable("Authorized record missing")
        return evaluation.workflow.workflow_id

    @staticmethod
    def _stored[T](action: Callable[[], T]) -> T:
        try:
            return action()
        except StoreUnavailable:
            raise OperationUnavailable("Workflow store unavailable") from None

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
