"""S08 human approval service (FR-05, REL-06 binding slice, SCN-02, SCN-04).

Approvals are accepted only from an authenticated, authorized human approver
through the application API (ADR-005 §6). The S03 authorizer has already
checked, immediately before this service runs: human principal, approver
role in the workflow's tenant, no separation-of-duties conflict, tenant
ownership of the workflow (cross-tenant looks like not-found), and
independence from the submitter, triggerers, and plan editors.

This service then evaluates the attempt inside one exclusive store
transaction (``WorkflowService.apply_approval``):

1. Client-key replay returns the stored outcome (no new record).
2. The workflow must be ``AWAITING_APPROVAL`` (else refused, still audited).
3. The persisted decision must verify (digest and HMAC) or the workflow
   escalates.
4. Past ``expires_at`` the workflow expires (terminal) and the attempt fails.
5. The request must name the exact binding: plan kind, plan hash, plan
   version, and every step's action, target, and target version.
6. One decision per approver per plan (duplicates are refused).
7. Every stored approval is re-verified: HMAC, binding, and the approver's
   **current** authority (role, SoD, independence). Policy versions and
   targets are re-checked. Any failure escalates (``APPROVAL_INVALID``).
8. The approval record (HMAC-SHA256, key from the secrets port) and the
   transition commit together: a rejection rejects; enough distinct
   approvals grant; otherwise the workflow keeps waiting.

Stored records are evidence, never authority: approval authority is always
re-established by current application checks. There is no method reachable
from agents, tools, MCP, or callbacks, and no automated pre-approval (Q-04).

S11 compensation approvals (REL-06, FR-05) use the same eligibility, the
same S03 authorizer checks, and the same record format, bound to the
workflow's **compensation** decision: the plan kind is set by the server,
only approvals of that exact decision are visible or counted, so an action
approval never authorizes a compensation plan. The original action approver
may approve the compensation separately while still eligible. A grant moves
the workflow to ``COMPENSATING``; a rejection, expiry, or integrity failure
escalates; nothing here dispatches.
"""

import json
import time
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, replace
from datetime import datetime
from functools import partial
from types import MappingProxyType

from opentelemetry import metrics, trace
from opentelemetry.metrics import CallbackOptions, Observation
from opentelemetry.trace import Status, StatusCode

from track2.authorization import Authorizer, Reason
from track2.contracts import Mode
from track2.identity import is_identifier
from track2.policy import (
    DecisionPolicySource,
    RecordSigner,
    TenantDecisionRules,
    telemetry_attributes,
)
from track2.ports import StoreCorrupted, StoreUnavailable
from track2.workflow import (
    APPROVAL_RECORD_TYPE,
    COMPENSATION_PLAN_RECORD_TYPE,
    MAX_BINDING_STEPS,
    Actor,
    ApprovalContext,
    ApprovalDecision,
    ApprovalRecord,
    ApprovalRefused,
    ApprovalVerdict,
    AuditReason,
    BindingStep,
    IdempotencyRequest,
    LiveRuntimeAuthority,
    MutationResult,
    PlanKind,
    PolicyDecisionRecord,
    PolicyOutcome,
    WorkflowError,
    WorkflowEvent,
    WorkflowService,
    WorkflowSnapshot,
    WorkflowState,
    approval_id_for,
    canonical_json,
    require_runtime_mode,
)

REQUEST_FIELDS = frozenset({"decision", "plan_hash", "workflow_version", "steps"})
STEP_FIELDS = frozenset({"step_id", "action", "target", "target_version"})
MAX_CONTENTION_RETRIES = 3
ADVISORY_LABEL = "UNTRUSTED ADVISORY MODEL OUTPUT - NOT A DECISION OR APPROVAL"


class ApprovalRequestInvalid(WorkflowError):
    """The approval request body is malformed; nothing was evaluated."""

    code = "invalid_approval_request"


@dataclass(frozen=True)
class ApprovalRequest:
    """A strictly parsed approval request. It carries no authority fields.

    ``plan_kind`` is not client-supplied: the S08 API approves action plans
    only; compensation approvals (S11) use their own entry point.
    """

    decision: ApprovalDecision
    plan_hash: str
    plan_version: int
    steps: tuple[BindingStep, ...]
    plan_kind: PlanKind = PlanKind.ACTION

    @classmethod
    def parse(cls, body: Mapping[str, object]) -> ApprovalRequest:
        """Validate the exact request shape.

        Raises:
            ApprovalRequestInvalid: On any missing, extra, or invalid field.
        """
        if not isinstance(body, Mapping) or set(body) != REQUEST_FIELDS:
            raise ApprovalRequestInvalid()
        decision, digest = body["decision"], body["plan_hash"]
        version, steps = body["workflow_version"], body["steps"]
        if (
            not isinstance(decision, str)
            or decision not in {d.value for d in ApprovalDecision}
            or not isinstance(digest, str)
            or len(digest) != 64
            or any(c not in "0123456789abcdef" for c in digest)
            or type(version) is not int
            or not 1 <= version < 2**31
            or not isinstance(steps, list)
            or not 1 <= len(steps) <= MAX_BINDING_STEPS
        ):
            raise ApprovalRequestInvalid()
        parsed: list[BindingStep] = []
        for item in steps:
            if not isinstance(item, Mapping) or set(item) != STEP_FIELDS:
                raise ApprovalRequestInvalid()
            step_id, action = item["step_id"], item["action"]
            target, target_version = item["target"], item["target_version"]
            if (
                not isinstance(step_id, str)
                or not isinstance(action, str)
                or not is_identifier(target)
                or type(target_version) is not int
                or not 0 <= target_version < 2**31
                or len(step_id) > 2
                or len(action) > 48
            ):
                raise ApprovalRequestInvalid()
            assert isinstance(target, str)
            parsed.append(BindingStep(step_id, action, target, target_version))
        return cls(ApprovalDecision(decision), digest, version, tuple(parsed))


def binding_mismatch(decision: PolicyDecisionRecord, request: ApprovalRequest) -> bool:
    """True unless the request names the decision's exact binding (FR-05).

    A changed plan (hash or version), a different action or target, a changed
    target version, an extra or missing step, or the other plan kind (an
    action-plan approval for a compensation plan, or vice versa) mismatches.
    """
    return (
        request.plan_kind is not decision.plan_kind
        or request.plan_hash != decision.plan_hash
        or request.plan_version != decision.plan_version
        or request.steps != decision.binding()
    )


class _Retry(Exception):
    """An approval recorded concurrently has not been eligibility-checked."""


class ApprovalService:
    """Evaluates human approval decisions (the only approval producer)."""

    def __init__(
        self,
        workflows: WorkflowService,
        authorizer: Authorizer,
        rules: DecisionPolicySource,
        signer: RecordSigner,
        *,
        tracer: trace.Tracer | None = None,
        meter: metrics.Meter | None = None,
        mode: Mode = Mode.DETERMINISTIC,
        monotonic: Callable[[], float] = time.monotonic,
        live_authority: LiveRuntimeAuthority | None = None,
    ) -> None:
        """Create the service (composition root only).

        Live mode needs ``live_authority``: the verified S10 live authority
        the live composition root passes (S10-C2). It only labels approval
        records live; it is not an approval and grants no authority. Every
        approval still needs an authenticated, eligible, independent human
        bound to the persisted decision; no model is consulted here.

        Raises:
            ValueError: If a non-deterministic mode is requested without the
                live authority.
        """
        require_runtime_mode(mode, live_authority)
        self._workflows = workflows
        self._authorizer = authorizer
        self._rules = rules
        self._signer = signer
        self._mode = mode
        self._monotonic = monotonic
        self._tracer = (
            tracer
            if tracer is not None
            else trace.NoOpTracerProvider().get_tracer("track2.approvals")
        )
        telemetry = (
            meter
            if meter is not None
            else metrics.NoOpMeterProvider().get_meter("track2.approvals")
        )
        self._attempts = telemetry.create_counter(
            "track2.approval.attempts",
            description="Approval attempts by outcome and reason",
        )
        self._duration = telemetry.create_histogram(
            "track2.approval.decide.duration",
            unit="s",
            description="Approval attempt latency by outcome",
        )
        telemetry.create_observable_gauge(
            "track2.approvals.pending",
            callbacks=[self._observe_pending],
            description="Workflows awaiting human approval (no tenant label)",
        )

    # --- decisions ----------------------------------------------------------------

    def decide(
        self,
        approver: Actor,
        tenant_id: str,
        workflow_id: str,
        request: ApprovalRequest,
        idempotency: IdempotencyRequest,
    ) -> MutationResult:
        """Evaluate one authorized human's approval decision.

        Raises:
            ApprovalRefused: Refused and audited (the workflow may have
                expired or escalated as a consequence).
            WorkflowNotFound, IdempotencyConflict, EventNotPermitted.
            StoreUnavailable: On persistent contention or store failure.
        """
        start = self._monotonic()
        attributes = {
            "track2.workflow.id": workflow_id,
            "track2.tenant.id": tenant_id,
            "track2.mode": self._mode.value,
        }
        with self._tracer.start_as_current_span(
            "approval.decide",
            attributes=telemetry_attributes(attributes),
            record_exception=False,
            set_status_on_exception=False,
        ) as span:
            outcome, reason = "error", "none"
            try:
                for _ in range(MAX_CONTENTION_RETRIES):
                    try:
                        eligibility = self._eligibility(
                            tenant_id, workflow_id, approver.actor_id
                        )
                        result = self._workflows.apply_approval(
                            approver,
                            tenant_id,
                            workflow_id,
                            idempotency,
                            partial(
                                self._evaluate,
                                approver=approver,
                                request=request,
                                eligibility=eligibility,
                            ),
                        )
                    except _Retry:
                        continue
                    except StoreCorrupted:
                        # A stored record failed structural validation (for
                        # example a digest mismatch): escalate, never approve.
                        self._quarantine(tenant_id, workflow_id)
                        raise ApprovalRefused(
                            AuditReason.APPROVAL_INTEGRITY_FAILED
                        ) from None
                    view = result.payload.get("approval")
                    if isinstance(view, Mapping):
                        outcome = str(view.get("outcome", "recorded"))
                        span.set_attribute(
                            "track2.approvals.recorded",
                            int(str(view.get("approvals_recorded", 0))),
                        )
                        span.set_attribute(
                            "track2.approvals.required",
                            int(str(view.get("approvals_required", 0))),
                        )
                    if result.replayed:
                        outcome = "replayed"
                    span.set_attribute("track2.outcome", outcome)
                    return result
                raise StoreUnavailable("Approval contention")
            except ApprovalRefused as refused:
                outcome, reason = "refused", refused.reason.value
                span.set_attribute("track2.outcome", outcome)
                span.set_attribute("track2.reason", reason)
                span.set_status(Status(StatusCode.ERROR, reason))
                raise
            except Exception:
                span.set_status(Status(StatusCode.ERROR, "approval_error"))
                raise
            finally:
                self._record(outcome, reason, start)

    def decide_compensation(
        self,
        approver: Actor,
        tenant_id: str,
        workflow_id: str,
        request: ApprovalRequest,
        idempotency: IdempotencyRequest,
    ) -> MutationResult:
        """Evaluate one authorized human's compensation approval (S11, REL-06).

        The plan kind is forced to ``compensation`` here (never client
        supplied), so an action-plan binding mismatches. Only approvals of
        the compensation decision are evaluated or counted.

        Raises:
            ApprovalRefused: Refused and audited (the workflow may have
                escalated as a consequence).
            WorkflowNotFound, IdempotencyConflict, EventNotPermitted.
            StoreUnavailable: On persistent contention or store failure.
        """
        bound = replace(request, plan_kind=PlanKind.COMPENSATION)
        start = self._monotonic()
        attributes = {
            "track2.workflow.id": workflow_id,
            "track2.tenant.id": tenant_id,
            "track2.mode": self._mode.value,
        }
        with self._tracer.start_as_current_span(
            "approval.compensation_decide",
            attributes=telemetry_attributes(attributes),
            record_exception=False,
            set_status_on_exception=False,
        ) as span:
            outcome, reason = "error", "none"
            try:
                for _ in range(MAX_CONTENTION_RETRIES):
                    try:
                        eligibility = self._eligibility(
                            tenant_id, workflow_id, approver.actor_id
                        )
                        result = self._workflows.apply_compensation_approval(
                            approver,
                            tenant_id,
                            workflow_id,
                            idempotency,
                            partial(
                                self._evaluate_compensation,
                                approver=approver,
                                request=bound,
                                eligibility=eligibility,
                            ),
                        )
                    except _Retry:
                        continue
                    except StoreCorrupted:
                        self._quarantine_compensation(tenant_id, workflow_id)
                        raise ApprovalRefused(
                            AuditReason.APPROVAL_INTEGRITY_FAILED
                        ) from None
                    view = result.payload.get("approval")
                    if isinstance(view, Mapping):
                        outcome = str(view.get("outcome", "recorded"))
                    if result.replayed:
                        outcome = "replayed"
                    span.set_attribute("track2.outcome", outcome)
                    return result
                raise StoreUnavailable("Approval contention")
            except ApprovalRefused as refused:
                outcome, reason = "refused", refused.reason.value
                span.set_attribute("track2.outcome", outcome)
                span.set_attribute("track2.reason", reason)
                span.set_status(Status(StatusCode.ERROR, reason))
                raise
            except Exception:
                span.set_status(Status(StatusCode.ERROR, "approval_error"))
                raise
            finally:
                self._record(outcome, reason, start)

    def verify_compensation_stored(
        self, tenant_id: str, workflow_id: str
    ) -> AuditReason | None:
        """Re-verify the compensation decision and its approvals now (S11).

        Injected into the compensation dispatcher. Only approvals bound to
        the compensation decision count; each must verify (MAC, exact
        binding) and its approver must still hold authority. In
        ``COMPENSATING`` the distinct approvers must reach the required count.
        Policy versions must be unchanged. Target ownership, scope, freshness,
        version, and type are the dispatcher's own SEC-02 pre-compensation
        dispatch check (one explicit, typed check at that boundary).
        """
        snapshot, decision = self._workflows.compensation_decision(
            tenant_id, workflow_id
        )
        if (
            decision is None
            or decision.plan_kind is not PlanKind.COMPENSATION
            or decision.outcome is not PolicyOutcome.APPROVAL_REQUIRED
            or not self._signer.verify_decision(decision)
        ):
            return AuditReason.DECISION_INTEGRITY_FAILED
        approvals = [
            a
            for a in self._workflows.approvals(tenant_id, workflow_id)
            if a.decision_id == decision.decision_id
        ]
        eligibility = {
            a.approver_id: self._authorizer.check_recorded_approver(
                tenant_id, workflow_id, a.approver_id
            )
            for a in approvals
        }
        problem = self._verify_records(decision, approvals, eligibility)
        if problem is not None:
            return problem
        if snapshot.state is WorkflowState.COMPENSATING:
            approvers = {a.approver_id for a in approvals}
            if len(approvers) < max(1, decision.required_approvals):
                return AuditReason.APPROVAL_INTEGRITY_FAILED
        try:
            rules = self._rules.load(snapshot.tenant_id)
        except Exception:  # noqa: BLE001 - unavailable rules are drift.
            rules = None
        if (
            not isinstance(rules, TenantDecisionRules)
            or rules.version != decision.decision_policy_version
            or self._authorizer.scope_policy_version() != decision.scope_policy_version
        ):
            return AuditReason.APPROVAL_POLICY_CHANGED
        return None

    def expire_compensation_due(self) -> tuple[WorkflowSnapshot, ...]:
        """Escalate every compensation request or undispatched approval past expiry.

        A workflow whose compensation decision fails verification escalates.
        """
        changed: list[WorkflowSnapshot] = []
        rows = self._workflows.store.workflows_in_states(
            [
                WorkflowState.AWAITING_COMPENSATION_APPROVAL.value,
                WorkflowState.COMPENSATING.value,
            ]
        )
        for row in rows:
            try:
                _, decision = self._workflows.compensation_decision(
                    row.tenant_id, row.workflow_id
                )
            except StoreCorrupted:
                updated = self._quarantine_compensation(row.tenant_id, row.workflow_id)
            else:
                if decision is None or not self._signer.verify_decision(decision):
                    updated = self._workflows.invalidate_compensation_approval(
                        row.tenant_id,
                        row.workflow_id,
                        AuditReason.DECISION_INTEGRITY_FAILED,
                    )
                else:
                    updated = self._workflows.expire_compensation_approval(
                        row.tenant_id, row.workflow_id, decision.decision_id
                    )
            if updated is not None:
                changed.append(updated)
        return tuple(changed)

    def compensation_request_view(
        self, tenant_id: str, workflow_id: str
    ) -> dict[str, object]:
        """What an approver sees before deciding a compensation (S11).

        The exact binding to echo back, each step's parameters for display
        (from the signed compensation plan record), which action step each
        compensates, the expiry, and the count. The MAC is never shown.

        Raises:
            ApprovalRefused: ``approval_not_pending`` without a compensation
                decision that requires approval.
        """
        snapshot, decision = self._workflows.compensation_decision(
            tenant_id, workflow_id
        )
        if decision is None or decision.outcome is not PolicyOutcome.APPROVAL_REQUIRED:
            raise ApprovalRefused(AuditReason.APPROVAL_NOT_PENDING)
        approvals = [
            a
            for a in self._workflows.approvals(tenant_id, workflow_id)
            if a.decision_id == decision.decision_id
        ]
        plan = self._compensation_plan(tenant_id, workflow_id, decision)
        steps = plan.get("steps") if plan is not None else None
        details = (
            {
                str(step["step_id"]): {
                    "parameters": step["parameters"],
                    "compensates_step_id": step["compensates_step_id"],
                }
                for step in steps
                if isinstance(step, Mapping)
            }
            if isinstance(steps, list)
            else {}
        )
        return {
            "workflow": snapshot.as_view(),
            "compensation_request": {
                "decision_id": decision.decision_id,
                "plan_kind": decision.plan_kind.value,
                "plan_hash": decision.plan_hash,
                "workflow_version": decision.plan_version,
                "steps": [step.binding().as_record() for step in decision.steps],
                "step_details": details,
                "step_risk": {s.step_id: s.risk_class for s in decision.steps},
                "plan_risk": decision.plan_risk,
                "required_approvals": decision.required_approvals,
                "approver_role": decision.approver_role,
                "expires_at": decision.expires_at,
                "scope_policy_version": decision.scope_policy_version,
                "decision_policy_version": decision.decision_policy_version,
                "approvals_recorded": len(approvals),
                "integrity_verified": self._signer.verify_decision(decision)
                and plan is not None,
            },
        }

    def record_refused_attempt(self, reason: AuditReason) -> None:
        """Count an attempt the authorizer refused before evaluation."""
        self._attempts.add(
            1,
            telemetry_attributes(
                {
                    "track2.outcome": "refused",
                    "track2.reason": reason.value,
                    "track2.mode": self._mode.value,
                }
            ),
        )

    def verify_stored(self, tenant_id: str, workflow_id: str) -> AuditReason | None:
        """Re-verify a workflow's decision and approvals now (S09 pre-dispatch).

        Returns ``None`` when the decision and every approval verify and every
        approver still holds authority; otherwise the sanitized failure.
        """
        snapshot, decision = self._workflows.current_decision(tenant_id, workflow_id)
        if (
            decision is None
            or decision.outcome is not PolicyOutcome.APPROVAL_REQUIRED
            or not self._signer.verify_decision(decision)
        ):
            return AuditReason.DECISION_INTEGRITY_FAILED
        approvals = self._workflows.approvals(tenant_id, workflow_id)
        eligibility = {
            a.approver_id: self._authorizer.check_recorded_approver(
                tenant_id, workflow_id, a.approver_id
            )
            for a in approvals
        }
        problem = self._verify_records(decision, approvals, eligibility)
        if problem is not None:
            return problem
        if snapshot.state is WorkflowState.APPROVED:
            approvers = {a.approver_id for a in approvals}
            if len(approvers) < decision.required_approvals:
                return AuditReason.APPROVAL_INTEGRITY_FAILED
        return self._drift(snapshot, decision)

    def expire_due(self) -> tuple[WorkflowSnapshot, ...]:
        """Expire every request or approval past its expiry (trusted clock).

        Workflows whose decision fails integrity verification escalate.
        """
        changed: list[WorkflowSnapshot] = []
        with self._tracer.start_as_current_span(
            "approval.expire",
            attributes=telemetry_attributes({"track2.mode": self._mode.value}),
            record_exception=False,
            set_status_on_exception=False,
        ) as span:
            rows = self._workflows.store.workflows_in_states(
                [
                    WorkflowState.AWAITING_APPROVAL.value,
                    WorkflowState.APPROVED.value,
                ]
            )
            for row in rows:
                try:
                    _, decision = self._workflows.current_decision(
                        row.tenant_id, row.workflow_id
                    )
                except StoreCorrupted:
                    # One corrupted workflow never blocks the others' expiry.
                    updated = self._quarantine(row.tenant_id, row.workflow_id)
                else:
                    if decision is None or not self._signer.verify_decision(decision):
                        updated = self._workflows.invalidate_approval(
                            row.tenant_id,
                            row.workflow_id,
                            AuditReason.DECISION_INTEGRITY_FAILED,
                        )
                    else:
                        updated = self._workflows.expire_approval(
                            row.tenant_id, row.workflow_id, decision.decision_id
                        )
                if updated is not None:
                    changed.append(updated)
            span.set_attribute("track2.outcome", f"changed_{len(changed)}")
        return tuple(changed)

    def request_view(self, tenant_id: str, workflow_id: str) -> dict[str, object]:
        """What an approver sees before deciding (FR-04, FR-05).

        The binding to echo back, the decision, its expiry, the approvals so
        far, and the advisory Risk/Policy narrative labelled untrusted.

        Raises:
            ApprovalRefused: ``approval_not_pending`` if there is no approval
                decision for the workflow's current plan.
        """
        snapshot, decision = self._workflows.current_decision(tenant_id, workflow_id)
        if decision is None or decision.outcome is not PolicyOutcome.APPROVAL_REQUIRED:
            raise ApprovalRefused(AuditReason.APPROVAL_NOT_PENDING)
        approvals = self._workflows.approvals(tenant_id, workflow_id)
        advisory = [
            step
            for step in self._workflows.agent_steps(tenant_id, workflow_id)
            if step.agent_role == "risk_policy"
        ]
        output = advisory[-1].output if advisory else None
        return {
            "workflow": snapshot.as_view(),
            "approval_request": {
                "decision_id": decision.decision_id,
                "plan_kind": decision.plan_kind.value,
                "plan_hash": decision.plan_hash,
                "workflow_version": decision.plan_version,
                "steps": [step.binding().as_record() for step in decision.steps],
                "step_risk": {s.step_id: s.risk_class for s in decision.steps},
                "plan_risk": decision.plan_risk,
                "required_approvals": decision.required_approvals,
                "approver_role": decision.approver_role,
                "expires_at": decision.expires_at,
                "scope_policy_version": decision.scope_policy_version,
                "decision_policy_version": decision.decision_policy_version,
                "approvals_recorded": len(approvals),
                "integrity_verified": self._signer.verify_decision(decision),
            },
            "advisory": {
                "label": ADVISORY_LABEL,
                "narrative_untrusted": (
                    None if output is None else output.get("narrative_untrusted")
                ),
                "requests_escalation": (
                    None if output is None else output.get("requests_escalation")
                ),
            },
        }

    def pending_count(self) -> int:
        """Workflows awaiting approval across tenants (gauge source)."""
        return len(
            self._workflows.store.workflows_in_states(
                [WorkflowState.AWAITING_APPROVAL.value]
            )
        )

    # --- internals ----------------------------------------------------------------

    def _compensation_plan(
        self, tenant_id: str, workflow_id: str, decision: PolicyDecisionRecord
    ) -> Mapping[str, object] | None:
        """The signed compensation plan the decision binds, or ``None``."""
        records = [
            r
            for r in self._workflows.store.dispatch_records(tenant_id, workflow_id)
            if r.kind == "compensation_plan"
        ]
        if len(records) != 1 or records[0].binding_json is None:
            return None
        try:
            fields = json.loads(records[0].binding_json)
        except ValueError:
            return None
        if (
            not isinstance(fields, dict)
            or canonical_json(fields) != records[0].binding_json
            or fields.get("plan_hash") != decision.plan_hash
            or records[0].record_mac is None
            or not self._signer.verify(
                COMPENSATION_PLAN_RECORD_TYPE, fields, records[0].record_mac
            )
        ):
            return None
        return fields

    def _quarantine_compensation(
        self, tenant_id: str, workflow_id: str
    ) -> WorkflowSnapshot | None:
        """Escalate a pending compensation whose records are corrupt."""
        try:
            return self._workflows.invalidate_compensation_approval(
                tenant_id, workflow_id, AuditReason.APPROVAL_INTEGRITY_FAILED
            )
        except StoreCorrupted:
            return None

    def _quarantine(self, tenant_id: str, workflow_id: str) -> WorkflowSnapshot | None:
        """Escalate a pending or approved workflow whose records are corrupt."""
        try:
            return self._workflows.invalidate_approval(
                tenant_id, workflow_id, AuditReason.APPROVAL_INTEGRITY_FAILED
            )
        except StoreCorrupted:
            return None  # The workflow row itself is corrupt; it stays blocked.

    def _observe_pending(self, options: CallbackOptions) -> Iterable[Observation]:
        try:
            count = self.pending_count()
        except Exception:  # noqa: BLE001 - a metric read never breaks the service.
            return []
        return [Observation(count, {"track2.mode": self._mode.value})]

    def _record(self, outcome: str, reason: str, start: float) -> None:
        labels = {"track2.outcome": outcome, "track2.mode": self._mode.value}
        self._duration.record(
            max(0.0, self._monotonic() - start), telemetry_attributes(labels)
        )
        self._attempts.add(1, telemetry_attributes({**labels, "track2.reason": reason}))

    def _eligibility(
        self, tenant_id: str, workflow_id: str, current: str
    ) -> Mapping[str, Reason]:
        """Current authority of every recorded approver and the caller.

        Read outside the approval transaction (the participation source reads
        the store); the transaction retries if an unchecked approval appears.
        """
        approvers = {
            a.approver_id for a in self._workflows.approvals(tenant_id, workflow_id)
        } | {current}
        return MappingProxyType(
            {
                approver: self._authorizer.check_recorded_approver(
                    tenant_id, workflow_id, approver
                )
                for approver in sorted(approvers)
            }
        )

    def _evaluate(
        self,
        context: ApprovalContext,
        approver: Actor,
        request: ApprovalRequest,
        eligibility: Mapping[str, Reason],
    ) -> ApprovalVerdict:
        snapshot, decision, approvals = (
            context.snapshot,
            context.decision,
            context.approvals,
        )
        approving = {
            a.approver_id for a in approvals if a.decision is ApprovalDecision.APPROVE
        }
        required = decision.required_approvals if decision is not None else 0

        def refuse(
            reason: AuditReason, event: WorkflowEvent | None = None
        ) -> ApprovalVerdict:
            return ApprovalVerdict(
                None,
                reason,
                event,
                reason if event is not None else None,
                "refused",
                len(approving),
                required,
            )

        if snapshot.state is not WorkflowState.AWAITING_APPROVAL:
            return refuse(AuditReason.APPROVAL_NOT_PENDING)
        if (
            decision is None
            or decision.outcome is not PolicyOutcome.APPROVAL_REQUIRED
            or decision.expires_at is None
            or not self._signer.verify_decision(decision)
        ):
            return refuse(
                AuditReason.DECISION_INTEGRITY_FAILED, WorkflowEvent.APPROVAL_INVALID
            )
        if datetime.fromisoformat(context.now) >= datetime.fromisoformat(
            decision.expires_at
        ):
            return refuse(AuditReason.APPROVAL_EXPIRED, WorkflowEvent.APPROVAL_EXPIRED)
        if binding_mismatch(decision, request):
            return refuse(AuditReason.APPROVAL_BINDING_MISMATCH)
        if any(a.approver_id == approver.actor_id for a in approvals):
            return refuse(AuditReason.APPROVAL_DUPLICATE)
        if any(a.approver_id not in eligibility for a in approvals):
            raise _Retry()
        if eligibility.get(approver.actor_id) is not Reason.ALLOWED:
            return refuse(AuditReason.APPROVER_INELIGIBLE)
        problem = self._verify_records(decision, approvals, eligibility)
        if problem is None:
            problem = self._drift(snapshot, decision)
        if problem is not None:
            return refuse(problem, WorkflowEvent.APPROVAL_INVALID)
        assert decision.scope_policy_version is not None
        assert decision.decision_policy_version is not None
        unsigned = ApprovalRecord(
            approval_seq=1,  # Placeholder; the store assigns the sequence.
            approval_id=approval_id_for(decision.decision_id, approver.actor_id),
            tenant_id=snapshot.tenant_id,
            workflow_id=snapshot.workflow_id,
            decision_id=decision.decision_id,
            plan_kind=decision.plan_kind,
            plan_hash=decision.plan_hash,
            plan_version=decision.plan_version,
            steps=decision.binding(),
            approver_id=approver.actor_id,
            decision=request.decision,
            expires_at=decision.expires_at,
            scope_policy_version=decision.scope_policy_version,
            decision_policy_version=decision.decision_policy_version,
            recorded_at=context.now,
            approval_mac="0" * 64,
            mode=self._mode,
        )
        record = replace(
            unsigned,
            approval_mac=self._signer.mac(
                APPROVAL_RECORD_TYPE, unsigned.signed_fields()
            ),
        )
        if request.decision is ApprovalDecision.REJECT:
            return ApprovalVerdict(
                record,
                None,
                WorkflowEvent.APPROVAL_REJECTED,
                None,
                "rejected",
                len(approving),
                required,
            )
        count = len(approving | {approver.actor_id})
        granted = count >= required >= 1
        return ApprovalVerdict(
            record,
            None,
            WorkflowEvent.APPROVAL_GRANTED if granted else None,
            None,
            "granted" if granted else "recorded",
            count,
            required,
        )

    def _evaluate_compensation(
        self,
        context: ApprovalContext,
        approver: Actor,
        request: ApprovalRequest,
        eligibility: Mapping[str, Reason],
    ) -> ApprovalVerdict:
        """The compensation counterpart of ``_evaluate`` (S11)."""
        snapshot, decision, approvals = (
            context.snapshot,
            context.decision,
            context.approvals,
        )
        approving = {
            a.approver_id for a in approvals if a.decision is ApprovalDecision.APPROVE
        }
        required = decision.required_approvals if decision is not None else 0

        def refuse(
            reason: AuditReason, consequence: AuditReason | None = None
        ) -> ApprovalVerdict:
            return ApprovalVerdict(
                None,
                reason,
                WorkflowEvent.ESCALATE if consequence is not None else None,
                consequence,
                "refused",
                len(approving),
                required,
            )

        if snapshot.state is not WorkflowState.AWAITING_COMPENSATION_APPROVAL:
            return refuse(AuditReason.APPROVAL_NOT_PENDING)
        if (
            decision is None
            or decision.plan_kind is not PlanKind.COMPENSATION
            or decision.outcome is not PolicyOutcome.APPROVAL_REQUIRED
            or decision.expires_at is None
            or not self._signer.verify_decision(decision)
        ):
            return refuse(
                AuditReason.DECISION_INTEGRITY_FAILED,
                AuditReason.DECISION_INTEGRITY_FAILED,
            )
        if datetime.fromisoformat(context.now) >= datetime.fromisoformat(
            decision.expires_at
        ):
            return refuse(
                AuditReason.APPROVAL_EXPIRED, AuditReason.COMPENSATION_APPROVAL_EXPIRED
            )
        if binding_mismatch(decision, request):
            return refuse(AuditReason.APPROVAL_BINDING_MISMATCH)
        if any(a.approver_id == approver.actor_id for a in approvals):
            return refuse(AuditReason.APPROVAL_DUPLICATE)
        if any(a.approver_id not in eligibility for a in approvals):
            raise _Retry()
        if eligibility.get(approver.actor_id) is not Reason.ALLOWED:
            return refuse(AuditReason.APPROVER_INELIGIBLE)
        problem = self._verify_records(decision, approvals, eligibility)
        if problem is None:
            problem = self._drift(snapshot, decision)
        if problem is not None:
            return refuse(problem, problem)
        assert decision.scope_policy_version is not None
        assert decision.decision_policy_version is not None
        unsigned = ApprovalRecord(
            approval_seq=1,  # Placeholder; the store assigns the sequence.
            approval_id=approval_id_for(decision.decision_id, approver.actor_id),
            tenant_id=snapshot.tenant_id,
            workflow_id=snapshot.workflow_id,
            decision_id=decision.decision_id,
            plan_kind=PlanKind.COMPENSATION,
            plan_hash=decision.plan_hash,
            plan_version=decision.plan_version,
            steps=decision.binding(),
            approver_id=approver.actor_id,
            decision=request.decision,
            expires_at=decision.expires_at,
            scope_policy_version=decision.scope_policy_version,
            decision_policy_version=decision.decision_policy_version,
            recorded_at=context.now,
            approval_mac="0" * 64,
            mode=self._mode,
        )
        record = replace(
            unsigned,
            approval_mac=self._signer.mac(
                APPROVAL_RECORD_TYPE, unsigned.signed_fields()
            ),
        )
        if request.decision is ApprovalDecision.REJECT:
            return ApprovalVerdict(
                record,
                None,
                WorkflowEvent.ESCALATE,
                AuditReason.COMPENSATION_REJECTED,
                "rejected",
                len(approving),
                required,
            )
        count = len(approving | {approver.actor_id})
        granted = count >= required >= 1
        return ApprovalVerdict(
            record,
            None,
            WorkflowEvent.COMPENSATION_APPROVED if granted else None,
            None,
            "granted" if granted else "recorded",
            count,
            required,
        )

    def _verify_records(
        self,
        decision: PolicyDecisionRecord,
        approvals: Iterable[ApprovalRecord],
        eligibility: Mapping[str, Reason],
    ) -> AuditReason | None:
        """Every stored approval: MAC, exact binding, and current authority."""
        seen: set[str] = set()
        for approval in approvals:
            if (
                not self._signer.verify_approval(approval)
                or approval.approver_id in seen
                or approval.decision is not ApprovalDecision.APPROVE
                or approval.decision_id != decision.decision_id
                or approval.tenant_id != decision.tenant_id
                or approval.workflow_id != decision.workflow_id
                or approval.plan_kind is not decision.plan_kind
                or approval.plan_hash != decision.plan_hash
                or approval.plan_version != decision.plan_version
                or approval.steps != decision.binding()
                or approval.expires_at != decision.expires_at
                or approval.scope_policy_version != decision.scope_policy_version
                or approval.decision_policy_version != decision.decision_policy_version
            ):
                return AuditReason.APPROVAL_INTEGRITY_FAILED
            seen.add(approval.approver_id)
            if eligibility.get(approval.approver_id) is not Reason.ALLOWED:
                return AuditReason.APPROVER_INELIGIBLE
        return None

    def _drift(
        self, snapshot: WorkflowSnapshot, decision: PolicyDecisionRecord
    ) -> AuditReason | None:
        """Current policy versions and targets must still match the decision."""
        try:
            rules = self._rules.load(snapshot.tenant_id)
        except Exception:  # noqa: BLE001 - unavailable rules are drift.
            rules = None
        if (
            not isinstance(rules, TenantDecisionRules)
            or rules.version != decision.decision_policy_version
            or self._authorizer.scope_policy_version() != decision.scope_policy_version
        ):
            return AuditReason.APPROVAL_POLICY_CHANGED
        for step in decision.steps:
            check = self._authorizer.check_policy_target(
                snapshot.tenant_id, step.target, expected_version=step.target_version
            )
            if not check.allowed:
                return AuditReason.APPROVAL_TARGET_CHANGED
        return None
