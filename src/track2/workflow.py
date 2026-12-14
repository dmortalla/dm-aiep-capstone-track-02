"""Application-owned durable workflow engine (S04; ADR-003).

This module owns the final workflow state machine, the typed intake signal,
the audit event contract, and the workflow service. The service holds all
workflow business rules; the store port only provides atomic persistence
primitives. Authorization stays with the S03 authorizer at the operation
boundary (``track2.operations``); this service is never exposed directly.

Who may apply which lifecycle event is explicit:

* Humans (through the API) may only escalate.
* The trusted dispatch coordinator (``ActorKind.SYSTEM``) applies dispatch
  events and escalations.
* A deterministic fixture (``ActorKind.FIXTURE``) may stand in for the future
  orchestrator (S07), approvals (S08), and verification (S11), only when the
  service was composed with ``allow_fixture_events`` (local deterministic
  mode). It can never apply dispatch events.
* The S07 orchestrator (``ORCHESTRATOR_ACTOR``, exactly one identity) applies
  only ``TRIAGE_COMPLETED``, ``CONTEXT_COMPLETED``, ``PLAN_PROPOSED``, and
  ``ESCALATE``, each atomically with the agent-step record that justifies it.
* The S08 policy actor (``POLICY_ACTOR``, exactly one identity) applies only
  the policy outcome events and ``ESCALATE``, each atomically with the policy
  decision record (or the advisory step) that justifies it.
* The S08 approval actor (``APPROVAL_ACTOR``, exactly one identity) applies
  only the approval-state events and ``ESCALATE``. ``APPROVAL_GRANTED`` and
  ``APPROVAL_REJECTED`` are applied only in the same transaction as the
  verified, authenticated human's approval record; the human is recorded in
  that record and its audit event. Humans still cannot apply approval events
  directly (S04).

* The S09 dispatch actor (``DISPATCH_ACTOR``, exactly one identity) applies
  only ``DISPATCH_STARTED``, ``DISPATCH_COMPLETED``, ``DISPATCH_FAILED``, and
  ``ESCALATE``, through ``dispatch_transition`` only, after the S09 dispatch
  gate re-verified the S08 decision and approvals. ``DISPATCH_STARTED`` is
  accepted from it only for a workflow whose current plan has an
  ``approval_required`` decision, and the S04 ``SYSTEM_ACTOR`` can never start
  dispatch of a workflow that has any policy decision (governed workflows).

* The S11 verification actor (``VERIFICATION_ACTOR``, exactly one identity)
  applies only ``VERIFICATION_PASSED``, ``VERIFICATION_FAILED``,
  ``COMPENSATION_REQUIRED``, ``COMPENSATION_VERIFIED``, and ``ESCALATE``,
  each atomically with the signed verification evidence (or the compensation
  decision) that justifies it.
* The S11 compensation approval actor (``COMPENSATION_APPROVAL_ACTOR``)
  applies only ``COMPENSATION_APPROVED`` and ``ESCALATE``, in the same
  transaction as a verified human's compensation approval record.
* On a governed workflow (one with any policy decision) the five S11 events
  are accepted only from those two actors: a fixture, system, human, or any
  other actor is refused and audited (S11 G2, as S09 did for dispatch).

The policy, approval, dispatch, verification, and compensation approval
actors are usable only through their dedicated service methods, never
through ``apply_event`` or ``escalate``. Agents, LLM
output, tools, callbacks, and adapter responses have no path to change
workflow state; agent output is application-validated data only.
"""

import hashlib
import json
import re
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, replace
from datetime import UTC, datetime, timedelta
from enum import StrEnum
from types import MappingProxyType

from track2.contracts import Mode, WorkflowRecord
from track2.identity import Clock, aware_now, is_identifier
from track2.live_authorization import LiveGate
from track2.ports import (
    AgentStepRow,
    ApprovalRow,
    AuditEventRow,
    DispatchRecordRow,
    IdempotencyRow,
    LiveAuthorizationInvalid,
    PolicyDecisionRow,
    StoreCorrupted,
    WorkflowParticipation,
    WorkflowRow,
    WorkflowStore,
    WorkflowTransaction,
)


@dataclass(frozen=True)
class LiveRuntimeAuthority:
    """Provider and tenant binding from the server-side live composition path."""

    gate: LiveGate
    provider: str


def require_runtime_mode(mode: Mode, authority: LiveRuntimeAuthority | None) -> None:
    """Require actual C1 verification before constructing a live component."""
    if mode is Mode.DETERMINISTIC:
        return
    if (
        mode is not Mode.LIVE
        or type(authority) is not LiveRuntimeAuthority
        or type(authority.gate) is not LiveGate
    ):
        raise ValueError("Live mode is not implemented without verified authority")
    try:
        authority.gate.check(authority.provider)
    except LiveAuthorizationInvalid:
        raise ValueError(
            "Live mode is not implemented without verified authority"
        ) from None


class WorkflowState(StrEnum):
    """Final S04 workflow states (ARCHITECTURE.md section 5)."""

    RECEIVED = "RECEIVED"
    TRIAGED = "TRIAGED"
    CONTEXTUALIZED = "CONTEXTUALIZED"
    PLANNED = "PLANNED"
    POLICY_EVALUATED = "POLICY_EVALUATED"
    DENIED = "DENIED"
    CLOSED_NO_ACTION = "CLOSED_NO_ACTION"
    AWAITING_APPROVAL = "AWAITING_APPROVAL"
    APPROVED = "APPROVED"
    REJECTED = "REJECTED"
    EXPIRED = "EXPIRED"
    EXECUTING = "EXECUTING"
    VERIFYING = "VERIFYING"
    VERIFIED = "VERIFIED"
    VERIFICATION_FAILED = "VERIFICATION_FAILED"
    AWAITING_COMPENSATION_APPROVAL = "AWAITING_COMPENSATION_APPROVAL"
    COMPENSATING = "COMPENSATING"
    COMPENSATED = "COMPENSATED"
    ESCALATED = "ESCALATED"


class WorkflowEvent(StrEnum):
    """Lifecycle events that may move a workflow between states."""

    TRIAGE_COMPLETED = "triage_completed"
    CONTEXT_COMPLETED = "context_completed"
    PLAN_PROPOSED = "plan_proposed"
    POLICY_EVALUATED = "policy_evaluated"
    POLICY_DENIED = "policy_denied"
    NO_ACTION_REQUIRED = "no_action_required"
    APPROVAL_REQUIRED = "approval_required"
    APPROVAL_GRANTED = "approval_granted"
    APPROVAL_REJECTED = "approval_rejected"
    APPROVAL_EXPIRED = "approval_expired"
    APPROVAL_INVALID = "approval_invalid"
    DISPATCH_STARTED = "dispatch_started"
    DISPATCH_COMPLETED = "dispatch_completed"
    DISPATCH_FAILED = "dispatch_failed"
    VERIFICATION_PASSED = "verification_passed"
    VERIFICATION_FAILED = "verification_failed"
    COMPENSATION_REQUIRED = "compensation_required"
    COMPENSATION_APPROVED = "compensation_approved"
    COMPENSATION_VERIFIED = "compensation_verified"
    ESCALATE = "escalate"


S = WorkflowState
E = WorkflowEvent

TERMINAL_STATES = frozenset(
    {
        S.VERIFIED,
        S.DENIED,
        S.CLOSED_NO_ACTION,
        S.REJECTED,
        S.EXPIRED,
        S.COMPENSATED,
        S.ESCALATED,
    }
)

_DECLARED: dict[tuple[WorkflowState, WorkflowEvent], WorkflowState] = {
    (S.RECEIVED, E.TRIAGE_COMPLETED): S.TRIAGED,
    (S.TRIAGED, E.CONTEXT_COMPLETED): S.CONTEXTUALIZED,
    (S.CONTEXTUALIZED, E.PLAN_PROPOSED): S.PLANNED,
    (S.PLANNED, E.POLICY_EVALUATED): S.POLICY_EVALUATED,
    (S.POLICY_EVALUATED, E.POLICY_DENIED): S.DENIED,
    (S.POLICY_EVALUATED, E.NO_ACTION_REQUIRED): S.CLOSED_NO_ACTION,
    (S.POLICY_EVALUATED, E.APPROVAL_REQUIRED): S.AWAITING_APPROVAL,
    (S.AWAITING_APPROVAL, E.APPROVAL_GRANTED): S.APPROVED,
    (S.AWAITING_APPROVAL, E.APPROVAL_REJECTED): S.REJECTED,
    (S.AWAITING_APPROVAL, E.APPROVAL_EXPIRED): S.EXPIRED,
    (S.AWAITING_APPROVAL, E.APPROVAL_INVALID): S.ESCALATED,
    (S.APPROVED, E.APPROVAL_EXPIRED): S.EXPIRED,
    (S.APPROVED, E.APPROVAL_INVALID): S.ESCALATED,
    (S.APPROVED, E.DISPATCH_STARTED): S.EXECUTING,
    (S.EXECUTING, E.DISPATCH_COMPLETED): S.VERIFYING,
    (S.EXECUTING, E.DISPATCH_FAILED): S.ESCALATED,
    (S.VERIFYING, E.VERIFICATION_PASSED): S.VERIFIED,
    (S.VERIFYING, E.VERIFICATION_FAILED): S.VERIFICATION_FAILED,
    (S.VERIFICATION_FAILED, E.COMPENSATION_REQUIRED): S.AWAITING_COMPENSATION_APPROVAL,
    (S.AWAITING_COMPENSATION_APPROVAL, E.COMPENSATION_APPROVED): S.COMPENSATING,
    (S.COMPENSATING, E.COMPENSATION_VERIFIED): S.COMPENSATED,
}
_DECLARED.update(
    {(state, E.ESCALATE): S.ESCALATED for state in S if state not in TERMINAL_STATES}
)

TRANSITIONS: Mapping[tuple[WorkflowState, WorkflowEvent], WorkflowState] = (
    MappingProxyType(_DECLARED)
)
"""The single authoritative transition table (REL-02). Anything else is illegal."""

del S, E


def next_state(state: WorkflowState, event: WorkflowEvent) -> WorkflowState | None:
    """Return the declared target state, or ``None`` if the transition is illegal."""
    return TRANSITIONS.get((state, event))


class ActorKind(StrEnum):
    """Who produced a workflow event."""

    HUMAN = "human"
    SERVICE = "service"
    SYSTEM = "system"
    FIXTURE = "fixture"
    ORCHESTRATOR = "orchestrator"
    POLICY = "policy"
    APPROVAL = "approval"
    DISPATCH = "dispatch"
    VERIFICATION = "verification"
    COMPENSATION_APPROVAL = "compensation_approval"


_DISPATCH_EVENTS = frozenset(
    {
        WorkflowEvent.DISPATCH_STARTED,
        WorkflowEvent.DISPATCH_COMPLETED,
        WorkflowEvent.DISPATCH_FAILED,
    }
)

S11_EVENTS = frozenset(
    {
        WorkflowEvent.VERIFICATION_PASSED,
        WorkflowEvent.VERIFICATION_FAILED,
        WorkflowEvent.COMPENSATION_REQUIRED,
        WorkflowEvent.COMPENSATION_APPROVED,
        WorkflowEvent.COMPENSATION_VERIFIED,
    }
)
"""The verification and compensation events (S11 governance, G2)."""

EVENT_PERMISSIONS: Mapping[ActorKind, frozenset[WorkflowEvent]] = MappingProxyType(
    {
        ActorKind.HUMAN: frozenset({WorkflowEvent.ESCALATE}),
        ActorKind.SERVICE: frozenset(),
        ActorKind.SYSTEM: _DISPATCH_EVENTS | {WorkflowEvent.ESCALATE},
        ActorKind.FIXTURE: frozenset(WorkflowEvent) - _DISPATCH_EVENTS,
        ActorKind.ORCHESTRATOR: frozenset(
            {
                WorkflowEvent.TRIAGE_COMPLETED,
                WorkflowEvent.CONTEXT_COMPLETED,
                WorkflowEvent.PLAN_PROPOSED,
                WorkflowEvent.ESCALATE,
            }
        ),
        ActorKind.POLICY: frozenset(
            {
                WorkflowEvent.POLICY_EVALUATED,
                WorkflowEvent.POLICY_DENIED,
                WorkflowEvent.NO_ACTION_REQUIRED,
                WorkflowEvent.APPROVAL_REQUIRED,
                WorkflowEvent.ESCALATE,
            }
        ),
        ActorKind.APPROVAL: frozenset(
            {
                WorkflowEvent.APPROVAL_GRANTED,
                WorkflowEvent.APPROVAL_REJECTED,
                WorkflowEvent.APPROVAL_EXPIRED,
                WorkflowEvent.APPROVAL_INVALID,
                WorkflowEvent.ESCALATE,
            }
        ),
        ActorKind.DISPATCH: _DISPATCH_EVENTS | {WorkflowEvent.ESCALATE},
        ActorKind.VERIFICATION: frozenset(
            {
                WorkflowEvent.VERIFICATION_PASSED,
                WorkflowEvent.VERIFICATION_FAILED,
                WorkflowEvent.COMPENSATION_REQUIRED,
                WorkflowEvent.COMPENSATION_VERIFIED,
                WorkflowEvent.ESCALATE,
            }
        ),
        ActorKind.COMPENSATION_APPROVAL: frozenset(
            {WorkflowEvent.COMPENSATION_APPROVED, WorkflowEvent.ESCALATE}
        ),
    }
)
"""Which actor kinds may apply which events. Fixture events also need the
service to be composed with ``allow_fixture_events`` (local deterministic).
The S07 orchestrator (D1) may apply exactly the three agent-produced events
and escalation; never policy, approval, dispatch, verification, or
compensation events. The S08 policy and approval actors (H2) hold only their
own outcome events plus escalation, and only through dedicated methods."""


@dataclass(frozen=True)
class Actor:
    """An event producer. Human and service actors are verified principals."""

    kind: ActorKind
    actor_id: str


SYSTEM_ACTOR = Actor(ActorKind.SYSTEM, "workflow-engine")
ORCHESTRATOR_ACTOR = Actor(ActorKind.ORCHESTRATOR, "orchestrator")
"""The single S07 orchestrator actor; any other orchestrator identity is refused."""
POLICY_ACTOR = Actor(ActorKind.POLICY, "policy-engine")
"""The single S08 policy actor (H2): policy outcome events only."""
APPROVAL_ACTOR = Actor(ActorKind.APPROVAL, "approval-service")
"""The single S08 approval actor (H2): approval-state events only, applied
only after a verified human decision. It holds no human authority itself."""
DISPATCH_ACTOR = Actor(ActorKind.DISPATCH, "dispatch-service")
"""The single S09 dispatch actor (A2): dispatch events and escalation only,
applied only through ``dispatch_transition`` after the dispatch gate."""
VERIFICATION_ACTOR = Actor(ActorKind.VERIFICATION, "verification-service")
"""The single S11 verification actor: verification and compensation outcome
events only, each with the signed evidence or decision that justifies it."""
COMPENSATION_APPROVAL_ACTOR = Actor(
    ActorKind.COMPENSATION_APPROVAL, "compensation-approval-service"
)
"""The single S11 compensation approval actor: ``COMPENSATION_APPROVED`` and
escalation only, applied only after a verified human's compensation decision."""
_DEDICATED_KINDS = frozenset(
    {
        ActorKind.POLICY,
        ActorKind.APPROVAL,
        ActorKind.DISPATCH,
        ActorKind.VERIFICATION,
        ActorKind.COMPENSATION_APPROVAL,
    }
)
_S11_KINDS = frozenset({ActorKind.VERIFICATION, ActorKind.COMPENSATION_APPROVAL})


class AuditEventType(StrEnum):
    """Workflow audit event types (FR-08). Future producers reuse these."""

    WORKFLOW_CREATED = "workflow_created"
    DUPLICATE_SIGNAL = "duplicate_signal"
    TRANSITION_APPLIED = "transition_applied"
    TRANSITION_REJECTED = "transition_rejected"
    DISPATCH_INTENT_RECORDED = "dispatch_intent_recorded"
    DISPATCH_ATTEMPT_FAILED = "dispatch_attempt_failed"
    DISPATCH_RECOVERED = "dispatch_recovered"
    AGENT_STEP_RECORDED = "agent_step_recorded"
    AGENT_STEP_FAILED = "agent_step_failed"
    UNTRUSTED_INSTRUCTION_FLAGGED = "untrusted_instruction_flagged"
    POLICY_DECISION_RECORDED = "policy_decision_recorded"
    APPROVAL_RECORDED = "approval_recorded"
    APPROVAL_REFUSED = "approval_refused"
    # S09 dispatch and callbacks.
    DISPATCH_AUTHORIZED = "dispatch_authorized"
    DISPATCH_REFUSED = "dispatch_refused"
    DISPATCH_STEP_COMPLETED = "dispatch_step_completed"
    DISPATCH_LATE_RESULT = "dispatch_late_result"
    CALLBACK_ACCEPTED = "callback_accepted"
    CALLBACK_REFUSED = "callback_refused"
    # S11 verification and compensation.
    VERIFICATION_RECORDED = "verification_recorded"
    COMPENSATION_PLAN_RECORDED = "compensation_plan_recorded"


class AuditReason(StrEnum):
    """Sanitized reason codes carried by audit events."""

    INVALID_TRANSITION = "invalid_transition"
    TERMINAL_STATE = "terminal_state"
    VERSION_CONFLICT = "version_conflict"
    EVENT_NOT_PERMITTED = "event_not_permitted"
    DUPLICATE_SOURCE_EVENT = "duplicate_source_event"
    TIMEOUT = "timeout"
    TRANSIENT_FAILURE = "transient_failure"
    PERMANENT_FAILURE = "permanent_failure"
    RETRIES_EXHAUSTED = "retries_exhausted"
    ADAPTER_ERROR = "adapter_error"
    RECOVERY_RESUMED = "recovery_resumed"
    RECOVERY_INTENT_MISSING = "recovery_intent_missing"
    RECOVERY_INTENT_CONFLICT = "recovery_intent_conflict"
    PLAN_MISSING = "plan_missing"
    AGENT_INVALID_OUTPUT = "agent_invalid_output"
    AGENT_FORGED_AUTHORITY = "agent_forged_authority"
    AGENT_BUDGET_EXCEEDED = "agent_budget_exceeded"
    AGENT_TIMEOUT = "agent_timeout"
    AGENT_ERROR = "agent_error"
    WORKFLOW_BUDGET_EXCEEDED = "workflow_budget_exceeded"
    TRIAGE_SERVICE_MISMATCH = "triage_service_mismatch"
    CONTEXT_CITATION_INVALID = "context_citation_invalid"
    PLAN_OUT_OF_CATALOG = "plan_out_of_catalog"
    PLAN_INVALID_PARAMETERS = "plan_invalid_parameters"
    PLAN_TARGET_UNRESOLVED = "plan_target_unresolved"
    PLAN_TARGET_TYPE_MISMATCH = "plan_target_type_mismatch"
    ORCHESTRATION_CANCELLED = "orchestration_cancelled"
    # S08 policy stage.
    POLICY_TARGET_REJECTED = "policy_target_rejected"
    POLICY_ERROR = "policy_error"
    POLICY_DENIED_ACTION = "policy_denied_action"
    POLICY_RISK_CEILING = "policy_risk_ceiling"
    POLICY_CHANGED = "policy_changed"
    DECISION_INTEGRITY_FAILED = "decision_integrity_failed"
    ADVISORY_ESCALATION = "advisory_escalation"
    # S08 approvals.
    APPROVAL_NOT_PENDING = "approval_not_pending"
    APPROVAL_BINDING_MISMATCH = "approval_binding_mismatch"
    APPROVAL_DUPLICATE = "approval_duplicate"
    APPROVAL_EXPIRED = "approval_expired"
    APPROVAL_INTEGRITY_FAILED = "approval_integrity_failed"
    APPROVAL_POLICY_CHANGED = "approval_policy_changed"
    APPROVAL_TARGET_CHANGED = "approval_target_changed"
    APPROVER_INELIGIBLE = "approver_ineligible"
    APPROVER_NOT_INDEPENDENT = "approver_not_independent"
    HUMAN_ONLY_OPERATION = "human_only_operation"
    APPROVAL_UNAUTHORIZED = "approval_unauthorized"
    # S09 dispatch.
    DISPATCH_UNGOVERNED = "dispatch_ungoverned"
    DISPATCH_PLAN_INVALID = "dispatch_plan_invalid"
    DISPATCH_CATALOG_CHANGED = "dispatch_catalog_changed"
    DISPATCH_TARGET_REJECTED = "dispatch_target_rejected"
    DISPATCH_COMPENSATION_NOT_SUPPORTED = "dispatch_compensation_not_supported"
    DISPATCH_AUTHORIZATION_INVALID = "dispatch_authorization_invalid"
    DISPATCH_INTEGRITY_UNAVAILABLE = "dispatch_integrity_unavailable"
    DISPATCH_CANCELLED = "dispatch_cancelled"
    FLOW_NOT_ALLOWLISTED = "flow_not_allowlisted"
    FLOW_CONFIG_UNAVAILABLE = "flow_config_unavailable"
    FLOW_AUTH_FAILED = "flow_auth_failed"
    PROVIDER_REJECTED = "provider_rejected"
    PROVIDER_CONFLICT = "provider_conflict"
    PROVIDER_REDIRECT_REFUSED = "provider_redirect_refused"
    PROVIDER_RESPONSE_INVALID = "provider_response_invalid"
    PROVIDER_REPORTED_FAILURE = "provider_reported_failure"
    # S09 callbacks.
    CALLBACK_TIMEOUT = "callback_timeout"
    CALLBACK_SCHEMA_INVALID = "callback_schema_invalid"
    CALLBACK_STALE = "callback_stale"
    CALLBACK_REPLAYED = "callback_replayed"
    CALLBACK_TOKEN_INVALID = "callback_token_invalid"
    CALLBACK_NOT_AWAITING = "callback_not_awaiting"
    # S10-C1: live authority foundation (reason codes only; no transitions).
    LIVE_AUTHORIZATION_INVALID = "live_authorization_invalid"
    LIVE_BUDGET_EXHAUSTED = "live_budget_exhausted"
    LIVE_PROVIDER_FAILED = "live_provider_failed"
    LIVE_INVENTORY_UNVALIDATED = "live_inventory_unvalidated"
    LIVE_MODE_REFUSED = "live_mode_refused"
    # S11 verification, compensation, and recovery.
    VERIFICATION_CHECK_FAILED = "verification_check_failed"
    VERIFICATION_OBSERVATION_UNAVAILABLE = "verification_observation_unavailable"
    VERIFICATION_OBSERVATION_INVALID = "verification_observation_invalid"
    VERIFICATION_AGENT_DISAGREED = "verification_agent_disagreed"
    VERIFICATION_RECORD_INVALID = "verification_record_invalid"
    BASELINE_UNAVAILABLE = "baseline_unavailable"
    BASELINE_INVALID = "baseline_invalid"
    COMPENSATION_ESCALATE_ONLY = "compensation_escalate_only"
    COMPENSATION_PLAN_INVALID = "compensation_plan_invalid"
    COMPENSATION_STATE_CONFLICT = "compensation_state_conflict"
    COMPENSATION_REJECTED = "compensation_rejected"
    COMPENSATION_APPROVAL_EXPIRED = "compensation_approval_expired"
    COMPENSATION_NOT_APPROVED = "compensation_not_approved"
    COMPENSATION_SYNC_REQUIRED = "compensation_sync_required"
    COMPENSATION_VERIFICATION_FAILED = "compensation_verification_failed"


AGENT_FAILURE_REASONS = frozenset(
    {
        AuditReason.AGENT_INVALID_OUTPUT,
        AuditReason.AGENT_FORGED_AUTHORITY,
        AuditReason.AGENT_BUDGET_EXCEEDED,
        AuditReason.AGENT_TIMEOUT,
        AuditReason.AGENT_ERROR,
        AuditReason.WORKFLOW_BUDGET_EXCEEDED,
        AuditReason.TRIAGE_SERVICE_MISMATCH,
        AuditReason.CONTEXT_CITATION_INVALID,
        AuditReason.PLAN_OUT_OF_CATALOG,
        AuditReason.PLAN_INVALID_PARAMETERS,
        AuditReason.PLAN_TARGET_UNRESOLVED,
        AuditReason.PLAN_TARGET_TYPE_MISMATCH,
        # S10-C2: a live model call refused by the C1 gate or failed at the
        # provider. Fixed C1 reason codes only; no provider text.
        AuditReason.LIVE_AUTHORIZATION_INVALID,
        AuditReason.LIVE_BUDGET_EXHAUSTED,
        AuditReason.LIVE_PROVIDER_FAILED,
    }
)
"""Sanitized reasons an agent step may be rejected or fail with (S07, S10)."""


class SignalKind(StrEnum):
    """Operational signal kinds accepted at intake (FR-01)."""

    ALERT = "alert"
    INCIDENT = "incident"
    TICKET = "ticket"


class Severity(StrEnum):
    """Signal severity."""

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


_SOURCE_EVENT_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}")
_IDEMPOTENCY_KEY = re.compile(r"[A-Za-z0-9_-]{8,64}")
_HASH = re.compile(r"[0-9a-f]{64}")
MAX_TITLE_CHARS = 120  # Within the API's 128-character string limit.
SIGNAL_FIELDS = frozenset(
    {"kind", "source", "source_event_id", "title", "severity", "service"}
)


class WorkflowError(Exception):
    """Base for sanitized workflow errors; ``code`` is safe to return."""

    code = "workflow_error"

    def __init__(self, message: str | None = None) -> None:
        super().__init__(message or self.code)


class SignalInvalid(WorkflowError):
    """The signal failed validation."""

    code = "invalid_signal"


class WorkflowNotFound(WorkflowError):
    """The workflow does not exist in the caller's tenant."""

    code = "not_found"


class InvalidTransition(WorkflowError):
    """The event is not declared for the workflow's current state."""

    code = "invalid_transition"


class VersionConflict(WorkflowError):
    """The expected version is stale or a competing update won."""

    code = "version_conflict"


class EventNotPermitted(WorkflowError):
    """This actor may not apply this event."""

    code = "event_not_permitted"


class IdempotencyConflict(WorkflowError):
    """A client key was reused with a different request."""

    code = "idempotency_key_conflict"


class ApprovalRefused(WorkflowError):
    """An approval attempt was refused; it was audited and recorded nothing.

    ``reason`` is a sanitized audit reason. The refusal may have committed a
    lifecycle consequence first (``EXPIRED`` or ``ESCALATED``).
    """

    code = "approval_refused"

    def __init__(self, reason: AuditReason) -> None:
        super().__init__(reason.value)
        self.reason = reason


@dataclass(frozen=True)
class IntakeSignal:
    """A validated operational signal (FR-01). Content is untrusted data."""

    kind: SignalKind
    source: str
    source_event_id: str
    title: str
    severity: Severity
    service: str

    @classmethod
    def parse(cls, fields: Mapping[str, object]) -> IntakeSignal:
        """Validate raw request fields into a signal.

        Args:
            fields: Exactly the six signal fields, as received.

        Returns:
            The validated signal.

        Raises:
            SignalInvalid: On any missing, extra, or invalid field.
        """
        if set(fields) != SIGNAL_FIELDS:
            raise SignalInvalid()
        values = {name: fields[name] for name in SIGNAL_FIELDS}
        if not all(isinstance(value, str) for value in values.values()):
            raise SignalInvalid()
        kind, severity = str(values["kind"]), str(values["severity"])
        source, event_id = str(values["source"]), str(values["source_event_id"])
        title, service = str(values["title"]), str(values["service"])
        if (
            kind not in {k.value for k in SignalKind}
            or severity not in {s.value for s in Severity}
            or not is_identifier(source)
            or not is_identifier(service)
            or _SOURCE_EVENT_ID.fullmatch(event_id) is None
            or not 0 < len(title) <= MAX_TITLE_CHARS
            or not title.isprintable()
            or title != title.strip()
        ):
            raise SignalInvalid()
        return cls(
            SignalKind(kind), source, event_id, title, Severity(severity), service
        )


@dataclass(frozen=True)
class WorkflowSnapshot:
    """A validated view of one persisted workflow."""

    workflow_id: str
    tenant_id: str
    state: WorkflowState
    version: int
    kind: SignalKind
    severity: Severity
    source: str
    source_event_id: str
    service: str
    title: str
    submitted_by: str
    submitter_kind: ActorKind
    plan_hash: str | None
    created_at: str
    updated_at: str

    def as_view(self) -> dict[str, object]:
        """Return the API view (no internal-only fields)."""
        return {
            "workflow_id": self.workflow_id,
            "tenant_id": self.tenant_id,
            "state": self.state.value,
            "version": self.version,
            "kind": self.kind.value,
            "severity": self.severity.value,
            "source": self.source,
            "source_event_id": self.source_event_id,
            "service": self.service,
            "title": self.title,
            "submitted_by": self.submitted_by,
            "submitter_kind": self.submitter_kind.value,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        }


@dataclass(frozen=True)
class AuditEvent:
    """A validated workflow audit event (no free text, no credentials)."""

    sequence: int
    tenant_id: str
    workflow_id: str
    event_type: AuditEventType
    actor_kind: ActorKind
    actor_id: str
    from_state: WorkflowState | None
    to_state: WorkflowState | None
    workflow_event: WorkflowEvent | None
    version: int
    reason: AuditReason | None
    correlation_id: str
    mode: Mode
    recorded_at: str

    def as_view(self) -> dict[str, object]:
        """Return the sanitized API and evidence view."""
        return {
            "sequence": self.sequence,
            "tenant_id": self.tenant_id,
            "workflow_id": self.workflow_id,
            "event_type": self.event_type.value,
            "actor_kind": self.actor_kind.value,
            "actor_id": self.actor_id,
            "from_state": self.from_state.value if self.from_state else None,
            "to_state": self.to_state.value if self.to_state else None,
            "workflow_event": (
                self.workflow_event.value if self.workflow_event else None
            ),
            "version": self.version,
            "reason": self.reason.value if self.reason else None,
            "correlation_id": self.correlation_id,
            "mode": self.mode.value,
            "recorded_at": self.recorded_at,
        }


@dataclass(frozen=True)
class IdempotencyRequest:
    """A client idempotency key plus the hash of the exact request (REL-03)."""

    key: str
    request_hash: str

    def __post_init__(self) -> None:
        if (
            not isinstance(self.key, str)
            or _IDEMPOTENCY_KEY.fullmatch(self.key) is None
            or not isinstance(self.request_hash, str)
            or _HASH.fullmatch(self.request_hash) is None
        ):
            raise WorkflowError("invalid_idempotency_key")


@dataclass(frozen=True)
class MutationResult:
    """The outcome of an API mutation, replayable for its client key."""

    status: int
    payload: Mapping[str, object]
    replayed: bool = False


@dataclass(frozen=True)
class RetentionPolicy:
    """Workflow audit retention (GOV-05), configurable per deployment.

    Expired duplicate-intake telemetry is purged for terminal workflows.
    The workflow and its lifecycle audit remain available for traceability.
    """

    retention_days: int = 365

    def __post_init__(self) -> None:
        if (
            isinstance(self.retention_days, bool)
            or not isinstance(self.retention_days, int)
            or not 1 <= self.retention_days <= 3650
        ):
            raise ValueError("retention_days must be an integer from 1 to 3650")


def workflow_id_for(tenant_id: str, source: str, source_event_id: str) -> str:
    """Derive the workflow ID from the tenant-scoped source event identity."""
    digest = hashlib.sha256(
        f"intake\x1f{tenant_id}\x1f{source}\x1f{source_event_id}".encode()
    ).hexdigest()
    return "wf-" + digest[:20]


def correlation_id_for(tenant_id: str, workflow_id: str) -> str:
    """Correlate every event of one workflow lifecycle."""
    digest = hashlib.sha256(
        f"corr\x1f{tenant_id}\x1f{workflow_id}".encode()
    ).hexdigest()
    return "corr-" + digest[:20]


def request_hash(method: str, path: str, body: Mapping[str, object] | None) -> str:
    """Hash the exact mutation request for client-key reuse detection."""
    canonical = json.dumps(
        {"method": method, "path": path, "body": dict(body or {})},
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _timestamp(value: object) -> str:
    if not isinstance(value, str):
        raise StoreCorrupted("Invalid timestamp")
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        raise StoreCorrupted("Invalid timestamp") from None
    if parsed.utcoffset() is None:
        raise StoreCorrupted("Invalid timestamp")
    return value


def _enum[T: StrEnum](kind: type[T], value: object) -> T:
    if not isinstance(value, str) or value not in {item.value for item in kind}:
        raise StoreCorrupted("Invalid persisted value")
    return kind(value)


def _optional_enum[T: StrEnum](kind: type[T], value: object) -> T | None:
    return None if value is None else _enum(kind, value)


def _identifier(value: object) -> str:
    if not isinstance(value, str) or not is_identifier(value):
        raise StoreCorrupted("Invalid persisted identifier")
    return value


def _version(value: object) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise StoreCorrupted("Invalid persisted version")
    return value


def snapshot_from_row(row: object) -> WorkflowSnapshot:
    """Validate a persisted workflow row; anything invalid is corruption."""
    if not isinstance(row, WorkflowRow):
        raise StoreCorrupted("Invalid workflow row")
    if not isinstance(row.title, str) or not 0 < len(row.title) <= MAX_TITLE_CHARS:
        raise StoreCorrupted("Invalid workflow title")
    if (
        not isinstance(row.source_event_id, str)
        or _SOURCE_EVENT_ID.fullmatch(row.source_event_id) is None
    ):
        raise StoreCorrupted("Invalid source event identifier")
    if row.plan_hash is not None and (
        not isinstance(row.plan_hash, str) or _HASH.fullmatch(row.plan_hash) is None
    ):
        raise StoreCorrupted("Invalid plan hash")
    workflow_id = _identifier(row.workflow_id)
    tenant_id = _identifier(row.tenant_id)
    source = _identifier(row.source)
    if workflow_id != workflow_id_for(tenant_id, source, row.source_event_id):
        raise StoreCorrupted("Workflow identity does not match its source event")
    return WorkflowSnapshot(
        workflow_id=workflow_id,
        tenant_id=tenant_id,
        state=_enum(WorkflowState, row.state),
        version=_version(row.version),
        kind=_enum(SignalKind, row.kind),
        severity=_enum(Severity, row.severity),
        source=source,
        source_event_id=row.source_event_id,
        service=_identifier(row.service),
        title=row.title,
        submitted_by=_identifier(row.submitted_by),
        submitter_kind=_enum(ActorKind, row.submitter_kind),
        plan_hash=row.plan_hash,
        created_at=_timestamp(row.created_at),
        updated_at=_timestamp(row.updated_at),
    )


def audit_from_row(row: object) -> AuditEvent:
    """Validate a persisted audit row; anything invalid is corruption."""
    if not isinstance(row, AuditEventRow):
        raise StoreCorrupted("Invalid audit row")
    sequence = row.sequence
    if isinstance(sequence, bool) or not isinstance(sequence, int) or sequence < 1:
        raise StoreCorrupted("Invalid audit sequence")
    return AuditEvent(
        sequence=sequence,
        tenant_id=_identifier(row.tenant_id),
        workflow_id=_identifier(row.workflow_id),
        event_type=_enum(AuditEventType, row.event_type),
        actor_kind=_enum(ActorKind, row.actor_kind),
        actor_id=_identifier(row.actor_id),
        from_state=_optional_enum(WorkflowState, row.from_state),
        to_state=_optional_enum(WorkflowState, row.to_state),
        workflow_event=_optional_enum(WorkflowEvent, row.workflow_event),
        version=_version(row.version),
        reason=_optional_enum(AuditReason, row.reason),
        correlation_id=_identifier(row.correlation_id),
        mode=_enum(Mode, row.mode),
        recorded_at=_timestamp(row.recorded_at),
    )


class AgentStepOutcome(StrEnum):
    """Outcome of one recorded agent step (S07)."""

    ACCEPTED = "accepted"
    REJECTED = "rejected"
    FAILED = "failed"


AGENT_ROLES = frozenset(
    {"triage", "context", "planning", "risk_policy", "verification"}
)
MAX_AGENT_OUTPUT_BYTES = 8192
MAX_AGENT_COUNTER = 10_000_000
_MODEL_LABEL = re.compile(r"[A-Za-z0-9][A-Za-z0-9._@:-]{0,63}")
_CATALOG_VERSION = re.compile(r"[a-z0-9][a-z0-9.-]{0,63}")

STEP_ROLE_FOR_STATE: Mapping[WorkflowState, str] = MappingProxyType(
    {
        WorkflowState.RECEIVED: "triage",
        WorkflowState.TRIAGED: "context",
        WorkflowState.CONTEXTUALIZED: "planning",
    }
)
"""The only lifecycle stages an agent step may complete in S07."""

STEP_EVENT_FOR_ROLE: Mapping[str, WorkflowEvent] = MappingProxyType(
    {
        "triage": WorkflowEvent.TRIAGE_COMPLETED,
        "context": WorkflowEvent.CONTEXT_COMPLETED,
        "planning": WorkflowEvent.PLAN_PROPOSED,
    }
)


@dataclass(frozen=True)
class AgentStepDraft:
    """An agent step the orchestrator asks the service to record."""

    agent_role: str
    attempt: int
    outcome: AgentStepOutcome
    reason: AuditReason | None
    output: Mapping[str, object] | None
    plan_hash: str | None
    catalog_version: str
    input_tokens: int
    output_tokens: int
    tool_calls: int
    latency_ms: int
    injection_flags: int
    model_label: str


@dataclass(frozen=True)
class AgentStep:
    """A validated, persisted agent-step record. Its output carries no authority."""

    step_seq: int
    tenant_id: str
    workflow_id: str
    agent_role: str
    attempt: int
    outcome: AgentStepOutcome
    reason: AuditReason | None
    output: Mapping[str, object] | None
    output_sha256: str | None
    plan_hash: str | None
    catalog_version: str
    input_tokens: int
    output_tokens: int
    tool_calls: int
    latency_ms: int
    injection_flags: int
    model_label: str
    mode: Mode
    recorded_at: str

    def as_view(self) -> dict[str, object]:
        """Return the sanitized evidence view."""
        return {
            "step_seq": self.step_seq,
            "tenant_id": self.tenant_id,
            "workflow_id": self.workflow_id,
            "agent_role": self.agent_role,
            "attempt": self.attempt,
            "outcome": self.outcome.value,
            "reason": self.reason.value if self.reason else None,
            "output": (
                json.loads(canonical_json(dict(self.output))) if self.output else None
            ),
            "output_sha256": self.output_sha256,
            "plan_hash": self.plan_hash,
            "catalog_version": self.catalog_version,
            "input_tokens": self.input_tokens,
            "output_tokens": self.output_tokens,
            "tool_calls": self.tool_calls,
            "latency_ms": self.latency_ms,
            "injection_flags": self.injection_flags,
            "model_label": self.model_label,
            "mode": self.mode.value,
            "recorded_at": self.recorded_at,
        }


def canonical_json(value: object) -> str:
    """Canonical JSON used for stored agent outputs and their digests."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _counter(value: object) -> int:
    if type(value) is not int or not 0 <= value <= MAX_AGENT_COUNTER:
        raise StoreCorrupted("Invalid agent step counter")
    return value


def agent_step_from_row(row: object) -> AgentStep:
    """Validate a persisted agent-step row; any defect fails closed."""
    if not isinstance(row, AgentStepRow):
        raise StoreCorrupted("Invalid agent step row")
    try:
        outcome = AgentStepOutcome(row.outcome)
        reason = None if row.reason is None else AuditReason(row.reason)
        mode = Mode(row.mode)
    except ValueError:
        raise StoreCorrupted("Invalid agent step row") from None
    if (
        type(row.step_seq) is not int
        or row.step_seq < 1
        or row.agent_role not in AGENT_ROLES
        or type(row.attempt) is not int
        or not 1 <= row.attempt <= 10
        or (outcome is AgentStepOutcome.ACCEPTED) != (reason is None)
        or (reason is not None and reason not in AGENT_FAILURE_REASONS)
        or not isinstance(row.catalog_version, str)
        or _CATALOG_VERSION.fullmatch(row.catalog_version) is None
        or not isinstance(row.model_label, str)
        or _MODEL_LABEL.fullmatch(row.model_label) is None
    ):
        raise StoreCorrupted("Invalid agent step row")
    output: Mapping[str, object] | None = None
    if outcome is AgentStepOutcome.ACCEPTED:
        if (
            not isinstance(row.output_json, str)
            or len(row.output_json.encode("utf-8")) > MAX_AGENT_OUTPUT_BYTES
            or row.output_sha256
            != hashlib.sha256(row.output_json.encode("utf-8")).hexdigest()
        ):
            raise StoreCorrupted("Invalid agent step output")
        try:
            parsed = json.loads(row.output_json)
        except ValueError:
            raise StoreCorrupted("Invalid agent step output") from None
        if not isinstance(parsed, dict) or canonical_json(parsed) != row.output_json:
            raise StoreCorrupted("Invalid agent step output")
        output = MappingProxyType(parsed)
    elif row.output_json is not None or row.output_sha256 is not None:
        raise StoreCorrupted("Rejected agent step carries output")
    if row.plan_hash is not None and (
        not isinstance(row.plan_hash, str)
        or _HASH.fullmatch(row.plan_hash) is None
        or row.agent_role != "planning"
        or outcome is not AgentStepOutcome.ACCEPTED
    ):
        raise StoreCorrupted("Invalid agent step plan hash")
    return AgentStep(
        step_seq=row.step_seq,
        tenant_id=_identifier(row.tenant_id),
        workflow_id=_identifier(row.workflow_id),
        agent_role=row.agent_role,
        attempt=row.attempt,
        outcome=outcome,
        reason=reason,
        output=output,
        output_sha256=row.output_sha256,
        plan_hash=row.plan_hash,
        catalog_version=row.catalog_version,
        input_tokens=_counter(row.input_tokens),
        output_tokens=_counter(row.output_tokens),
        tool_calls=_counter(row.tool_calls),
        latency_ms=_counter(row.latency_ms),
        injection_flags=_counter(row.injection_flags),
        model_label=row.model_label,
        mode=mode,
        recorded_at=_timestamp(row.recorded_at),
    )


# --- S08 policy decision and approval records ---------------------------------


class PlanKind(StrEnum):
    """What an approval binds to: the action plan or a compensation plan."""

    ACTION = "action"
    COMPENSATION = "compensation"


class PolicyOutcome(StrEnum):
    """Persisted policy stage outcome (FR-04)."""

    DENY = "deny"
    NO_ACTION = "no_action"
    APPROVAL_REQUIRED = "approval_required"
    TARGET_REJECTED = "target_rejected"
    POLICY_ERROR = "policy_error"


class ApprovalDecision(StrEnum):
    """A human approver's decision (FR-05)."""

    APPROVE = "approve"
    REJECT = "reject"


DECISION_RECORD_TYPE = "track2.policy-decision.v1"
APPROVAL_RECORD_TYPE = "track2.approval.v1"
BASELINE_RECORD_TYPE = "track2.target-baseline.v1"
"""S11: the signed pre-dispatch observation of one action step's target."""
COMPENSATION_PLAN_RECORD_TYPE = "track2.compensation-plan.v1"
"""S11: the signed compensation plan (steps with parameters) a decision binds."""
VERIFICATION_RECORD_TYPE = "track2.verification-result.v1"
"""S11: the signed result of one verification phase."""
S11_RECORD_KINDS = frozenset(
    {"baseline_observed", "compensation_plan", "verification_result"}
)
"""Dispatch-record kinds S11 writes outside the dispatch attempt machinery."""
APPROVER_ROLE = "approver"
MAX_REQUIRED_APPROVALS = 3
MAX_BINDING_STEPS = 5
_POLICY_VERSION = re.compile(r"[a-z0-9][a-z0-9.-]{0,63}")
_STEP_ID = re.compile(r"s[1-5]")
_ACTION = re.compile(r"[a-z][a-z0-9_]{0,47}")
_RISK_CLASSES = ("none", "low", "medium", "high")
_TARGET_REASONS = frozenset(
    {
        "cross_tenant",
        "resource_not_found",
        "ownership_ambiguous",
        "ownership_conflict",
        "out_of_scope",
        "stale_resource",
        "version_mismatch",
        "authority_source_unavailable",
        "policy_unavailable",
        "malformed_context",
        "target_action_mismatch",
        "plan_target_mismatch",
    }
)
_ERROR_REASONS = frozenset(
    {
        "rules_unavailable",
        "rules_invalid",
        "catalog_version_unknown",
        "plan_record_invalid",
        "engine_error",
    }
)
DECISION_REASONS: Mapping[PolicyOutcome, frozenset[str | None]] = MappingProxyType(
    {
        PolicyOutcome.DENY: frozenset(
            {
                AuditReason.POLICY_DENIED_ACTION.value,
                AuditReason.POLICY_RISK_CEILING.value,
            }
        ),
        PolicyOutcome.NO_ACTION: frozenset({None}),
        PolicyOutcome.APPROVAL_REQUIRED: frozenset({None}),
        PolicyOutcome.TARGET_REJECTED: frozenset(_TARGET_REASONS),
        PolicyOutcome.POLICY_ERROR: frozenset(_ERROR_REASONS),
    }
)
"""Sanitized reason codes a decision record may carry, per outcome."""

DECIDED_OUTCOMES = frozenset(
    {PolicyOutcome.DENY, PolicyOutcome.NO_ACTION, PolicyOutcome.APPROVAL_REQUIRED}
)
"""Outcomes reached by the deterministic engine (the rest escalate)."""


def record_canonical(record_type: str, fields: Mapping[str, object]) -> bytes:
    """Canonical, unambiguous encoding of a signed record (S08).

    JSON with sorted keys, no whitespace, ASCII-only escaping, no NaN, and a
    record-type domain separator, so no two distinct records encode equally
    and a decision encoding can never verify as an approval.
    """
    return json.dumps(
        {"record_type": record_type, "fields": dict(fields)},
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    ).encode("ascii")


def decision_id_for(
    tenant_id: str, workflow_id: str, plan_kind: PlanKind, plan_hash: str
) -> str:
    """Deterministic decision identity: one decision per plan and kind."""
    digest = hashlib.sha256(
        f"decision\x1f{tenant_id}\x1f{workflow_id}\x1f{plan_kind.value}\x1f{plan_hash}".encode()
    ).hexdigest()
    return "pd-" + digest[:24]


def approval_id_for(decision_id: str, approver_id: str) -> str:
    """Deterministic approval identity: one decision per approver per plan."""
    digest = hashlib.sha256(
        f"approval\x1f{decision_id}\x1f{approver_id}".encode()
    ).hexdigest()
    return "ap-" + digest[:24]


@dataclass(frozen=True)
class BindingStep:
    """One plan step an approval binds to (action, target, target version)."""

    step_id: str
    action: str
    target: str
    target_version: int

    def as_record(self) -> dict[str, object]:
        """Canonical form."""
        return {
            "step_id": self.step_id,
            "action": self.action,
            "target": self.target,
            "target_version": self.target_version,
        }


@dataclass(frozen=True)
class DecisionStep:
    """One evaluated plan step: binding plus the catalog risk class."""

    step_id: str
    action: str
    target: str
    target_version: int
    risk_class: str

    def binding(self) -> BindingStep:
        """The approval binding of this step."""
        return BindingStep(self.step_id, self.action, self.target, self.target_version)

    def as_record(self) -> dict[str, object]:
        """Canonical form."""
        return {**self.binding().as_record(), "risk_class": self.risk_class}


@dataclass(frozen=True)
class PolicyDecisionRecord:
    """A validated, append-only policy decision record (S08, FR-04)."""

    decision_id: str
    tenant_id: str
    workflow_id: str
    plan_kind: PlanKind
    plan_hash: str
    plan_version: int
    outcome: PolicyOutcome
    reason: str | None
    scope_policy_version: str | None
    decision_policy_version: str | None
    catalog_version: str
    plan_risk: str
    required_approvals: int
    approver_role: str | None
    steps: tuple[DecisionStep, ...]
    decided_at: str
    expires_at: str | None
    decision_digest: str
    decision_mac: str
    mode: Mode

    def signed_fields(self) -> dict[str, object]:
        """Every field bound by the digest and MAC (all but those two)."""
        return {
            "decision_id": self.decision_id,
            "tenant_id": self.tenant_id,
            "workflow_id": self.workflow_id,
            "plan_kind": self.plan_kind.value,
            "plan_hash": self.plan_hash,
            "plan_version": self.plan_version,
            "outcome": self.outcome.value,
            "reason": self.reason,
            "scope_policy_version": self.scope_policy_version,
            "decision_policy_version": self.decision_policy_version,
            "catalog_version": self.catalog_version,
            "plan_risk": self.plan_risk,
            "required_approvals": self.required_approvals,
            "approver_role": self.approver_role,
            "steps": [step.as_record() for step in self.steps],
            "decided_at": self.decided_at,
            "expires_at": self.expires_at,
            "mode": self.mode.value,
        }

    def binding(self) -> tuple[BindingStep, ...]:
        """The exact steps an approval for this decision must name."""
        return tuple(step.binding() for step in self.steps)

    def as_view(self) -> dict[str, object]:
        """Sanitized evidence view (the MAC is never shown)."""
        return {**self.signed_fields(), "decision_digest": self.decision_digest}

    def to_row(self) -> PolicyDecisionRow:
        """Persisted form."""
        return PolicyDecisionRow(
            decision_id=self.decision_id,
            tenant_id=self.tenant_id,
            workflow_id=self.workflow_id,
            plan_kind=self.plan_kind.value,
            plan_hash=self.plan_hash,
            plan_version=self.plan_version,
            outcome=self.outcome.value,
            reason=self.reason,
            scope_policy_version=self.scope_policy_version,
            decision_policy_version=self.decision_policy_version,
            catalog_version=self.catalog_version,
            plan_risk=self.plan_risk,
            required_approvals=self.required_approvals,
            approver_role=self.approver_role,
            steps_json=canonical_json([s.as_record() for s in self.steps]),
            decided_at=self.decided_at,
            expires_at=self.expires_at,
            decision_digest=self.decision_digest,
            decision_mac=self.decision_mac,
            mode=self.mode.value,
        )


def decision_digest_of(fields: Mapping[str, object]) -> str:
    """SHA-256 of the canonical decision record (keyless structural check)."""
    return hashlib.sha256(record_canonical(DECISION_RECORD_TYPE, fields)).hexdigest()


@dataclass(frozen=True)
class ApprovalRecord:
    """A validated, append-only human approval record (S08, FR-05).

    It is evidence of a decision a verified human made; it is never authority
    on its own. Authority is re-established by current application checks.
    """

    approval_seq: int
    approval_id: str
    tenant_id: str
    workflow_id: str
    decision_id: str
    plan_kind: PlanKind
    plan_hash: str
    plan_version: int
    steps: tuple[BindingStep, ...]
    approver_id: str
    decision: ApprovalDecision
    expires_at: str
    scope_policy_version: str
    decision_policy_version: str
    recorded_at: str
    approval_mac: str
    mode: Mode

    def signed_fields(self) -> dict[str, object]:
        """Every field bound by the MAC (all but the store sequence and MAC)."""
        return {
            "approval_id": self.approval_id,
            "tenant_id": self.tenant_id,
            "workflow_id": self.workflow_id,
            "decision_id": self.decision_id,
            "plan_kind": self.plan_kind.value,
            "plan_hash": self.plan_hash,
            "plan_version": self.plan_version,
            "steps": [step.as_record() for step in self.steps],
            "approver_id": self.approver_id,
            "decision": self.decision.value,
            "expires_at": self.expires_at,
            "scope_policy_version": self.scope_policy_version,
            "decision_policy_version": self.decision_policy_version,
            "recorded_at": self.recorded_at,
            "mode": self.mode.value,
        }

    def as_view(self) -> dict[str, object]:
        """Sanitized evidence view (the MAC is never shown)."""
        return {"approval_seq": self.approval_seq, **self.signed_fields()}

    def to_row(self) -> ApprovalRow:
        """Persisted form."""
        return ApprovalRow(
            approval_seq=self.approval_seq,
            approval_id=self.approval_id,
            tenant_id=self.tenant_id,
            workflow_id=self.workflow_id,
            decision_id=self.decision_id,
            plan_kind=self.plan_kind.value,
            plan_hash=self.plan_hash,
            plan_version=self.plan_version,
            steps_json=canonical_json([s.as_record() for s in self.steps]),
            approver_id=self.approver_id,
            decision=self.decision.value,
            expires_at=self.expires_at,
            scope_policy_version=self.scope_policy_version,
            decision_policy_version=self.decision_policy_version,
            recorded_at=self.recorded_at,
            approval_mac=self.approval_mac,
            mode=self.mode.value,
        )


def _hash(value: object, what: str) -> str:
    if not isinstance(value, str) or _HASH.fullmatch(value) is None:
        raise StoreCorrupted(f"Invalid {what}")
    return value


def _policy_version(value: object) -> str:
    if not isinstance(value, str) or _POLICY_VERSION.fullmatch(value) is None:
        raise StoreCorrupted("Invalid policy version")
    return value


def _optional_policy_version(value: object) -> str | None:
    return None if value is None else _policy_version(value)


def _steps_json(raw: object, *, with_risk: bool) -> list[dict[str, object]]:
    if not isinstance(raw, str):
        raise StoreCorrupted("Invalid steps")
    try:
        parsed = json.loads(raw)
    except ValueError:
        raise StoreCorrupted("Invalid steps") from None
    keys = {"step_id", "action", "target", "target_version"}
    if with_risk:
        keys = keys | {"risk_class"}
    if (
        not isinstance(parsed, list)
        or not 1 <= len(parsed) <= MAX_BINDING_STEPS
        or canonical_json(parsed) != raw
    ):
        raise StoreCorrupted("Invalid steps")
    seen: set[str] = set()
    for item in parsed:
        if (
            not isinstance(item, dict)
            or set(item) != keys
            or not isinstance(item["step_id"], str)
            or _STEP_ID.fullmatch(item["step_id"]) is None
            or item["step_id"] in seen
            or not isinstance(item["action"], str)
            or _ACTION.fullmatch(item["action"]) is None
            or not is_identifier(item["target"])
            or type(item["target_version"]) is not int
            or not 0 <= item["target_version"] < 2**31
            or (with_risk and item["risk_class"] not in _RISK_CLASSES)
        ):
            raise StoreCorrupted("Invalid steps")
        seen.add(item["step_id"])
    return parsed


def policy_decision_from_row(row: object) -> PolicyDecisionRecord:
    """Validate a persisted decision row, including its digest (fail closed).

    The MAC is checked for shape here; its key-based verification belongs to
    the S08 policy and approval modules.
    """
    if not isinstance(row, PolicyDecisionRow):
        raise StoreCorrupted("Invalid policy decision row")
    plan_kind = _enum(PlanKind, row.plan_kind)
    outcome = _enum(PolicyOutcome, row.outcome)
    mode = _enum(Mode, row.mode)
    required = row.required_approvals
    if (
        row.reason not in DECISION_REASONS[outcome]
        or not isinstance(row.catalog_version, str)
        or _CATALOG_VERSION.fullmatch(row.catalog_version) is None
        or row.plan_risk not in _RISK_CLASSES
        or type(required) is not int
        or not 0 <= required <= MAX_REQUIRED_APPROVALS
        or (outcome is PolicyOutcome.APPROVAL_REQUIRED) != (required >= 1)
        or (outcome is PolicyOutcome.APPROVAL_REQUIRED) != (row.expires_at is not None)
        or (outcome is PolicyOutcome.APPROVAL_REQUIRED)
        != (row.approver_role == APPROVER_ROLE)
        or (row.approver_role is not None and row.approver_role != APPROVER_ROLE)
    ):
        raise StoreCorrupted("Invalid policy decision row")
    if outcome in DECIDED_OUTCOMES:
        # A real decision always names the exact policy versions it used.
        _policy_version(row.scope_policy_version)
        _policy_version(row.decision_policy_version)
    steps = _steps_json(row.steps_json, with_risk=True)
    record = PolicyDecisionRecord(
        decision_id=_identifier(row.decision_id),
        tenant_id=_identifier(row.tenant_id),
        workflow_id=_identifier(row.workflow_id),
        plan_kind=plan_kind,
        plan_hash=_hash(row.plan_hash, "plan hash"),
        plan_version=_version(row.plan_version),
        outcome=outcome,
        reason=row.reason,
        scope_policy_version=_optional_policy_version(row.scope_policy_version),
        decision_policy_version=_optional_policy_version(row.decision_policy_version),
        catalog_version=row.catalog_version,
        plan_risk=row.plan_risk,
        required_approvals=required,
        approver_role=row.approver_role,
        steps=tuple(
            DecisionStep(
                str(s["step_id"]),
                str(s["action"]),
                str(s["target"]),
                int(str(s["target_version"])),
                str(s["risk_class"]),
            )
            for s in steps
        ),
        decided_at=_timestamp(row.decided_at),
        expires_at=None if row.expires_at is None else _timestamp(row.expires_at),
        decision_digest=_hash(row.decision_digest, "decision digest"),
        decision_mac=_hash(row.decision_mac, "decision MAC"),
        mode=mode,
    )
    if record.decision_id != decision_id_for(
        record.tenant_id, record.workflow_id, plan_kind, record.plan_hash
    ):
        raise StoreCorrupted("Decision identity does not match its binding")
    if record.decision_digest != decision_digest_of(record.signed_fields()):
        raise StoreCorrupted("Decision digest mismatch")
    if record.expires_at is not None and datetime.fromisoformat(
        record.expires_at
    ) <= datetime.fromisoformat(record.decided_at):
        raise StoreCorrupted("Decision expiry precedes the decision")
    return record


def approval_from_row(row: object) -> ApprovalRecord:
    """Validate a persisted approval row (shape and identity; fail closed)."""
    if not isinstance(row, ApprovalRow):
        raise StoreCorrupted("Invalid approval row")
    sequence = row.approval_seq
    if type(sequence) is not int or sequence < 1:
        raise StoreCorrupted("Invalid approval sequence")
    steps = _steps_json(row.steps_json, with_risk=False)
    record = ApprovalRecord(
        approval_seq=sequence,
        approval_id=_identifier(row.approval_id),
        tenant_id=_identifier(row.tenant_id),
        workflow_id=_identifier(row.workflow_id),
        decision_id=_identifier(row.decision_id),
        plan_kind=_enum(PlanKind, row.plan_kind),
        plan_hash=_hash(row.plan_hash, "plan hash"),
        plan_version=_version(row.plan_version),
        steps=tuple(
            BindingStep(
                str(s["step_id"]),
                str(s["action"]),
                str(s["target"]),
                int(str(s["target_version"])),
            )
            for s in steps
        ),
        approver_id=_identifier(row.approver_id),
        decision=_enum(ApprovalDecision, row.decision),
        expires_at=_timestamp(row.expires_at),
        scope_policy_version=_policy_version(row.scope_policy_version),
        decision_policy_version=_policy_version(row.decision_policy_version),
        recorded_at=_timestamp(row.recorded_at),
        approval_mac=_hash(row.approval_mac, "approval MAC"),
        mode=_enum(Mode, row.mode),
    )
    if record.approval_id != approval_id_for(record.decision_id, record.approver_id):
        raise StoreCorrupted("Approval identity does not match its binding")
    return record


@dataclass(frozen=True)
class ApprovalContext:
    """What an approval evaluation sees inside the approval transaction."""

    snapshot: WorkflowSnapshot
    decision: PolicyDecisionRecord | None
    approvals: tuple[ApprovalRecord, ...]
    now: str


@dataclass(frozen=True)
class ApprovalVerdict:
    """The approval domain's verdict, applied atomically by the service.

    Exactly one of ``record`` (a verified human decision to append) or
    ``refusal`` (an audited refusal) is set. ``event`` is the approval-state
    consequence, if any.
    """

    record: ApprovalRecord | None
    refusal: AuditReason | None
    event: WorkflowEvent | None
    reason: AuditReason | None
    outcome: str
    approvals_recorded: int
    approvals_required: int


_APPROVAL_OUTCOMES = frozenset({"recorded", "granted", "rejected"})
_APPROVAL_PAYLOAD_KEYS = frozenset({"workflow", "approval"})
_APPROVAL_VIEW_KEYS = frozenset(
    {
        "approval_id",
        "decision",
        "outcome",
        "approvals_recorded",
        "approvals_required",
    }
)


_PARTICIPATION_WINDOW = timedelta(seconds=60)


class WorkflowService:
    """Durable workflow business logic over the store port."""

    def __init__(
        self,
        store: WorkflowStore,
        *,
        mode: Mode,
        clock: Clock,
        allow_fixture_events: bool = False,
        retention: RetentionPolicy | None = None,
    ) -> None:
        """Create the service.

        Args:
            store: Durable store port.
            mode: Execution mode recorded in every audit event.
            clock: Injected time source.
            allow_fixture_events: Accept trusted fixture events (local
                deterministic composition only).
            retention: Audit retention policy; defaults to 365 days.
        """
        if not isinstance(mode, Mode):
            raise TypeError("mode must be a Mode")
        if allow_fixture_events is not False and mode is not Mode.DETERMINISTIC:
            raise ValueError("Fixture events are permitted only in deterministic mode")
        self.store = store
        self._mode = mode
        self._clock = clock
        self._allow_fixture = allow_fixture_events is True
        self.retention = retention if retention is not None else RetentionPolicy()

    # --- intake --------------------------------------------------------------

    def submit_signal(
        self,
        submitter: Actor,
        tenant_id: str,
        signal: IntakeSignal,
        idempotency: IdempotencyRequest,
    ) -> MutationResult:
        """Create one workflow per tenant source event, idempotently (FR-01).

        Args:
            submitter: The authenticated human or machine submitter.
            tenant_id: The submitter's tenant (from the verified principal).
            signal: The validated signal.
            idempotency: The client key and request hash.

        Returns:
            201 for a new workflow, 200 for a duplicate source event, or the
            stored outcome (``replayed``) for a repeated client key.

        Raises:
            IdempotencyConflict: If the key was used for a different request.
            StoreUnavailable: If persistence fails; nothing is committed.
        """
        self._require_principal_actor(submitter)
        now = self._now()
        operation = "signal.submit"
        workflow_id = workflow_id_for(tenant_id, signal.source, signal.source_event_id)
        with self.store.transaction() as tx:
            replay = self._replay(
                tx, tenant_id, submitter, operation, idempotency, workflow_id
            )
            if replay is not None:
                return replay
            existing = tx.workflow_by_source(
                tenant_id, signal.source, signal.source_event_id
            )
            if existing is not None:
                snapshot = snapshot_from_row(existing)
                self._audit(
                    tx,
                    snapshot.tenant_id,
                    snapshot.workflow_id,
                    AuditEventType.DUPLICATE_SIGNAL,
                    submitter,
                    version=snapshot.version,
                    reason=AuditReason.DUPLICATE_SOURCE_EVENT,
                    now=now,
                )
                result = MutationResult(
                    200, self._intake_payload(snapshot, created=False)
                )
            else:
                row = WorkflowRow(
                    workflow_id=workflow_id,
                    tenant_id=tenant_id,
                    state=WorkflowState.RECEIVED.value,
                    version=1,
                    kind=signal.kind.value,
                    severity=signal.severity.value,
                    source=signal.source,
                    source_event_id=signal.source_event_id,
                    service=signal.service,
                    title=signal.title,
                    submitted_by=submitter.actor_id,
                    submitter_kind=submitter.kind.value,
                    plan_hash=None,
                    created_at=now,
                    updated_at=now,
                )
                snapshot = snapshot_from_row(row)
                tx.insert_workflow(row)
                self._audit(
                    tx,
                    tenant_id,
                    workflow_id,
                    AuditEventType.WORKFLOW_CREATED,
                    submitter,
                    to_state=WorkflowState.RECEIVED,
                    version=1,
                    now=now,
                )
                result = MutationResult(
                    201, self._intake_payload(snapshot, created=True)
                )
            self._store_outcome(
                tx, tenant_id, submitter, operation, idempotency, result
            )
            return result

    # --- reads ---------------------------------------------------------------

    def get(self, tenant_id: str, workflow_id: str) -> WorkflowSnapshot:
        """Return the tenant's workflow or raise ``WorkflowNotFound``."""
        with self.store.transaction() as tx:
            row = tx.workflow(tenant_id, workflow_id)
        if row is None:
            raise WorkflowNotFound()
        snapshot = snapshot_from_row(row)
        if snapshot.tenant_id != tenant_id or snapshot.workflow_id != workflow_id:
            raise StoreCorrupted("Workflow row does not match its key")
        return snapshot

    def list(self, tenant_id: str) -> tuple[WorkflowSnapshot, ...]:
        """Return the tenant's workflows, failing closed on any foreign row."""
        snapshots = tuple(
            snapshot_from_row(r) for r in self.store.list_workflows(tenant_id)
        )
        if any(s.tenant_id != tenant_id for s in snapshots):
            raise StoreCorrupted("Foreign row in tenant listing")
        return snapshots

    def audit(
        self, tenant_id: str, workflow_id: str | None = None
    ) -> tuple[AuditEvent, ...]:
        """Return the tenant's audit events in durable order."""
        events = tuple(
            audit_from_row(r) for r in self.store.audit_events(tenant_id, workflow_id)
        )
        if any(e.tenant_id != tenant_id for e in events) or (
            workflow_id is not None
            and any(e.workflow_id != workflow_id for e in events)
        ):
            raise StoreCorrupted("Foreign row in audit listing")
        return tuple(
            replace(event, sequence=position)
            for position, event in enumerate(events, 1)
        )

    # --- S03 authority adapters (WorkflowReader, participation source) ------

    def find(self, tenant_id: str, workflow_id: str) -> Sequence[WorkflowRecord]:
        """Workflow ownership lookup for the S03 authorizer."""
        try:
            snapshot = self.get(tenant_id, workflow_id)
        except WorkflowNotFound:
            return ()
        return (
            WorkflowRecord(
                snapshot.workflow_id, snapshot.tenant_id, snapshot.state.value
            ),
        )

    def list_for_tenant(self, tenant_id: str) -> Sequence[WorkflowRecord]:
        """Workflow listing for the S03 operation boundary."""
        return tuple(
            WorkflowRecord(s.workflow_id, s.tenant_id, s.state.value)
            for s in self.list(tenant_id)
        )

    def participation(
        self, tenant_id: str, workflow_id: str
    ) -> Sequence[WorkflowParticipation]:
        """Who touched the workflow, for S03 approver independence (FR-05).

        S04 records the submitter. Manual triggers and plan editors are
        produced by later stories (S07, S08) and are empty here.
        """
        try:
            snapshot = self.get(tenant_id, workflow_id)
        except WorkflowNotFound:
            return ()
        valid_until = aware_now(self._clock) + _PARTICIPATION_WINDOW
        return (
            WorkflowParticipation(
                snapshot.workflow_id,
                snapshot.tenant_id,
                snapshot.submitted_by,
                (),
                (),
                valid_until,
            ),
        )

    # --- transitions ---------------------------------------------------------

    def escalate(
        self,
        actor: Actor,
        tenant_id: str,
        workflow_id: str,
        expected_version: int,
        idempotency: IdempotencyRequest,
    ) -> MutationResult:
        """Hand a workflow to a human (the only human-applied event).

        Raises:
            WorkflowNotFound, InvalidTransition, VersionConflict,
            EventNotPermitted, IdempotencyConflict: Sanitized refusals; a
                refused transition is audited and changes nothing.
        """
        self._require_principal_actor(actor)
        operation = "workflow.escalate"
        now = self._now()
        with self.store.transaction() as tx:
            replay = self._replay(
                tx, tenant_id, actor, operation, idempotency, workflow_id
            )
            if replay is not None:
                return replay
            snapshot, refusal = self._apply_in_tx(
                tx,
                actor,
                tenant_id,
                workflow_id,
                WorkflowEvent.ESCALATE,
                expected_version,
                plan_hash=None,
                now=now,
            )
            if snapshot is not None:
                result = MutationResult(200, {"workflow": snapshot.as_view()})
                self._store_outcome(
                    tx, tenant_id, actor, operation, idempotency, result
                )
        if refusal is not None:
            raise refusal
        return result

    def apply_event(
        self,
        actor: Actor,
        tenant_id: str,
        workflow_id: str,
        event: WorkflowEvent,
        expected_version: int,
        *,
        plan_hash: str | None = None,
    ) -> WorkflowSnapshot:
        """Apply one lifecycle event with a version check (REL-02, REL-04).

        Args:
            actor: The event producer; see ``EVENT_PERMISSIONS``.
            tenant_id: Owning tenant.
            workflow_id: Workflow identifier.
            event: Lifecycle event.
            expected_version: The version the caller last observed.
            plan_hash: Plan identity, only with ``PLAN_PROPOSED``.

        Returns:
            The updated workflow.

        Raises:
            WorkflowNotFound, InvalidTransition, VersionConflict,
            EventNotPermitted: Refusals are audited and change no state.
        """
        if (event is WorkflowEvent.PLAN_PROPOSED) != (plan_hash is not None) or (
            plan_hash is not None and _HASH.fullmatch(plan_hash) is None
        ):
            raise WorkflowError("invalid_plan_hash")
        now = self._now()
        with self.store.transaction() as tx:
            snapshot, refusal = self._apply_in_tx(
                tx,
                actor,
                tenant_id,
                workflow_id,
                event,
                expected_version,
                plan_hash=plan_hash,
                now=now,
            )
        if refusal is not None:
            raise refusal
        assert snapshot is not None
        return snapshot

    def _apply_in_tx(
        self,
        tx: WorkflowTransaction,
        actor: Actor,
        tenant_id: str,
        workflow_id: str,
        event: WorkflowEvent,
        expected_version: int,
        *,
        plan_hash: str | None,
        now: str,
    ) -> tuple[WorkflowSnapshot | None, WorkflowError | None]:
        """Apply or refuse an event inside ``tx``; a refusal is audited, not raised.

        Returning the refusal lets the caller commit its audit event first.
        """
        row = tx.workflow(tenant_id, workflow_id)
        if row is None:
            return None, WorkflowNotFound()
        current = snapshot_from_row(row)
        reason = self._refusal(current, actor, event, expected_version)
        if reason is None and self._s11_ungoverned(tx, current, actor, event):
            # S11 G2: a governed workflow's verification and compensation
            # events come only from the dedicated S11 actors (audited refusal).
            reason = AuditReason.EVENT_NOT_PERMITTED
        if reason is not None:
            self._audit(
                tx,
                tenant_id,
                workflow_id,
                AuditEventType.TRANSITION_REJECTED,
                actor,
                from_state=current.state,
                workflow_event=event,
                version=current.version,
                reason=reason,
                now=now,
            )
            return None, _REFUSALS[reason]()
        updated = self.transition_in(
            tx, current, actor, event, now=now, plan_hash=plan_hash
        )
        return updated, None

    def transition_in(
        self,
        tx: WorkflowTransaction,
        current: WorkflowSnapshot,
        actor: Actor,
        event: WorkflowEvent,
        *,
        now: str,
        plan_hash: str | None = None,
        reason: AuditReason | None = None,
    ) -> WorkflowSnapshot:
        """Persist a legal transition and its audit event in one transaction.

        The S08 policy and approval actors are refused here; they act only
        through their dedicated methods.
        """
        return self._transition(
            tx,
            current,
            actor,
            event,
            now=now,
            plan_hash=plan_hash,
            reason=reason,
            dedicated=False,
        )

    def _transition(
        self,
        tx: WorkflowTransaction,
        current: WorkflowSnapshot,
        actor: Actor,
        event: WorkflowEvent,
        *,
        now: str,
        plan_hash: str | None = None,
        reason: AuditReason | None = None,
        dedicated: bool = True,
    ) -> WorkflowSnapshot:
        """Internal transition; ``dedicated`` only from the S08 methods here."""
        if not self._actor_permitted(actor, event, dedicated=dedicated):
            raise EventNotPermitted()
        target = next_state(current.state, event)
        if target is None:
            raise InvalidTransition()
        if event in _DISPATCH_EVENTS:
            self._check_dispatch_governance(tx, current, actor, event)
        if self._s11_ungoverned(tx, current, actor, event):
            raise EventNotPermitted()
        if not tx.compare_and_set(
            current.tenant_id,
            current.workflow_id,
            expected_version=current.version,
            expected_state=current.state.value,
            new_state=target.value,
            updated_at=now,
            plan_hash=plan_hash if plan_hash is not None else current.plan_hash,
        ):
            raise VersionConflict()
        self._audit(
            tx,
            current.tenant_id,
            current.workflow_id,
            AuditEventType.TRANSITION_APPLIED,
            actor,
            from_state=current.state,
            to_state=target,
            workflow_event=event,
            version=current.version + 1,
            reason=reason,
            now=now,
        )
        row = tx.workflow(current.tenant_id, current.workflow_id)
        return snapshot_from_row(row)

    def _check_dispatch_governance(
        self,
        tx: WorkflowTransaction,
        current: WorkflowSnapshot,
        actor: Actor,
        event: WorkflowEvent,
    ) -> None:
        """Keep fixture dispatch separate and require durable S09 transition facts."""
        tenant, workflow = current.tenant_id, current.workflow_id
        if actor.kind is not ActorKind.DISPATCH:
            if tx.policy_decisions_for(tenant, workflow):
                raise EventNotPermitted()
            return

        if event is WorkflowEvent.DISPATCH_STARTED:
            decisions = self._decisions(
                tenant, workflow, tx.policy_decisions_for(tenant, workflow)
            )
            decision = self._decision_for(current, decisions)
            if (
                decision is None
                or decision.plan_kind is not PlanKind.ACTION
                or decision.outcome is not PolicyOutcome.APPROVAL_REQUIRED
            ):
                raise EventNotPermitted()
            steps = tx.dispatch_steps_for(tenant, workflow)
            records = [
                row
                for row in tx.dispatch_records_for(tenant, workflow)
                if row.kind == "authorized"
            ]
            if (
                len(steps) != len(decision.steps)
                or not steps
                or any(
                    row.decision_id != decision.decision_id
                    or row.status != "pending"
                    or row.attempts != 0
                    for row in steps
                )
                or len(records) != 1
                or not records[0].binding_json
                or not records[0].record_mac
            ):
                raise EventNotPermitted()
        elif event is WorkflowEvent.DISPATCH_COMPLETED:
            steps = tx.dispatch_steps_for(tenant, workflow)
            if not steps or any(row.status != "completed" for row in steps):
                raise EventNotPermitted()

    @staticmethod
    def _s11_ungoverned(
        tx: WorkflowTransaction,
        current: WorkflowSnapshot,
        actor: Actor,
        event: WorkflowEvent,
    ) -> bool:
        """True if a non-S11 actor applies an S11 event to a governed workflow."""
        return (
            event in S11_EVENTS
            and actor.kind not in _S11_KINDS
            and bool(tx.policy_decisions_for(current.tenant_id, current.workflow_id))
        )

    def dispatch_transition(
        self,
        tx: WorkflowTransaction,
        current: WorkflowSnapshot,
        event: WorkflowEvent,
        *,
        now: str,
        reason: AuditReason | None = None,
    ) -> WorkflowSnapshot:
        """Apply one dispatch event as ``DISPATCH_ACTOR`` (S09 dispatcher only).

        Raises:
            EventNotPermitted, InvalidTransition, VersionConflict: Nothing is
                written; the caller's transaction rolls back.
        """
        return self._transition(
            tx, current, DISPATCH_ACTOR, event, now=now, reason=reason
        )

    def record_audit(
        self,
        tx: WorkflowTransaction,
        snapshot: WorkflowSnapshot,
        event_type: AuditEventType,
        actor: Actor,
        *,
        reason: AuditReason | None,
        now: str,
    ) -> None:
        """Append a non-transition audit event inside the caller's transaction."""
        self._audit(
            tx,
            snapshot.tenant_id,
            snapshot.workflow_id,
            event_type,
            actor,
            version=snapshot.version,
            reason=reason,
            now=now,
        )

    # --- S07 agent steps (D2) -------------------------------------------------

    def complete_agent_step(
        self,
        actor: Actor,
        tenant_id: str,
        workflow_id: str,
        expected_version: int,
        draft: AgentStepDraft,
        *,
        plan_hash: str | None = None,
    ) -> WorkflowSnapshot:
        """Record one agent step and its transition atomically (S07, D2).

        An accepted step applies the stage's completion event; a rejected or
        failed step applies ``ESCALATE``. The step record, its audit events,
        and the version-checked transition commit together or not at all. A
        refusal (lost race, human escalation, terminal state) writes nothing.

        Raises:
            WorkflowNotFound, VersionConflict, InvalidTransition,
            EventNotPermitted: Nothing is written.
            WorkflowError: If the draft is inconsistent with the stage.
        """
        accepted = draft.outcome is AgentStepOutcome.ACCEPTED
        event = (
            STEP_EVENT_FOR_ROLE.get(draft.agent_role)
            if accepted
            else WorkflowEvent.ESCALATE
        )
        if (
            event is None
            or (event is WorkflowEvent.PLAN_PROPOSED) != (plan_hash is not None)
            or (plan_hash is not None and _HASH.fullmatch(plan_hash) is None)
            or draft.plan_hash != plan_hash
        ):
            raise WorkflowError("invalid_agent_step")
        now = self._now()
        output_json = None if draft.output is None else canonical_json(draft.output)
        row = AgentStepRow(
            step_seq=1,  # Placeholder; the store assigns the durable sequence.
            tenant_id=tenant_id,
            workflow_id=workflow_id,
            agent_role=draft.agent_role,
            attempt=draft.attempt,
            outcome=draft.outcome.value,
            reason=draft.reason.value if draft.reason else None,
            output_json=output_json,
            output_sha256=(
                None
                if output_json is None
                else hashlib.sha256(output_json.encode("utf-8")).hexdigest()
            ),
            plan_hash=plan_hash,
            catalog_version=draft.catalog_version,
            input_tokens=draft.input_tokens,
            output_tokens=draft.output_tokens,
            tool_calls=draft.tool_calls,
            latency_ms=draft.latency_ms,
            injection_flags=draft.injection_flags,
            model_label=draft.model_label,
            mode=self._mode.value,
            recorded_at=now,
        )
        try:
            agent_step_from_row(row)  # Validate before it can be written.
        except StoreCorrupted:
            raise WorkflowError("invalid_agent_step") from None
        with self.store.transaction() as tx:
            current_row = tx.workflow(tenant_id, workflow_id)
            if current_row is None:
                raise WorkflowNotFound()
            current = snapshot_from_row(current_row)
            reason = self._refusal(current, actor, event, expected_version)
            if reason is not None:
                raise _REFUSALS[reason]()
            if STEP_ROLE_FOR_STATE.get(current.state) != draft.agent_role:
                raise InvalidTransition()
            tx.append_agent_step(row)
            self._audit(
                tx,
                tenant_id,
                workflow_id,
                (
                    AuditEventType.AGENT_STEP_RECORDED
                    if accepted
                    else AuditEventType.AGENT_STEP_FAILED
                ),
                actor,
                version=current.version,
                reason=draft.reason,
                now=now,
            )
            if draft.injection_flags > 0:
                self._audit(
                    tx,
                    tenant_id,
                    workflow_id,
                    AuditEventType.UNTRUSTED_INSTRUCTION_FLAGGED,
                    actor,
                    version=current.version,
                    now=now,
                )
            return self.transition_in(
                tx,
                current,
                actor,
                event,
                now=now,
                plan_hash=plan_hash,
                reason=draft.reason,
            )

    def agent_steps(self, tenant_id: str, workflow_id: str) -> tuple[AgentStep, ...]:
        """Return the tenant's validated agent-step records in durable order."""
        steps = tuple(
            agent_step_from_row(r)
            for r in self.store.agent_steps(tenant_id, workflow_id)
        )
        if any(s.tenant_id != tenant_id or s.workflow_id != workflow_id for s in steps):
            raise StoreCorrupted("Foreign row in agent step listing")
        return steps

    # --- S08 policy stage (H2: POLICY_ACTOR only) ------------------------------

    def policy_decisions(
        self, tenant_id: str, workflow_id: str
    ) -> tuple[PolicyDecisionRecord, ...]:
        """Return the tenant's validated decision records for one workflow."""
        return self._decisions(
            tenant_id, workflow_id, self.store.policy_decisions(tenant_id, workflow_id)
        )

    def approvals(self, tenant_id: str, workflow_id: str) -> tuple[ApprovalRecord, ...]:
        """Return the tenant's validated approval records for one workflow."""
        return self._approval_records(
            tenant_id, workflow_id, self.store.approvals(tenant_id, workflow_id)
        )

    def current_decision(
        self, tenant_id: str, workflow_id: str
    ) -> tuple[WorkflowSnapshot, PolicyDecisionRecord | None]:
        """Return the workflow and its action-plan decision for its plan hash."""
        with self.store.transaction() as tx:
            row = tx.workflow(tenant_id, workflow_id)
            if row is None:
                raise WorkflowNotFound()
            snapshot = snapshot_from_row(row)
            decision = self._decision_for(
                snapshot,
                self._decisions(
                    tenant_id,
                    workflow_id,
                    tx.policy_decisions_for(tenant_id, workflow_id),
                ),
            )
        return snapshot, decision

    def record_policy_decision(
        self,
        tenant_id: str,
        workflow_id: str,
        expected_version: int,
        decision: PolicyDecisionRecord,
    ) -> WorkflowSnapshot:
        """Persist the decision and its consequence atomically (FR-04).

        A decided outcome moves PLANNED to POLICY_EVALUATED. A rejected target
        or a policy error escalates from PLANNED (fail closed). The decision
        record, its audit, and the version-checked transition commit together
        or not at all.

        Raises:
            WorkflowNotFound, VersionConflict, InvalidTransition,
            EventNotPermitted: Nothing is written.
            WorkflowError: If the record does not bind this workflow's plan.
        """
        row = decision.to_row()
        try:
            checked = policy_decision_from_row(row)
        except StoreCorrupted:
            raise WorkflowError("invalid_policy_decision") from None
        if (
            checked != decision
            or decision.tenant_id != tenant_id
            or decision.workflow_id != workflow_id
            or decision.plan_kind is not PlanKind.ACTION
            or decision.mode is not self._mode
        ):
            raise WorkflowError("invalid_policy_decision")
        if decision.outcome is PolicyOutcome.TARGET_REJECTED:
            event, reason = WorkflowEvent.ESCALATE, AuditReason.POLICY_TARGET_REJECTED
        elif decision.outcome is PolicyOutcome.POLICY_ERROR:
            event, reason = WorkflowEvent.ESCALATE, AuditReason.POLICY_ERROR
        else:
            event, reason = WorkflowEvent.POLICY_EVALUATED, None
        now = self._now()
        with self.store.transaction() as tx:
            current = self._locked(tx, tenant_id, workflow_id)
            refusal = self._refusal(
                current, POLICY_ACTOR, event, expected_version, dedicated=True
            )
            if refusal is not None:
                raise _REFUSALS[refusal]()
            if (
                current.state is not WorkflowState.PLANNED
                or current.plan_hash != decision.plan_hash
                or current.version != decision.plan_version
            ):
                raise InvalidTransition()
            tx.insert_policy_decision(row)
            self._audit(
                tx,
                tenant_id,
                workflow_id,
                AuditEventType.POLICY_DECISION_RECORDED,
                POLICY_ACTOR,
                version=current.version,
                reason=_known_reason(decision.reason) or reason,
                now=now,
            )
            return self._transition(
                tx, current, POLICY_ACTOR, event, now=now, reason=reason
            )

    def complete_policy_stage(
        self,
        tenant_id: str,
        workflow_id: str,
        expected_version: int,
        *,
        advisory: AgentStepDraft | None,
        escalate_reason: AuditReason | None,
    ) -> WorkflowSnapshot:
        """Apply the persisted decision's outcome from POLICY_EVALUATED.

        The outcome comes only from the persisted decision. The advisory
        Risk/Policy step (recorded here, atomically) can only add scrutiny:
        ``escalate_reason`` turns a no-action or approval-required outcome
        into ``ESCALATE``; nothing can lower, waive, or skip approval.

        Raises:
            WorkflowNotFound, VersionConflict, InvalidTransition,
            EventNotPermitted: Nothing is written.
            WorkflowError: If the advisory or reason is inconsistent.
            StoreCorrupted: If the persisted decision is missing or invalid.
        """
        if escalate_reason is not None and escalate_reason not in (
            AGENT_FAILURE_REASONS | {AuditReason.ADVISORY_ESCALATION}
        ):
            raise WorkflowError("invalid_policy_completion")
        advisory_row: AgentStepRow | None = None
        if advisory is not None:
            accepted = advisory.outcome is AgentStepOutcome.ACCEPTED
            if (
                advisory.agent_role != "risk_policy"
                or advisory.plan_hash is not None
                or (not accepted and escalate_reason != advisory.reason)
                or (
                    accepted
                    and escalate_reason not in (None, AuditReason.ADVISORY_ESCALATION)
                )
            ):
                raise WorkflowError("invalid_policy_completion")
            advisory_row = self._agent_row(tenant_id, workflow_id, advisory, None)
        now = self._now()
        with self.store.transaction() as tx:
            current = self._locked(tx, tenant_id, workflow_id)
            if current.state is not WorkflowState.POLICY_EVALUATED:
                stale = self._refusal(
                    current,
                    POLICY_ACTOR,
                    WorkflowEvent.ESCALATE,
                    expected_version,
                    dedicated=True,
                )
                raise _REFUSALS[stale or AuditReason.INVALID_TRANSITION]()
            decision = self._decision_for(
                current,
                self._decisions(
                    tenant_id,
                    workflow_id,
                    tx.policy_decisions_for(tenant_id, workflow_id),
                ),
            )
            if decision is None or decision.outcome not in DECIDED_OUTCOMES:
                raise StoreCorrupted("Policy decision missing for evaluated plan")
            if decision.outcome is PolicyOutcome.DENY:
                if advisory is not None or escalate_reason is not None:
                    raise WorkflowError("invalid_policy_completion")
                event = WorkflowEvent.POLICY_DENIED
                reason = _known_reason(decision.reason)
            else:
                if advisory is None:
                    raise WorkflowError("invalid_policy_completion")
                reason = escalate_reason
                if escalate_reason is not None:
                    event = WorkflowEvent.ESCALATE
                elif decision.outcome is PolicyOutcome.NO_ACTION:
                    event = WorkflowEvent.NO_ACTION_REQUIRED
                else:
                    event = WorkflowEvent.APPROVAL_REQUIRED
            refusal = self._refusal(
                current, POLICY_ACTOR, event, expected_version, dedicated=True
            )
            if refusal is not None:
                raise _REFUSALS[refusal]()
            if advisory is not None and advisory_row is not None:
                tx.append_agent_step(advisory_row)
                self._audit(
                    tx,
                    tenant_id,
                    workflow_id,
                    (
                        AuditEventType.AGENT_STEP_RECORDED
                        if advisory.outcome is AgentStepOutcome.ACCEPTED
                        else AuditEventType.AGENT_STEP_FAILED
                    ),
                    POLICY_ACTOR,
                    version=current.version,
                    reason=advisory.reason,
                    now=now,
                )
                if advisory.injection_flags > 0:
                    self._audit(
                        tx,
                        tenant_id,
                        workflow_id,
                        AuditEventType.UNTRUSTED_INSTRUCTION_FLAGGED,
                        POLICY_ACTOR,
                        version=current.version,
                        now=now,
                    )
            return self._transition(
                tx, current, POLICY_ACTOR, event, now=now, reason=reason
            )

    def escalate_policy(
        self,
        tenant_id: str,
        workflow_id: str,
        expected_version: int,
        reason: AuditReason,
    ) -> WorkflowSnapshot:
        """Fail closed from PLANNED or POLICY_EVALUATED (policy error or drift).

        Raises:
            WorkflowNotFound, VersionConflict, InvalidTransition,
            EventNotPermitted: Nothing is written.
        """
        if reason not in (
            AuditReason.POLICY_ERROR,
            AuditReason.POLICY_CHANGED,
            AuditReason.DECISION_INTEGRITY_FAILED,
        ):
            raise WorkflowError("invalid_policy_escalation")
        now = self._now()
        with self.store.transaction() as tx:
            current = self._locked(tx, tenant_id, workflow_id)
            refusal = self._refusal(
                current,
                POLICY_ACTOR,
                WorkflowEvent.ESCALATE,
                expected_version,
                dedicated=True,
            )
            if refusal is not None:
                raise _REFUSALS[refusal]()
            if current.state not in (
                WorkflowState.PLANNED,
                WorkflowState.POLICY_EVALUATED,
            ):
                raise InvalidTransition()
            return self._transition(
                tx,
                current,
                POLICY_ACTOR,
                WorkflowEvent.ESCALATE,
                now=now,
                reason=reason,
            )

    # --- S08 approvals (H2: APPROVAL_ACTOR, human decisions only) -------------

    def apply_approval(
        self,
        approver: Actor,
        tenant_id: str,
        workflow_id: str,
        idempotency: IdempotencyRequest,
        evaluate: Callable[[ApprovalContext], ApprovalVerdict],
    ) -> MutationResult:
        """Evaluate and apply one authenticated human's approval atomically.

        Inside one exclusive transaction: client-key replay, the workflow,
        its decision, and its approvals are read; ``evaluate`` (the S08
        approval domain) returns a verdict; the approval record, its audit,
        the approval-state transition, and the idempotent outcome commit
        together. A refused attempt commits only its audit event (and any
        lifecycle consequence, ``EXPIRED`` or ``ESCALATED``), then raises.

        Args:
            approver: The authenticated human approver (already authorized).
            tenant_id: The approver's tenant (from the verified principal).
            workflow_id: Workflow identifier.
            idempotency: Client key and request hash.
            evaluate: The approval domain's evaluation.

        Raises:
            ApprovalRefused: The attempt was refused and audited.
            WorkflowNotFound, IdempotencyConflict, EventNotPermitted.
            WorkflowError: If the verdict is inconsistent (nothing written).
        """
        if (
            not isinstance(approver, Actor)
            or approver.kind is not ActorKind.HUMAN
            or not is_identifier(approver.actor_id)
        ):
            raise EventNotPermitted()
        operation = "approval.decide"
        now = self._now()
        refused: AuditReason | None = None
        result: MutationResult | None = None
        with self.store.transaction() as tx:
            replay = self._replay(
                tx, tenant_id, approver, operation, idempotency, workflow_id
            )
            if replay is not None:
                return replay
            current = self._locked(tx, tenant_id, workflow_id)
            decisions = self._decisions(
                tenant_id, workflow_id, tx.policy_decisions_for(tenant_id, workflow_id)
            )
            approvals = self._approval_records(
                tenant_id, workflow_id, tx.approvals_for(tenant_id, workflow_id)
            )
            decision = self._decision_for(current, decisions)
            verdict = evaluate(ApprovalContext(current, decision, approvals, now))
            self._check_verdict(verdict, approver, current, decision, approvals)
            if verdict.record is not None:
                record = verdict.record
                tx.append_approval(record.to_row())
                self._audit(
                    tx,
                    tenant_id,
                    workflow_id,
                    AuditEventType.APPROVAL_RECORDED,
                    approver,
                    version=current.version,
                    now=now,
                )
            else:
                refused = verdict.refusal
                self._audit(
                    tx,
                    tenant_id,
                    workflow_id,
                    AuditEventType.APPROVAL_REFUSED,
                    approver,
                    version=current.version,
                    reason=refused,
                    now=now,
                )
            updated = current
            if verdict.event is not None:
                updated = self._transition(
                    tx,
                    current,
                    APPROVAL_ACTOR,
                    verdict.event,
                    now=now,
                    reason=verdict.reason,
                )
            if refused is None:
                assert verdict.record is not None
                result = MutationResult(
                    200,
                    {
                        "workflow": updated.as_view(),
                        "approval": {
                            "approval_id": verdict.record.approval_id,
                            "decision": verdict.record.decision.value,
                            "outcome": verdict.outcome,
                            "approvals_recorded": verdict.approvals_recorded,
                            "approvals_required": verdict.approvals_required,
                        },
                    },
                )
                self._store_outcome(
                    tx, tenant_id, approver, operation, idempotency, result
                )
        if refused is not None:
            raise ApprovalRefused(refused)
        assert result is not None
        return result

    def record_approval_refusal(
        self, actor: Actor, tenant_id: str, workflow_id: str, reason: AuditReason
    ) -> None:
        """Durably audit an approval attempt the authorizer refused (FR-05).

        Only for a workflow owned by the caller's tenant; the workflow keeps
        waiting. Nothing else is written.
        """
        self._require_principal_actor(actor)
        if reason not in _AUTHORIZATION_REFUSALS:
            raise WorkflowError("invalid_refusal_reason")
        now = self._now()
        with self.store.transaction() as tx:
            current = self._locked(tx, tenant_id, workflow_id)
            self._audit(
                tx,
                tenant_id,
                workflow_id,
                AuditEventType.APPROVAL_REFUSED,
                actor,
                version=current.version,
                reason=reason,
                now=now,
            )

    def expire_approval(
        self, tenant_id: str, workflow_id: str, decision_id: str
    ) -> WorkflowSnapshot | None:
        """Expire an approval request or an approval past its expiry (terminal).

        Returns:
            The expired workflow, or ``None`` if nothing was due (no write).
        """
        now = self._now()
        with self.store.transaction() as tx:
            current = self._locked(tx, tenant_id, workflow_id)
            if current.state not in (
                WorkflowState.AWAITING_APPROVAL,
                WorkflowState.APPROVED,
            ):
                return None
            decision = self._decision_for(
                current,
                self._decisions(
                    tenant_id,
                    workflow_id,
                    tx.policy_decisions_for(tenant_id, workflow_id),
                ),
            )
            if (
                decision is None
                or decision.decision_id != decision_id
                or decision.expires_at is None
                or datetime.fromisoformat(now)
                < datetime.fromisoformat(decision.expires_at)
            ):
                return None
            return self._transition(
                tx,
                current,
                APPROVAL_ACTOR,
                WorkflowEvent.APPROVAL_EXPIRED,
                now=now,
                reason=AuditReason.APPROVAL_EXPIRED,
            )

    def invalidate_approval(
        self, tenant_id: str, workflow_id: str, reason: AuditReason
    ) -> WorkflowSnapshot | None:
        """Escalate a pending or approved workflow whose records fail checks."""
        if reason not in _INVALIDATION_REASONS:
            raise WorkflowError("invalid_invalidation_reason")
        now = self._now()
        with self.store.transaction() as tx:
            current = self._locked(tx, tenant_id, workflow_id)
            if current.state not in (
                WorkflowState.AWAITING_APPROVAL,
                WorkflowState.APPROVED,
            ):
                return None
            return self._transition(
                tx,
                current,
                APPROVAL_ACTOR,
                WorkflowEvent.APPROVAL_INVALID,
                now=now,
                reason=reason,
            )

    def _check_verdict(
        self,
        verdict: ApprovalVerdict,
        approver: Actor,
        current: WorkflowSnapshot,
        decision: PolicyDecisionRecord | None,
        approvals: tuple[ApprovalRecord, ...],
    ) -> None:
        """Defense in depth: a verdict can only take the declared shapes."""
        record, refusal, event = verdict.record, verdict.refusal, verdict.event
        valid = (
            isinstance(verdict, ApprovalVerdict)
            and (record is None) != (refusal is None)
            and (refusal is None or refusal in _APPROVAL_REFUSALS)
            and verdict.outcome in _APPROVAL_OUTCOMES | {"refused"}
        )
        if valid and record is not None:
            valid = (
                decision is not None
                and current.state is WorkflowState.AWAITING_APPROVAL
                and decision.outcome is PolicyOutcome.APPROVAL_REQUIRED
                and record.approver_id == approver.actor_id
                and record.tenant_id == current.tenant_id
                and record.workflow_id == current.workflow_id
                and record.decision_id == decision.decision_id
                and record.plan_kind is decision.plan_kind
                and record.plan_hash == decision.plan_hash == current.plan_hash
                and record.plan_version == decision.plan_version
                and record.steps == decision.binding()
                and record.expires_at == decision.expires_at
                and record.mode is self._mode
                and all(a.approver_id != approver.actor_id for a in approvals)
                and approval_from_row(record.to_row()) == record
                and event
                in (
                    None,
                    WorkflowEvent.APPROVAL_GRANTED,
                    WorkflowEvent.APPROVAL_REJECTED,
                )
                and (event is WorkflowEvent.APPROVAL_GRANTED)
                == (
                    record.decision is ApprovalDecision.APPROVE
                    and verdict.outcome == "granted"
                )
                and (event is WorkflowEvent.APPROVAL_REJECTED)
                == (record.decision is ApprovalDecision.REJECT)
                and (
                    event is not WorkflowEvent.APPROVAL_GRANTED
                    or verdict.approvals_recorded >= max(1, decision.required_approvals)
                )
            )
        elif valid:
            valid = event in (
                None,
                WorkflowEvent.APPROVAL_EXPIRED,
                WorkflowEvent.APPROVAL_INVALID,
            )
        if not valid:
            raise WorkflowError("invalid_approval_verdict")

    def _decisions(
        self, tenant_id: str, workflow_id: str, rows: Sequence[PolicyDecisionRow]
    ) -> tuple[PolicyDecisionRecord, ...]:
        records = tuple(policy_decision_from_row(row) for row in rows)
        if any(
            r.tenant_id != tenant_id or r.workflow_id != workflow_id for r in records
        ):
            raise StoreCorrupted("Foreign row in policy decision listing")
        return records

    def _approval_records(
        self, tenant_id: str, workflow_id: str, rows: Sequence[ApprovalRow]
    ) -> tuple[ApprovalRecord, ...]:
        records = tuple(approval_from_row(row) for row in rows)
        if any(
            r.tenant_id != tenant_id or r.workflow_id != workflow_id for r in records
        ):
            raise StoreCorrupted("Foreign row in approval listing")
        return records

    @staticmethod
    def _decision_for(
        snapshot: WorkflowSnapshot, decisions: tuple[PolicyDecisionRecord, ...]
    ) -> PolicyDecisionRecord | None:
        """The one action-plan decision for the workflow's current plan."""
        matching = [
            d
            for d in decisions
            if d.plan_kind is PlanKind.ACTION and d.plan_hash == snapshot.plan_hash
        ]
        if len([d for d in decisions if d.plan_kind is PlanKind.ACTION]) > 1:
            raise StoreCorrupted("More than one action-plan decision")
        return matching[0] if matching else None

    def _locked(
        self, tx: WorkflowTransaction, tenant_id: str, workflow_id: str
    ) -> WorkflowSnapshot:
        row = tx.workflow(tenant_id, workflow_id)
        if row is None:
            raise WorkflowNotFound()
        current = snapshot_from_row(row)
        if (current.tenant_id, current.workflow_id) != (tenant_id, workflow_id):
            raise StoreCorrupted("Workflow row does not match its key")
        return current

    def _agent_row(
        self,
        tenant_id: str,
        workflow_id: str,
        draft: AgentStepDraft,
        plan_hash: str | None,
    ) -> AgentStepRow:
        output_json = None if draft.output is None else canonical_json(draft.output)
        row = AgentStepRow(
            step_seq=1,  # Placeholder; the store assigns the durable sequence.
            tenant_id=tenant_id,
            workflow_id=workflow_id,
            agent_role=draft.agent_role,
            attempt=draft.attempt,
            outcome=draft.outcome.value,
            reason=draft.reason.value if draft.reason else None,
            output_json=output_json,
            output_sha256=(
                None
                if output_json is None
                else hashlib.sha256(output_json.encode("utf-8")).hexdigest()
            ),
            plan_hash=plan_hash,
            catalog_version=draft.catalog_version,
            input_tokens=draft.input_tokens,
            output_tokens=draft.output_tokens,
            tool_calls=draft.tool_calls,
            latency_ms=draft.latency_ms,
            injection_flags=draft.injection_flags,
            model_label=draft.model_label,
            mode=self._mode.value,
            recorded_at=self._now(),
        )
        try:
            agent_step_from_row(row)  # Validate before it can be written.
        except StoreCorrupted:
            raise WorkflowError("invalid_agent_step") from None
        return row

    # --- S11 verification and compensation (dedicated S11 actors only) -------

    def compensation_decision(
        self, tenant_id: str, workflow_id: str
    ) -> tuple[WorkflowSnapshot, PolicyDecisionRecord | None]:
        """Return the workflow and its (single) compensation-plan decision."""
        with self.store.transaction() as tx:
            current = self._locked(tx, tenant_id, workflow_id)
            decision = self._compensation_decision_for(
                self._decisions(
                    tenant_id,
                    workflow_id,
                    tx.policy_decisions_for(tenant_id, workflow_id),
                )
            )
        return current, decision

    def complete_verification(
        self,
        tenant_id: str,
        workflow_id: str,
        expected_version: int,
        *,
        phase: PlanKind,
        event: WorkflowEvent,
        reason: AuditReason | None,
        agent_steps: Sequence[AgentStepDraft],
        evidence: Sequence[DispatchRecordRow],
    ) -> WorkflowSnapshot:
        """Record one verification phase and its consequence atomically (FR-07).

        ``phase`` is ``ACTION`` (from ``VERIFYING``: passed, failed, or
        escalate) or ``COMPENSATION`` (from ``COMPENSATING``: compensation
        verified or escalate). The Verification agent steps, the signed
        verification evidence, the audit events, and the version-checked
        transition commit together as ``VERIFICATION_ACTOR`` or not at all.
        ``VERIFICATION_PASSED`` and ``COMPENSATION_VERIFIED`` additionally
        need every dispatch step of the phase completed (store facts).

        Raises:
            WorkflowNotFound, VersionConflict, InvalidTransition,
            EventNotPermitted: Nothing is written.
            WorkflowError: If the drafts, evidence, or reason are inconsistent.
        """
        allowed = _PHASE_EVENTS.get(phase)
        success = event in (
            WorkflowEvent.VERIFICATION_PASSED,
            WorkflowEvent.COMPENSATION_VERIFIED,
        )
        if (
            allowed is None
            or event not in allowed
            or success != (reason is None)
            or (reason is not None and reason not in _VERIFICATION_REASONS)
            or any(
                d.agent_role != "verification" or d.plan_hash is not None
                for d in agent_steps
            )
            or not evidence
            or any(
                not isinstance(row, DispatchRecordRow)
                or row.kind != "verification_result"
                or row.tenant_id != tenant_id
                or row.workflow_id != workflow_id
                or row.dispatch_key is not None
                or row.binding_json is None
                or row.record_mac is None
                or row.mode != self._mode.value
                for row in evidence
            )
        ):
            raise WorkflowError("invalid_verification")
        rows = [self._agent_row(tenant_id, workflow_id, d, None) for d in agent_steps]
        state = (
            WorkflowState.VERIFYING
            if phase is PlanKind.ACTION
            else WorkflowState.COMPENSATING
        )
        now = self._now()
        with self.store.transaction() as tx:
            current = self._locked(tx, tenant_id, workflow_id)
            refusal = self._refusal(
                current, VERIFICATION_ACTOR, event, expected_version, dedicated=True
            )
            if refusal is not None:
                raise _REFUSALS[refusal]()
            if current.state is not state or not tx.policy_decisions_for(
                tenant_id, workflow_id
            ):
                raise InvalidTransition()
            if success:
                kind = phase.value
                steps = [
                    s
                    for s in tx.dispatch_steps_for(tenant_id, workflow_id)
                    if s.plan_kind == kind
                ]
                if not steps or any(s.status != "completed" for s in steps):
                    raise InvalidTransition()
            for draft, row in zip(agent_steps, rows, strict=True):
                tx.append_agent_step(row)
                self._audit(
                    tx,
                    tenant_id,
                    workflow_id,
                    (
                        AuditEventType.AGENT_STEP_RECORDED
                        if draft.outcome is AgentStepOutcome.ACCEPTED
                        else AuditEventType.AGENT_STEP_FAILED
                    ),
                    VERIFICATION_ACTOR,
                    version=current.version,
                    reason=draft.reason,
                    now=now,
                )
                if draft.injection_flags > 0:
                    self._audit(
                        tx,
                        tenant_id,
                        workflow_id,
                        AuditEventType.UNTRUSTED_INSTRUCTION_FLAGGED,
                        VERIFICATION_ACTOR,
                        version=current.version,
                        now=now,
                    )
            for record in evidence:
                tx.append_dispatch_record(record)
            self._audit(
                tx,
                tenant_id,
                workflow_id,
                AuditEventType.VERIFICATION_RECORDED,
                VERIFICATION_ACTOR,
                version=current.version,
                reason=reason,
                now=now,
            )
            return self._transition(
                tx, current, VERIFICATION_ACTOR, event, now=now, reason=reason
            )

    def record_compensation_decision(
        self,
        tenant_id: str,
        workflow_id: str,
        expected_version: int,
        decision: PolicyDecisionRecord,
        plan_record: DispatchRecordRow,
    ) -> WorkflowSnapshot:
        """Persist the compensation decision, its plan, and the consequence (REL-06).

        From ``VERIFICATION_FAILED`` only. ``approval_required`` moves to
        ``AWAITING_COMPENSATION_APPROVAL``; any other outcome escalates (a
        rejected target, a policy error, or a denial). One compensation
        decision per workflow: a second one is refused.

        Raises:
            WorkflowNotFound, VersionConflict, InvalidTransition,
            EventNotPermitted: Nothing is written.
            WorkflowError: If the decision or plan record is inconsistent.
        """
        row = decision.to_row()
        try:
            checked = policy_decision_from_row(row)
        except StoreCorrupted:
            raise WorkflowError("invalid_compensation_decision") from None
        if (
            checked != decision
            or decision.tenant_id != tenant_id
            or decision.workflow_id != workflow_id
            or decision.plan_kind is not PlanKind.COMPENSATION
            or decision.mode is not self._mode
            or not isinstance(plan_record, DispatchRecordRow)
            or plan_record.kind != "compensation_plan"
            or plan_record.tenant_id != tenant_id
            or plan_record.workflow_id != workflow_id
            or plan_record.dispatch_key is not None
            or plan_record.binding_json is None
            or plan_record.record_mac is None
            or plan_record.mode != self._mode.value
        ):
            raise WorkflowError("invalid_compensation_decision")
        event, reason = _compensation_consequence(decision)
        now = self._now()
        with self.store.transaction() as tx:
            current = self._locked(tx, tenant_id, workflow_id)
            refusal = self._refusal(
                current, VERIFICATION_ACTOR, event, expected_version, dedicated=True
            )
            if refusal is not None:
                raise _REFUSALS[refusal]()
            decisions = self._decisions(
                tenant_id, workflow_id, tx.policy_decisions_for(tenant_id, workflow_id)
            )
            if (
                current.state is not WorkflowState.VERIFICATION_FAILED
                or current.version != decision.plan_version
                or self._decision_for(current, decisions) is None
                or self._compensation_decision_for(decisions) is not None
            ):
                raise InvalidTransition()
            tx.insert_policy_decision(row)
            tx.append_dispatch_record(plan_record)
            self._audit(
                tx,
                tenant_id,
                workflow_id,
                AuditEventType.POLICY_DECISION_RECORDED,
                POLICY_ACTOR,
                version=current.version,
                reason=_known_reason(decision.reason) or reason,
                now=now,
            )
            self._audit(
                tx,
                tenant_id,
                workflow_id,
                AuditEventType.COMPENSATION_PLAN_RECORDED,
                VERIFICATION_ACTOR,
                version=current.version,
                now=now,
            )
            return self._transition(
                tx, current, VERIFICATION_ACTOR, event, now=now, reason=reason
            )

    def escalate_verification(
        self,
        tenant_id: str,
        workflow_id: str,
        expected_version: int,
        reason: AuditReason,
    ) -> WorkflowSnapshot:
        """Escalate from an S11 state as ``VERIFICATION_ACTOR`` (fail closed).

        Raises:
            WorkflowNotFound, VersionConflict, InvalidTransition,
            EventNotPermitted: Nothing is written.
        """
        if reason not in _VERIFICATION_REASONS:
            raise WorkflowError("invalid_verification_escalation")
        now = self._now()
        with self.store.transaction() as tx:
            current = self._locked(tx, tenant_id, workflow_id)
            refusal = self._refusal(
                current,
                VERIFICATION_ACTOR,
                WorkflowEvent.ESCALATE,
                expected_version,
                dedicated=True,
            )
            if refusal is not None:
                raise _REFUSALS[refusal]()
            if current.state not in _S11_STATES:
                raise InvalidTransition()
            return self._transition(
                tx,
                current,
                VERIFICATION_ACTOR,
                WorkflowEvent.ESCALATE,
                now=now,
                reason=reason,
            )

    def apply_compensation_approval(
        self,
        approver: Actor,
        tenant_id: str,
        workflow_id: str,
        idempotency: IdempotencyRequest,
        evaluate: Callable[[ApprovalContext], ApprovalVerdict],
    ) -> MutationResult:
        """Evaluate and apply one human's compensation approval atomically.

        The S08 transaction shape, bound to the workflow's compensation
        decision: only approvals of **that** decision are visible to the
        evaluation, so an action-plan approval can never count toward a
        compensation plan. A grant applies ``COMPENSATION_APPROVED``; a
        rejection, expiry, or integrity failure escalates. Applied as
        ``COMPENSATION_APPROVAL_ACTOR``; the human is in the record and audit.

        Raises:
            ApprovalRefused: The attempt was refused and audited.
            WorkflowNotFound, IdempotencyConflict, EventNotPermitted.
            WorkflowError: If the verdict is inconsistent (nothing written).
        """
        if (
            not isinstance(approver, Actor)
            or approver.kind is not ActorKind.HUMAN
            or not is_identifier(approver.actor_id)
        ):
            raise EventNotPermitted()
        operation = _COMPENSATION_OPERATION
        now = self._now()
        refused: AuditReason | None = None
        result: MutationResult | None = None
        with self.store.transaction() as tx:
            replay = self._replay(
                tx, tenant_id, approver, operation, idempotency, workflow_id
            )
            if replay is not None:
                return replay
            current = self._locked(tx, tenant_id, workflow_id)
            decision = self._compensation_decision_for(
                self._decisions(
                    tenant_id,
                    workflow_id,
                    tx.policy_decisions_for(tenant_id, workflow_id),
                )
            )
            approvals = tuple(
                a
                for a in self._approval_records(
                    tenant_id, workflow_id, tx.approvals_for(tenant_id, workflow_id)
                )
                if decision is not None and a.decision_id == decision.decision_id
            )
            verdict = evaluate(ApprovalContext(current, decision, approvals, now))
            self._check_compensation_verdict(
                verdict, approver, current, decision, approvals
            )
            if verdict.record is not None:
                tx.append_approval(verdict.record.to_row())
                self._audit(
                    tx,
                    tenant_id,
                    workflow_id,
                    AuditEventType.APPROVAL_RECORDED,
                    approver,
                    version=current.version,
                    now=now,
                )
            else:
                refused = verdict.refusal
                self._audit(
                    tx,
                    tenant_id,
                    workflow_id,
                    AuditEventType.APPROVAL_REFUSED,
                    approver,
                    version=current.version,
                    reason=refused,
                    now=now,
                )
            updated = current
            if verdict.event is not None:
                updated = self._transition(
                    tx,
                    current,
                    COMPENSATION_APPROVAL_ACTOR,
                    verdict.event,
                    now=now,
                    reason=verdict.reason,
                )
            if refused is None:
                assert verdict.record is not None
                result = MutationResult(
                    200,
                    {
                        "workflow": updated.as_view(),
                        "approval": {
                            "approval_id": verdict.record.approval_id,
                            "decision": verdict.record.decision.value,
                            "outcome": verdict.outcome,
                            "approvals_recorded": verdict.approvals_recorded,
                            "approvals_required": verdict.approvals_required,
                        },
                    },
                )
                self._store_outcome(
                    tx, tenant_id, approver, operation, idempotency, result
                )
        if refused is not None:
            raise ApprovalRefused(refused)
        assert result is not None
        return result

    def expire_compensation_approval(
        self, tenant_id: str, workflow_id: str, decision_id: str
    ) -> WorkflowSnapshot | None:
        """Escalate a compensation request or undispatched approval past expiry.

        Returns:
            The escalated workflow, or ``None`` if nothing was due (no write).
        """
        now = self._now()
        with self.store.transaction() as tx:
            current = self._locked(tx, tenant_id, workflow_id)
            if not self._compensation_pending(tx, current):
                return None
            decision = self._compensation_decision_for(
                self._decisions(
                    tenant_id,
                    workflow_id,
                    tx.policy_decisions_for(tenant_id, workflow_id),
                )
            )
            if (
                decision is None
                or decision.decision_id != decision_id
                or decision.expires_at is None
                or datetime.fromisoformat(now)
                < datetime.fromisoformat(decision.expires_at)
            ):
                return None
            return self._transition(
                tx,
                current,
                COMPENSATION_APPROVAL_ACTOR,
                WorkflowEvent.ESCALATE,
                now=now,
                reason=AuditReason.COMPENSATION_APPROVAL_EXPIRED,
            )

    def invalidate_compensation_approval(
        self, tenant_id: str, workflow_id: str, reason: AuditReason
    ) -> WorkflowSnapshot | None:
        """Escalate a pending or approved, undispatched compensation that fails checks."""
        if reason not in _INVALIDATION_REASONS:
            raise WorkflowError("invalid_invalidation_reason")
        now = self._now()
        with self.store.transaction() as tx:
            current = self._locked(tx, tenant_id, workflow_id)
            if not self._compensation_pending(tx, current):
                return None
            return self._transition(
                tx,
                current,
                COMPENSATION_APPROVAL_ACTOR,
                WorkflowEvent.ESCALATE,
                now=now,
                reason=reason,
            )

    @staticmethod
    def _compensation_pending(
        tx: WorkflowTransaction, current: WorkflowSnapshot
    ) -> bool:
        """Awaiting compensation approval, or approved with nothing dispatched."""
        if current.state is WorkflowState.AWAITING_COMPENSATION_APPROVAL:
            return True
        return current.state is WorkflowState.COMPENSATING and not any(
            s.plan_kind == PlanKind.COMPENSATION.value
            for s in tx.dispatch_steps_for(current.tenant_id, current.workflow_id)
        )

    @staticmethod
    def _compensation_decision_for(
        decisions: tuple[PolicyDecisionRecord, ...],
    ) -> PolicyDecisionRecord | None:
        """The one compensation-plan decision of a workflow, if any."""
        matching = [d for d in decisions if d.plan_kind is PlanKind.COMPENSATION]
        if len(matching) > 1:
            raise StoreCorrupted("More than one compensation decision")
        return matching[0] if matching else None

    def _check_compensation_verdict(
        self,
        verdict: ApprovalVerdict,
        approver: Actor,
        current: WorkflowSnapshot,
        decision: PolicyDecisionRecord | None,
        approvals: tuple[ApprovalRecord, ...],
    ) -> None:
        """Defense in depth: a compensation verdict takes only declared shapes."""
        record, refusal, event = verdict.record, verdict.refusal, verdict.event
        valid = (
            isinstance(verdict, ApprovalVerdict)
            and (record is None) != (refusal is None)
            and (refusal is None or refusal in _APPROVAL_REFUSALS)
            and verdict.outcome in _APPROVAL_OUTCOMES | {"refused"}
            and (verdict.reason is None or verdict.reason in _VERIFICATION_REASONS)
            and (event is WorkflowEvent.ESCALATE) == (verdict.reason is not None)
        )
        if valid and record is not None:
            valid = (
                decision is not None
                and current.state is WorkflowState.AWAITING_COMPENSATION_APPROVAL
                and decision.plan_kind is PlanKind.COMPENSATION
                and decision.outcome is PolicyOutcome.APPROVAL_REQUIRED
                and record.approver_id == approver.actor_id
                and record.tenant_id == current.tenant_id
                and record.workflow_id == current.workflow_id
                and record.decision_id == decision.decision_id
                and record.plan_kind is PlanKind.COMPENSATION
                and record.plan_hash == decision.plan_hash
                and record.plan_version == decision.plan_version
                and record.steps == decision.binding()
                and record.expires_at == decision.expires_at
                and record.mode is self._mode
                and all(a.approver_id != approver.actor_id for a in approvals)
                and approval_from_row(record.to_row()) == record
                and event
                in (
                    None,
                    WorkflowEvent.COMPENSATION_APPROVED,
                    WorkflowEvent.ESCALATE,
                )
                and (event is WorkflowEvent.COMPENSATION_APPROVED)
                == (
                    record.decision is ApprovalDecision.APPROVE
                    and verdict.outcome == "granted"
                )
                and (event is WorkflowEvent.ESCALATE)
                == (record.decision is ApprovalDecision.REJECT)
                and (
                    event is not WorkflowEvent.COMPENSATION_APPROVED
                    or verdict.approvals_recorded >= max(1, decision.required_approvals)
                )
            )
        elif valid:
            valid = event in (None, WorkflowEvent.ESCALATE)
        if not valid:
            raise WorkflowError("invalid_approval_verdict")

    # --- governance ----------------------------------------------------------

    def enforce_retention(self, now: datetime | None = None) -> int:
        """Purge expired duplicate-intake telemetry for terminal workflows."""
        moment = now if now is not None else aware_now(self._clock)
        if moment.utcoffset() is None:
            raise ValueError("Retention time must be timezone-aware")
        cutoff = (
            moment.astimezone(UTC) - timedelta(days=self.retention.retention_days)
        ).isoformat()
        return self.store.purge_audit(cutoff, [s.value for s in TERMINAL_STATES])

    def now(self) -> str:
        """Return the current ISO-8601 time from the injected clock."""
        return self._now()

    # --- internals -----------------------------------------------------------

    def _now(self) -> str:
        return aware_now(self._clock).astimezone(UTC).isoformat()

    def _actor_permitted(
        self, actor: Actor, event: WorkflowEvent, *, dedicated: bool = False
    ) -> bool:
        return (
            isinstance(actor, Actor)
            and isinstance(actor.kind, ActorKind)
            and is_identifier(actor.actor_id)
            and (actor.kind is not ActorKind.FIXTURE or self._allow_fixture)
            and (actor.kind is not ActorKind.SYSTEM or actor == SYSTEM_ACTOR)
            and (
                actor.kind is not ActorKind.ORCHESTRATOR or actor == ORCHESTRATOR_ACTOR
            )
            and (actor.kind not in _DEDICATED_KINDS or dedicated is True)
            and (actor.kind is not ActorKind.POLICY or actor == POLICY_ACTOR)
            and (actor.kind is not ActorKind.APPROVAL or actor == APPROVAL_ACTOR)
            and (actor.kind is not ActorKind.DISPATCH or actor == DISPATCH_ACTOR)
            and (
                actor.kind is not ActorKind.VERIFICATION or actor == VERIFICATION_ACTOR
            )
            and (
                actor.kind is not ActorKind.COMPENSATION_APPROVAL
                or actor == COMPENSATION_APPROVAL_ACTOR
            )
            and event in EVENT_PERMISSIONS[actor.kind]
        )

    def _refusal(
        self,
        current: WorkflowSnapshot,
        actor: Actor,
        event: WorkflowEvent,
        expected_version: int,
        *,
        dedicated: bool = False,
    ) -> AuditReason | None:
        if not self._actor_permitted(actor, event, dedicated=dedicated):
            return AuditReason.EVENT_NOT_PERMITTED
        if (
            isinstance(expected_version, bool)
            or not isinstance(expected_version, int)
            or expected_version != current.version
        ):
            return AuditReason.VERSION_CONFLICT
        if current.state in TERMINAL_STATES:
            return AuditReason.TERMINAL_STATE
        if next_state(current.state, event) is None:
            return AuditReason.INVALID_TRANSITION
        return None

    @staticmethod
    def _require_principal_actor(actor: Actor) -> None:
        if (
            not isinstance(actor, Actor)
            or actor.kind not in (ActorKind.HUMAN, ActorKind.SERVICE)
            or not is_identifier(actor.actor_id)
        ):
            raise EventNotPermitted()

    def _replay(
        self,
        tx: WorkflowTransaction,
        tenant_id: str,
        actor: Actor,
        operation: str,
        idempotency: IdempotencyRequest,
        workflow_id: str,
    ) -> MutationResult | None:
        stored = tx.idempotency(tenant_id, actor.actor_id, operation, idempotency.key)
        if stored is None:
            return None
        if stored.request_hash != idempotency.request_hash:
            raise IdempotencyConflict()
        try:
            payload = json.loads(stored.response_json)
        except ValueError:
            raise StoreCorrupted("Invalid stored idempotent response") from None
        if not isinstance(payload, dict):
            raise StoreCorrupted("Invalid stored idempotent response")
        snapshot = snapshot_from_row(tx.workflow(tenant_id, workflow_id))
        if (snapshot.tenant_id, snapshot.workflow_id) != (tenant_id, workflow_id):
            raise StoreCorrupted("Idempotent response workflow mismatch")
        checked: dict[str, object]
        if operation in ("approval.decide", _COMPENSATION_OPERATION):
            approvals = self._approval_records(
                tenant_id, workflow_id, tx.approvals_for(tenant_id, workflow_id)
            )
            view = payload.get("approval")
            stored_workflow = payload.get("workflow")
            if (
                stored.status != 200
                or set(payload) != _APPROVAL_PAYLOAD_KEYS
                or not isinstance(view, dict)
                or set(view) != _APPROVAL_VIEW_KEYS
                or view["outcome"] not in _APPROVAL_OUTCOMES
                or not isinstance(stored_workflow, dict)
                or stored_workflow.get("workflow_id") != workflow_id
                or stored_workflow.get("tenant_id") != tenant_id
                or _version(stored_workflow.get("version")) > snapshot.version
                or not any(
                    a.approval_id == view["approval_id"]
                    and a.approver_id == actor.actor_id
                    and a.decision.value == view["decision"]
                    for a in approvals
                )
            ):
                raise StoreCorrupted("Invalid approval replay")
            return MutationResult(stored.status, payload, replayed=True)
        if operation == "workflow.escalate":
            if stored.status != 200 or snapshot.state is not WorkflowState.ESCALATED:
                raise StoreCorrupted("Invalid escalation replay")
            checked = {"workflow": snapshot.as_view()}
        else:
            if stored.status not in (200, 201):
                raise StoreCorrupted("Invalid intake replay status")
            version = _version(payload.get("version"))
            state = _enum(WorkflowState, payload.get("state"))
            created = stored.status == 201
            if version > snapshot.version or (
                created
                and (
                    version != 1
                    or state is not WorkflowState.RECEIVED
                    or actor.actor_id != snapshot.submitted_by
                )
            ):
                raise StoreCorrupted("Invalid intake replay state")
            checked = self._intake_payload(snapshot, created=created)
            checked.update(state=state.value, version=version)
        if payload != checked:
            raise StoreCorrupted(
                "Stored idempotent response does not match its workflow"
            )
        return MutationResult(stored.status, checked, replayed=True)

    def _store_outcome(
        self,
        tx: WorkflowTransaction,
        tenant_id: str,
        actor: Actor,
        operation: str,
        idempotency: IdempotencyRequest,
        result: MutationResult,
    ) -> None:
        tx.put_idempotency(
            IdempotencyRow(
                tenant_id=tenant_id,
                principal_id=actor.actor_id,
                operation=operation,
                idempotency_key=idempotency.key,
                request_hash=idempotency.request_hash,
                status=result.status,
                response_json=json.dumps(dict(result.payload), sort_keys=True),
                created_at=self._now(),
            )
        )

    @staticmethod
    def _intake_payload(
        snapshot: WorkflowSnapshot, *, created: bool
    ) -> dict[str, object]:
        return {
            "workflow_id": snapshot.workflow_id,
            "tenant_id": snapshot.tenant_id,
            "state": snapshot.state.value,
            "version": snapshot.version,
            "submitted_by": snapshot.submitted_by,
            "created": created,
            "duplicate": not created,
        }

    def _audit(
        self,
        tx: WorkflowTransaction,
        tenant_id: str,
        workflow_id: str,
        event_type: AuditEventType,
        actor: Actor,
        *,
        version: int,
        now: str,
        from_state: WorkflowState | None = None,
        to_state: WorkflowState | None = None,
        workflow_event: WorkflowEvent | None = None,
        reason: AuditReason | None = None,
    ) -> None:
        row = AuditEventRow(
            sequence=1,  # Placeholder; the store assigns the durable sequence.
            tenant_id=tenant_id,
            workflow_id=workflow_id,
            event_type=event_type.value,
            actor_kind=actor.kind.value,
            actor_id=actor.actor_id,
            from_state=from_state.value if from_state else None,
            to_state=to_state.value if to_state else None,
            workflow_event=workflow_event.value if workflow_event else None,
            version=version,
            reason=reason.value if reason else None,
            correlation_id=correlation_id_for(tenant_id, workflow_id),
            mode=self._mode.value,
            recorded_at=now,
        )
        audit_from_row(row)  # Validate before it can be written.
        tx.append_audit(row)


_AUTHORIZATION_REFUSALS = frozenset(
    {
        AuditReason.APPROVER_NOT_INDEPENDENT,
        AuditReason.HUMAN_ONLY_OPERATION,
        AuditReason.APPROVER_INELIGIBLE,
        AuditReason.APPROVAL_UNAUTHORIZED,
    }
)
"""Durable reasons for approval attempts refused by the S03 authorizer."""

_APPROVAL_REFUSALS = frozenset(
    {
        AuditReason.APPROVAL_NOT_PENDING,
        AuditReason.APPROVAL_BINDING_MISMATCH,
        AuditReason.APPROVAL_DUPLICATE,
        AuditReason.APPROVAL_EXPIRED,
        AuditReason.APPROVAL_INTEGRITY_FAILED,
        AuditReason.APPROVAL_POLICY_CHANGED,
        AuditReason.APPROVAL_TARGET_CHANGED,
        AuditReason.APPROVER_INELIGIBLE,
        AuditReason.DECISION_INTEGRITY_FAILED,
    }
)
"""Reasons the approval domain may refuse an attempt with."""

_INVALIDATION_REASONS = frozenset(
    {
        AuditReason.APPROVAL_INTEGRITY_FAILED,
        AuditReason.DECISION_INTEGRITY_FAILED,
        AuditReason.APPROVAL_POLICY_CHANGED,
        AuditReason.APPROVAL_TARGET_CHANGED,
        AuditReason.APPROVER_INELIGIBLE,
    }
)


_COMPENSATION_OPERATION = "compensation_approval.decide"
"""Idempotency operation name of S11 compensation approval decisions."""

_PHASE_EVENTS: Mapping[PlanKind, frozenset[WorkflowEvent]] = MappingProxyType(
    {
        PlanKind.ACTION: frozenset(
            {
                WorkflowEvent.VERIFICATION_PASSED,
                WorkflowEvent.VERIFICATION_FAILED,
                WorkflowEvent.ESCALATE,
            }
        ),
        PlanKind.COMPENSATION: frozenset(
            {WorkflowEvent.COMPENSATION_VERIFIED, WorkflowEvent.ESCALATE}
        ),
    }
)

_S11_STATES = frozenset(
    {
        WorkflowState.VERIFYING,
        WorkflowState.VERIFICATION_FAILED,
        WorkflowState.AWAITING_COMPENSATION_APPROVAL,
        WorkflowState.COMPENSATING,
    }
)

_VERIFICATION_REASONS = (
    AGENT_FAILURE_REASONS
    | _INVALIDATION_REASONS
    | {
        AuditReason.VERIFICATION_CHECK_FAILED,
        AuditReason.VERIFICATION_OBSERVATION_UNAVAILABLE,
        AuditReason.VERIFICATION_OBSERVATION_INVALID,
        AuditReason.VERIFICATION_AGENT_DISAGREED,
        AuditReason.VERIFICATION_RECORD_INVALID,
        AuditReason.BASELINE_UNAVAILABLE,
        AuditReason.BASELINE_INVALID,
        AuditReason.COMPENSATION_ESCALATE_ONLY,
        AuditReason.COMPENSATION_PLAN_INVALID,
        AuditReason.COMPENSATION_STATE_CONFLICT,
        AuditReason.COMPENSATION_REJECTED,
        AuditReason.COMPENSATION_APPROVAL_EXPIRED,
        AuditReason.COMPENSATION_VERIFICATION_FAILED,
        AuditReason.POLICY_TARGET_REJECTED,
        AuditReason.POLICY_ERROR,
        AuditReason.POLICY_DENIED_ACTION,
        AuditReason.POLICY_RISK_CEILING,
    }
)
"""Sanitized reasons an S11 verification or compensation step may carry."""


def _compensation_consequence(
    decision: PolicyDecisionRecord,
) -> tuple[WorkflowEvent, AuditReason | None]:
    """The lifecycle consequence of a compensation decision (fail closed)."""
    if decision.outcome is PolicyOutcome.APPROVAL_REQUIRED:
        return WorkflowEvent.COMPENSATION_REQUIRED, None
    if decision.outcome is PolicyOutcome.TARGET_REJECTED:
        return WorkflowEvent.ESCALATE, AuditReason.POLICY_TARGET_REJECTED
    if decision.outcome is PolicyOutcome.DENY:
        denied = _known_reason(decision.reason)
        return WorkflowEvent.ESCALATE, denied or AuditReason.POLICY_DENIED_ACTION
    if decision.outcome is PolicyOutcome.NO_ACTION:
        return WorkflowEvent.ESCALATE, AuditReason.COMPENSATION_PLAN_INVALID
    return WorkflowEvent.ESCALATE, AuditReason.POLICY_ERROR


def _known_reason(value: str | None) -> AuditReason | None:
    """Map a decision reason to an audit reason when one exists."""
    if value is None or value not in {r.value for r in AuditReason}:
        return None
    return AuditReason(value)


_REFUSALS: Mapping[AuditReason, type[WorkflowError]] = MappingProxyType(
    {
        AuditReason.EVENT_NOT_PERMITTED: EventNotPermitted,
        AuditReason.VERSION_CONFLICT: VersionConflict,
        AuditReason.TERMINAL_STATE: InvalidTransition,
        AuditReason.INVALID_TRANSITION: InvalidTransition,
    }
)
