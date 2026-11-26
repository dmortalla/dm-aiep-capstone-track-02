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

Agents, LLM output, tools, callbacks, and adapter responses have no path to
change workflow state; agent output is application-validated data only.
"""

import hashlib
import json
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, replace
from datetime import UTC, datetime, timedelta
from enum import StrEnum
from types import MappingProxyType

from track2.contracts import Mode, WorkflowRecord
from track2.identity import Clock, aware_now, is_identifier
from track2.ports import (
    AgentStepRow,
    AuditEventRow,
    IdempotencyRow,
    StoreCorrupted,
    WorkflowParticipation,
    WorkflowRow,
    WorkflowStore,
    WorkflowTransaction,
)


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


_DISPATCH_EVENTS = frozenset(
    {
        WorkflowEvent.DISPATCH_STARTED,
        WorkflowEvent.DISPATCH_COMPLETED,
        WorkflowEvent.DISPATCH_FAILED,
    }
)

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
    }
)
"""Which actor kinds may apply which events. Fixture events also need the
service to be composed with ``allow_fixture_events`` (local deterministic).
The S07 orchestrator (D1) may apply exactly the three agent-produced events
and escalation; never policy, approval, dispatch, verification, or
compensation events."""


@dataclass(frozen=True)
class Actor:
    """An event producer. Human and service actors are verified principals."""

    kind: ActorKind
    actor_id: str


SYSTEM_ACTOR = Actor(ActorKind.SYSTEM, "workflow-engine")
ORCHESTRATOR_ACTOR = Actor(ActorKind.ORCHESTRATOR, "orchestrator")
"""The single S07 orchestrator actor; any other orchestrator identity is refused."""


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
    }
)
"""Sanitized reasons an agent step may be rejected or fail with (S07)."""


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
        """Persist a legal transition and its audit event in one transaction."""
        if not self._actor_permitted(actor, event):
            raise EventNotPermitted()
        target = next_state(current.state, event)
        if target is None:
            raise InvalidTransition()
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

    def _actor_permitted(self, actor: Actor, event: WorkflowEvent) -> bool:
        return (
            isinstance(actor, Actor)
            and isinstance(actor.kind, ActorKind)
            and is_identifier(actor.actor_id)
            and (actor.kind is not ActorKind.FIXTURE or self._allow_fixture)
            and (actor.kind is not ActorKind.SYSTEM or actor == SYSTEM_ACTOR)
            and (
                actor.kind is not ActorKind.ORCHESTRATOR or actor == ORCHESTRATOR_ACTOR
            )
            and event in EVENT_PERMISSIONS[actor.kind]
        )

    def _refusal(
        self,
        current: WorkflowSnapshot,
        actor: Actor,
        event: WorkflowEvent,
        expected_version: int,
    ) -> AuditReason | None:
        if not self._actor_permitted(actor, event):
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


_REFUSALS: Mapping[AuditReason, type[WorkflowError]] = MappingProxyType(
    {
        AuditReason.EVENT_NOT_PERMITTED: EventNotPermitted,
        AuditReason.VERSION_CONFLICT: VersionConflict,
        AuditReason.TERMINAL_STATE: InvalidTransition,
        AuditReason.INVALID_TRANSITION: InvalidTransition,
    }
)
