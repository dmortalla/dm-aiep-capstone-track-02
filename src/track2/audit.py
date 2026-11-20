"""Append-only authorization audit evidence (S03 slice of FR-08 and GOV-05).

Two kinds of record are kept apart:

* ``authorization_decision``: a decision the central authorizer actually made.
* ``request_rejected``: a request refused at the HTTP boundary before any
  authorization was evaluated (authentication, input limits, forged
  authority). These carry no effect, because nothing was decided.

Records hold only sanitized, enumerated codes and validated identifiers. They
never hold credentials, request bodies, headers, or free text, and they never
name a tenant other than the acting principal's own. The log has no update or
delete operation. Durable, persisted audit is S04 (FR-08); this in-process log
is the deterministic S03 evidence source.
"""

from collections.abc import Mapping
from dataclasses import dataclass, replace
from datetime import datetime
from enum import StrEnum
from threading import Lock

from track2.authorization import (
    AuthorizationDecision,
    Effect,
    Operation,
    Reason,
    ResourceType,
)
from track2.contracts import Mode
from track2.identity import VerifiedPrincipal, is_identifier

MAX_AUDIT_RECORDS = 100_000
"""Capacity of the in-process log; reaching it fails closed, never drops."""

REJECTION_CODES = frozenset(
    {
        "unauthenticated",
        "authentication_unavailable",
        "forged_authority_claim",
        "malformed_request",
        "malformed_identifier",
        "path_too_long",
        "query_not_supported",
        "not_found",
        "method_not_allowed",
        "header_too_large",
        "invalid_content_length",
        "body_too_large",
        "body_not_allowed",
        "unsupported_media_type",
        "length_required",
        "invalid_body",
        "invalid_json",
        "invalid_field",
        "missing_field",
        "unexpected_field",
        "rate_limited",
    }
)
"""The only codes a rejection record may carry; anything else is generalized."""

TENANT_REDACTED_REASONS: Mapping[str, str] = {
    Reason.CROSS_TENANT.value: Reason.RESOURCE_NOT_FOUND.value,
    Reason.OWNERSHIP_CONFLICT.value: Reason.RESOURCE_NOT_FOUND.value,
}
"""Reasons shown to tenant readers as not-found, so audit cannot be used to
infer another tenant's resources. The full code stays in reviewer evidence."""


class AuditStage(StrEnum):
    """Whether a record is an authorization decision or a prior rejection."""

    AUTHORIZATION_DECISION = "authorization_decision"
    REQUEST_REJECTED = "request_rejected"


class AuditUnavailable(RuntimeError):
    """The audit log could not accept a record; the caller must fail closed."""


@dataclass(frozen=True)
class AuthorizationAuditRecord:
    """One sanitized, immutable audit record.

    Attributes:
        sequence: Strictly increasing position in the log, from 1.
        mode: Execution mode label (DM-03).
        stage: Decision or pre-authorization rejection.
        principal_id: Acting principal, or ``None`` if not authenticated.
        tenant_id: Acting principal's tenant, or ``None``.
        operation: Operation evaluated, or ``None`` for rejections.
        effect: ``ALLOW`` or ``DENY`` for decisions; ``None`` for rejections.
        reason: Sanitized reason or rejection code.
        resource_type: Resource type evaluated, if any.
        resource_id: Verified same-tenant resource identifier, if any.
        resource_version: Authoritative version on an allowed target check.
        policy_version: Policy version used, if policy was loaded.
        evaluated_at: ISO-8601 decision time, if known.
    """

    sequence: int
    mode: str
    stage: AuditStage
    principal_id: str | None
    tenant_id: str | None
    operation: str | None
    effect: str | None
    reason: str
    resource_type: str | None
    resource_id: str | None
    resource_version: int | None
    policy_version: str | None
    evaluated_at: str | None

    def as_evidence(self) -> dict[str, object]:
        """Return the full sanitized record for reviewer evidence export."""
        return {
            "sequence": self.sequence,
            "mode": self.mode,
            "stage": self.stage.value,
            "principal_id": self.principal_id,
            "tenant_id": self.tenant_id,
            "operation": self.operation,
            "effect": self.effect,
            "reason": self.reason,
            "resource_type": self.resource_type,
            "resource_id": self.resource_id,
            "resource_version": self.resource_version,
            "policy_version": self.policy_version,
            "evaluated_at": self.evaluated_at,
        }

    def as_tenant_view(self) -> dict[str, object]:
        """Return the record as shown to a tenant admin (cross-tenant redacted)."""
        view = self.as_evidence()
        view["reason"] = TENANT_REDACTED_REASONS.get(self.reason, self.reason)
        return view


def _identifier_or_none(value: object) -> str | None:
    return value if isinstance(value, str) and is_identifier(value) else None


_OPERATIONS = frozenset(op.value for op in Operation) | {"unknown"}
_RESOURCE_TYPES = frozenset(kind.value for kind in ResourceType)


def _label_or_none(value: object, allowed: frozenset[str]) -> str | None:
    return value if isinstance(value, str) and value in allowed else None


def _decision_time(value: object) -> str | None:
    if type(value) is datetime and value.utcoffset() is not None:
        return value.isoformat()
    return None


class AuthorizationAuditLog:
    """Thread-safe, append-only, in-process authorization audit log."""

    def __init__(self, mode: Mode, *, capacity: int = MAX_AUDIT_RECORDS) -> None:
        """Create an empty log.

        Args:
            mode: Execution mode label recorded on every record.
            capacity: Maximum records; further appends fail closed.

        Raises:
            TypeError: If the mode or capacity has the wrong type.
            ValueError: If the capacity is not positive.
        """
        if not isinstance(mode, Mode):
            raise TypeError("Audit mode must be a Mode")
        if isinstance(capacity, bool) or not isinstance(capacity, int):
            raise TypeError("Audit capacity must be an integer")
        if capacity < 1:
            raise ValueError("Audit capacity must be positive")
        self._mode = mode
        self._capacity = capacity
        self._records: list[AuthorizationAuditRecord] = []
        self._lock = Lock()

    def record_decision(self, decision: AuthorizationDecision) -> None:
        """Append an authorization decision.

        Args:
            decision: A decision produced by the central authorizer.

        Raises:
            AuditUnavailable: If the input is not a decision or the log is full.
        """
        if (
            not isinstance(decision, AuthorizationDecision)
            or not isinstance(decision.effect, Effect)
            or not isinstance(decision.reason, Reason)
            or (decision.effect is Effect.ALLOW) != (decision.reason is Reason.ALLOWED)
        ):
            raise AuditUnavailable("Not an authorization decision")
        version = decision.resource_version if decision.allowed else None
        self._append(
            stage=AuditStage.AUTHORIZATION_DECISION,
            principal_id=_identifier_or_none(decision.principal_id),
            tenant_id=_identifier_or_none(decision.tenant_id),
            operation=_label_or_none(decision.operation, _OPERATIONS) or "unknown",
            effect=decision.effect.value,
            reason=decision.reason.value,
            resource_type=_label_or_none(decision.resource_type, _RESOURCE_TYPES),
            resource_id=_identifier_or_none(decision.resource_id),
            resource_version=version if type(version) is int and version >= 0 else None,
            policy_version=_identifier_or_none(decision.policy_version),
            evaluated_at=_decision_time(decision.evaluated_at),
        )

    def record_rejection(
        self, code: str, principal: VerifiedPrincipal | None = None
    ) -> None:
        """Append a request rejected before authorization was evaluated.

        Args:
            code: The boundary's rejection code; unknown codes are generalized.
            principal: The authenticated caller, if authentication succeeded.

        Raises:
            AuditUnavailable: If the log is full.
        """
        known = isinstance(code, str) and code in REJECTION_CODES
        caller = principal if isinstance(principal, VerifiedPrincipal) else None
        self._append(
            stage=AuditStage.REQUEST_REJECTED,
            principal_id=_identifier_or_none(caller.principal_id) if caller else None,
            tenant_id=_identifier_or_none(caller.tenant_id) if caller else None,
            operation=None,
            effect=None,
            reason=code if known else "request_rejected",
            resource_type=None,
            resource_id=None,
            resource_version=None,
            policy_version=None,
            evaluated_at=None,
        )

    def records(self) -> tuple[AuthorizationAuditRecord, ...]:
        """Return every record, in order (reviewer evidence only)."""
        with self._lock:
            return tuple(self._records)

    def for_tenant(self, tenant_id: str) -> tuple[AuthorizationAuditRecord, ...]:
        """Return only tenant records with sequence numbers local to that tenant."""
        if not is_identifier(tenant_id):
            return ()
        with self._lock:
            return tuple(
                replace(
                    record,
                    sequence=sequence,
                    reason=TENANT_REDACTED_REASONS.get(record.reason, record.reason),
                )
                for sequence, record in enumerate(
                    (r for r in self._records if r.tenant_id == tenant_id), 1
                )
            )

    def __len__(self) -> int:
        with self._lock:
            return len(self._records)

    def _append(self, **fields: object) -> None:
        with self._lock:
            if len(self._records) >= self._capacity:
                raise AuditUnavailable("Audit log capacity reached")
            record = AuthorizationAuditRecord(
                sequence=len(self._records) + 1,
                mode=self._mode.value,
                **fields,  # type: ignore[arg-type]
            )
            self._records.append(record)
