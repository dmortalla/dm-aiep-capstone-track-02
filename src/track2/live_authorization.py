"""Live authorization records: strict parsing, Ed25519 verification, live gate.

S10-C1 (DM-02, SCN-08, COST-01 contribution). DETERMINISTIC FOUNDATION —
NO PROVIDER ADAPTER EXISTS IN C1.

Trust model (documented, not overstated):

* A live authorization record is a signed envelope created only by the
  out-of-band administrator tool ``scripts/live_admin.py``. The runtime holds
  only the Ed25519 **public** verification key (the trust anchor). This module
  contains no private-key loading and no signing path.
* The trust anchor comes only from server-side configuration and must equal
  the anchor pinned in the live-control store when it was initialized, so a
  substituted configuration key alone is refused. Records, inventory
  snapshots, request fields, and model output never choose a key.
* Signatures prove integrity and signer provenance. They do not protect
  against a fully compromised runtime that can change this code, replace
  both trust-anchor locations, or replace the whole control store.
* Records are verified at composition, before every budget reservation, and
  at the provider-use boundary (``LiveGate.check`` and ``LiveGate.reserve``).
* Telemetry: this module may not import OpenTelemetry (the accepted import
  allowlist). The composition root injects an OpenTelemetry API tracer and
  meter, which are used here only through the small protocols below.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import re
from collections.abc import Callable, Iterator, Mapping, Sequence
from contextlib import AbstractContextManager, contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from enum import StrEnum
from typing import Protocol

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from track2.identity import Clock, aware_now, is_identifier
from track2.ports import (
    BUDGET_FIELDS,
    AcceptedVersion,
    BudgetUsage,
    LiveAuditRow,
    LiveAuthorizationInvalid,
    LiveBudgetExhausted,
    LiveControlStore,
    LiveControlUnavailable,
    Reservation,
)

ENVELOPE_SCHEMA = "track2.signed.v1"
AUTHORIZATION_SCHEMA = "track2.live-authorization.v1"
INVENTORY_SCHEMA = "track2.live-inventory.v1"
KIND_AUTHORIZATION = "authorization"
KIND_INVENTORY = "inventory"

MAX_RECORD_LIFETIME = timedelta(days=7)
"""Design ceiling from the accepted Step 132 plan; real records may be shorter."""

MAX_ENVELOPE_BYTES = 65536
MAX_INVENTORY_ENVELOPE_BYTES = 1048576

PROVIDERS = frozenset({"vertex_ai", "power_automate"})
STATUSES = frozenset({"active", "revoked"})

BUDGET_CEILINGS: Mapping[str, int] = {
    "model_calls": 100_000,
    "input_tokens": 1_000_000_000,
    "output_tokens": 100_000_000,
    "embedding_calls": 1_000_000,
    "flow_calls": 1_000,
}
"""Upper bounds on any signed limit; larger values are refused as unbounded."""

PROVIDER_UNITS: Mapping[str, frozenset[str]] = {
    "vertex_ai": frozenset(
        {"model_calls", "input_tokens", "output_tokens", "embedding_calls"}
    ),
    "power_automate": frozenset({"flow_calls"}),
}
"""Which budget units each provider may reserve."""

_TIMESTAMP = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z")
_ORIGIN = re.compile(r"[A-Za-z0-9._-]{1,64}")
_HEX64 = re.compile(r"[0-9a-f]{64}")
_SIGNATURE = re.compile(r"[A-Za-z0-9_-]{86}")
_STORE_ID = re.compile(r"[0-9a-f]{32}")

_AUTHORIZATION_FIELDS = frozenset(
    {
        "schema",
        "record_id",
        "version",
        "tenant_id",
        "authorizing_admin",
        "providers",
        "budget",
        "not_before",
        "expires_at",
        "created_at",
        "origin",
        "supersedes",
        "status",
        "control_store_id",
    }
)
_ENVELOPE_FIELDS = frozenset(
    {"schema", "payload_type", "key_id", "payload", "signature"}
)


class LiveRefusal(StrEnum):
    """Stable, sanitized refusal reasons (no record content)."""

    CONFIG_MISSING = "live_config_missing"
    CONFIG_INVALID = "live_config_invalid"
    MISSING = "live_authorization_missing"
    MALFORMED = "live_authorization_malformed"
    UNSUPPORTED_SCHEMA = "live_authorization_unsupported_schema"
    SIGNATURE_INVALID = "live_authorization_signature_invalid"
    TRUST_ANCHOR_INVALID = "live_trust_anchor_invalid"
    TRUST_ANCHOR_MISMATCH = "live_trust_anchor_mismatch"
    STORE_MISMATCH = "live_control_store_mismatch"
    WRONG_TENANT = "live_authorization_wrong_tenant"
    PROVIDER_NOT_AUTHORIZED = "live_provider_not_authorized"
    EXPIRED = "live_authorization_expired"
    NOT_YET_VALID = "live_authorization_not_yet_valid"
    LIFETIME_EXCEEDED = "live_authorization_lifetime_exceeded"
    REVOKED = "live_authorization_revoked"
    ROLLED_BACK = "live_authorization_rolled_back"
    CONFLICT = "live_authorization_conflict"
    INCONSISTENT_SUPERSESSION = "live_authorization_inconsistent_supersession"
    CONTROL_UNAVAILABLE = "live_control_unavailable"
    BUDGET_EXHAUSTED = "live_budget_exhausted"
    BUDGET_INVALID_QUANTITY = "live_budget_invalid_quantity"
    RUN_LIMIT_INVALID = "live_run_limit_invalid"
    ADAPTERS_UNAVAILABLE = "live_adapters_unavailable"
    INVENTORY_UNVALIDATED = "live_inventory_unvalidated"


def _refuse(reason: LiveRefusal) -> LiveAuthorizationInvalid:
    return LiveAuthorizationInvalid(reason.value)


# --- telemetry protocols (OpenTelemetry API objects are injected) -------------


class SpanLike(Protocol):
    def set_attribute(self, key: str, value: str | int | bool) -> object: ...


class TracerLike(Protocol):
    def start_as_current_span(
        self,
        name: str,
        *,
        record_exception: bool = True,
        set_status_on_exception: bool = True,
    ) -> AbstractContextManager[SpanLike]: ...


class CounterLike(Protocol):
    def add(self, amount: int, attributes: Mapping[str, str] | None = None) -> None: ...


class _NoSpan:
    def set_attribute(self, key: str, value: str | int | bool) -> object:
        return None


class _NoTracer:
    @contextmanager
    def _span(self) -> Iterator[SpanLike]:
        yield _NoSpan()

    def start_as_current_span(
        self,
        name: str,
        *,
        record_exception: bool = True,
        set_status_on_exception: bool = True,
    ) -> AbstractContextManager[SpanLike]:
        return self._span()


class _NoCounter:
    def add(self, amount: int, attributes: Mapping[str, str] | None = None) -> None:
        return None


TELEMETRY_ATTRIBUTES = frozenset(
    {"track2.mode", "track2.provider", "track2.outcome", "track2.reason"}
)
"""Fixed span and metric attribute allowlist; no tenant, record, or key data."""


# --- strict canonical JSON --------------------------------------------------------


def _no_constant(name: str) -> object:
    raise ValueError("non-finite number")


def _no_float(text: str) -> object:
    raise ValueError("floating-point number")


def _pairs(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate key")
        result[key] = value
    return result


def strict_json(text: str) -> object:
    """Parse JSON refusing duplicate keys, floats, NaN, and Infinity."""
    return json.loads(
        text,
        object_pairs_hook=_pairs,
        parse_constant=_no_constant,
        parse_float=_no_float,
    )


def canonical_json(value: object) -> str:
    """Deterministic encoding: sorted keys, ASCII, no whitespace, no NaN."""
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False
    )


def signing_message(payload_type: str, payload: str) -> bytes:
    """Domain-separated signed bytes: type, NUL, canonical payload."""
    return payload_type.encode("ascii") + b"\x00" + payload.encode("ascii")


def key_id(public_key: bytes) -> str:
    """SHA-256 fingerprint of a raw 32-byte public key."""
    return hashlib.sha256(public_key).hexdigest()


def document_digest(payload_type: str, payload: str) -> str:
    """SHA-256 over the domain-separated signed message."""
    return hashlib.sha256(signing_message(payload_type, payload)).hexdigest()


def parse_timestamp(value: object) -> datetime:
    """Parse a strict ``YYYY-MM-DDTHH:MM:SSZ`` UTC timestamp."""
    if not isinstance(value, str) or not _TIMESTAMP.fullmatch(value):
        raise ValueError("timestamp")
    return datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC)


def format_timestamp(moment: datetime) -> str:
    """Format an aware datetime in the strict UTC form."""
    if moment.tzinfo is None:
        raise ValueError("naive datetime")
    return moment.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _strict_int(value: object, low: int, high: int) -> int:
    if type(value) is not int or not low <= value <= high:
        raise ValueError("integer out of range")
    return value


def parse_budget(value: object, *, bounded: bool = True) -> BudgetUsage:
    """Parse a budget object with exactly the five non-negative integer fields."""
    if not isinstance(value, dict) or set(value) != set(BUDGET_FIELDS):
        raise ValueError("budget fields")
    quantities = {
        name: _strict_int(value[name], 0, BUDGET_CEILINGS[name] if bounded else 2**62)
        for name in BUDGET_FIELDS
    }
    return BudgetUsage(**quantities)


def budget_dict(budget: BudgetUsage) -> dict[str, int]:
    """Canonical dictionary form of a budget."""
    return dict(zip(BUDGET_FIELDS, budget.as_tuple(), strict=True))


# --- trust anchor -----------------------------------------------------------------


@dataclass(frozen=True)
class TrustAnchor:
    """The administrator's Ed25519 public verification key (no private part)."""

    public_key: bytes

    def __post_init__(self) -> None:
        if type(self.public_key) is not bytes or len(self.public_key) != 32:
            raise _refuse(LiveRefusal.TRUST_ANCHOR_INVALID)
        try:
            Ed25519PublicKey.from_public_bytes(self.public_key)
        except ValueError:
            raise _refuse(LiveRefusal.TRUST_ANCHOR_INVALID) from None

    @classmethod
    def from_hex(cls, value: object) -> TrustAnchor:
        """Parse the configured 64-hex-character raw public key."""
        if not isinstance(value, str) or not _HEX64.fullmatch(value):
            raise _refuse(LiveRefusal.TRUST_ANCHOR_INVALID)
        return cls(bytes.fromhex(value))

    @property
    def key_id(self) -> str:
        """Fingerprint of the key."""
        return key_id(self.public_key)

    def __repr__(self) -> str:
        return f"TrustAnchor(key_id={self.key_id[:12]}...)"


def verify_envelope(
    raw: object,
    anchor: TrustAnchor,
    *,
    payload_type: str,
    max_bytes: int,
) -> tuple[str, dict[str, object]]:
    """Verify a signed envelope and return the canonical payload and its object.

    The payload must be exactly the canonical encoding of itself, so two
    different byte strings can never verify as the same document.

    Raises:
        LiveAuthorizationInvalid: With a sanitized reason.
    """
    if not isinstance(raw, bytes) or not raw:
        raise _refuse(LiveRefusal.MISSING)
    if len(raw) > max_bytes:
        raise _refuse(LiveRefusal.MALFORMED)
    try:
        envelope = strict_json(raw.decode("utf-8"))
    except UnicodeDecodeError, ValueError, RecursionError:
        raise _refuse(LiveRefusal.MALFORMED) from None
    if not isinstance(envelope, dict) or set(envelope) != _ENVELOPE_FIELDS:
        raise _refuse(LiveRefusal.MALFORMED)
    if envelope["schema"] != ENVELOPE_SCHEMA:
        raise _refuse(LiveRefusal.UNSUPPORTED_SCHEMA)
    if envelope["payload_type"] != payload_type:
        raise _refuse(LiveRefusal.UNSUPPORTED_SCHEMA)
    if envelope["key_id"] != anchor.key_id:
        raise _refuse(LiveRefusal.TRUST_ANCHOR_MISMATCH)
    payload = envelope["payload"]
    signature = envelope["signature"]
    if not isinstance(payload, str) or not payload.isascii():
        raise _refuse(LiveRefusal.MALFORMED)
    if not isinstance(signature, str) or not _SIGNATURE.fullmatch(signature):
        raise _refuse(LiveRefusal.SIGNATURE_INVALID)
    try:
        signature_bytes = base64.urlsafe_b64decode(signature + "==")
    except binascii.Error, ValueError:
        raise _refuse(LiveRefusal.SIGNATURE_INVALID) from None
    if len(signature_bytes) != 64:
        raise _refuse(LiveRefusal.SIGNATURE_INVALID)
    try:
        Ed25519PublicKey.from_public_bytes(anchor.public_key).verify(
            signature_bytes, signing_message(payload_type, payload)
        )
    except InvalidSignature:
        raise _refuse(LiveRefusal.SIGNATURE_INVALID) from None
    try:
        body = strict_json(payload)
    except ValueError, RecursionError:
        raise _refuse(LiveRefusal.MALFORMED) from None
    if not isinstance(body, dict) or canonical_json(body) != payload:
        raise _refuse(LiveRefusal.MALFORMED)
    return payload, body


# --- live authorization record ------------------------------------------------


@dataclass(frozen=True)
class LiveAuthorizationRecord:
    """A verified, strictly validated live authorization record."""

    record_id: str
    version: int
    tenant_id: str
    authorizing_admin: str
    providers: frozenset[str]
    budget: BudgetUsage
    not_before: datetime
    expires_at: datetime
    created_at: datetime
    origin: str
    supersedes: int | None
    status: str
    control_store_id: str
    digest: str
    payload: str

    def __repr__(self) -> str:
        return (
            f"LiveAuthorizationRecord(record_id={self.record_id!r}, "
            f"version={self.version}, status={self.status!r})"
        )

    def same_grant(self, other: LiveAuthorizationRecord) -> bool:
        """Whether two versions grant the same tenant, admin, providers, budget."""
        return (
            self.record_id == other.record_id
            and self.tenant_id == other.tenant_id
            and self.authorizing_admin == other.authorizing_admin
            and self.providers == other.providers
            and self.budget == other.budget
        )

    def accepted_version(self) -> AcceptedVersion:
        """Represent this verified record for durable admission."""
        return AcceptedVersion(
            self.tenant_id,
            KIND_AUTHORIZATION,
            self.version,
            self.record_id,
            self.digest,
            self.payload,
        )

    def check_window(self, now: datetime) -> str:
        """Verify the current window and return the reservation timestamp."""
        if now < self.not_before:
            raise _refuse(LiveRefusal.NOT_YET_VALID)
        if now >= self.expires_at:
            raise _refuse(LiveRefusal.EXPIRED)
        if self.created_at > now:
            raise _refuse(LiveRefusal.MALFORMED)
        return format_timestamp(now)


def parse_authorization(
    payload: str, body: Mapping[str, object]
) -> LiveAuthorizationRecord:
    """Validate the payload fields of a verified envelope.

    Raises:
        LiveAuthorizationInvalid: Malformed, unsupported, or unbounded content.
    """
    if body.get("schema") != AUTHORIZATION_SCHEMA:
        raise _refuse(LiveRefusal.UNSUPPORTED_SCHEMA)
    if set(body) != _AUTHORIZATION_FIELDS:
        raise _refuse(LiveRefusal.MALFORMED)
    try:
        version = _strict_int(body["version"], 1, 2**31)
        supersedes_raw = body["supersedes"]
        supersedes = (
            None if supersedes_raw is None else _strict_int(supersedes_raw, 1, 2**31)
        )
        providers_raw = body["providers"]
        if (
            not isinstance(providers_raw, list)
            or not providers_raw
            or any(not isinstance(p, str) or p not in PROVIDERS for p in providers_raw)
            or providers_raw != sorted(set(providers_raw))
        ):
            raise ValueError("providers")
        for name in ("record_id", "tenant_id", "authorizing_admin"):
            if not is_identifier(body[name]):
                raise ValueError(name)
        origin = body["origin"]
        if not isinstance(origin, str) or not _ORIGIN.fullmatch(origin):
            raise ValueError("origin")
        status = body["status"]
        if status not in STATUSES:
            raise ValueError("status")
        store_id = body["control_store_id"]
        if not isinstance(store_id, str) or not _STORE_ID.fullmatch(store_id):
            raise ValueError("control_store_id")
        record = LiveAuthorizationRecord(
            record_id=str(body["record_id"]),
            version=version,
            tenant_id=str(body["tenant_id"]),
            authorizing_admin=str(body["authorizing_admin"]),
            providers=frozenset(str(p) for p in providers_raw),
            budget=parse_budget(body["budget"]),
            not_before=parse_timestamp(body["not_before"]),
            expires_at=parse_timestamp(body["expires_at"]),
            created_at=parse_timestamp(body["created_at"]),
            origin=origin,
            supersedes=supersedes,
            status=str(status),
            control_store_id=store_id,
            digest=document_digest(AUTHORIZATION_SCHEMA, payload),
            payload=payload,
        )
    except ValueError, KeyError, TypeError:
        raise _refuse(LiveRefusal.MALFORMED) from None
    if (supersedes is None) != (version == 1) or (
        supersedes is not None and supersedes != version - 1
    ):
        # Versions are contiguous per tenant: each supersedes its predecessor.
        raise _refuse(LiveRefusal.INCONSISTENT_SUPERSESSION)
    if (
        not record.not_before < record.expires_at
        or record.created_at > record.expires_at
    ):
        raise _refuse(LiveRefusal.MALFORMED)
    if (
        record.expires_at - record.not_before > MAX_RECORD_LIFETIME
        or record.expires_at - record.created_at > MAX_RECORD_LIFETIME
    ):
        raise _refuse(LiveRefusal.LIFETIME_EXCEEDED)
    return record


class LiveAuthority:
    """Verifies live authorization records against the trust anchor and store."""

    def __init__(
        self,
        anchor: TrustAnchor,
        store: LiveControlStore,
        *,
        clock: Clock,
        mode: str = "live",
    ) -> None:
        """Bind the trust anchor to the store's pinned anchor.

        Raises:
            LiveAuthorizationInvalid: The configured anchor differs from the
                anchor pinned in the store (substitution), or the store is
                unavailable.
        """
        try:
            pinned = store.trust_anchor
        except LiveControlUnavailable:
            raise _refuse(LiveRefusal.CONTROL_UNAVAILABLE) from None
        if pinned != anchor.key_id:
            raise _refuse(LiveRefusal.TRUST_ANCHOR_MISMATCH)
        self._anchor = anchor
        self._store = store
        self._clock = clock
        self._mode = mode

    def __repr__(self) -> str:
        return "LiveAuthority(anchor=<pinned>, store=<live-control>)"

    @property
    def store(self) -> LiveControlStore:
        """The live-control store this authority writes to."""
        return self._store

    def verify(
        self,
        raw: bytes | None,
        *,
        tenant_id: str,
        provider: str | None = None,
        for_reservation: bool = False,
    ) -> LiveAuthorizationRecord:
        """Verify a grant before admission or transactional reservation."""
        if raw is None:
            raise _refuse(LiveRefusal.MISSING)
        payload, body = verify_envelope(
            raw,
            self._anchor,
            payload_type=AUTHORIZATION_SCHEMA,
            max_bytes=MAX_ENVELOPE_BYTES,
        )
        record = parse_authorization(payload, body)
        try:
            store_id = self._store.store_id
        except LiveControlUnavailable:
            raise _refuse(LiveRefusal.CONTROL_UNAVAILABLE) from None
        if record.control_store_id != store_id:
            raise _refuse(LiveRefusal.STORE_MISMATCH)
        if record.tenant_id != tenant_id:
            raise _refuse(LiveRefusal.WRONG_TENANT)
        now = aware_now(self._clock)
        try:
            # Semantic successor check BEFORE acceptance, so a refused
            # successor never becomes the high-water mark. Acceptance below
            # re-checks supersession atomically against the same latest row.
            latest = self._store.latest_version(record.tenant_id, KIND_AUTHORIZATION)
            if latest is not None and record.version < latest.version:
                raise _refuse(LiveRefusal.ROLLED_BACK)
            if (
                latest is not None
                and record.version > latest.version
                and record.supersedes == latest.version
                and latest.document_id == record.record_id
            ):
                try:
                    earlier_body = strict_json(latest.payload)
                    if not isinstance(earlier_body, dict):
                        raise TypeError("invalid predecessor")
                    earlier = parse_authorization(latest.payload, earlier_body)
                except TypeError, ValueError, RecursionError, LiveAuthorizationInvalid:
                    raise LiveControlUnavailable(
                        "inconsistent accepted version"
                    ) from None
                if (
                    earlier.digest != latest.digest
                    or earlier.version != latest.version
                    or earlier.record_id != latest.document_id
                    or earlier.tenant_id != latest.tenant_id
                ):
                    raise LiveControlUnavailable("inconsistent accepted version")
                if earlier.status == "revoked" or not record.same_grant(earlier):
                    # Same record ID may only change validity (extend or
                    # revoke); a larger budget, new provider, or other admin
                    # needs a new record ID through the admin tool.
                    raise _refuse(LiveRefusal.INCONSISTENT_SUPERSESSION)
            if record.status == "revoked":
                if record.created_at > now:
                    raise _refuse(LiveRefusal.MALFORMED)
            else:
                record.check_window(now)
                if provider is not None and provider not in record.providers:
                    raise _refuse(LiveRefusal.PROVIDER_NOT_AUTHORIZED)
            if not for_reservation or record.status == "revoked":
                self._store.accept_version(
                    tenant_id=record.tenant_id,
                    kind=KIND_AUTHORIZATION,
                    version=record.version,
                    document_id=record.record_id,
                    digest=record.digest,
                    payload=record.payload,
                    supersedes=record.supersedes,
                    now=format_timestamp(now),
                )
        except LiveControlUnavailable:
            raise _refuse(LiveRefusal.CONTROL_UNAVAILABLE) from None
        if record.status == "revoked":
            raise _refuse(LiveRefusal.REVOKED)
        return record

    def audit(
        self,
        *,
        tenant_id: str,
        event: str,
        reason: str,
        record: LiveAuthorizationRecord | None = None,
        actor_id: str = "live-runtime",
    ) -> None:
        """Append one sanitized runtime audit event (fails closed)."""
        try:
            self._store.append_audit(
                LiveAuditRow(
                    sequence=0,
                    tenant_id=tenant_id,
                    event=event,
                    actor_kind="system",
                    actor_id=actor_id,
                    document_id=record.record_id if record else "",
                    version=record.version if record else 0,
                    reason=reason,
                    mode=self._mode,
                    origin="runtime",
                    recorded_at=format_timestamp(aware_now(self._clock)),
                )
            )
        except LiveControlUnavailable:
            raise _refuse(LiveRefusal.CONTROL_UNAVAILABLE) from None


def _validate_units(units: object, provider: str) -> BudgetUsage:
    if not isinstance(units, BudgetUsage):
        raise _refuse(LiveRefusal.BUDGET_INVALID_QUANTITY)
    allowed = PROVIDER_UNITS[provider]
    total = 0
    for name, quantity in zip(BUDGET_FIELDS, units.as_tuple(), strict=True):
        if type(quantity) is not int or quantity < 0 or quantity > 2**40:
            raise _refuse(LiveRefusal.BUDGET_INVALID_QUANTITY)
        if quantity and name not in allowed:
            raise _refuse(LiveRefusal.BUDGET_INVALID_QUANTITY)
        total += quantity
    if total == 0:
        raise _refuse(LiveRefusal.BUDGET_INVALID_QUANTITY)
    return units


class LiveGate:
    """Per-run live gate: verify at every use, then reserve before the call.

    The record bytes are re-read from ``record_source`` on every check, so a
    replaced, revoked, or expired record takes effect at the next call.
    Usage accounting lives in the control store, keyed by tenant and run
    identity, never by record, so restart, a new run, record replacement,
    extension, or revocation never resets accumulated tenant usage.
    """

    def __init__(
        self,
        authority: LiveAuthority,
        record_source: Callable[[], bytes | None],
        *,
        tenant_id: str,
        run_id: str,
        run_limit: BudgetUsage | None = None,
        tracer: TracerLike | None = None,
        reservations_counter: CounterLike | None = None,
    ) -> None:
        if not is_identifier(tenant_id) or not is_identifier(run_id):
            raise _refuse(LiveRefusal.CONFIG_INVALID)
        if run_limit is not None:
            try:
                parse_budget(budget_dict(run_limit))
            except ValueError, TypeError:
                raise _refuse(LiveRefusal.RUN_LIMIT_INVALID) from None
        self._authority = authority
        self._source = record_source
        self.tenant_id = tenant_id
        self.run_id = run_id
        self._run_limit = run_limit
        self._tracer: TracerLike = tracer if tracer is not None else _NoTracer()
        self._counter: CounterLike = (
            reservations_counter if reservations_counter is not None else _NoCounter()
        )

    def __repr__(self) -> str:
        return f"LiveGate(run_id={self.run_id!r})"

    def _read(self) -> bytes | None:
        try:
            return self._source()
        except Exception:  # noqa: BLE001 - an unreadable record is a missing record.
            return None

    def check(
        self, provider: str, *, for_reservation: bool = False
    ) -> LiveAuthorizationRecord:
        """Verify the current record covers ``provider`` for this tenant."""
        with self._tracer.start_as_current_span(
            "live.authorize", record_exception=False, set_status_on_exception=False
        ) as span:
            span.set_attribute("track2.mode", "live")
            span.set_attribute(
                "track2.provider", provider if provider in PROVIDERS else "unknown"
            )
            try:
                record = self._authority.verify(
                    self._read(),
                    tenant_id=self.tenant_id,
                    provider=provider,
                    for_reservation=for_reservation,
                )
            except LiveAuthorizationInvalid as refused:
                span.set_attribute("track2.outcome", "refused")
                span.set_attribute("track2.reason", refused.reason)
                self._audit_refusal(refused.reason)
                raise
            span.set_attribute("track2.outcome", "verified")
            return record

    def _audit_refusal(self, reason: str) -> None:
        try:
            self._authority.audit(
                tenant_id=self.tenant_id,
                event="live_authorization_refused",
                reason=reason,
            )
        except LiveAuthorizationInvalid:
            pass  # The refusal stands whether or not it could be audited.

    def reserve(self, provider: str, units: BudgetUsage) -> Reservation:
        """Verify, then atomically reserve ``units`` against both ceilings.

        Raises:
            LiveAuthorizationInvalid: Authority invalid or quantities invalid.
            LiveBudgetExhausted: Either ceiling would be exceeded (nothing
                recorded; the caller must not call the provider).
        """
        if provider not in PROVIDERS:
            raise _refuse(LiveRefusal.PROVIDER_NOT_AUTHORIZED)
        units = _validate_units(units, provider)
        record = self.check(provider, for_reservation=True)
        tenant_limit = record.budget
        run_limit = self._run_limit if self._run_limit is not None else tenant_limit
        with self._tracer.start_as_current_span(
            "live.budget.reserve", record_exception=False, set_status_on_exception=False
        ) as span:
            span.set_attribute("track2.mode", "live")
            span.set_attribute("track2.provider", provider)
            try:
                reservation = self._authority.store.reserve(
                    tenant_id=self.tenant_id,
                    run_id=self.run_id,
                    provider=provider,
                    document_id=record.record_id,
                    version=record.version,
                    units=units,
                    run_limit=run_limit,
                    tenant_limit=tenant_limit,
                    now=format_timestamp(aware_now(self._authority._clock)),
                    successor=record.accepted_version(),
                    check_time=lambda: record.check_window(
                        aware_now(self._authority._clock)
                    ),
                )
            except LiveBudgetExhausted as exhausted:
                span.set_attribute("track2.outcome", "refused")
                span.set_attribute("track2.reason", exhausted.reason)
                self._counter.add(
                    1,
                    {
                        "track2.mode": "live",
                        "track2.provider": provider,
                        "track2.outcome": "refused",
                    },
                )
                self._audit_refusal(exhausted.reason)
                raise
            except LiveControlUnavailable:
                span.set_attribute("track2.outcome", "refused")
                span.set_attribute(
                    "track2.reason", LiveRefusal.CONTROL_UNAVAILABLE.value
                )
                raise _refuse(LiveRefusal.CONTROL_UNAVAILABLE) from None
            except LiveAuthorizationInvalid as refused:
                span.set_attribute("track2.outcome", "refused")
                span.set_attribute("track2.reason", refused.reason)
                self._audit_refusal(refused.reason)
                raise
            span.set_attribute("track2.outcome", "reserved")
            self._counter.add(
                1,
                {
                    "track2.mode": "live",
                    "track2.provider": provider,
                    "track2.outcome": "reserved",
                },
            )
            return reservation

    def record_overage(self, reservation: Reservation, units: BudgetUsage) -> None:
        """Record usage observed beyond a reservation (accounting only)."""
        units = _validate_units(units, reservation.provider)
        try:
            self._authority.store.record_overage(
                reservation,
                units,
                now=format_timestamp(aware_now(self._authority._clock)),
            )
        except LiveControlUnavailable:
            raise _refuse(LiveRefusal.CONTROL_UNAVAILABLE) from None


def exhausted(
    reason: LiveRefusal = LiveRefusal.BUDGET_EXHAUSTED,
) -> LiveBudgetExhausted:
    """A typed budget refusal (used by the control store)."""
    return LiveBudgetExhausted(reason.value)


def refusal(reason: LiveRefusal) -> LiveAuthorizationInvalid:
    """A typed authorization refusal (used by the control store)."""
    return _refuse(reason)


def required_providers_covered(
    record: LiveAuthorizationRecord, providers: Sequence[str]
) -> bool:
    """Whether the record lists every required provider."""
    return all(provider in record.providers for provider in providers)
