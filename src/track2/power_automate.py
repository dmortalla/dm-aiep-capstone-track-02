"""Power Automate action adapter: allowlist, envelope, and response contract (S09).

Power Automate is an action adapter only (ADR-002). This module receives a
dispatch request that the trusted S09 dispatcher already authorized and turns
it into one flow trigger request. It holds **no** policy, approval, or
authorization logic and imports no authority module (architecture test).

* ``FLOW_ALLOWLIST`` is reviewed code: catalog action to flow binding. It is
  pinned by ``FLOW_ALLOWLIST_PIN`` (SHA-256 over its canonical form); a
  mismatch refuses every dispatch.
* The envelope (``track2.pa-dispatch.v1``) holds only what the action needs:
  the dispatch reference (the idempotency key), flow alias and version,
  action, target, catalog-validated parameters, correlation ID, the one-time
  callback token, its deadline, and the mode. No tenant name, title,
  rationale, narrative, evidence, or secret.
* The flow token comes only from the secrets port, by name.
* Replies are classified strictly (``classify_response``); provider bodies
  are never stored or echoed, only sanitized codes.
* The transport is a port. S09 composes only the deterministic simulator
  (``adapters/power_automate_simulator.py``). S10-C3 adds the live HTTPS
  transport (``adapters/live/power_automate_http.py``), which passes the same
  contract, and a separate, pinned, EMPTY live binding table
  (``LIVE_FLOW_ALLOWLIST``): no live flow is activated.

The adapter's success report is untrusted: it is a receipt, not
verification (S11 verifies by an independent read path).
"""

import hashlib
import json
import re
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from types import MappingProxyType

from track2.ports import (
    ActionTimeout,
    DispatchReceipt,
    DispatchRequest,
    FlowRequest,
    FlowResponse,
    FlowTransport,
    FlowTransportError,
    PermanentActionError,
    SecretsPort,
    TransientActionError,
)

ENVELOPE_SCHEMA = "track2.pa-dispatch.v1"
ACK_SCHEMA = "track2.pa-ack.v1"
CALLBACK_SCHEMA = "track2.pa-callback.v1"
MAX_ENVELOPE_BYTES = 4096
MAX_RESPONSE_BYTES = 4096
SIMULATED_FLOW_TOKEN = "PA_FLOW_TOKEN__S09_SIMULATED"
"""Secret name of the simulated flows' shared token (value only in the port)."""

ENVELOPE_FIELDS = frozenset(
    {
        "schema",
        "dispatch_ref",
        "flow_id",
        "flow_version",
        "action",
        "target",
        "parameters",
        "correlation_id",
        "callback_token",
        "callback_not_after",
        "mode",
    }
)
ACK_REQUIRED = frozenset({"schema", "dispatch_ref", "status"})
ACK_OPTIONAL = frozenset({"provider_run_id", "duplicate"})
CALLBACK_REQUIRED = frozenset(
    {"schema", "dispatch_ref", "status", "timestamp", "nonce", "callback_token"}
)
CALLBACK_OPTIONAL = frozenset({"provider_run_id"})
CALLBACK_STATUSES = frozenset({"running", "succeeded", "failed"})

DISPATCH_REF = re.compile(r"dispatch-[0-9a-f]{64}")
"""Action dispatch references: the only references a callback may name."""
ENVELOPE_REF = re.compile(r"(?:dispatch|compensation)-[0-9a-f]{64}")
"""Outbound references: action keys and (S11) synchronous compensation keys.
Callbacks still accept ``DISPATCH_REF`` only, so a callback can never name a
compensation reference."""
PROVIDER_REF = re.compile(r"[A-Za-z0-9._:-]{1,128}")
NONCE = re.compile(r"[A-Za-z0-9_-]{16,64}")
TOKEN = re.compile(r"[A-Za-z0-9_-]{32,64}")
_TARGET = re.compile(r"[a-z0-9][a-z0-9-]{0,63}")
_FLOW_ID = re.compile(r"[a-z0-9][a-z0-9-]{0,63}")

_PERMANENT_STATUS = frozenset({400, 401, 403, 404, 409, 413, 415, 422})
_TRANSIENT_STATUS = frozenset({408, 429, 500, 502, 503, 504})


@dataclass(frozen=True)
class FlowBinding:
    """One reviewed catalog action to flow binding.

    Attributes:
        action: Catalog action ID.
        flow_id: Application alias of the flow (never a provider URL or GUID).
        flow_version: Reviewed flow contract version.
        timeout_seconds: Per-attempt deadline passed to the transport.
        max_attempts: Durable attempt bound across restarts.
        receiver_idempotent: Whether the receiver is proven idempotent by
            key. Only then may an ambiguous or transient outcome be retried
            with the same key (REL-05). True only for the simulated receiver,
            whose ledger enforces it; a future live binding starts False.
        token_secret: Secrets-port name of the flow's shared token.
    """

    action: str
    flow_id: str
    flow_version: str
    timeout_seconds: float
    max_attempts: int
    receiver_idempotent: bool
    token_secret: str

    def as_record(self) -> dict[str, object]:
        """Canonical form (fingerprinted)."""
        return {
            "action": self.action,
            "flow_id": self.flow_id,
            "flow_version": self.flow_version,
            "timeout_seconds": self.timeout_seconds,
            "max_attempts": self.max_attempts,
            "receiver_idempotent": self.receiver_idempotent,
            "token_secret": self.token_secret,
        }


def _simulated(action: str) -> FlowBinding:
    return FlowBinding(
        action=action,
        flow_id="s09-" + action.replace("_", "-") + "-v1",
        flow_version="1",
        timeout_seconds=2.0,
        max_attempts=3,
        receiver_idempotent=True,
        token_secret=SIMULATED_FLOW_TOKEN,
    )


FLOW_ALLOWLIST: Mapping[str, FlowBinding] = MappingProxyType(
    {
        action: _simulated(action)
        for action in (
            "restart_service",
            "scale_service",
            "rollback_deployment",
            "clear_cache",
        )
    }
)
"""Reviewed deterministic (simulated) flow bindings. ``no_action`` has none."""


def flow_fingerprint(bindings: Mapping[str, FlowBinding]) -> str:
    """SHA-256 over the canonical allowlist (keys and bindings)."""
    canonical = json.dumps(
        {name: binding.as_record() for name, binding in bindings.items()},
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _reviewed(action: str, flow_id: str) -> dict[str, object]:
    reviewed_alias = "PA_FLOW_TOKEN__S09_SIMULATED"
    return {
        "action": action,
        "flow_id": flow_id,
        "flow_version": "1",
        "timeout_seconds": 2.0,
        "max_attempts": 3,
        "receiver_idempotent": True,
        "token_secret": reviewed_alias,
    }


REVIEWED_FLOW_BINDINGS: Mapping[str, Mapping[str, object]] = MappingProxyType(
    {
        "restart_service": _reviewed("restart_service", "s09-restart-service-v1"),
        "scale_service": _reviewed("scale_service", "s09-scale-service-v1"),
        "rollback_deployment": _reviewed(
            "rollback_deployment", "s09-rollback-deployment-v1"
        ),
        "clear_cache": _reviewed("clear_cache", "s09-clear-cache-v1"),
    }
)
"""The reviewed bindings, transcribed independently of ``FLOW_ALLOWLIST`` so
reviewers see the pinned content rather than an opaque hash (S06 pattern)."""

FLOW_ALLOWLIST_PIN = hashlib.sha256(
    json.dumps(
        {name: dict(record) for name, record in REVIEWED_FLOW_BINDINGS.items()},
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
).hexdigest()
"""Pin of ``FLOW_ALLOWLIST``; a binding that differs refuses every dispatch."""


class FlowNotAllowlisted(Exception):
    """The action has no reviewed flow binding, or the allowlist pin failed."""


class FlowAllowlist:
    """The pinned action-to-flow allowlist."""

    def __init__(
        self,
        bindings: Mapping[str, FlowBinding] = FLOW_ALLOWLIST,
        pin: str = FLOW_ALLOWLIST_PIN,
    ) -> None:
        """Validate the bindings against the pin.

        Args:
            bindings: Candidate bindings.
            pin: The reviewed fingerprint.
        """
        self._bindings = MappingProxyType(dict(bindings))
        self.fingerprint = flow_fingerprint(self._bindings)
        self._valid = self.fingerprint == pin and all(
            name == binding.action
            and _FLOW_ID.fullmatch(binding.flow_id) is not None
            and 0 < binding.timeout_seconds <= 30
            and 1 <= binding.max_attempts <= 10
            for name, binding in self._bindings.items()
        )

    def binding_for(self, action: str) -> FlowBinding:
        """Return the binding for ``action``.

        Raises:
            FlowNotAllowlisted: Unknown action or failed pin.
        """
        if not self._valid or action not in self._bindings:
            raise FlowNotAllowlisted()
        return self._bindings[action]


# --- S10-C3: reviewed LIVE flow bindings (separate table, separate pin) --------------
#
# Live bindings are deliberately separate from the simulated ``FLOW_ALLOWLIST``
# (whose content and pin are unchanged). The shipped live table is EMPTY:
# adding a binding is a separately reviewed code change made only after the
# owner reports a created flow (HD-8). Nothing read at run time (models,
# prompts, tool results, callbacks, retrieved documents, configuration, or
# requests) can add a binding: the table and its pin are source code.

LIVE_SECRET_ALIAS = re.compile(r"[A-Z0-9][A-Z0-9_]{0,47}")
"""Upper-case alias used to name a live flow's secrets (S09 naming)."""
LIVE_FLOW_URL_PREFIX = "PA_FLOW_URL__"
LIVE_FLOW_TOKEN_PREFIX = "PA_FLOW_TOKEN__"
_HOST_SUFFIX = re.compile(
    r"(?=.{1,253}$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
    r"(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+"
)


@dataclass(frozen=True)
class LiveFlowBinding:
    """One reviewed catalog action to LIVE flow binding (S10-C3, H.6).

    A live receiver is not proven idempotent, so a live binding always has
    ``receiver_idempotent=False`` and ``max_attempts=1``: an ambiguous
    outcome (timeout, connection uncertainty, 429, 5xx) is escalated, never
    retried. The trigger URL and the application flow token are secrets read
    per call through the secrets port by the names derived from ``alias``.

    Attributes:
        action: Catalog action ID.
        flow_id: Application alias of the flow (never a provider URL or GUID).
        flow_version: Reviewed flow contract version.
        alias: Upper-case secret alias; secrets ``PA_FLOW_URL__<alias>`` and
            ``PA_FLOW_TOKEN__<alias>``.
        host_suffix: Reviewed trusted destination domain. The configured URL
            host must equal it or end with ``"." + host_suffix`` (DNS label
            boundary), so credentials never reach another destination.
        timeout_seconds: Whole-request deadline for the single attempt.
        max_attempts: Always 1 for a live binding.
        receiver_idempotent: Always False for a live binding.
    """

    action: str
    flow_id: str
    flow_version: str
    alias: str
    host_suffix: str
    timeout_seconds: float
    max_attempts: int = 1
    receiver_idempotent: bool = False

    @property
    def url_secret(self) -> str:
        """Secrets-port name of the trigger URL (a capability secret)."""
        return LIVE_FLOW_URL_PREFIX + self.alias

    @property
    def token_secret(self) -> str:
        """Secrets-port name of the application flow token."""
        return LIVE_FLOW_TOKEN_PREFIX + self.alias

    def as_record(self) -> dict[str, object]:
        """Canonical form (fingerprinted)."""
        return {
            "action": self.action,
            "flow_id": self.flow_id,
            "flow_version": self.flow_version,
            "alias": self.alias,
            "host_suffix": self.host_suffix,
            "timeout_seconds": self.timeout_seconds,
            "max_attempts": self.max_attempts,
            "receiver_idempotent": self.receiver_idempotent,
        }

    def flow_binding(self) -> FlowBinding:
        """The dispatcher-facing binding (same contract as a simulated one)."""
        return FlowBinding(
            action=self.action,
            flow_id=self.flow_id,
            flow_version=self.flow_version,
            timeout_seconds=self.timeout_seconds,
            max_attempts=self.max_attempts,
            receiver_idempotent=self.receiver_idempotent,
            token_secret=self.token_secret,
        )

    def is_reviewable(self) -> bool:
        """Whether the binding satisfies every structural live-binding rule."""
        return (
            isinstance(self.action, str)
            and isinstance(self.flow_id, str)
            and _FLOW_ID.fullmatch(self.flow_id) is not None
            and isinstance(self.flow_version, str)
            and re.fullmatch(r"[0-9]{1,6}", self.flow_version) is not None
            and isinstance(self.alias, str)
            and LIVE_SECRET_ALIAS.fullmatch(self.alias) is not None
            and isinstance(self.host_suffix, str)
            and _HOST_SUFFIX.fullmatch(self.host_suffix) is not None
            and isinstance(self.timeout_seconds, (int, float))
            and not isinstance(self.timeout_seconds, bool)
            and 0 < self.timeout_seconds <= 30
            and type(self.max_attempts) is int
            and self.max_attempts == 1
            and self.receiver_idempotent is False
        )


def live_flow_fingerprint(bindings: Mapping[str, Mapping[str, object]]) -> str:
    """SHA-256 over canonical live binding records (keyed by action)."""
    canonical = json.dumps(
        {name: dict(record) for name, record in bindings.items()},
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


LIVE_FLOW_ALLOWLIST: Mapping[str, LiveFlowBinding] = MappingProxyType({})
"""Reviewed LIVE flow bindings. Ships EMPTY: no live flow is activated."""

REVIEWED_LIVE_FLOW_BINDINGS: Mapping[str, Mapping[str, object]] = MappingProxyType({})
"""Independent transcription of the reviewed live bindings (empty)."""

LIVE_FLOW_ALLOWLIST_PIN = live_flow_fingerprint(REVIEWED_LIVE_FLOW_BINDINGS)
"""Pin of ``LIVE_FLOW_ALLOWLIST``; any difference refuses every live dispatch."""


class LiveFlowAllowlist(FlowAllowlist):
    """The pinned LIVE action-to-flow allowlist (empty in the shipped code).

    Same interface as ``FlowAllowlist`` for the dispatcher (``binding_for``
    returns a ``FlowBinding`` with ``max_attempts=1`` and a non-idempotent
    receiver). The live transport resolves the full ``LiveFlowBinding`` by
    flow alias and version. A pin mismatch or any structurally invalid
    binding refuses every action (``flow_not_allowlisted``).
    """

    def __init__(
        self,
        bindings: Mapping[str, LiveFlowBinding] = LIVE_FLOW_ALLOWLIST,
        pin: str = LIVE_FLOW_ALLOWLIST_PIN,
    ) -> None:
        """Validate the live bindings against the pin (no superclass state)."""
        self._live = MappingProxyType(dict(bindings))
        records = {
            name: binding.as_record()
            for name, binding in self._live.items()
            if isinstance(binding, LiveFlowBinding)
        }
        self.fingerprint = live_flow_fingerprint(records)
        flows = [
            b.flow_id for b in self._live.values() if isinstance(b, LiveFlowBinding)
        ]
        self._valid = (
            self.fingerprint == pin
            and len(records) == len(self._live)
            and len(set(flows)) == len(flows)
            and all(
                name == binding.action and binding.is_reviewable()
                for name, binding in self._live.items()
            )
        )
        self._bindings = MappingProxyType(
            {name: binding.flow_binding() for name, binding in self._live.items()}
            if self._valid
            else {}
        )

    def live_binding_for_flow(self, flow_id: str, flow_version: str) -> LiveFlowBinding:
        """Return the reviewed live binding for a flow alias and version.

        Raises:
            FlowNotAllowlisted: Unknown flow, version mismatch, or failed pin.
        """
        if self._valid:
            for binding in self._live.values():
                if binding.flow_id == flow_id and binding.flow_version == flow_version:
                    return binding
        raise FlowNotAllowlisted()


def trusted_host(host: str, suffix: str) -> bool:
    """Whether ``host`` is ``suffix`` or a subdomain of it (label boundary).

    ``evil-example.com`` and ``example.com.evil.net`` do not match
    ``example.com``; only ``example.com`` and ``*.example.com`` do.
    """
    if not (
        isinstance(host, str)
        and isinstance(suffix, str)
        and _HOST_SUFFIX.fullmatch(host)
        and _HOST_SUFFIX.fullmatch(suffix)
    ):
        return False
    return host == suffix or host.endswith("." + suffix)


class ProviderPermanentError(PermanentActionError):
    """A non-retryable provider outcome with a sanitized reason code."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


class ProviderTransientError(TransientActionError):
    """A retryable provider outcome with a sanitized reason code."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


def canonical_bytes(value: Mapping[str, object]) -> bytes:
    """Canonical JSON bytes: sorted keys, compact, ASCII, no NaN."""
    return json.dumps(
        dict(value),
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    ).encode("ascii")


def build_envelope(
    request: DispatchRequest, binding: FlowBinding, *, mode: str
) -> bytes:
    """Build and bound the minimal flow envelope.

    Raises:
        ProviderPermanentError: ``dispatch_request_invalid`` on any defect.
    """
    try:
        parameters = json.loads(request.parameters_json)
    except ValueError:
        raise ProviderPermanentError("dispatch_request_invalid") from None
    if (
        ENVELOPE_REF.fullmatch(request.idempotency_key) is None
        or _TARGET.fullmatch(request.target) is None
        or not isinstance(parameters, dict)
        or request.flow_id != binding.flow_id
        or request.action != binding.action
        or TOKEN.fullmatch(request.callback_token) is None
        or not request.correlation_id
        or not request.callback_not_after
    ):
        raise ProviderPermanentError("dispatch_request_invalid")
    body = canonical_bytes(
        {
            "schema": ENVELOPE_SCHEMA,
            "dispatch_ref": request.idempotency_key,
            "flow_id": binding.flow_id,
            "flow_version": binding.flow_version,
            "action": request.action,
            "target": request.target,
            "parameters": parameters,
            "correlation_id": request.correlation_id,
            "callback_token": request.callback_token,
            "callback_not_after": request.callback_not_after,
            "mode": mode,
        }
    )
    if len(body) > MAX_ENVELOPE_BYTES:
        raise ProviderPermanentError("dispatch_request_invalid")
    return body


def _strict_json(body: bytes) -> dict[str, object] | None:
    if len(body) > MAX_RESPONSE_BYTES:
        return None
    try:
        parsed = json.loads(body.decode("utf-8"), parse_constant=_no_constant)
    except ValueError, UnicodeDecodeError, RecursionError:
        return None
    return parsed if isinstance(parsed, dict) else None


def _no_constant(name: str) -> object:
    raise ValueError("Non-finite number")


def classify_response(response: FlowResponse, dispatch_ref: str) -> DispatchReceipt:
    """Classify one flow reply strictly (shared by every transport).

    Returns:
        A receipt with status ``completed`` (``succeeded`` acknowledgement)
        or ``accepted`` (``202`` with an ``accepted`` acknowledgement).

    Raises:
        ProviderPermanentError: Rejected, redirected, failed, conflicting, or
            invalid replies (sanitized reason codes).
        ProviderTransientError: Retryable status codes.
    """
    status = response.status
    if not isinstance(status, int) or isinstance(status, bool):
        raise ProviderPermanentError("provider_response_invalid")
    if 300 <= status < 400:
        raise ProviderPermanentError("provider_redirect_refused")
    if status in (401, 403):
        raise ProviderPermanentError("flow_auth_failed")
    if status == 409:
        raise ProviderPermanentError("provider_conflict")
    if status in _PERMANENT_STATUS:
        raise ProviderPermanentError("provider_rejected")
    if status in _TRANSIENT_STATUS:
        raise ProviderTransientError("transient_failure")
    if status not in (200, 201, 202):
        raise ProviderPermanentError("provider_response_invalid")
    ack = _strict_json(response.body)
    if (
        ack is None
        or not ACK_REQUIRED <= set(ack)
        or set(ack) - ACK_REQUIRED - ACK_OPTIONAL
        or ack.get("schema") != ACK_SCHEMA
        or ack.get("dispatch_ref") != dispatch_ref
    ):
        raise ProviderPermanentError("provider_response_invalid")
    run_id = ack.get("provider_run_id", "")
    if run_id != "" and (
        not isinstance(run_id, str) or PROVIDER_REF.fullmatch(run_id) is None
    ):
        raise ProviderPermanentError("provider_response_invalid")
    duplicate = ack.get("duplicate", False)
    if not isinstance(duplicate, bool):
        raise ProviderPermanentError("provider_response_invalid")
    reported = ack.get("status")
    if status == 202:
        if reported != "accepted":
            raise ProviderPermanentError("provider_response_invalid")
        kind = "accepted"
    elif reported == "succeeded":
        kind = "completed"
    elif reported == "failed":
        raise ProviderPermanentError("provider_reported_failure")
    else:
        raise ProviderPermanentError("provider_response_invalid")
    return DispatchReceipt(
        idempotency_key=dispatch_ref,
        applied_now=not duplicate,
        external_ref=str(run_id),
        status=kind,
    )


class PowerAutomateActionAdapter:
    """``ActionPort`` over a ``FlowTransport`` (simulator in S09)."""

    def __init__(
        self,
        transport: FlowTransport,
        secrets: SecretsPort,
        *,
        now: Callable[[], str],
        allowlist: FlowAllowlist | None = None,
        mode: str = "deterministic",
    ) -> None:
        """Create the adapter (composition root only).

        Args:
            transport: Flow transport (the only part that differs by mode).
            secrets: Server-side secrets port (flow tokens by name).
            now: Trusted ISO-8601 clock for the timestamp header.
            allowlist: Pinned allowlist; defaults to ``FLOW_ALLOWLIST``.
            mode: Mode label written into every envelope.
        """
        self._transport = transport
        self._secrets = secrets
        self._now = now
        self.allowlist = allowlist if allowlist is not None else FlowAllowlist()
        self._mode = mode

    def __repr__(self) -> str:
        return "PowerAutomateActionAdapter(transport=<port>, secrets=<redacted>)"

    def execute(
        self, request: DispatchRequest, *, timeout_seconds: float
    ) -> DispatchReceipt:
        """Send one authorized dispatch and classify the reply.

        Raises:
            ActionTimeout: Deadline passed; the outcome is unknown.
            ProviderTransientError: Retryable failure or transport fault.
            ProviderPermanentError: Non-retryable failure (sanitized reason).
        """
        try:
            binding = self.allowlist.binding_for(request.action)
        except FlowNotAllowlisted:
            raise ProviderPermanentError("flow_not_allowlisted") from None
        try:
            token = self._secrets.get(binding.token_secret)
        except Exception:  # noqa: BLE001 - secrets faults fail closed, no detail.
            token = None
        if not isinstance(token, str) or len(token) < 16:
            raise ProviderPermanentError("flow_config_unavailable")
        body = build_envelope(request, binding, mode=self._mode)
        flow_request = FlowRequest(
            flow_id=binding.flow_id,
            flow_version=binding.flow_version,
            headers=(
                ("Content-Type", "application/json"),
                ("Idempotency-Key", request.idempotency_key),
                ("X-Track2-Flow-Token", token),
                ("X-Track2-Timestamp", self._now()),
            ),
            body=body,
        )
        deadline = min(timeout_seconds, binding.timeout_seconds)
        try:
            response = self._transport.send(flow_request, timeout_seconds=deadline)
        except ActionTimeout:
            raise ActionTimeout("timeout") from None
        except FlowTransportError:
            raise ProviderTransientError("transient_failure") from None
        if not isinstance(response, FlowResponse):
            raise ProviderPermanentError("provider_response_invalid")
        return classify_response(response, request.idempotency_key)


@dataclass(frozen=True)
class CallbackReport:
    """A schema-valid callback body. Untrusted until the intake verifies it."""

    dispatch_ref: str
    status: str
    timestamp: datetime
    nonce: str
    callback_token: str
    provider_run_id: str | None

    def __repr__(self) -> str:
        return (
            f"CallbackReport(dispatch_ref={self.dispatch_ref!r}, "
            f"status={self.status!r}, token=<redacted>)"
        )


class CallbackInvalid(Exception):
    """The callback body does not match ``track2.pa-callback.v1``."""


def parse_callback(body: Mapping[str, object]) -> CallbackReport:
    """Parse a callback body strictly; status-only fields, nothing else.

    Raises:
        CallbackInvalid: On any missing, extra, or malformed field.
    """
    keys = set(body)
    if not CALLBACK_REQUIRED <= keys or keys - CALLBACK_REQUIRED - CALLBACK_OPTIONAL:
        raise CallbackInvalid()
    ref, status, stamp = body["dispatch_ref"], body["status"], body["timestamp"]
    nonce, token = body["nonce"], body["callback_token"]
    run_id = body.get("provider_run_id")
    if (
        body["schema"] != CALLBACK_SCHEMA
        or not isinstance(ref, str)
        or DISPATCH_REF.fullmatch(ref) is None
        or not isinstance(status, str)
        or status not in CALLBACK_STATUSES
        or not isinstance(stamp, str)
        or not isinstance(nonce, str)
        or NONCE.fullmatch(nonce) is None
        or not isinstance(token, str)
        or TOKEN.fullmatch(token) is None
        or token in nonce
        or (
            "provider_run_id" in body
            and (not isinstance(run_id, str) or PROVIDER_REF.fullmatch(run_id) is None)
        )
    ):
        raise CallbackInvalid()
    try:
        moment = datetime.fromisoformat(stamp)
        if moment.utcoffset() is None:
            raise ValueError("Missing offset")
        moment = moment.astimezone(UTC)
    except OverflowError, ValueError:
        raise CallbackInvalid() from None
    return CallbackReport(
        ref, status, moment, nonce, token, run_id if isinstance(run_id, str) else None
    )
