"""Live Power Automate HTTPS flow transport (S10-C3, ADR-002, H.6).

``HttpsFlowTransport`` implements the existing ``FlowTransport`` port over the
shared bounded HTTPS client (``https_json.HttpsJsonClient.post_bytes``). It is
composed only by the live dispatch composition root, under verified C1 live
authority, and only for flows in the reviewed, pinned live binding table
(``power_automate.LIVE_FLOW_ALLOWLIST``), which ships EMPTY.

Provider contract (Microsoft Learn, reviewed 2026-12-07; see README S10-C3):

* The "When an HTTP request is received" trigger exposes a generated HTTPS
  callback URL of the documented form
  ``https://<host>/workflows/<id>/triggers/manual/paths/invoke?api-version=...
  &sp=...&sv=...&sig=...``. The query carries a shared access signature, so
  the whole URL is treated as a capability secret.
* Power Automate documents the legacy "Anyone" mode and separate
  tenant-restricted OAuth modes. Logic Apps documents a one-scheme rule for
  Consumption workflows. This transport supports a SAS capability URL
  from an "Anyone" trigger
  plus the application-level ``X-Track2-Flow-Token`` header from the S09
  envelope contract, which the reviewed flow must check (a deployment
  assumption, not a provider guarantee). It never sends an ``Authorization``
  header. OAuth-restricted triggers ("Any user in my tenant", "Specific users
  in my tenant") need a separately reviewed credential design.
* Power Automate documents a 120-second inbound limit. Azure Logic Apps
  documents ``202 Accepted`` for asynchronous responses and ``504`` for
  missed synchronous responses. Live dispatch accepts only a
  synchronous ``succeeded`` acknowledgement; a ``202`` or any other outcome
  escalates.

Controls, all before any byte leaves the process:

1. The flow alias and version resolve to a reviewed live binding.
2. The trigger URL and flow token come from the secrets port by the
   binding's names, at call time; the URL must be ``https``, default port,
   no userinfo or fragment, a host inside the binding's reviewed domain
   (label-boundary match), a validated path, and one well-formed signature
   on the unchanged provider-issued query.
3. Only the four S09 envelope headers are forwarded; the body is the S09
   envelope (at most 4 KiB); replies are read only up to 4 KiB.
4. A hard per-process call cap (default and maximum 5, S09 I.3) is consumed.
5. ``LiveGate.reserve("power_automate", flow_calls=1)`` re-verifies the
   signed authorization and durably reserves one flow call against the run
   and tenant budgets. This is the only reservation per physical attempt.
   A reservation is never refunded, whatever the outcome.

Failures are sanitized: ``ActionTimeout`` for a deadline (outcome unknown),
``FlowTransportError`` for connection or TLS faults, and
``ProviderPermanentError`` with a fixed reason code for refusals. No URL,
query, token, header, or provider body appears in errors, ``repr``, spans,
metrics, or audit. There is no simulator or fallback on any path.
"""

from __future__ import annotations

import re
import time
from collections.abc import Callable, Iterator, Mapping
from contextlib import AbstractContextManager, contextmanager
from threading import Lock
from typing import Protocol
from urllib.parse import parse_qsl, urlsplit

from track2.adapters.live.https_json import (
    HttpsJsonClient,
    Opener,
    TransportError,
    valid_headers,
    valid_host,
    valid_target,
)
from track2.live_authorization import LiveGate
from track2.ports import (
    ActionTimeout,
    BudgetUsage,
    FlowRequest,
    FlowResponse,
    FlowTransportError,
    LiveAuthorizationInvalid,
    LiveBudgetExhausted,
    SecretsPort,
)
from track2.power_automate import (
    MAX_ENVELOPE_BYTES,
    MAX_RESPONSE_BYTES,
    FlowNotAllowlisted,
    LiveFlowAllowlist,
    ProviderPermanentError,
    trusted_host,
)

PROVIDER = "power_automate"
MAX_PROCESS_FLOW_CALLS = 5
"""Hard in-code ceiling on live flow calls per process (S09 I.3)."""
FORWARDED_HEADERS: frozenset[str] = frozenset(
    {"content-type", "idempotency-key", "x-track2-flow-token", "x-track2-timestamp"}
)
MIN_TOKEN_LENGTH = 16
MAX_URL_LENGTH = 4096
_SIGNATURE = re.compile(r"[A-Za-z0-9._~+/=-]+")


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


class ProcessCallCap:
    """A monotonic per-process allowance of live flow calls (never reset)."""

    def __init__(self, limit: int = MAX_PROCESS_FLOW_CALLS) -> None:
        """Create the allowance.

        Raises:
            ValueError: A limit outside 1..``MAX_PROCESS_FLOW_CALLS``.
        """
        if type(limit) is not int or not 1 <= limit <= MAX_PROCESS_FLOW_CALLS:
            raise ValueError("invalid flow call cap")
        self.limit = limit
        self._used = 0
        self._lock = Lock()

    def __repr__(self) -> str:
        return f"ProcessCallCap(limit={self.limit}, used={self.used})"

    @property
    def used(self) -> int:
        """Calls admitted so far."""
        with self._lock:
            return self._used

    def acquire(self) -> bool:
        """Consume one call if any remain (conservative: never returned)."""
        with self._lock:
            if self._used >= self.limit:
                return False
            self._used += 1
            return True


PROCESS_FLOW_CALLS = ProcessCallCap()
"""The process-wide live flow call allowance used by default."""


def _refuse(reason: str, detail: str | None = None) -> ProviderPermanentError:
    """A sanitized refusal; ``detail`` is a finer fixed code for telemetry."""
    error = ProviderPermanentError(reason)
    error.detail = detail or reason  # type: ignore[attr-defined]
    return error


class HttpsFlowTransport:
    """``FlowTransport`` that sends one governed live flow trigger request."""

    def __init__(
        self,
        allowlist: LiveFlowAllowlist,
        secrets: SecretsPort,
        gate: LiveGate,
        *,
        opener: Opener | None = None,
        call_cap: ProcessCallCap = PROCESS_FLOW_CALLS,
        tracer: TracerLike | None = None,
        calls: CounterLike | None = None,
        audit: Callable[[str], None] | None = None,
        monotonic: Callable[[], float] = time.monotonic,
    ) -> None:
        """Create the transport (live dispatch composition root only).

        Args:
            allowlist: The reviewed, pinned live binding table.
            secrets: Server-side secrets port (flow URL and token by name).
            gate: Verified C1 live gate for this tenant and run.
            opener: In-process HTTPS seam for synthetic verification only.
            call_cap: Per-process call allowance (shared by default).
            tracer: Span source (``pa.flow.send``); no exporter is configured.
            calls: Provider-neutral live call counter.
            audit: Sanitized live-control audit callback for provider failures.
            monotonic: Duration clock.

        Raises:
            ValueError: Wrong component types (no duck-typed authority).
        """
        if type(allowlist) is not LiveFlowAllowlist or type(gate) is not LiveGate:
            raise ValueError("Live flow transport needs reviewed live authority")
        if type(call_cap) is not ProcessCallCap:
            raise ValueError("invalid flow call cap")
        if opener is None and call_cap is not PROCESS_FLOW_CALLS:
            raise ValueError("real flow transport requires the process call cap")
        self._allowlist = allowlist
        self._secrets = secrets
        self._gate = gate
        self._opener = opener
        self._cap = call_cap
        self._tracer: TracerLike = tracer if tracer is not None else _NoTracer()
        self._calls: CounterLike = calls if calls is not None else _NoCounter()
        self._audit = audit
        self._monotonic = monotonic

    def __repr__(self) -> str:
        return "HttpsFlowTransport(<live power_automate>, secrets=<redacted>)"

    def send(self, request: FlowRequest, *, timeout_seconds: float) -> FlowResponse:
        """Send one authorized flow trigger request.

        Raises:
            ProviderPermanentError: Refused before sending (sanitized reason).
            ActionTimeout: The deadline passed; the outcome is unknown.
            FlowTransportError: A connection or TLS fault.
        """
        with self._tracer.start_as_current_span(
            "pa.flow.send", record_exception=False, set_status_on_exception=False
        ) as span:
            span.set_attribute("track2.mode", "live")
            span.set_attribute("track2.provider", PROVIDER)
            try:
                response = self._send(request, timeout_seconds)
            except ProviderPermanentError as refused:
                detail = getattr(refused, "detail", refused.reason)
                self._record(span, "refused", str(detail))
                raise
            except ActionTimeout:
                self._record(span, "failed", "timeout")
                raise
            except FlowTransportError as fault:
                self._record(span, "failed", str(fault) or "connection")
                raise
            span.set_attribute(
                "track2.http_status_class", f"{response.status // 100}xx"
            )
            outcome = "ok" if 200 <= response.status < 300 else "failed"
            self._record(span, outcome, f"status_{response.status // 100}xx")
            return response

    def _record(self, span: SpanLike, outcome: str, reason: str) -> None:
        if outcome == "failed" and self._audit is not None:
            try:
                self._audit(reason)  # typed, sanitized live-control audit
            except Exception:  # noqa: BLE001, S110 - the failure stands regardless.
                pass
        span.set_attribute("track2.outcome", outcome)
        span.set_attribute("track2.reason", reason)
        self._calls.add(
            1,
            {
                "track2.mode": "live",
                "track2.provider": PROVIDER,
                "track2.operation": "flow_send",
                "track2.outcome": outcome,
            },
        )

    def _send(self, request: FlowRequest, timeout_seconds: float) -> FlowResponse:
        if not isinstance(request, FlowRequest):
            raise _refuse("dispatch_request_invalid")
        try:
            binding = self._allowlist.live_binding_for_flow(
                request.flow_id, request.flow_version
            )
        except FlowNotAllowlisted:
            raise _refuse("flow_not_allowlisted") from None
        headers: list[tuple[str, str]] = []
        token = ""
        for name, value in request.headers:
            lowered = name.lower() if isinstance(name, str) else ""
            if lowered not in FORWARDED_HEADERS or any(
                lowered == n.lower() for n, _ in headers
            ):
                raise _refuse("dispatch_request_invalid")
            if lowered == "x-track2-flow-token":
                token = value
            headers.append((name, value))
        if len(headers) != len(FORWARDED_HEADERS) or not valid_headers(headers):
            raise _refuse("dispatch_request_invalid")
        if (
            not isinstance(request.body, bytes)
            or len(request.body) > MAX_ENVELOPE_BYTES
        ):
            raise _refuse("dispatch_request_invalid")
        configured_token = self._secret(binding.token_secret)
        if (
            configured_token is None
            or len(configured_token) < MIN_TOKEN_LENGTH
            or token != configured_token
        ):
            raise _refuse("flow_config_unavailable")
        host, path, query = self._destination(binding.url_secret, binding.host_suffix)
        deadline = min(float(timeout_seconds), binding.timeout_seconds)
        try:
            client = HttpsJsonClient(
                host,
                timeout_seconds=deadline,
                deadline_seconds=deadline,
                max_request_bytes=MAX_ENVELOPE_BYTES,
                max_response_bytes=MAX_RESPONSE_BYTES,
                opener=self._opener,
                monotonic=self._monotonic,
            )
        except TypeError, ValueError:
            raise _refuse("flow_config_unavailable") from None
        if not self._cap.acquire():
            raise _refuse("live_budget_exhausted")
        try:
            self._gate.reserve(PROVIDER, BudgetUsage(flow_calls=1))
        except LiveBudgetExhausted:
            raise _refuse("live_budget_exhausted") from None
        except LiveAuthorizationInvalid:
            raise _refuse("live_authorization_invalid") from None
        # From here one flow call is durably counted and never refunded.
        try:
            reply = client.post_bytes(path, request.body, query=query, headers=headers)
        except TransportError as error:
            if error.kind == "timeout":
                raise ActionTimeout("timeout") from None
            if error.kind in ("connection", "tls"):
                raise FlowTransportError(error.kind) from None
            if error.kind == "response_too_large":
                raise _refuse("provider_response_invalid") from None
            raise _refuse("dispatch_request_invalid") from None
        return FlowResponse(status=reply.status, body=reply.body)

    def _secret(self, name: str) -> str | None:
        try:
            value = self._secrets.get(name)
        except Exception:  # noqa: BLE001 - secrets faults fail closed, no detail.
            return None
        return value if isinstance(value, str) else None

    def _destination(self, name: str, suffix: str) -> tuple[str, str, str]:
        """Validate the configured trigger URL against the reviewed domain."""
        url = self._secret(name)
        if (
            url is None
            or not url.startswith("https://")
            or len(url) > MAX_URL_LENGTH
            or any(not 33 <= ord(char) <= 126 for char in url)
        ):
            raise _refuse("flow_config_unavailable")
        try:
            parts = urlsplit(url)
            port = parts.port
        except ValueError:
            raise _refuse("flow_config_unavailable") from None
        host = parts.hostname or ""
        netloc_host = parts.netloc.removesuffix(":443")
        if (
            parts.scheme != "https"
            or port not in (None, 443)
            or parts.username is not None
            or parts.password is not None
            or parts.fragment
            or "#" in url
            or netloc_host != host
            or not valid_host(host)
            or not trusted_host(host, suffix)
            or not parts.query
            or not valid_target(parts.path, parts.query)
        ):
            raise _refuse("flow_config_unavailable", "flow_destination_refused")
        # A trusted-host URL is insufficient: this adapter supports only SAS.
        # Validate without re-encoding the provider-issued capability query.
        try:
            fields = parse_qsl(
                parts.query,
                keep_blank_values=True,
                strict_parsing=True,
                errors="strict",
                max_num_fields=32,
            )
        except ValueError:
            raise _refuse(
                "flow_config_unavailable", "flow_destination_refused"
            ) from None
        names = {key for key, _ in fields}
        signatures = [value for key, value in fields if key.casefold() == "sig"]
        if (
            len(fields) != len(names)
            or "sig" not in names
            or len(signatures) != 1
            or _SIGNATURE.fullmatch(signatures[0]) is None
        ):
            raise _refuse("flow_config_unavailable", "flow_destination_refused")
        return host, parts.path, parts.query


__all__ = [
    "MAX_PROCESS_FLOW_CALLS",
    "PROCESS_FLOW_CALLS",
    "HttpsFlowTransport",
    "ProcessCallCap",
]
