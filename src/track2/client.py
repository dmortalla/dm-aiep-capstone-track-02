"""Typed API client for the Streamlit UI (S13, ADR-011).

The only way the UI reaches the application. It uses the standard library,
sends a bearer token and nothing that asserts authority (no tenant, role,
principal, or mode), and returns typed, immutable views. Every authorization
decision stays on the server; a refusal surfaces as ``ApiError`` carrying the
sanitized status, code, and reason the server returned.
"""

import json
import secrets
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Protocol
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urlsplit
from urllib.request import ProxyHandler, Request, build_opener

from track2.contracts import Mode

LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
FIXTURE_PREFIX = "local-fixture."
MAX_RESPONSE_BYTES = 1_048_576
METADATA_HOST = "metadata.google.internal"
GATEWAY_HEADER = "X-Serverless-Authorization"
"""The only extra header a provider may add (a platform ingress credential)."""
MAX_TOKEN_BYTES = 8192
TOKEN_REFRESH_SECONDS = 45 * 60


class ApiError(Exception):
    """A sanitized refusal or failure from the API (never contains a secret)."""

    def __init__(self, status: int, code: str, reason: str | None = None) -> None:
        super().__init__(f"{status} {code}" + (f" ({reason})" if reason else ""))
        self.status = status
        self.code = code
        self.reason = reason


HeadersProvider = Callable[[], Mapping[str, str]]


def metadata_id_token_provider(
    audience: str,
    *,
    opener: _Opener | None = None,
    timeout: float = 2.0,
    monotonic: Callable[[], float] = time.monotonic,
) -> HeadersProvider:
    """A provider of the platform gateway header for an IAM-only service.

    Cloud Run authenticates an invocation from a Google ID token. The
    application keeps ``Authorization`` for its own bearer, so the platform
    token travels in ``X-Serverless-Authorization``. The token comes from the
    fixed metadata server host (plain HTTP, no proxy, bounded read), is cached
    for 45 minutes, and never appears in an error, ``repr``, or log.

    Raises:
        ValueError: The audience is not a plain ``https`` service URL.
    """
    parts = urlsplit(audience)
    if (
        parts.scheme != "https"
        or not parts.hostname
        or parts.query
        or parts.fragment
        or parts.username
        or parts.password
    ):
        raise ValueError("Unsupported token audience")
    transport: _Opener = opener or build_opener(ProxyHandler({}))  # type: ignore[assignment]
    url = (
        f"http://{METADATA_HOST}/computeMetadata/v1/instance/service-accounts/"
        f"default/identity?audience={quote(audience, safe='')}"
    )
    state: dict[str, object] = {"token": None, "at": 0.0}

    def provide() -> Mapping[str, str]:
        token = state["token"]
        age = monotonic() - float(state["at"])  # type: ignore[arg-type]
        if not isinstance(token, str) or age >= TOKEN_REFRESH_SECONDS:
            request = Request(url, headers={"Metadata-Flavor": "Google"})
            try:
                response = transport.open(request, timeout=timeout)
                raw = response.read(MAX_TOKEN_BYTES + 1)
            except URLError, OSError, HTTPError:
                raise ApiError(0, "gateway_token_unavailable") from None
            text = raw.decode("ascii", errors="ignore").strip()
            if (
                response.status != 200
                or not text
                or len(raw) > MAX_TOKEN_BYTES
                or not text.replace(".", "").replace("-", "").replace("_", "").isalnum()
            ):
                raise ApiError(0, "gateway_token_unavailable")
            state["token"], state["at"] = text, monotonic()
            token = text
        return {GATEWAY_HEADER: "Bearer " + str(token)}

    return provide


class _Response(Protocol):
    status: int

    def read(self, amt: int = ..., /) -> bytes: ...


class _Opener(Protocol):
    def open(self, request: Request, timeout: float) -> _Response: ...


@dataclass(frozen=True)
class Me:
    """The authenticated caller as the server sees it."""

    mode: Mode
    principal_id: str
    kind: str
    tenant_id: str
    fixture_identity: bool


@dataclass(frozen=True)
class WorkflowSummary:
    """One row of the workflow list."""

    workflow_id: str
    status: str


@dataclass(frozen=True)
class ApprovalRequestView:
    """What an approver is shown, and exactly what a decision must echo."""

    mode: Mode
    plan_hash: str
    workflow_version: int
    steps: tuple[Mapping[str, str | int], ...]
    raw: Mapping[str, object]


@dataclass(frozen=True)
class Review:
    """Reviewer view of one workflow (server composed, sanitized)."""

    mode: Mode
    workflow: Mapping[str, object]
    agent_steps: tuple[Mapping[str, object], ...]
    policy_decisions: tuple[Mapping[str, object], ...]
    verification: Mapping[str, object]


@dataclass(frozen=True)
class AuditView:
    """The audit timeline of one workflow."""

    mode: Mode
    events: tuple[Mapping[str, object], ...]


@dataclass(frozen=True)
class DecisionResult:
    """The server's answer to an approve or reject request."""

    mode: Mode
    status: int
    payload: Mapping[str, object]


def _mode(payload: Mapping[str, object]) -> Mode:
    try:
        return Mode(str(payload.get("mode")))
    except ValueError:
        raise ApiError(502, "invalid_response") from None


def _mapping(value: object) -> Mapping[str, object]:
    if not isinstance(value, dict):
        raise ApiError(502, "invalid_response")
    return value


def _mappings(value: object) -> tuple[Mapping[str, object], ...]:
    if not isinstance(value, list):
        raise ApiError(502, "invalid_response")
    return tuple(_mapping(item) for item in value)


@dataclass(frozen=True)
class HostedIncident:
    """A reviewed synthetic incident a public demo visitor may submit."""

    scenario_id: str
    title: str
    expectation: str


class HostedSession(Protocol):
    """What the UI may use from a hosting profile's private session."""

    def client(self, handle: str) -> ApiClient: ...

    def incidents(self) -> tuple[HostedIncident, ...]: ...

    def title(self, workflow_id: str) -> str: ...

    def submit(self, scenario_id: str) -> str: ...

    def close(self) -> None: ...


class ApiClient:
    """A client bound to one base URL and one fixture identity handle."""

    def __init__(
        self,
        base_url: str,
        handle: str,
        *,
        opener: _Opener | None = None,
        timeout: float = 10.0,
        key_source: Callable[[], str] | None = None,
        headers_provider: HeadersProvider | None = None,
    ) -> None:
        """Create a client.

        Args:
            base_url: ``http://`` loopback URL, or any ``https://`` URL.
            handle: Local fixture identity handle (``alice``, ``vera``, ...).
            opener: Injectable transport (tests); defaults to the stdlib opener.
            timeout: Per-request timeout in seconds.
            key_source: Idempotency key generator (tests).
            headers_provider: Optional source of the platform gateway header
                (``X-Serverless-Authorization`` only; any other name is refused).

        Raises:
            ValueError: Unsupported URL or malformed handle.
        """
        parts = urlsplit(base_url)
        host = parts.hostname or ""
        if parts.scheme not in {"http", "https"} or not host:
            raise ValueError("Unsupported API base URL")
        if parts.scheme == "http" and host not in LOOPBACK_HOSTS:
            raise ValueError("Plain HTTP is limited to loopback")
        if parts.query or parts.fragment or parts.username or parts.password:
            raise ValueError("Unsupported API base URL")
        if not handle or not handle.replace("-", "").isalnum() or len(handle) > 64:
            raise ValueError("Malformed identity handle")
        self._base = base_url.rstrip("/")
        self._token = FIXTURE_PREFIX + handle
        self._opener: _Opener = opener or build_opener()  # type: ignore[assignment]
        self._timeout = timeout
        self._key = key_source or (lambda: "ui-" + secrets.token_hex(8))
        self._headers = headers_provider

    # --- reads ---------------------------------------------------------------

    def me(self) -> Me:
        """The authenticated caller."""
        _, payload = self._call("GET", "/v1/me")
        return Me(
            mode=_mode(payload),
            principal_id=str(payload.get("principal_id")),
            kind=str(payload.get("kind")),
            tenant_id=str(payload.get("tenant_id")),
            fixture_identity=payload.get("fixture_identity") is True,
        )

    def list_workflows(self) -> tuple[Mode, tuple[WorkflowSummary, ...]]:
        """The caller's tenant workflows."""
        _, payload = self._call("GET", "/v1/workflows")
        rows = tuple(
            WorkflowSummary(str(r.get("workflow_id")), str(r.get("status")))
            for r in _mappings(payload.get("workflows"))
        )
        return _mode(payload), rows

    def review(self, workflow_id: str) -> Review:
        """The reviewer view of one workflow."""
        _, payload = self._call("GET", f"/v1/workflows/{workflow_id}/review")
        body = _mapping(payload.get("review"))
        return Review(
            mode=_mode(payload),
            workflow=_mapping(body.get("workflow")),
            agent_steps=_mappings(body.get("agent_steps")),
            policy_decisions=_mappings(body.get("policy_decisions")),
            verification=_mapping(body.get("verification")),
        )

    def audit(self, workflow_id: str) -> AuditView:
        """The audit timeline of one workflow."""
        _, payload = self._call("GET", f"/v1/workflows/{workflow_id}/audit")
        return AuditView(_mode(payload), _mappings(payload.get("events")))

    def approval_request(self, workflow_id: str) -> ApprovalRequestView:
        """The approval request an eligible approver may decide."""
        _, payload = self._call("GET", f"/v1/workflows/{workflow_id}/approval-request")
        return self._request_view(payload, "approval_request")

    def compensation_request(self, workflow_id: str) -> ApprovalRequestView:
        """The compensation approval request an eligible approver may decide."""
        _, payload = self._call(
            "GET", f"/v1/workflows/{workflow_id}/compensation-approval-request"
        )
        return self._request_view(payload, "compensation_request")

    # --- writes --------------------------------------------------------------

    def decide(
        self, workflow_id: str, decision: str, request: ApprovalRequestView
    ) -> DecisionResult:
        """Approve or reject, echoing exactly the server-presented binding."""
        return self._decide(f"/v1/workflows/{workflow_id}/approvals", decision, request)

    def decide_compensation(
        self, workflow_id: str, decision: str, request: ApprovalRequestView
    ) -> DecisionResult:
        """Decide a compensation plan, echoing the server-presented binding."""
        return self._decide(
            f"/v1/workflows/{workflow_id}/compensation-approvals", decision, request
        )

    # --- internals -----------------------------------------------------------

    @staticmethod
    def _request_view(payload: Mapping[str, object], key: str) -> ApprovalRequestView:
        body = _mapping(payload.get(key))
        steps = body.get("steps")
        version = body.get("workflow_version")
        plan_hash = body.get("plan_hash")
        if (
            not isinstance(steps, list)
            or not isinstance(plan_hash, str)
            or not isinstance(version, int)
        ):
            raise ApiError(502, "invalid_response")
        flat = tuple(
            {k: v for k, v in _mapping(s).items() if isinstance(v, (str, int))}
            for s in steps
        )
        return ApprovalRequestView(_mode(payload), plan_hash, version, flat, body)

    def _decide(
        self, path: str, decision: str, request: ApprovalRequestView
    ) -> DecisionResult:
        if decision not in {"approve", "reject"}:
            raise ValueError("Decision must be approve or reject")
        body: dict[str, object] = {
            "decision": decision,
            "plan_hash": request.plan_hash,
            "workflow_version": request.workflow_version,
            "steps": [dict(step) for step in request.steps],
        }
        status, payload = self._call("POST", path, body)
        return DecisionResult(_mode(payload), status, payload)

    def _call(
        self, method: str, path: str, body: Mapping[str, object] | None = None
    ) -> tuple[int, Mapping[str, object]]:
        data = None if body is None else json.dumps(body).encode("utf-8")
        headers = {"Authorization": "Bearer " + self._token}
        if self._headers is not None:
            extra = self._headers()
            if set(extra) != {GATEWAY_HEADER}:
                raise ApiError(0, "gateway_header_refused")
            headers[GATEWAY_HEADER] = extra[GATEWAY_HEADER]
        if data is not None:
            headers["Content-Type"] = "application/json"
            headers["Idempotency-Key"] = self._key()
        request = Request(self._base + path, data=data, headers=headers, method=method)
        try:
            response = self._opener.open(request, timeout=self._timeout)
            status = response.status
            raw = response.read(MAX_RESPONSE_BYTES)
        except HTTPError as error:
            status, raw = error.code, error.read(MAX_RESPONSE_BYTES)
        except URLError, OSError:
            raise ApiError(0, "unreachable") from None
        try:
            payload = json.loads(raw.decode("utf-8"))
        except ValueError:
            raise ApiError(status, "invalid_response") from None
        if not isinstance(payload, dict):
            raise ApiError(status, "invalid_response")
        if status >= 400:
            code = payload.get("error")
            reason = payload.get("reason")
            raise ApiError(
                status,
                code if isinstance(code, str) else "error",
                reason if isinstance(reason, str) else None,
            )
        return status, payload
