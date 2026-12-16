"""HTTP API boundary (stdlib WSGI, no framework dependency).

Order of checks for every request: request-line and size limits, then
authentication (401), then rejection of caller-supplied authority (tenant,
role, principal, impersonation, or untrusted tool or agent fields), then
strict body validation, then the protected operation, which is authorized
again by the central authorizer. Responses carry sanitized codes only and the
execution mode label. No server socket is opened here; the composition root
or a test harness calls the WSGI callable.
"""

import json
import re
from collections.abc import Callable, Iterable, Mapping
from datetime import datetime, timedelta
from threading import Lock
from wsgiref.types import StartResponse, WSGIEnvironment

from track2.action_dispatch import CallbackRefused
from track2.approvals import ApprovalRequestInvalid
from track2.audit import AuthorizationAuditLog
from track2.authorization import Reason
from track2.contracts import Mode
from track2.identity import (
    AuthenticationError,
    AuthenticationReason,
    Clock,
    IdentityVerifier,
    VerifiedPrincipal,
    aware_now,
    is_identifier,
)
from track2.operations import AccessDenied, OperationUnavailable, SecureOperations
from track2.rag import RagError
from track2.workflow import (
    ApprovalRefused,
    EventNotPermitted,
    IdempotencyConflict,
    IdempotencyRequest,
    InvalidTransition,
    MutationResult,
    SignalInvalid,
    VersionConflict,
    WorkflowError,
    WorkflowNotFound,
    request_hash,
)

MAX_BODY_BYTES = 4096
MAX_PATH_CHARS = 256
MAX_AUTHORIZATION_CHARS = 600
RATE_LIMIT_REQUESTS = 60
RATE_LIMIT_WINDOW = timedelta(seconds=60)

FORBIDDEN_HEADERS = frozenset(
    {
        "HTTP_X_TENANT",
        "HTTP_X_TENANT_ID",
        "HTTP_X_PRINCIPAL",
        "HTTP_X_PRINCIPAL_ID",
        "HTTP_X_USER",
        "HTTP_X_USER_ID",
        "HTTP_X_ROLE",
        "HTTP_X_ROLES",
        "HTTP_X_ACT_AS",
        "HTTP_X_ON_BEHALF_OF",
        "HTTP_X_IMPERSONATE",
        "HTTP_X_DELEGATED_ROLES",
        "HTTP_X_FORWARDED_USER",
        "HTTP_X_REMOTE_USER",
    }
)
"""Headers that try to assert identity or authority; always rejected."""

AUTHORITY_FIELDS = frozenset(
    {
        "tenant",
        "tenant_id",
        "principal",
        "principal_id",
        "actor",
        "actor_id",
        "roles",
        "permissions",
        "scopes",
        "is_admin",
        "admin",
        "act_as",
        "acting_as",
        "on_behalf_of",
        "impersonate",
        "delegate",
        "delegated_roles",
        "authority",
        "authorization",
        "approved",
        "agent_output",
        "tool_result",
        "mcp_result",
        "callback",
    }
)
"""Body fields that try to assert authority; always rejected (SEC-04a)."""

_WORKFLOW_PATH = re.compile(r"/v1/workflows/([^/]+)")
_WORKFLOW_SUBPATH = re.compile(
    r"/v1/workflows/([^/]+)/(detail|audit|escalations|approvals|approval-request"
    r"|compensation-approvals|compensation-approval-request|review)"
)
_STRUCTURED_ACTIONS = frozenset({"approvals", "compensation-approvals"})
"""Subpaths whose body may carry the bounded binding ``steps`` list."""
_IDEMPOTENCY_HEADER = "HTTP_IDEMPOTENCY_KEY"
MAX_BODY_LIST_ITEMS = 5
STRUCTURED_FIELDS = frozenset({"steps"})
"""The only body field that may hold a list (S08 approval binding steps)."""

_WORKFLOW_ERRORS: Mapping[type[WorkflowError], tuple[int, str]] = {
    SignalInvalid: (400, "invalid_signal"),
    WorkflowNotFound: (404, "not_found"),
    InvalidTransition: (409, "invalid_transition"),
    VersionConflict: (409, "version_conflict"),
    IdempotencyConflict: (409, "idempotency_key_conflict"),
    EventNotPermitted: (403, "forbidden"),
    ApprovalRequestInvalid: (400, "invalid_approval_request"),
    ApprovalRefused: (409, "approval_refused"),
}
"""Sanitized HTTP outcomes for workflow refusals (S04, S08)."""

_Scalar = str | int
_Body = dict[str, _Scalar | list[dict[str, _Scalar]]]
_Response = tuple[int, dict[str, object]]


class _Reject(Exception):
    def __init__(self, status: int, code: str) -> None:
        super().__init__(code)
        self.status = status
        self.code = code


_DENY_STATUS: Mapping[Reason, tuple[int, str]] = {
    Reason.RESOURCE_NOT_FOUND: (404, "not_found"),
    Reason.CROSS_TENANT: (404, "not_found"),
    Reason.OWNERSHIP_CONFLICT: (404, "not_found"),
    Reason.MALFORMED_CONTEXT: (400, "malformed_request"),
    Reason.UNVERIFIED_PRINCIPAL: (401, "unauthenticated"),
    Reason.PRINCIPAL_EXPIRED: (401, "unauthenticated"),
    Reason.POLICY_UNAVAILABLE: (503, "authorization_unavailable"),
    Reason.AUTHORITY_SOURCE_UNAVAILABLE: (503, "authorization_unavailable"),
}
"""Cross-tenant denials look like not-found so tenants cannot probe others."""


class ApiApp:
    """WSGI application exposing the S03 protected operations."""

    def __init__(
        self,
        verifier: IdentityVerifier,
        operations: SecureOperations,
        *,
        mode: Mode,
        clock: Clock,
        audit: AuthorizationAuditLog,
    ) -> None:
        """Create the API.

        Args:
            verifier: Authentication trust boundary.
            operations: Protected operation boundary.
            mode: Execution mode label added to every response.
            clock: Injected time source for rate limiting.
            audit: Log that records requests rejected before authorization.
        """
        self._verifier = verifier
        self._operations = operations
        self._mode = mode
        self._clock = clock
        self._audit = audit
        self._windows: dict[str, tuple[datetime, int]] = {}
        self._rate_lock = Lock()

    def __call__(
        self, environ: WSGIEnvironment, start_response: StartResponse
    ) -> Iterable[bytes]:
        """Handle one request; never raises and never leaks internals."""
        headers: list[tuple[str, str]] = []
        caller: list[VerifiedPrincipal] = []
        try:
            status, payload = self._handle(environ, caller)
        except _Reject as reject:
            status, payload = reject.status, {"error": reject.code}
            try:
                self._audit.record_rejection(reject.code, caller[0] if caller else None)
            except Exception:  # noqa: BLE001 - fail closed on any rejection sink fault.
                status, payload = 503, {"error": "audit_unavailable"}
        except Exception:  # noqa: BLE001 - fail closed. Unexpected faults fail closed, without detail.
            status, payload = 500, {"error": "internal_error"}
        if status == 401:
            headers.append(("WWW-Authenticate", "Bearer"))
        body = json.dumps({"mode": self._mode.value, **payload}, sort_keys=True).encode(
            "utf-8"
        )
        headers += [
            ("Content-Type", "application/json"),
            ("Content-Length", str(len(body))),
            ("Cache-Control", "no-store"),
        ]
        start_response(f"{status} {_REASONS.get(status, 'Error')}", headers)
        return [body]

    def _handle(
        self, environ: WSGIEnvironment, caller: list[VerifiedPrincipal]
    ) -> _Response:
        method = environ.get("REQUEST_METHOD", "")
        path = environ.get("PATH_INFO", "")
        if not isinstance(path, str) or not path.isascii():
            raise _Reject(400, "malformed_request")
        if len(path) > MAX_PATH_CHARS:
            raise _Reject(414, "path_too_long")
        if environ.get("QUERY_STRING"):
            raise _Reject(400, "query_not_supported")
        route = self._route(method, path, environ)
        length = _content_length(environ)
        authorization = environ.get("HTTP_AUTHORIZATION")
        if (
            isinstance(authorization, str)
            and len(authorization) > MAX_AUTHORIZATION_CHARS
        ):
            raise _Reject(431, "header_too_large")
        try:
            principal = self._verifier.authenticate(authorization)
        except AuthenticationError as error:
            if error.reason is AuthenticationReason.PROVIDER_UNAVAILABLE:
                raise _Reject(503, "authentication_unavailable") from None
            raise _Reject(401, "unauthenticated") from None
        caller.append(principal)
        self._rate_limit(principal)
        if any(name in environ for name in FORBIDDEN_HEADERS):
            raise _Reject(400, "forged_authority_claim")
        sub = _WORKFLOW_SUBPATH.fullmatch(path)
        structured = sub is not None and sub.group(2) in _STRUCTURED_ACTIONS
        body = _read_body(environ, method, length, structured=structured)
        try:
            return route(principal, body)
        except AccessDenied as denied:
            status, code = _DENY_STATUS.get(denied.decision.reason, (403, "forbidden"))
            payload: dict[str, object] = {"error": code}
            if status == 403:
                payload["reason"] = denied.decision.reason.value
            return status, payload
        except OperationUnavailable:
            return 503, {"error": "operation_unavailable"}
        except RagError:
            return 400, {"error": "invalid_query"}
        except ApprovalRefused as refused:
            return 409, {"error": "approval_refused", "reason": refused.reason.value}
        except CallbackRefused as refused:
            if refused.status == 404:
                return 404, {"error": "not_found"}
            if refused.status == 400:
                return 400, {"error": "invalid_callback"}
            return 409, {"error": "callback_refused", "reason": refused.reason.value}
        except WorkflowError as error:
            status, code = _WORKFLOW_ERRORS.get(type(error), (400, "invalid_request"))
            return status, {"error": code}

    def _route(
        self, method: object, path: str, environ: WSGIEnvironment
    ) -> Callable[[VerifiedPrincipal, _Body | None], _Response]:
        routes: dict[str, tuple[str, Callable[..., _Response]]] = {
            "/v1/me": ("GET", self._me),
            "/v1/workflows": ("GET", self._list_workflows),
            "/v1/target-checks": ("POST", self._check_target),
            "/v1/role-assignments": ("POST", self._assign_role),
            "/v1/approval-eligibility": ("POST", self._approval_eligibility),
            "/v1/audit": ("GET", self._read_audit),
            "/v1/signals": ("POST", self._mutation(environ, path, self._submit_signal)),
            "/v1/workflow-audit": ("GET", self._tenant_workflow_audit),
            "/v1/knowledge/context": ("POST", self._knowledge_context),
            "/v1/integrations/power-automate/callbacks": (
                "POST",
                self._dispatch_status,
            ),
        }
        sub = _WORKFLOW_SUBPATH.fullmatch(path)
        match = _WORKFLOW_PATH.fullmatch(path)
        if sub is not None:
            workflow_id, action = sub.group(1), sub.group(2)
            if not is_identifier(workflow_id):
                raise _Reject(400, "malformed_identifier")
            if action == "escalations":
                expected, handler = (
                    "POST",
                    self._mutation(environ, path, self._escalation(workflow_id)),
                )
            elif action == "approvals":
                expected, handler = (
                    "POST",
                    self._mutation(environ, path, self._approval(workflow_id)),
                )
            elif action == "approval-request":
                expected, handler = "GET", self._approval_request(workflow_id)
            elif action == "compensation-approvals":
                expected, handler = (
                    "POST",
                    self._mutation(
                        environ, path, self._compensation_approval(workflow_id)
                    ),
                )
            elif action == "compensation-approval-request":
                expected, handler = (
                    "GET",
                    self._compensation_approval_request(workflow_id),
                )
            elif action == "audit":
                expected, handler = "GET", self._workflow_audit(workflow_id)
            elif action == "review":
                expected, handler = "GET", self._workflow_review(workflow_id)
            else:
                expected, handler = "GET", self._workflow_detail(workflow_id)
        elif match is not None:
            workflow_id = match.group(1)
            if not is_identifier(workflow_id):
                raise _Reject(400, "malformed_identifier")
            expected, handler = "GET", self._workflow_reader(workflow_id)
        elif path in routes:
            expected, handler = routes[path]
        else:
            raise _Reject(404, "not_found")
        if method != expected:
            raise _Reject(405, "method_not_allowed")
        return handler

    def _rate_limit(self, principal: VerifiedPrincipal) -> None:
        with self._rate_lock:
            now = aware_now(self._clock)
            start, count = self._windows.get(principal.principal_id, (now, 0))
            if now - start >= RATE_LIMIT_WINDOW or now < start:
                start, count = now, 0
            if count >= RATE_LIMIT_REQUESTS:
                raise _Reject(429, "rate_limited")
            self._windows[principal.principal_id] = (start, count + 1)

    def _me(self, principal: VerifiedPrincipal, body: _Body | None) -> _Response:
        return 200, {
            "principal_id": principal.principal_id,
            "kind": principal.kind.value,
            "tenant_id": principal.tenant_id,
            "fixture_identity": principal.fixture_identity,
        }

    def _list_workflows(
        self, principal: VerifiedPrincipal, body: _Body | None
    ) -> _Response:
        records = self._operations.list_workflows(principal)
        return 200, {
            "workflows": [
                {"workflow_id": r.workflow_id, "status": r.status} for r in records
            ]
        }

    def _workflow_reader(
        self, workflow_id: str
    ) -> Callable[[VerifiedPrincipal, _Body | None], _Response]:
        def read(principal: VerifiedPrincipal, body: _Body | None) -> _Response:
            record = self._operations.read_workflow(principal, workflow_id)
            return 200, {"workflow_id": record.workflow_id, "status": record.status}

        return read

    def _check_target(
        self, principal: VerifiedPrincipal, body: _Body | None
    ) -> _Response:
        fields = _require_fields(body, {"resource_id"}, {"expected_version"})
        resource_id = fields["resource_id"]
        version = fields.get("expected_version")
        if not isinstance(resource_id, str) or not is_identifier(resource_id):
            raise _Reject(400, "malformed_identifier")
        if version is not None and (not isinstance(version, int) or version < 0):
            raise _Reject(400, "invalid_field")
        view = self._operations.check_target(
            principal, resource_id, expected_version=version
        )
        return 200, {
            "resource_id": view.resource_id,
            "resource_type": view.resource_type,
            "environment": view.environment,
            "version": view.version,
        }

    def _assign_role(
        self, principal: VerifiedPrincipal, body: _Body | None
    ) -> _Response:
        fields = _require_fields(body, {"subject_principal_id", "role"}, set())
        subject, role = fields["subject_principal_id"], fields["role"]
        if not isinstance(subject, str) or not is_identifier(subject):
            raise _Reject(400, "malformed_identifier")
        if not isinstance(role, str):
            raise _Reject(400, "invalid_field")
        grant = self._operations.assign_role(principal, subject, role)
        return 201, {
            "subject_principal_id": grant.subject_principal_id,
            "role": grant.role,
        }

    def _approval_eligibility(
        self, principal: VerifiedPrincipal, body: _Body | None
    ) -> _Response:
        fields = _require_fields(body, {"workflow_id"}, set())
        workflow_id = fields["workflow_id"]
        if not isinstance(workflow_id, str) or not is_identifier(workflow_id):
            raise _Reject(400, "malformed_identifier")
        authority = self._operations.check_approval_authority(principal, workflow_id)
        return 200, {"workflow_id": authority.workflow_id, "eligible": True}

    def _dispatch_status(
        self, principal: VerifiedPrincipal, body: _Body | None
    ) -> _Response:
        """S09 status-only Power Automate callback (PA-02)."""
        fields = _require_fields(
            body,
            {
                "schema",
                "dispatch_ref",
                "status",
                "timestamp",
                "nonce",
                "callback_token",
            },
            {"provider_run_id"},
        )
        result = self._operations.report_dispatch_status(principal, fields)
        return 202, result

    def _read_audit(
        self, principal: VerifiedPrincipal, body: _Body | None
    ) -> _Response:
        records = self._operations.read_audit(principal)
        return 200, {"records": [record.as_evidence() for record in records]}

    # --- S04 durable workflow routes -----------------------------------------

    def _mutation(
        self,
        environ: WSGIEnvironment,
        path: str,
        perform: Callable[
            [VerifiedPrincipal, _Body, IdempotencyRequest], MutationResult
        ],
    ) -> Callable[[VerifiedPrincipal, _Body | None], _Response]:
        """Wrap a mutation with client idempotency (REL-03).

        The ``Idempotency-Key`` header is required and validated only after
        authentication. The key is bound to the exact method, path, and body.
        """

        def handle(principal: VerifiedPrincipal, body: _Body | None) -> _Response:
            if body is None:
                raise _Reject(400, "invalid_body")
            key = environ.get(_IDEMPOTENCY_HEADER)
            if not isinstance(key, str) or not key:
                raise _Reject(400, "idempotency_key_required")
            try:
                idempotency = IdempotencyRequest(key, request_hash("POST", path, body))
            except WorkflowError:
                raise _Reject(400, "invalid_idempotency_key") from None
            result = perform(principal, body, idempotency)
            payload = dict(result.payload)
            if result.replayed:
                payload["replayed"] = True
            return result.status, payload

        return handle

    def _submit_signal(
        self,
        principal: VerifiedPrincipal,
        body: _Body,
        idempotency: IdempotencyRequest,
    ) -> MutationResult:
        return self._operations.submit_signal(principal, body, idempotency)

    def _escalation(
        self, workflow_id: str
    ) -> Callable[[VerifiedPrincipal, _Body, IdempotencyRequest], MutationResult]:
        def perform(
            principal: VerifiedPrincipal,
            body: _Body,
            idempotency: IdempotencyRequest,
        ) -> MutationResult:
            fields = _require_fields(body, {"expected_version"}, set())
            version = fields["expected_version"]
            if not isinstance(version, int) or version < 1:
                raise _Reject(400, "invalid_field")
            return self._operations.escalate_workflow(
                principal, workflow_id, version, idempotency
            )

        return perform

    def _approval(
        self, workflow_id: str
    ) -> Callable[[VerifiedPrincipal, _Body, IdempotencyRequest], MutationResult]:
        """S08 approval decision: exactly the binding fields, no authority."""

        def perform(
            principal: VerifiedPrincipal,
            body: _Body,
            idempotency: IdempotencyRequest,
        ) -> MutationResult:
            fields = _require_fields(
                body, {"decision", "plan_hash", "workflow_version", "steps"}, set()
            )
            return self._operations.decide_approval(
                principal, workflow_id, fields, idempotency
            )

        return perform

    def _approval_request(
        self, workflow_id: str
    ) -> Callable[[VerifiedPrincipal, _Body | None], _Response]:
        def read(principal: VerifiedPrincipal, body: _Body | None) -> _Response:
            return 200, self._operations.approval_request_view(principal, workflow_id)

        return read

    def _compensation_approval(
        self, workflow_id: str
    ) -> Callable[[VerifiedPrincipal, _Body, IdempotencyRequest], MutationResult]:
        """S11 compensation decision: exactly the binding fields, no authority.

        ``plan_kind`` is never accepted (400 ``unexpected_field``): the server
        binds the compensation plan kind itself.
        """

        def perform(
            principal: VerifiedPrincipal,
            body: _Body,
            idempotency: IdempotencyRequest,
        ) -> MutationResult:
            fields = _require_fields(
                body, {"decision", "plan_hash", "workflow_version", "steps"}, set()
            )
            return self._operations.decide_compensation_approval(
                principal, workflow_id, fields, idempotency
            )

        return perform

    def _compensation_approval_request(
        self, workflow_id: str
    ) -> Callable[[VerifiedPrincipal, _Body | None], _Response]:
        def read(principal: VerifiedPrincipal, body: _Body | None) -> _Response:
            return 200, self._operations.compensation_approval_request_view(
                principal, workflow_id
            )

        return read

    def _workflow_detail(
        self, workflow_id: str
    ) -> Callable[[VerifiedPrincipal, _Body | None], _Response]:
        def read(principal: VerifiedPrincipal, body: _Body | None) -> _Response:
            snapshot = self._operations.workflow_detail(principal, workflow_id)
            return 200, {"workflow": snapshot.as_view()}

        return read

    def _workflow_audit(
        self, workflow_id: str
    ) -> Callable[[VerifiedPrincipal, _Body | None], _Response]:
        def read(principal: VerifiedPrincipal, body: _Body | None) -> _Response:
            events = self._operations.workflow_audit(principal, workflow_id)
            return 200, {"events": [event.as_view() for event in events]}

        return read

    def _workflow_review(
        self, workflow_id: str
    ) -> Callable[[VerifiedPrincipal, _Body | None], _Response]:
        def read(principal: VerifiedPrincipal, body: _Body | None) -> _Response:
            return 200, {"review": self._operations.review_view(principal, workflow_id)}

        return read

    def _knowledge_context(
        self, principal: VerifiedPrincipal, body: _Body | None
    ) -> _Response:
        """Retrieve grounded, cited context (S05); read-only."""
        fields = _require_fields(body, set(), {"query", "workflow_id", "top_k"})
        query, workflow_id = fields.get("query"), fields.get("workflow_id")
        top_k = fields.get("top_k", 3)
        if (query is None) == (workflow_id is None):
            raise _Reject(400, "invalid_field")
        if query is not None and not isinstance(query, str):
            raise _Reject(400, "invalid_field")
        if workflow_id is not None and (
            not isinstance(workflow_id, str) or not is_identifier(workflow_id)
        ):
            raise _Reject(400, "malformed_identifier")
        if not isinstance(top_k, int) or not 1 <= top_k <= 5:
            raise _Reject(400, "invalid_field")
        context = self._operations.retrieve_context(
            principal,
            query=query if isinstance(query, str) else None,
            workflow_id=workflow_id if isinstance(workflow_id, str) else None,
            top_k=top_k,
        )
        return 200, {"context": context.as_view()}

    def _tenant_workflow_audit(
        self, principal: VerifiedPrincipal, body: _Body | None
    ) -> _Response:
        events = self._operations.tenant_workflow_audit(principal)
        return 200, {"events": [event.as_view() for event in events]}


_REASONS = {
    200: "OK",
    201: "Created",
    400: "Bad Request",
    401: "Unauthorized",
    403: "Forbidden",
    404: "Not Found",
    405: "Method Not Allowed",
    409: "Conflict",
    411: "Length Required",
    413: "Content Too Large",
    414: "URI Too Long",
    415: "Unsupported Media Type",
    429: "Too Many Requests",
    431: "Request Header Fields Too Large",
    500: "Internal Server Error",
    503: "Service Unavailable",
}


def _content_length(environ: WSGIEnvironment) -> int:
    raw = environ.get("CONTENT_LENGTH") or "0"
    if (
        not isinstance(raw, str)
        or not raw.isascii()
        or not raw.isdigit()
        or len(raw) > 7
    ):
        raise _Reject(400, "invalid_content_length")
    length = int(raw)
    if length > MAX_BODY_BYTES:
        raise _Reject(413, "body_too_large")
    return length


def _scalar(value: object) -> _Scalar:
    if isinstance(value, bool) or not isinstance(value, (str, int)):
        raise _Reject(400, "invalid_field")
    if isinstance(value, str) and len(value) > 128:
        raise _Reject(400, "invalid_field")
    return value


def _structured(value: object) -> list[dict[str, _Scalar]]:
    """A bounded list of flat objects of scalars (approval binding steps)."""
    if not isinstance(value, list) or not 1 <= len(value) <= MAX_BODY_LIST_ITEMS:
        raise _Reject(400, "invalid_field")
    items: list[dict[str, _Scalar]] = []
    for item in value:
        if not isinstance(item, dict) or len(item) > 8:
            raise _Reject(400, "invalid_field")
        flat: dict[str, _Scalar] = {}
        for key, child in item.items():
            if key.lower() in AUTHORITY_FIELDS:
                raise _Reject(400, "forged_authority_claim")
            flat[key] = _scalar(child)
        items.append(flat)
    return items


def _read_body(
    environ: WSGIEnvironment, method: object, length: int, *, structured: bool = False
) -> _Body | None:
    if method != "POST":
        if length:
            raise _Reject(400, "body_not_allowed")
        return None
    content_type = environ.get("CONTENT_TYPE", "")
    if not isinstance(content_type, str) or (
        content_type.split(";", 1)[0].strip().lower() != "application/json"
    ):
        raise _Reject(415, "unsupported_media_type")
    if length == 0:
        raise _Reject(411, "length_required")
    raw = environ["wsgi.input"].read(length)
    if not isinstance(raw, bytes) or len(raw) != length:
        raise _Reject(400, "invalid_body")
    try:
        parsed = json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=_unique_object,
            parse_constant=_reject_constant,
        )
    except ValueError, RecursionError:
        raise _Reject(400, "invalid_json") from None
    if not isinstance(parsed, dict):
        raise _Reject(400, "invalid_body")
    body: _Body = {}
    for key, value in parsed.items():
        if key.lower() in AUTHORITY_FIELDS:
            raise _Reject(400, "forged_authority_claim")
        if structured and key in STRUCTURED_FIELDS:
            body[key] = _structured(value)
        else:
            body[key] = _scalar(value)
    return body


def _unique_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate key")
        result[key] = value
    return result


def _reject_constant(name: str) -> object:
    raise ValueError("Non-finite number")


def _require_fields(
    body: _Body | None, required: set[str], optional: set[str]
) -> _Body:
    if body is None:
        raise _Reject(400, "invalid_body")
    keys = set(body)
    if not required <= keys:
        raise _Reject(400, "missing_field")
    if keys - required - optional:
        raise _Reject(400, "unexpected_field")
    return body
