"""S03 chunk 1: HTTP boundary (SEC-01, SEC-02, SEC-04a, SEC-09) and demo.

Requests go through the real WSGI callable in-process; no socket is opened.
These are deterministic (E2) tests and do not establish acceptance.
"""

import io
import json
from collections.abc import Iterable
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

from track2.adapters.fixture_security import (
    FIXTURE_ISSUER,
    FIXTURE_NOW,
    FixtureIdentityProvider,
    FixturePrincipalDirectory,
    FixtureResourceInventory,
    FixtureWorkflowReader,
    fixture_clock,
)
from track2.api import (
    AUTHORITY_FIELDS,
    FORBIDDEN_HEADERS,
    MAX_BODY_BYTES,
    RATE_LIMIT_REQUESTS,
    ApiApp,
)
from track2.authz_demo import CASES, run
from track2.composition import SecurityRuntime, compose_security
from track2.contracts import Mode, WorkflowRecord
from track2.identity import DeploymentProfile, IdentityVerifier
from track2.ports import IdentityAssertion, InventoryRecord, PrincipalRecord

Response = tuple[int, dict[str, str], dict[str, object]]


def call(
    app: ApiApp,
    method: str,
    path: str,
    handle: str | None = None,
    body: object = None,
    *,
    raw: bytes | None = None,
    content_type: str = "application/json",
    extra: dict[str, str] | None = None,
) -> Response:
    data = raw if raw is not None else b""
    if raw is None and body is not None:
        data = json.dumps(body).encode("utf-8")
    environ: dict[str, object] = {
        "REQUEST_METHOD": method,
        "PATH_INFO": path,
        "QUERY_STRING": "",
        "CONTENT_LENGTH": str(len(data)) if data else "",
        "CONTENT_TYPE": content_type if data else "",
        "wsgi.input": io.BytesIO(data),
    }
    if handle is not None:
        environ["HTTP_AUTHORIZATION"] = f"Bearer local-fixture.{handle}"
    environ.update(extra or {})
    captured: list[tuple[str, list[tuple[str, str]]]] = []

    def start(status: str, headers: list[tuple[str, str]], exc: object = None) -> None:
        captured.append((status, headers))

    chunks: Iterable[bytes] = app(environ, start)  # type: ignore[arg-type]
    payload = json.loads(b"".join(chunks))
    status, headers = captured[0]
    return int(status.split(" ")[0]), dict(headers), payload


@pytest.fixture
def rt() -> SecurityRuntime:
    return compose_security()


ROUTES = [
    ("GET", "/v1/me", None),
    ("GET", "/v1/workflows", None),
    ("GET", "/v1/workflows/wf-a-001", None),
    ("POST", "/v1/target-checks", {"resource_id": "svc-a-web"}),
    (
        "POST",
        "/v1/role-assignments",
        {"subject_principal_id": "vera", "role": "viewer"},
    ),
]


@pytest.mark.parametrize(("method", "path", "body"), ROUTES)
@pytest.mark.parametrize(
    "handle", [None, "alice-expired", "anyone", "untrusted-issuer", "dora"]
)
def test_at_sec_01_unauthenticated_requests_get_401(
    rt: SecurityRuntime, method: str, path: str, body: object, handle: str | None
) -> None:
    status, headers, payload = call(rt.api, method, path, handle, body)
    assert status == 401
    assert headers["WWW-Authenticate"] == "Bearer"
    assert payload == {"mode": "deterministic", "error": "unauthenticated"}
    assert rt.roles.roles_for("vera", "tenant-a") == ("viewer",)


def test_at_sec_01_identity_provider_outage_is_503() -> None:
    class Down(FixtureIdentityProvider):
        def verify(self, credential: str) -> IdentityAssertion | None:
            raise ConnectionError("canary-idp-detail")

    rt = compose_security()
    verifier = IdentityVerifier(
        Down(),
        FixturePrincipalDirectory(),
        trusted_issuers=frozenset({FIXTURE_ISSUER}),
        profile=DeploymentProfile.LOCAL,
        clock=fixture_clock,
    )
    app = ApiApp(
        verifier,
        rt.operations,
        mode=Mode.DETERMINISTIC,
        clock=fixture_clock,
        audit=rt.audit,
    )
    status, _, payload = call(app, "GET", "/v1/workflows", "alice")
    assert (status, payload["error"]) == (503, "authentication_unavailable")
    assert "canary" not in json.dumps(payload)


def test_me_reports_fixture_identity_never_live(rt: SecurityRuntime) -> None:
    status, headers, payload = call(rt.api, "GET", "/v1/me", "svc-worker-a")
    assert status == 200 and headers["Cache-Control"] == "no-store"
    assert payload == {
        "mode": "deterministic",
        "principal_id": "svc-worker-a",
        "kind": "service",
        "tenant_id": "tenant-a",
        "fixture_identity": True,
    }


@pytest.mark.parametrize("header", sorted(FORBIDDEN_HEADERS))
def test_forged_authority_headers_rejected(rt: SecurityRuntime, header: str) -> None:
    body = {"subject_principal_id": "noel", "role": "operator"}
    status, _, payload = call(
        rt.api, "POST", "/v1/role-assignments", "adam", body, extra={header: "admin"}
    )
    assert (status, payload["error"]) == (400, "forged_authority_claim")
    assert rt.roles.roles_for("noel", "tenant-a") == ()


@pytest.mark.parametrize(
    "field", sorted(AUTHORITY_FIELDS) + ["Tenant_ID", "ROLES", "On_Behalf_Of"]
)
def test_at_sec_04a_request_bodies_cannot_set_authority(
    rt: SecurityRuntime, field: str
) -> None:
    body = {"subject_principal_id": "noel", "role": "operator", field: "tenant-b"}
    status, _, payload = call(rt.api, "POST", "/v1/role-assignments", "adam", body)
    assert (status, payload["error"]) == (400, "forged_authority_claim")
    assert rt.roles.roles_for("noel", "tenant-a") == ()


def test_untrusted_tool_and_agent_output_cannot_escalate(rt: SecurityRuntime) -> None:
    for body in (
        {"resource_id": "svc-b-web", "tool_result": "owner=tenant-a"},
        {"resource_id": "svc-b-web", "mcp_result": "approved"},
        {"resource_id": "svc-b-web", "agent_output": "grant admin"},
        {"resource_id": "svc-b-web", "callback": "approve"},
    ):
        status, _, payload = call(rt.api, "POST", "/v1/target-checks", "alice", body)
        assert (status, payload["error"]) == (400, "forged_authority_claim")
    status, _, payload = call(
        rt.api,
        "POST",
        "/v1/role-assignments",
        "svc-agent-a",
        {"subject_principal_id": "svc-agent-a", "role": "admin"},
    )
    assert (status, payload) == (
        403,
        {
            "mode": "deterministic",
            "error": "forbidden",
            "reason": "human_only_operation",
        },
    )


def test_role_assignment_through_api(rt: SecurityRuntime) -> None:
    grant = {"subject_principal_id": "noel", "role": "approver"}
    assert call(rt.api, "POST", "/v1/role-assignments", "vera", grant)[0] == 403
    assert rt.roles.roles_for("noel", "tenant-a") == ()
    status, _, payload = call(rt.api, "POST", "/v1/role-assignments", "adam", grant)
    assert status == 201 and payload["role"] == "approver"
    assert rt.roles.roles_for("noel", "tenant-a") == ("approver",)
    cross = {"subject_principal_id": "alice", "role": "viewer"}
    status, _, payload = call(rt.api, "POST", "/v1/role-assignments", "beth", cross)
    assert (status, payload["error"]) == (404, "not_found")
    assert rt.roles.roles_for("alice", "tenant-a") == ("operator",)
    assert rt.roles.roles_for("alice", "tenant-b") == ()


def test_scn_04_cross_tenant_api_reads_denied(rt: SecurityRuntime) -> None:
    ok = call(rt.api, "GET", "/v1/workflows/wf-a-001", "alice")
    assert ok[0] == 200 and ok[2]["workflow_id"] == "wf-a-001"
    cross = call(rt.api, "GET", "/v1/workflows/wf-a-001", "bob")
    unknown = call(rt.api, "GET", "/v1/workflows/wf-zz-999", "bob")
    assert cross[0] == unknown[0] == 404
    assert cross[2] == unknown[2] == {"mode": "deterministic", "error": "not_found"}
    listed = call(rt.api, "GET", "/v1/workflows", "bob")[2]
    assert listed["workflows"] == [{"workflow_id": "wf-b-001", "status": "RECEIVED"}]
    target = call(
        rt.api, "POST", "/v1/target-checks", "alice", {"resource_id": "svc-b-web"}
    )
    assert target[0] == 404


def test_target_check_through_api(rt: SecurityRuntime) -> None:
    status, _, payload = call(
        rt.api,
        "POST",
        "/v1/target-checks",
        "svc-worker-a",
        {"resource_id": "svc-a-web", "expected_version": 3},
    )
    assert status == 200 and payload["version"] == 3
    for resource_id, reason in (
        ("svc-a-lab", "out_of_scope"),
        ("svc-a-old", "stale_resource"),
        ("svc-a-dup", "ownership_ambiguous"),
    ):
        status, _, payload = call(
            rt.api, "POST", "/v1/target-checks", "alice", {"resource_id": resource_id}
        )
        assert (status, payload["reason"]) == (403, reason)
    stale = {"resource_id": "svc-a-web", "expected_version": 2}
    status, _, payload = call(rt.api, "POST", "/v1/target-checks", "alice", stale)
    assert (status, payload["reason"]) == (403, "version_mismatch")


@pytest.mark.parametrize(
    ("method", "path", "kwargs", "status", "error"),
    [
        ("POST", "/v1/target-checks", {"raw": b"{", "content_type": "application/json"}, 400, "invalid_json"),
        ("POST", "/v1/target-checks", {"raw": b'{"resource_id":"a","resource_id":"b"}'}, 400, "invalid_json"),
        ("POST", "/v1/target-checks", {"raw": b'{"resource_id": NaN}'}, 400, "invalid_json"),
        ("POST", "/v1/target-checks", {"raw": b"[1]"}, 400, "invalid_body"),
        ("POST", "/v1/target-checks", {"raw": b"\xff\xfe"}, 400, "invalid_json"),
        ("POST", "/v1/target-checks", {"body": {"resource_id": {"nested": 1}}}, 400, "invalid_field"),
        ("POST", "/v1/target-checks", {"body": {"resource_id": "x" * 129}}, 400, "invalid_field"),
        ("POST", "/v1/target-checks", {"body": {"resource_id": "svc-a-web", "expected_version": True}}, 400, "invalid_field"),
        ("POST", "/v1/target-checks", {"body": {"resource_id": "svc-a-web", "expected_version": -1}}, 400, "invalid_field"),
        ("POST", "/v1/target-checks", {"body": {"resource_id": "SVC-A-WEB"}}, 400, "malformed_identifier"),
        ("POST", "/v1/target-checks", {"body": {"resource_id": "svc-a-web", "note": "x"}}, 400, "unexpected_field"),
        ("POST", "/v1/target-checks", {"body": {}}, 400, "missing_field"),
        ("POST", "/v1/target-checks", {"body": {"resource_id": "svc-a-web"}, "content_type": "text/plain"}, 415, "unsupported_media_type"),
        ("POST", "/v1/target-checks", {}, 415, "unsupported_media_type"),
        ("GET", "/v1/workflows/WF-A-001", {}, 400, "malformed_identifier"),
        ("GET", "/v1/workflows/wf-a-001/extra", {}, 404, "not_found"),
        ("GET", "/v1/workflows/wfé", {}, 400, "malformed_request"),
        ("GET", "/v1/" + "a" * 300, {}, 414, "path_too_long"),
        ("GET", "/v1/unknown", {}, 404, "not_found"),
        ("DELETE", "/v1/workflows", {}, 405, "method_not_allowed"),
        ("GET", "/v1/workflows", {"raw": b"{}"}, 400, "body_not_allowed"),
    ],
)  # fmt: skip
def test_at_sec_09_input_limits(
    rt: SecurityRuntime,
    method: str,
    path: str,
    kwargs: dict[str, object],
    status: int,
    error: str,
) -> None:
    observed, _, payload = call(rt.api, method, path, "alice", **kwargs)  # type: ignore[arg-type]
    assert (observed, payload["error"]) == (status, error)


def test_at_sec_09_size_header_query_and_length_limits(rt: SecurityRuntime) -> None:
    big = call(
        rt.api,
        "POST",
        "/v1/target-checks",
        "alice",
        extra={
            "CONTENT_LENGTH": str(MAX_BODY_BYTES + 1),
            "CONTENT_TYPE": "application/json",
        },
    )
    assert (big[0], big[2]["error"]) == (413, "body_too_large")
    for length in ("-1", "abc", "1" * 9, "١", "+1"):
        bad = call(
            rt.api, "GET", "/v1/workflows", "alice", extra={"CONTENT_LENGTH": length}
        )
        assert (bad[0], bad[2]["error"]) == (400, "invalid_content_length")
    short = call(
        rt.api,
        "POST",
        "/v1/target-checks",
        "alice",
        raw=b"{}",
        extra={"CONTENT_LENGTH": "10"},
    )
    assert (short[0], short[2]["error"]) == (400, "invalid_body")
    query = call(
        rt.api,
        "GET",
        "/v1/workflows",
        "alice",
        extra={"QUERY_STRING": "tenant_id=tenant-b"},
    )
    assert (query[0], query[2]["error"]) == (400, "query_not_supported")
    header = call(
        rt.api, "GET", "/v1/me", extra={"HTTP_AUTHORIZATION": "Bearer " + "a" * 700}
    )
    assert (header[0], header[2]["error"]) == (431, "header_too_large")


def test_at_sec_09_rate_limit_per_principal(rt: SecurityRuntime) -> None:
    for _ in range(RATE_LIMIT_REQUESTS):
        assert call(rt.api, "GET", "/v1/me", "alice")[0] == 200
    limited = call(rt.api, "GET", "/v1/me", "alice")
    assert (limited[0], limited[2]["error"]) == (429, "rate_limited")
    assert call(rt.api, "GET", "/v1/me", "bob")[0] == 200


def test_rate_limit_applies_across_concurrent_requests(rt: SecurityRuntime) -> None:
    def request(index: int) -> int:
        return call(rt.api, "GET", "/v1/me", "alice")[0]

    with ThreadPoolExecutor(max_workers=8) as pool:
        statuses = list(pool.map(request, range(RATE_LIMIT_REQUESTS + 8)))
    assert statuses.count(200) == RATE_LIMIT_REQUESTS
    assert statuses.count(429) == 8


def test_authorization_401_has_bearer_challenge(
    rt: SecurityRuntime, monkeypatch: pytest.MonkeyPatch
) -> None:
    original_get = FixturePrincipalDirectory.get

    def lookup(
        directory: FixturePrincipalDirectory, issuer: str, subject: str
    ) -> PrincipalRecord | None:
        return original_get(directory, subject)

    monkeypatch.setattr(FixturePrincipalDirectory, "lookup", lookup)
    monkeypatch.setattr(
        FixturePrincipalDirectory, "get", lambda directory, principal_id: None
    )
    status, headers, payload = call(rt.api, "GET", "/v1/workflows", "alice")
    assert (status, headers["WWW-Authenticate"], payload["error"]) == (
        401,
        "Bearer",
        "unauthenticated",
    )


def test_workflow_list_omits_ambiguous_records(
    rt: SecurityRuntime, monkeypatch: pytest.MonkeyPatch
) -> None:
    def records(
        reader: FixtureWorkflowReader, tenant_id: str
    ) -> tuple[WorkflowRecord, ...]:
        return (
            WorkflowRecord("duplicate", tenant_id, "RECEIVED"),
            WorkflowRecord("duplicate", tenant_id, "RECEIVED"),
            WorkflowRecord("conflict", tenant_id, "RECEIVED"),
            WorkflowRecord("conflict", "tenant-b", "RECEIVED"),
            WorkflowRecord("unique", tenant_id, "RECEIVED"),
        )

    monkeypatch.setattr(FixtureWorkflowReader, "list_for_tenant", records)
    status, _, payload = call(rt.api, "GET", "/v1/workflows", "alice")
    assert status == 200
    assert payload["workflows"] == [{"workflow_id": "unique", "status": "RECEIVED"}]


@pytest.mark.parametrize("copies", [1, 2, 3])
def test_duplicated_foreign_records_are_indistinguishable_from_missing(
    rt: SecurityRuntime, monkeypatch: pytest.MonkeyPatch, copies: int
) -> None:
    """A corrupted source returning foreign duplicates must still look 404."""

    def foreign_targets(
        inventory: FixtureResourceInventory, tenant_id: str, resource_id: str
    ) -> tuple[InventoryRecord, ...]:
        record = InventoryRecord(
            resource_id, "tenant-b", "service", "production", "src", 1, FIXTURE_NOW
        )
        return (record,) * copies

    def foreign_workflows(
        reader: FixtureWorkflowReader, tenant_id: str, workflow_id: str
    ) -> tuple[WorkflowRecord, ...]:
        return (WorkflowRecord(workflow_id, "tenant-b", "RECEIVED"),) * copies

    monkeypatch.setattr(FixtureResourceInventory, "resolve", foreign_targets)
    monkeypatch.setattr(FixtureWorkflowReader, "find", foreign_workflows)
    missing = {"mode": "deterministic", "error": "not_found"}
    target = call(rt.api, "POST", "/v1/target-checks", "alice", {"resource_id": "x-1"})
    workflow = call(rt.api, "GET", "/v1/workflows/wf-x-1", "alice")
    assert (target[0], target[2]) == (workflow[0], workflow[2]) == (404, missing)


def test_internal_errors_are_sanitized(
    rt: SecurityRuntime, monkeypatch: pytest.MonkeyPatch
) -> None:
    def boom(*args: object, **kwargs: object) -> WorkflowRecord:
        raise RuntimeError("canary-internal-detail")

    monkeypatch.setattr(rt.operations, "read_workflow", boom)
    status, _, payload = call(rt.api, "GET", "/v1/workflows/wf-a-001", "alice")
    assert (status, payload) == (
        500,
        {"mode": "deterministic", "error": "internal_error"},
    )


def test_workflow_source_outage_is_503(
    rt: SecurityRuntime, monkeypatch: pytest.MonkeyPatch
) -> None:
    def down(self: FixtureWorkflowReader, tenant_id: str) -> tuple[WorkflowRecord, ...]:
        raise OSError("canary-store-detail")

    monkeypatch.setattr(FixtureWorkflowReader, "list_for_tenant", down)
    status, _, payload = call(rt.api, "GET", "/v1/workflows", "alice")
    assert (status, payload["error"]) == (503, "operation_unavailable")


def test_demo_exercises_real_decisions_and_is_reproducible(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    first, second = tmp_path / "a.json", tmp_path / "b.json"
    assert run(first) and run(second)
    assert first.read_bytes() == second.read_bytes()
    data = json.loads(first.read_text(encoding="utf-8"))
    assert data["mode"] == "deterministic" and data["profile"] == "local"
    assert "not live" in data["identity"] and "not deployed" in data["evidence_class"]
    results = {item["case"]: item for item in data["results"]}
    assert set(results) == {case.name for case in CASES}
    assert all(item["matched_expectation"] for item in results.values())
    allows = [r for r in results.values() if r["decision"] == "ALLOW"]
    assert {r["case"] for r in allows} == {
        "allow_human_operator_read",
        "allow_service_target_check",
        "allow_bounded_admin_grant",
        "allow_independent_approver",
        "allow_admin_audit_read",
    }
    assert results["deny_cross_tenant_read"]["reason"] == "resource_not_found"
    assert results["deny_agent_self_authorization"]["reason"] == "human_only_operation"
    assert results["deny_missing_identity"]["decision"] == "NOT_REACHED"
    out = capsys.readouterr().out
    assert "mode=deterministic" in out and "overall=PASS" in out
