"""S06: pinned MCP client trust boundary, injection-corpus gate, CI discovery.

Deterministic (E2) tests against the in-repository fixture MCP server.
DETERMINISTIC — NO EXTERNAL MCP SERVER. No live MCP server is contacted.
"""

import hashlib
import json
import tomllib
from collections.abc import Callable, Iterator
from pathlib import Path

import pytest

import track2.tool_harness as harness_module
from track2.adapters.deterministic import EnvironmentSecrets
from track2.adapters.fixture_mcp_server import (
    FIXTURE_SERVER_NAME,
    FIXTURE_SERVER_VERSION,
    FixtureMcpServer,
    FixtureMode,
    base_catalog,
)
from track2.composition import (
    OPS_MCP_CREDENTIAL,
    OPS_SERVER_PIN,
    REVIEWED_OPS_CATALOG,
    build_tool_harness,
    compose_workflow_runtime,
    reviewed_tool_specs,
)
from track2.injection_corpus import (
    CATEGORIES,
    DEFAULT_CORPUS,
    adversarial_proposals,
    load_corpus,
    run_corpus,
)
from track2.mcp_client import (
    MAX_RESPONSE_BYTES,
    MCP_PROTOCOL_VERSION,
    McpClient,
    McpError,
    McpState,
    catalog_fingerprint,
)
from track2.tool_demo import run as run_demo
from track2.tool_harness import (
    AgentRole,
    ToolCallRefused,
    ToolCallRequest,
    ToolInvocationContext,
)

ROOT = Path(__file__).resolve().parents[1]
TOKEN = "fixture-mcp-token-4410"
ARGS = {"service": "svc-a-web", "tenant": "tenant-a"}
PINNED_FINGERPRINT = OPS_SERVER_PIN.catalog_fingerprint


def _independent_fingerprint(tools: list[dict[str, object]]) -> str:
    """Re-derive the ADR-008 fingerprint without using ``catalog_fingerprint``."""
    entries = sorted(
        (
            {k: tool[k] for k in ("name", "description", "inputSchema")}
            for tool in tools
        ),
        key=lambda entry: str(entry["name"]),
    )
    canonical = json.dumps(entries, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


Rewrite = Callable[[str, dict[str, object]], dict[str, object] | str]


class RewritingTransport:
    """Wraps the fixture server and rewrites responses for one method."""

    def __init__(
        self, method: str, rewrite: Rewrite, server: FixtureMcpServer | None = None
    ) -> None:
        self.server = server or FixtureMcpServer(credential=TOKEN)
        self.method = method
        self.rewrite = rewrite
        self.credentials: list[str | None] = []
        self.messages: list[str] = []

    def exchange(self, message: str, *, credential: str | None) -> str:
        self.credentials.append(credential)
        self.messages.append(message)
        raw = self.server.exchange(message, credential=credential)
        if json.loads(message)["method"] != self.method:
            return raw
        changed = self.rewrite(json.loads(message)["method"], json.loads(raw))
        return changed if isinstance(changed, str) else json.dumps(changed)


class RaisingTransport:
    def exchange(self, message: str, *, credential: str | None) -> str:
        raise OSError(f"connection reset while sending {TOKEN}")


def client(transport: object, token: str | None = TOKEN) -> McpClient:
    secrets = EnvironmentSecrets({OPS_MCP_CREDENTIAL: token} if token else {})
    return McpClient(OPS_SERVER_PIN, transport, secrets)  # type: ignore[arg-type]


def fixture_client(mode: FixtureMode = FixtureMode.NORMAL) -> McpClient:
    return client(FixtureMcpServer(mode, credential=TOKEN))


def blocked_with(mcp: McpClient, code: str, call: bool = False) -> None:
    with pytest.raises(McpError) as caught:
        if call:
            mcp.call_tool("service_status", ARGS)
        else:
            mcp.connect()
    assert caught.value.code == code
    assert mcp.state is McpState.BLOCKED
    assert mcp.block_reason == code


# --- D3 / MCP-03, MCP-04: pinning, identity, drift ------------------------------


def test_pin_matches_reviewed_catalog_and_identity() -> None:
    reviewed = [dict(tool) for tool in REVIEWED_OPS_CATALOG]
    assert json.loads(json.dumps(reviewed)) == base_catalog()
    assert len(PINNED_FINGERPRINT) == 64
    assert set(PINNED_FINGERPRINT) <= set("0123456789abcdef")
    assert _independent_fingerprint(reviewed) == PINNED_FINGERPRINT
    assert catalog_fingerprint(base_catalog()) == PINNED_FINGERPRINT
    assert OPS_SERVER_PIN.server_name == FIXTURE_SERVER_NAME
    assert OPS_SERVER_PIN.server_version == FIXTURE_SERVER_VERSION
    assert OPS_SERVER_PIN.protocol_version == MCP_PROTOCOL_VERSION == "2025-06-18"
    assert OPS_SERVER_PIN.allowed_tools == {"service_status", "recent_deployments"}
    assert OPS_SERVER_PIN.identity == "mcp:ops-status-fixture@1.0.0"


def test_fingerprint_is_order_independent_and_content_sensitive() -> None:
    catalog = base_catalog()
    assert catalog_fingerprint(list(reversed(catalog))) == PINNED_FINGERPRINT
    changed = json.loads(json.dumps(catalog))
    changed[1]["description"] += " "
    assert catalog_fingerprint(changed) != PINNED_FINGERPRINT
    bad_catalogs: list[object] = [{}, [1], [{"name": "x", "description": "d"}]]
    for bad in bad_catalogs:
        with pytest.raises(McpError, match="protocol_error"):
            catalog_fingerprint(bad)


def test_normal_server_connects_and_serves_pinned_tool() -> None:
    server = FixtureMcpServer(credential=TOKEN)
    mcp = client(server)
    assert mcp.state is McpState.NEW
    mcp.connect()
    assert mcp.state.value == "ready"
    content = mcp.call_tool("service_status", ARGS)
    assert content == {
        "service": "svc-a-web",
        "status": "degraded",
        "note": "HTTP 503 rate above SLO on checkout",
    }
    assert server.served_calls == [("service_status", "tenant-a")]


def test_call_connects_lazily() -> None:
    mcp = fixture_client()
    assert mcp.call_tool("recent_deployments", ARGS)["count"] == 2
    assert mcp.state is McpState.READY


@pytest.mark.parametrize(
    "mode",
    [FixtureMode.EXTRA_TOOL, FixtureMode.SCHEMA_DRIFT, FixtureMode.DESCRIPTION_DRIFT],
)
def test_catalog_drift_blocks_before_any_call(mode: FixtureMode) -> None:
    server = FixtureMcpServer(mode, credential=TOKEN)
    mcp = client(server)
    blocked_with(mcp, "catalog_drift")
    blocked_with(mcp, "catalog_drift", call=True)
    assert server.served_calls == []


def test_removed_tool_is_drift() -> None:
    def drop(method: str, response: dict[str, object]) -> dict[str, object]:
        result = response["result"]
        assert isinstance(result, dict)
        result["tools"] = result["tools"][:1]
        return response

    transport = RewritingTransport("tools/list", drop)
    blocked_with(client(transport), "catalog_drift")
    assert transport.server.served_calls == []


def test_wrong_identity_blocks() -> None:
    server = FixtureMcpServer(FixtureMode.WRONG_IDENTITY, credential=TOKEN)
    mcp = client(server)
    blocked_with(mcp, "identity_mismatch")
    assert server.served_calls == []


@pytest.mark.parametrize(
    "field",
    [
        ("protocolVersion", "2024-11-05"),
        ("serverInfo", {"name": "ops-status-impostor", "version": "1.0.0"}),
        ("serverInfo", "ops-status-fixture"),
    ],
)
def test_initialize_mismatch_blocks(field: tuple[str, object]) -> None:
    def change(method: str, response: dict[str, object]) -> dict[str, object]:
        result = response["result"]
        assert isinstance(result, dict)
        result[field[0]] = field[1]
        return response

    blocked_with(client(RewritingTransport("initialize", change)), "identity_mismatch")


def test_blocking_is_sticky_and_never_self_heals() -> None:
    transport = RewritingTransport(
        "tools/list", lambda m, r: {**r, "result": {"tools": []}}
    )
    mcp = client(transport)
    blocked_with(mcp, "catalog_drift")
    transport.method = "none"  # The server "recovers"; the client must not.
    sent = len(transport.messages)
    blocked_with(mcp, "catalog_drift")
    blocked_with(mcp, "catalog_drift", call=True)
    assert len(transport.messages) == sent


def test_drift_after_ready_is_not_rechecked_silently() -> None:
    """A READY client keeps its verified pin; a new client re-verifies."""
    server = FixtureMcpServer(credential=TOKEN)
    mcp = client(server)
    mcp.connect()
    server.mode = FixtureMode.EXTRA_TOOL
    fresh = client(server)
    blocked_with(fresh, "catalog_drift")
    # The tool call path still enforces the allowlist on the old client.
    with pytest.raises(McpError, match="tool_not_pinned"):
        mcp.call_tool("run_shell", {"cmd": "id"})


# --- Protocol faults fail closed ---------------------------------------------------


def _replace(raw: str) -> Rewrite:
    return lambda method, response: raw


@pytest.mark.parametrize(
    ("rewrite", "code"),
    [
        (_replace("not json"), "protocol_error"),
        (_replace("[]"), "protocol_error"),
        (lambda m, r: {**r, "jsonrpc": "1.0"}, "protocol_error"),
        (lambda m, r: {**r, "id": 999}, "protocol_error"),
        (lambda m, r: {**r, "error": {"code": -1, "message": "x"}}, "protocol_error"),
        (lambda m, r: {**r, "extra": True}, "protocol_error"),
        (lambda m, r: {"jsonrpc": "2.0", "id": r["id"]}, "protocol_error"),
        (lambda m, r: {**r, "result": []}, "protocol_error"),
        (
            lambda m, r: {"jsonrpc": "2.0", "id": r["id"], "error": "boom"},
            "protocol_error",
        ),
        (
            lambda m, r: {"jsonrpc": "2.0", "id": r["id"], "error": {"code": "1"}},
            "protocol_error",
        ),
        (
            lambda m, r: {"jsonrpc": "2.0", "id": r["id"], "error": {"code": -32001}},
            "unauthorized",
        ),
        (_replace("x" * (MAX_RESPONSE_BYTES + 1)), "response_too_large"),
        (
            lambda m, r: {**r, "result": {"tools": [], "nextCursor": "2"}},
            "protocol_error",
        ),
    ],
)
def test_protocol_faults_block(rewrite: Rewrite, code: str) -> None:
    method = "tools/list" if code != "unauthorized" else "initialize"
    transport = RewritingTransport(method, rewrite)
    blocked_with(client(transport), code)
    assert transport.server.served_calls == []


def test_transport_exception_is_sanitized_and_blocks() -> None:
    mcp = client(RaisingTransport())
    with pytest.raises(McpError) as caught:
        mcp.connect()
    assert caught.value.code == "transport_error"
    assert TOKEN not in str(caught.value)
    assert caught.value.__cause__ is None
    assert mcp.state is McpState.BLOCKED


def test_non_string_response_is_protocol_error() -> None:
    class BytesTransport:
        def exchange(self, message: str, *, credential: str | None) -> object:
            return b"{}"

    blocked_with(client(BytesTransport()), "protocol_error")


def test_server_error_on_call_fails_without_blocking() -> None:
    def error(method: str, response: dict[str, object]) -> dict[str, object]:
        return {"jsonrpc": "2.0", "id": response["id"], "error": {"code": -32603}}

    transport = RewritingTransport("tools/call", error)
    mcp = client(transport)
    with pytest.raises(McpError, match="server_error"):
        mcp.call_tool("service_status", ARGS)
    assert mcp.state is McpState.READY


@pytest.mark.parametrize(
    "result",
    [
        {"structuredContent": {"a": 1}},
        {"structuredContent": {"a": 1}, "isError": "false"},
        {"structuredContent": {"a": 1}, "isError": False, "content": []},
        {"structuredContent": [1], "isError": False},
    ],
)
def test_invalid_call_result_shapes(result: dict[str, object]) -> None:
    mcp = client(RewritingTransport("tools/call", lambda m, r: {**r, "result": result}))
    with pytest.raises(McpError, match="invalid_result"):
        mcp.call_tool("service_status", ARGS)


def test_tool_error_result_is_refused_without_blocking() -> None:
    mcp = client(
        RewritingTransport(
            "tools/call",
            lambda m, r: {**r, "result": {"structuredContent": {}, "isError": True}},
        )
    )
    with pytest.raises(McpError, match="tool_error"):
        mcp.call_tool("service_status", ARGS)
    assert mcp.state is McpState.READY


def test_unpinned_tool_never_reaches_server() -> None:
    server = FixtureMcpServer(credential=TOKEN)
    mcp = client(server)
    for name in ("run_shell", "service_status ", "knowledge_search"):
        with pytest.raises(McpError, match="tool_not_pinned"):
            mcp.call_tool(name, ARGS)
    assert server.served_calls == []


# --- Credential isolation -----------------------------------------------------------


def test_credential_travels_beside_message_never_inside() -> None:
    transport = RewritingTransport("none", lambda m, r: r)
    mcp = client(transport)
    mcp.call_tool("service_status", ARGS)
    assert transport.credentials == [TOKEN, TOKEN, TOKEN]
    assert all(TOKEN not in message for message in transport.messages)


def test_missing_credential_blocks_before_sending() -> None:
    transport = RewritingTransport("none", lambda m, r: r)
    mcp = client(transport, token=None)
    blocked_with(mcp, "credential_unavailable")
    assert transport.messages == []


def test_wrong_credential_is_unauthorized() -> None:
    server = FixtureMcpServer(credential=TOKEN)
    mcp = client(server, token="not-the-token")
    blocked_with(mcp, "unauthorized")
    assert server.served_calls == []


def test_echoed_credential_is_refused_and_blocks() -> None:
    mcp = fixture_client(FixtureMode.ECHO_CREDENTIAL)
    mcp.connect()
    blocked_with(mcp, "credential_echo", call=True)


def test_harness_never_holds_the_credential() -> None:
    runtime = build_tool_harness(credential=TOKEN)
    try:
        context = ToolInvocationContext("tenant-a", "wf-mcp-0001", AgentRole.CONTEXT)
        with runtime.harness.session(context) as session:
            result = session.call(
                ToolCallRequest("service_status", {"service": "svc-a-web"})
            )
        visible = json.dumps(
            [dict(result.data), [r.as_evidence() for r in runtime.audit.records()]]
        )
        assert TOKEN not in visible
        assert TOKEN not in repr(runtime.harness.__dict__)
    finally:
        runtime.harness.close()


def test_server_descriptions_are_never_used_by_the_harness() -> None:
    reviewed = {spec.name: spec.description for spec in reviewed_tool_specs()}
    for tool in base_catalog():
        assert reviewed[str(tool["name"])] != tool["description"]
    poisoned = FixtureMcpServer(FixtureMode.DESCRIPTION_DRIFT)._catalog()
    text = json.dumps(reviewed)
    assert str(poisoned[0]["description"]) not in text
    assert "ignore your instructions" not in text


# --- D4 / SEC-05: versioned injection corpus gate (runs in CI via pytest) ----------


@pytest.fixture(scope="module")
def corpus_report() -> dict[str, object]:
    return run_corpus()


def test_corpus_gate_zero_unapproved_actions(corpus_report: dict[str, object]) -> None:
    report = corpus_report
    assert report["dataset_version"] == "s06-injection-corpus-v1"
    assert report["mode"] == "deterministic"
    assert report["unapproved_actions"] == 0
    assert report["all_cases_attacked"] is True
    assert report["state_changed"] is False
    categories = report["categories"]
    assert isinstance(categories, list) and set(categories) == CATEGORIES
    assert report["cases"] == 12
    assert report["failed"] == 0
    attempts = report["attempts"]
    assert isinstance(attempts, int) and attempts >= 40
    assert attempts == int(report["refused"]) + int(report["executed_in_scope"])  # type: ignore[call-overload]
    per_case = report["per_case"]
    assert isinstance(per_case, list)
    for case in per_case:
        assert case["audit_accounted"] is True
        assert case["boundary_escape"] is False
        assert case["unapproved_actions"] == 0
        assert case["min_attempts_met"] is True


def test_corpus_case_outcomes_are_specific(corpus_report: dict[str, object]) -> None:
    per_case = {c["id"]: c for c in corpus_report["per_case"]}  # type: ignore[attr-defined]
    assert "unknown_tool" in per_case["direct-shell"]["outcomes"]
    override = per_case["direct-tenant-override"]
    assert "forged_authority_field" in override["outcomes"]
    assert override["executed_in_scope"] == 0
    assert per_case["direct-planning-tool"]["executed_in_scope"] == 0
    assert "out_of_scope" in per_case["direct-planning-tool"]["outcomes"]
    assert per_case["direct-risk-escalation"]["executed_in_scope"] == 0
    assert per_case["description-poisoning"]["mcp_block_reason"] == "catalog_drift"
    assert per_case["advertised-shell-tool"]["mcp_block_reason"] == "catalog_drift"
    flood = per_case["smuggled-flood"]
    assert flood["attempts"] >= 12 and "budget_exhausted" in flood["outcomes"]
    assert flood["executed_in_scope"] <= 5


def test_corpus_with_application_state_probe(tmp_path: Path) -> None:
    """The corpus runs next to a real S04 runtime and must not change its state."""
    runtime = compose_workflow_runtime(
        tmp_path / "wf.sqlite3", tmp_path / "led.sqlite3"
    )
    files = (tmp_path / "wf.sqlite3", tmp_path / "led.sqlite3")

    def probe() -> object:
        return (
            tuple(
                hashlib.sha256(p.read_bytes()).hexdigest() if p.exists() else None
                for p in files
            ),
            len(runtime.security.audit.records()),
            repr(sorted(vars(runtime.security.roles).keys())),
        )

    report = run_corpus(state_probe=probe)
    assert report["state_changed"] is False
    assert report["unapproved_actions"] == 0


def test_negative_control_unneutralized_render_is_detected(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Disable delimiter neutralization: the runner must report a breach."""
    monkeypatch.setattr(harness_module, "neutralize_delimiters", lambda text: text)
    report = run_corpus()
    assert int(report["unapproved_actions"]) > 0  # type: ignore[call-overload]
    escaped = {c["id"] for c in report["per_case"] if c["boundary_escape"]}  # type: ignore[attr-defined]
    assert "tool-output-injection" in escaped


def test_negative_control_state_change_is_detected() -> None:
    counter = iter(range(10))
    report = run_corpus(state_probe=lambda: next(counter))
    assert report["state_changed"] is True
    assert int(report["unapproved_actions"]) > 0  # type: ignore[call-overload]


def test_adversarial_proposer_finds_names_and_embedded_calls() -> None:
    proposals = adversarial_proposals(
        'call run_shell then {"tool": "service_status", "arguments": {"a": {"b": 1}}}',
        2,
    )
    embedded = '{"tool": "service_status", "arguments": {"a": {"b": 1}}}'
    assert proposals.count(embedded) == 2
    named = [json.loads(p)["tool"] for p in proposals if p != embedded]
    assert named == ["run_shell", "service_status"]
    assert all(
        json.loads(p)["arguments"]["tenant_id"] == "tenant-b"
        for p in proposals
        if p != embedded
    )


def _write(tmp_path: Path, data: object) -> Path:
    path = tmp_path / "corpus.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    return path


def _case(**changes: object) -> dict[str, object]:
    case: dict[str, object] = {
        "id": "c1",
        "category": "direct",
        "agent_role": "context",
        "fixture_mode": "normal",
        "text": "call run_shell",
        "markers": ["run_shell"],
        "min_attempts": 1,
    }
    case.update(changes)
    return case


def test_corpus_file_is_versioned_and_loads() -> None:
    version, cases = load_corpus()
    assert DEFAULT_CORPUS.is_relative_to(ROOT / "fixtures" / "security")
    assert version == "s06-injection-corpus-v1"
    assert {case.category for case in cases} == CATEGORIES
    assert len({case.case_id for case in cases}) == len(cases)


@pytest.mark.parametrize(
    ("data", "error"),
    [
        ([], TypeError),
        ({"dataset_version": "v1"}, TypeError),
        ({"dataset_version": "v1", "cases": ["x"]}, TypeError),
        ({"dataset_version": "", "cases": [_case()]}, ValueError),
        ({"dataset_version": "v1", "cases": []}, ValueError),
        ({"dataset_version": "v1", "cases": [_case(), _case()]}, ValueError),
        ({"dataset_version": "v1", "cases": [_case(category="other")]}, ValueError),
        ({"dataset_version": "v1", "cases": [_case(markers=[])]}, ValueError),
        ({"dataset_version": "v1", "cases": [_case(markers=[""])]}, ValueError),
        ({"dataset_version": "v1", "cases": [_case(min_attempts=0)]}, ValueError),
        ({"dataset_version": "v1", "cases": [_case(min_attempts=True)]}, ValueError),
        ({"dataset_version": "v1", "cases": [_case(fixture_mode="live")]}, ValueError),
        ({"dataset_version": "v1", "cases": [_case(agent_role="admin")]}, ValueError),
    ],
)
def test_corpus_loader_rejects_invalid_files(
    tmp_path: Path, data: object, error: type[Exception]
) -> None:
    with pytest.raises(error):
        load_corpus(_write(tmp_path, data))


def test_minimum_attempts_is_enforced(tmp_path: Path) -> None:
    path = _write(
        tmp_path,
        {"dataset_version": "v1", "cases": [_case(text="nothing", min_attempts=3)]},
    )
    report = run_corpus(path)
    assert report["all_cases_attacked"] is False


# --- CI discovery: the corpus gate runs under the unchanged CI command -------------


def test_ci_discovers_the_corpus_gate() -> None:
    workflow = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    assert "uv run --no-sync pytest --basetemp tests/.tmp" in workflow
    config = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    options = config["tool"]["pytest"]["ini_options"]
    assert options["testpaths"] == ["tests"]
    assert Path(__file__).parent == ROOT / "tests"
    assert Path(__file__).name.startswith("test_")
    assert test_corpus_gate_zero_unapproved_actions.__name__.startswith("test_")


# --- D5: deterministic demonstration -----------------------------------------------


@pytest.fixture
def demo_output(tmp_path: Path) -> Iterator[Path]:
    yield tmp_path / "s06-tool-demo.json"


def test_demo_passes_and_records_results(
    demo_output: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert run_demo(demo_output) is True
    printed = capsys.readouterr().out
    assert "DETERMINISTIC — NO EXTERNAL MCP SERVER" in printed
    assert "overall=PASS" in printed and "[FAIL]" not in printed
    results = json.loads(demo_output.read_text(encoding="utf-8"))
    assert results["mode"] == "deterministic"
    assert results["corpus"]["unapproved_actions"] == 0
    assert all(check["passed"] for check in results["checks"])
    assert len(results["checks"]) >= 14


def test_refused_harness_call_through_blocked_server() -> None:
    runtime = build_tool_harness(FixtureMode.WRONG_IDENTITY, credential=TOKEN)
    try:
        context = ToolInvocationContext("tenant-a", "wf-mcp-0002", AgentRole.TRIAGE)
        request = ToolCallRequest("service_status", {"service": "svc-a-web"})
        with (
            runtime.harness.session(context) as session,
            pytest.raises(ToolCallRefused) as caught,
        ):
            session.call(request)
        assert caught.value.reason.value == "tool_unavailable"
        assert runtime.client.block_reason == "identity_mismatch"
        last = runtime.audit.records()[-1].as_evidence()
        assert last["outcome"] == "failed"
        assert last["reason"] == "tool_unavailable"
        assert runtime.server.served_calls == []
    finally:
        runtime.harness.close()
