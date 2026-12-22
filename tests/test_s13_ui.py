"""S13 Streamlit UI: import boundary, views, refusals, canary, demo (ADR-011)."""

import ast
import hashlib
import json
from collections.abc import Iterator
from dataclasses import replace
from pathlib import Path
from typing import cast
from wsgiref.types import WSGIEnvironment

import pytest
from streamlit.testing.v1 import AppTest

from track2 import ui_demo
from track2.api import ApiApp
from track2.client import ApiClient, ApiError, ApprovalRequestView
from track2.identity import VerifiedPrincipal
from track2.local_run import LABEL
from track2.ui_demo import (
    CANARY,
    UiHarness,
    contains_canary,
    errors,
    open_workflow,
    rendered_text,
    select_identity,
)

ROOT = Path(__file__).resolve().parents[1]
UI_SOURCE = ROOT / "ui" / "app.py"
ALLOWED_IMPORTS = {
    "base64",
    "os",
    "pathlib",
    "collections.abc",
    "streamlit",
    "track2.client",
    "track2.contracts",
}


def imported(path: Path) -> set[str]:
    names: set[str] = set()
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        if isinstance(node, ast.ImportFrom):
            names.add(node.module or "")
        elif isinstance(node, ast.Import):
            names.update(alias.name for alias in node.names)
    return names


def test_ui_imports_only_the_client_and_contracts() -> None:
    assert imported(UI_SOURCE) <= ALLOWED_IMPORTS
    for name in imported(UI_SOURCE):
        assert not name.startswith(("track2.adapters", "track2.agents", "requests"))
    assert not any(
        n.startswith("track2") and n not in {"track2.client", "track2.contracts"}
        for n in imported(UI_SOURCE)
    )


def test_ui_package_holds_only_the_app() -> None:
    assert sorted(p.name for p in (ROOT / "ui").glob("*.py")) == ["app.py"]


def _code_words(path: Path) -> set[str]:
    """Identifiers, attributes, and string literals (docstrings excluded)."""
    tree = ast.parse(path.read_text(encoding="utf-8"))
    docstrings = {
        id(node.body[0].value)
        for node in ast.walk(tree)
        if isinstance(node, (ast.Module, ast.FunctionDef))
        and node.body
        and isinstance(node.body[0], ast.Expr)
        and isinstance(node.body[0].value, ast.Constant)
    }
    words: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Name):
            words.add(node.id)
        elif isinstance(node, ast.Attribute):
            words.add(node.attr)
        elif (
            isinstance(node, ast.Constant)
            and isinstance(node.value, str)
            and id(node) not in docstrings
        ):
            words.add(node.value.lower())
    return words


def test_ui_has_no_authorization_or_transition_logic() -> None:
    words = _code_words(UI_SOURCE)
    for banned in (
        "operator",
        "approver",
        "viewer",
        "admin",
        "Role",
        "Operation",
        "InvalidTransition",
        "WorkflowState",
        "TRANSITIONS",
    ):
        assert banned not in words, banned
    source = UI_SOURCE.read_text(encoding="utf-8")
    assert "st.secrets" not in source and "os.environ[" not in source


@pytest.fixture(scope="module")
def harness(tmp_path_factory: pytest.TempPathFactory) -> Iterator[UiHarness]:
    built = UiHarness(tmp_path_factory.mktemp("s13-ui"))
    yield built
    built.close()


def test_banner_views_and_no_mode_control(harness: UiHarness) -> None:
    app = harness.app()
    assert not app.exception
    assert any(LABEL in str(i.value) for i in app.info)
    labels = [w.label.lower() for w in (*app.selectbox, *app.button, *app.radio)]
    assert not any("live" in label or "mode" in label for label in labels)
    app = open_workflow(app, harness.workflow_ids[0])
    text = rendered_text(app)
    assert "kb://runbooks/payments-api-503" in text and "E1" in text
    assert "restart_service" in text and "approval_required" in text


def test_viewer_sees_server_refusal_and_state_is_unchanged(harness: UiHarness) -> None:
    app = open_workflow(select_identity(harness.app(), "vera"), harness.workflow_ids[0])
    app.button(key="approve").click().run()
    assert any("403" in m and "forbidden" in m for m in errors(app))
    assert harness.client("alice").review(harness.workflow_ids[0]).workflow[
        "state"
    ] == ("AWAITING_APPROVAL")


def test_tenant_b_sees_nothing(harness: UiHarness) -> None:
    app = select_identity(harness.app(), "bob")
    assert all(len(t.value) == 0 for t in app.dataframe)
    assert harness.workflow_ids[0] not in rendered_text(app)


def test_reject_flow_and_audit(harness: UiHarness) -> None:
    wf = harness.workflow_ids[1]
    app = open_workflow(select_identity(harness.app(), "ari"), wf)
    app.button(key="reject").click().run()
    assert any("accepted reject" in str(s.value) for s in app.success)
    assert harness.wait_for(wf, "REJECTED")
    audit = rendered_text(open_workflow(select_identity(harness.app(), "ari"), wf))
    assert "REJECTED" in audit


def test_canary_scanner_has_a_positive_control(harness: UiHarness) -> None:
    assert contains_canary("x" + CANARY + "y")
    assert not contains_canary("\n".join(harness.payloads))
    assert not contains_canary(rendered_text(harness.app()))


def test_compensation_approval_through_the_ui(tmp_path: Path) -> None:
    built = UiHarness(tmp_path / "comp", faults=("false_success",))
    try:
        wf = built.workflow_ids[1]
        app = open_workflow(select_identity(built.app(), "avery"), wf)
        app.button(key="approve").click().run()
        assert built.wait_for(wf, "AWAITING_COMPENSATION_APPROVAL", "avery")
        app = open_workflow(select_identity(built.app(), "avery"), wf)
        app.button(key="approve").click().run()
        assert any("accepted approve" in str(s.value) for s in app.success)
        assert built.wait_for(wf, "COMPENSATED", "avery")
    finally:
        built.close()


def test_demo_passes_and_writes_labeled_results(tmp_path: Path) -> None:
    output = tmp_path / "smoke" / "s13-ui-smoke.json"
    assert ui_demo.run(output, runtime_dir=tmp_path / "work") is True
    results = json.loads(output.read_text(encoding="utf-8"))
    assert results["overall"] == "PASS" and results["mode"] == "deterministic"
    assert results["label"] == LABEL
    assert results["normalized_digest"] == ui_demo.normalized_digest(results)
    assert (output.parent / ui_demo.SUMMARY_NAME).exists()


@pytest.mark.parametrize("existing", ["result", "summary"])
def test_demo_refuses_existing_evidence_before_starting(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, existing: str
) -> None:
    output = tmp_path / "result.json"
    summary = tmp_path / ui_demo.SUMMARY_NAME
    preserved = output if existing == "result" else summary
    preserved.write_bytes(b"historical evidence")

    def forbidden(*args: object, **kwargs: object) -> None:
        pytest.fail("must refuse before starting the runtime")

    monkeypatch.setattr(ui_demo, "UiHarness", forbidden)
    with pytest.raises(FileExistsError):
        ui_demo.run(output)
    assert preserved.read_bytes() == b"historical evidence"
    assert not (summary if existing == "result" else output).exists()


@pytest.mark.parametrize("compensation", [False, True])
def test_decision_uses_the_previously_displayed_binding(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, compensation: bool
) -> None:
    built = UiHarness(
        tmp_path / "binding", faults=("false_success",) if compensation else ()
    )
    try:
        wf = built.workflow_ids[1] if compensation else built.workflow_ids[0]
        app = open_workflow(select_identity(built.app(), "avery"), wf)
        if compensation:
            app.button(key="approve").click().run()
            assert built.wait_for(wf, "AWAITING_COMPENSATION_APPROVAL", "avery")
            app = open_workflow(select_identity(built.app(), "avery"), wf)
        method = "compensation_request" if compensation else "approval_request"
        read_request = getattr(ApiClient, method)
        displayed = read_request(built.client("avery"), wf)
        sent: list[ApprovalRequestView] = []
        decide_method = "decide_compensation" if compensation else "decide"
        decide = getattr(ApiClient, decide_method)

        def changed(self: ApiClient, workflow_id: str) -> ApprovalRequestView:
            return replace(
                cast(ApprovalRequestView, read_request(self, workflow_id)),
                plan_hash="b" * 64,
            )

        def capture(
            self: ApiClient,
            workflow_id: str,
            decision: str,
            request: ApprovalRequestView,
        ) -> object:
            sent.append(request)
            return decide(self, workflow_id, decision, request)

        monkeypatch.setattr(ApiClient, method, changed)
        monkeypatch.setattr(ApiClient, decide_method, capture)
        app.button(key="approve").click().run()
        assert sent == [displayed]
        assert any("accepted approve" in str(s.value) for s in app.success)
    finally:
        built.close()


# SHA-256 of the approved Module 10 artwork.
BRAND_ASSETS = {
    "brand-header.png": (
        "bdd3afff4bf1d944229f610c9fb2e308ce83cc6cde97d681cb7151fd9f97161b"  # pragma: allowlist secret
    ),
    "ad-astra-logo.png": (
        "6cf855e6f7d2d5155c54475a03c487b3f138cf6c47acb93d2edb0dbcada9f638"  # pragma: allowlist secret
    ),
    "favicon.png": "6c3af6864a10a6f465dc9b106bfd6e6dbf157eeacb74049b394e102895467e87",  # pragma: allowlist secret
}
AUTHOR_LINKS = (
    "https://github.com/dmortalla/dm-aiep-capstone-track-02",
    "https://www.linkedin.com/in/darrell-mortalla-77857012a",
    "https://dmortalla.dev",
)


def assert_branded(app: AppTest) -> None:
    text = rendered_text(app)
    for needle in (
        "Developed from Techademy AI Engineering program requirements.",
        "Darrell Mortalla",
        "Independent AI Engineering",
        *AUTHOR_LINKS,
    ):
        assert needle in text, needle


def test_brand_assets_are_canonical_and_packaged() -> None:
    for name, digest in BRAND_ASSETS.items():
        data = (ROOT / "ui" / "assets" / name).read_bytes()
        assert hashlib.sha256(data).hexdigest() == digest, name
    assert (ROOT / "ui" / ".streamlit" / "config.toml").is_file()
    assert "COPY ui ./ui" in (ROOT / "Dockerfile").read_text(encoding="utf-8")


def test_controls_are_on_the_main_page_without_a_sidebar(
    harness: UiHarness, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Later harnesses repoint the variable; pin it to this server.
    monkeypatch.setenv("TRACK2_API_URL", harness.base_url)
    assert "sidebar" not in UI_SOURCE.read_text(encoding="utf-8")
    app = select_identity(harness.app(), "vera")
    assert not app.sidebar.children
    principal = harness.client("vera").me().principal_id
    assert any(principal in str(c.value) for c in app.caption)
    app = app.button(key="refresh").click().run()
    assert not app.exception and not app.sidebar.children
    assert app.selectbox(key="identity").value == "vera"
    assert any(LABEL in str(i.value) for i in app.info)
    assert_branded(app)


def test_unreachable_api_keeps_the_warning_and_footer(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("TRACK2_API_URL", "http://127.0.0.1:1")
    app = AppTest.from_file(str(UI_SOURCE), default_timeout=30).run()
    assert not app.exception
    assert any("MODE: UNKNOWN" in str(w.value) for w in app.warning)
    assert any("not reachable" in m for m in errors(app))
    assert not app.dataframe
    assert app.selectbox(key="identity") and app.button(key="refresh")
    assert_branded(app)


@pytest.mark.parametrize("failure", ["lost", "http_500"])
@pytest.mark.parametrize("compensation", [False, True])
def test_applied_decision_lost_response_reconciles_without_retry(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    compensation: bool,
    failure: str,
) -> None:
    built = UiHarness(
        tmp_path / "ambiguous", faults=("false_success",) if compensation else ()
    )
    try:
        wf = built.workflow_ids[1] if compensation else built.workflow_ids[0]
        app = open_workflow(select_identity(built.app(), "avery"), wf)
        if compensation:
            app.button(key="approve").click().run()
            assert built.wait_for(wf, "AWAITING_COMPENSATION_APPROVAL", "avery")
            app = open_workflow(select_identity(built.app(), "avery"), wf)
        method = "decide_compensation" if compensation else "decide"
        original = getattr(ApiClient, method)
        original_me = ApiClient.me
        calls: list[ApprovalRequestView] = []
        fail_read = [False]

        handle_request = ApiApp._handle
        faulted: list[int] = []

        def applied_then_fault(
            self: ApiApp, environ: WSGIEnvironment, caller: list[VerifiedPrincipal]
        ) -> object:
            status, payload = handle_request(self, environ, caller)
            if environ["REQUEST_METHOD"] == "POST":
                faulted.append(status)
                raise RuntimeError("simulated fault after the decision was applied")
            return status, payload

        def lost(
            self: ApiClient,
            workflow_id: str,
            decision: str,
            request: ApprovalRequestView,
        ) -> object:
            calls.append(request)
            if failure == "http_500":
                # The server applies the decision, then really answers 500.
                with monkeypatch.context() as patch:
                    patch.setattr(ApiApp, "_handle", applied_then_fault)
                    return original(self, workflow_id, decision, request)
            original(self, workflow_id, decision, request)
            fail_read[0] = True
            raise ApiError(0, "unreachable")

        def unavailable_once(self: ApiClient) -> object:
            if fail_read[0]:
                fail_read[0] = False
                raise ApiError(0, "unreachable")
            return original_me(self)

        monkeypatch.setattr(ApiClient, method, lost)
        monkeypatch.setattr(ApiClient, "me", unavailable_once)
        app.button(key="approve").click().run()
        if failure == "lost":
            assert any("MODE: UNKNOWN" in str(w.value) for w in app.warning)
        else:
            assert faulted == [200]
            assert_unknown_outcome(app)
        assert len(calls) == 1
        assert built.wait_for(
            wf, "COMPENSATED" if compensation else "VERIFIED", "avery"
        )
        app.button(key="refresh").click().run()
        assert not app.exception
        assert app.selectbox(key="workflow").value == wf
        if failure == "lost":
            assert_unknown_outcome(app)
        assert not any(b.key == "approve" for b in app.button)
        assert ("COMPENSATED" if compensation else "VERIFIED") in rendered_text(app)
        assert len(calls) == 1
    finally:
        built.close()


def assert_unknown_outcome(app: AppTest) -> None:
    assert any("outcome is unknown" in m and "Refresh" in m for m in errors(app))
    assert not any("Server refused" in m for m in errors(app))


@pytest.mark.parametrize(
    ("status", "code", "compensation"),
    [
        (500, "internal_error", False),
        (503, "operation_unavailable", True),
        (403, "forbidden", False),
        (409, "approval_refused", True),
    ],
)
def test_failed_decision_is_classified_and_submitted_once(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    status: int,
    code: str,
    compensation: bool,
) -> None:
    built = UiHarness(
        tmp_path / "classify", faults=("false_success",) if compensation else ()
    )
    try:
        wf = built.workflow_ids[1] if compensation else built.workflow_ids[0]
        app = open_workflow(select_identity(built.app(), "avery"), wf)
        pending = "AWAITING_APPROVAL"
        if compensation:
            app.button(key="approve").click().run()
            pending = "AWAITING_COMPENSATION_APPROVAL"
            assert built.wait_for(wf, pending, "avery")
            app = open_workflow(select_identity(built.app(), "avery"), wf)
        calls: list[str] = []

        def failing(
            self: ApiClient,
            workflow_id: str,
            decision: str,
            request: ApprovalRequestView,
        ) -> object:
            calls.append(decision)
            raise ApiError(status, code)

        method = "decide_compensation" if compensation else "decide"
        monkeypatch.setattr(ApiClient, method, failing)
        app.button(key="approve").click().run()
        if status >= 500:
            assert_unknown_outcome(app)
        else:
            assert any(
                f"Server refused: HTTP {status} {code}" in m for m in errors(app)
            )
            assert not any("unknown" in m for m in errors(app))
        app.button(key="refresh").click().run()
        assert app.selectbox(key="workflow").value == wf
        assert any(b.key == "approve" for b in app.button)
        assert built.client("avery").review(wf).workflow["state"] == pending
        assert calls == ["approve"]
    finally:
        built.close()


def test_unreadable_approval_request_reports_nothing_submitted(
    harness: UiHarness, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("TRACK2_API_URL", harness.base_url)
    calls: list[object] = []

    def unavailable(self: ApiClient, workflow_id: str) -> object:
        raise ApiError(503, "authorization_unavailable")

    monkeypatch.setattr(ApiClient, "approval_request", unavailable)
    monkeypatch.setattr(ApiClient, "decide", lambda *args: calls.append(args))
    app = open_workflow(
        select_identity(harness.app(), "avery"), harness.workflow_ids[0]
    )
    app.button(key="approve").click().run()
    assert any("No decision was submitted" in m for m in errors(app))
    assert not calls


def test_unreadable_request_blocks_submission_even_with_displayed_binding(
    harness: UiHarness, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("TRACK2_API_URL", harness.base_url)
    wf = harness.workflow_ids[0]
    # The first render displays and retains a valid server binding.
    app = open_workflow(select_identity(harness.app(), "avery"), wf)
    assert not errors(app)
    calls: list[object] = []

    def unavailable(self: ApiClient, workflow_id: str) -> object:
        raise ApiError(503, "authorization_unavailable")

    def capture(
        self: ApiClient,
        workflow_id: str,
        decision: str,
        request: ApprovalRequestView,
    ) -> object:
        calls.append((workflow_id, decision, request))
        raise AssertionError("decision must not be submitted")

    monkeypatch.setattr(ApiClient, "approval_request", unavailable)
    monkeypatch.setattr(ApiClient, "decide", capture)
    app.button(key="approve").click().run()
    assert any("No decision was submitted" in m for m in errors(app))
    assert not calls
    assert not app.exception
    assert harness.client("avery").review(wf).workflow["state"] == "AWAITING_APPROVAL"
