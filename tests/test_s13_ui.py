"""S13 Streamlit UI: import boundary, views, refusals, canary, demo (ADR-011)."""

import ast
import json
import shutil
from collections.abc import Iterator
from dataclasses import replace
from pathlib import Path
from typing import cast

import pytest

from track2 import ui_demo
from track2.client import ApiClient, ApprovalRequestView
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
    "os",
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


def test_demo_passes_and_writes_labeled_results() -> None:
    # Output stays in the git-ignored EVIDENCE folder (it holds a digest).
    out = ROOT / "EVIDENCE" / "s13-test-out"
    shutil.rmtree(out, ignore_errors=True)
    try:
        output = out / "s13-ui-smoke.json"
        assert ui_demo.run(output, runtime_dir=out / "work") is True
        results = json.loads(output.read_text(encoding="utf-8"))
        assert results["overall"] == "PASS" and results["mode"] == "deterministic"
        assert results["label"] == LABEL
        assert results["normalized_digest"] == ui_demo.normalized_digest(results)
        assert (out / ui_demo.SUMMARY_NAME).exists()
    finally:
        shutil.rmtree(out, ignore_errors=True)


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
