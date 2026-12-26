"""Public hosting profile: isolation, safety bounds, and the reviewer flow."""

import tomllib
import urllib.request
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest
import streamlit as st
from streamlit.testing.v1 import AppTest

from track2 import hosted_demo
from track2.client import ApiError
from track2.hosted_demo import (
    INCIDENTS,
    DemoSession,
    HostingRefused,
    SessionPool,
    require_deterministic,
)
from track2.ui_demo import errors, loopback_only, rendered_text

ROOT = Path(__file__).resolve().parents[1]
ENTRY = ROOT / "cloud" / "streamlit_app.py"
TIMEOUT = 60


class Clock:
    def __init__(self) -> None:
        self.now = 0.0

    def __call__(self) -> float:
        return self.now


@pytest.fixture(autouse=True)
def isolated_host(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Path]:
    """Keep session files in the test directory; no HTTP, loopback only."""
    root = tmp_path / "sessions"
    monkeypatch.setenv("TRACK2_DATA_DIR", str(root))
    monkeypatch.delenv("TRACK2_MODE", raising=False)

    def refuse(*args: object, **kwargs: object) -> None:
        raise AssertionError("the hosted profile must not send HTTP requests")

    monkeypatch.setattr(urllib.request.OpenerDirector, "open", refuse)
    st.cache_resource.clear()
    with loopback_only() as guard:
        yield root
    assert guard.refused == 0
    st.cache_resource.clear()


@pytest.fixture
def make_session(tmp_path: Path) -> Iterator[list[DemoSession]]:
    built = [DemoSession(tmp_path / "direct") for _ in range(2)]
    yield built
    for session in built:
        session.close()


def state(session: DemoSession, workflow_id: str) -> object:
    return session.client("alice").review(workflow_id).workflow["state"]


def approve(session: DemoSession, workflow_id: str, handle: str) -> int:
    client = session.client(handle)
    request = client.approval_request(workflow_id)
    return client.decide(workflow_id, "approve", request).status


def visitor() -> AppTest:
    app = AppTest.from_file(str(ENTRY), default_timeout=TIMEOUT).run()
    assert not app.exception
    return app


def submit(app: AppTest, scenario_id: str) -> AppTest:
    app.selectbox(key="incident").select(scenario_id)
    return app.button(key="submit").click().run()


def act_as(app: AppTest, handle: str) -> AppTest:
    return app.selectbox(key="identity").select(handle).run()


def held(app: AppTest) -> DemoSession:
    session = app.session_state["hosted-session"]
    assert isinstance(session, DemoSession)
    return session


def test_visitor_flow_refusal_approval_verification_and_audit() -> None:
    app = visitor()
    text = rendered_text(app)
    assert "Public demonstration" in text and "not sign-in or authentication" in text
    assert not app.dataframe[0].value.shape[0]
    app = submit(app, "s11-restart")
    assert "AWAITING_APPROVAL" in rendered_text(app)
    app = act_as(app, "vera")
    app.button(key="approve").click().run()
    assert any("403" in m and "forbidden" in m for m in errors(app))
    app = act_as(app, "avery")
    app.button(key="approve").click().run()
    assert any("accepted approve" in str(s.value) for s in app.success)
    text = rendered_text(app)
    for expected in ("VERIFIED", "verification_passed", "observation_healthy"):
        assert expected in text
    assert list(app.dataframe[0].value["status"]) == ["VERIFIED"]


def test_selector_label_carries_no_status() -> None:
    app = submit(visitor(), "s11-restart")
    options = app.selectbox(key="workflow").options
    assert options and options[0].startswith(INCIDENTS[0].title)
    assert not any("AWAITING" in option for option in options)


def test_each_new_incident_is_opened_and_stays_open() -> None:
    app = submit(visitor(), "s11-restart")
    for scenario_id in ("s11-scale", "s11-clear-cache"):
        app = submit(app, scenario_id)
        newest = str(app.dataframe[0].value["workflow"].iloc[-1])
        assert app.selectbox(key="workflow").value == newest
        # AppTest keeps no browser value, so check the instruction that makes a
        # real browser drop its previous choice; a default index does not.
        assert app.selectbox(key="workflow").proto.set_value
        app = act_as(app, "avery")
        app.button(key="refresh").click().run()
        assert app.selectbox(key="workflow").value == newest
        app = act_as(app, "alice")
    assert not any("Session State" in str(w.value) for w in app.warning)


def test_two_visitors_are_isolated_and_reset_is_private() -> None:
    first = submit(visitor(), "s11-restart")
    second = visitor()
    assert held(first) is not held(second)
    assert held(first).directory != held(second).directory
    assert not second.dataframe[0].value.shape[0]
    second = submit(second, "s11-restart")
    # The fixture derives the same workflow ID in both private databases.
    workflow_id = str(first.dataframe[0].value["workflow"][0])
    assert workflow_id == second.dataframe[0].value["workflow"][0]

    first = act_as(first, "avery")
    first.button(key="approve").click().run()
    assert state(held(first), workflow_id) == "VERIFIED"
    assert state(held(second), workflow_id) == "AWAITING_APPROVAL"
    events = held(second).client("alice").audit(workflow_id).events
    assert not any(e.get("to_state") == "APPROVED" for e in events)

    old = held(first)
    first.button(key="reset").click().run()
    assert old.closed and not old.directory.exists()
    assert held(first) is not old
    assert not first.dataframe[0].value.shape[0]
    assert state(held(second), workflow_id) == "AWAITING_APPROVAL"


def test_concurrent_sessions_keep_their_own_decisions(
    make_session: list[DemoSession],
) -> None:
    approver, rejecter = make_session

    def run(session: DemoSession, decision: str) -> object:
        workflow_id = session.submit("s11-scale")
        client = session.client("avery")
        client.decide(workflow_id, decision, client.approval_request(workflow_id))
        return state(session, workflow_id)

    with ThreadPoolExecutor(2) as pool:
        results = list(pool.map(run, make_session, ("approve", "reject")))
    assert results == ["VERIFIED", "REJECTED"]
    assert approver.directory != rejecter.directory


@pytest.mark.parametrize(
    ("scenario_id", "final"),
    [
        ("s11-restart", "VERIFIED"),
        ("s11-scale", "VERIFIED"),
        ("s11-clear-cache", "VERIFIED"),
        ("s11-agent-not-verified", "ESCALATED"),
    ],
)
def test_each_single_approval_incident(
    make_session: list[DemoSession], scenario_id: str, final: str
) -> None:
    session = make_session[0]
    workflow_id = session.submit(scenario_id)
    assert state(session, workflow_id) == "AWAITING_APPROVAL"
    assert approve(session, workflow_id, "avery") == 200
    assert state(session, workflow_id) == final


def test_two_approver_incident_refuses_a_repeat_approval(
    make_session: list[DemoSession],
) -> None:
    session = make_session[0]
    workflow_id = session.submit("s11-rollback")
    approve(session, workflow_id, "avery")
    assert state(session, workflow_id) == "AWAITING_APPROVAL"
    with pytest.raises(ApiError) as repeat:
        approve(session, workflow_id, "avery")
    assert (repeat.value.status, repeat.value.reason) == (409, "approval_duplicate")
    approve(session, workflow_id, "ari")
    assert state(session, workflow_id) == "VERIFIED"


def test_server_authorization_is_unchanged_in_process(
    make_session: list[DemoSession],
) -> None:
    session = make_session[0]
    workflow_id = session.submit("s11-restart")
    request = session.client("avery").approval_request(workflow_id)
    for handle, status in (("vera", 403), ("alice", 403), ("adam", 403), ("bob", 403)):
        with pytest.raises(ApiError) as refused:
            session.client(handle).decide(workflow_id, "approve", request)
        assert refused.value.status == status, handle
    with pytest.raises(ApiError) as hidden:
        session.client("bob").review(workflow_id)
    assert hidden.value.status == 404
    with pytest.raises(ApiError) as unknown:
        session.client("mallory").me()
    assert unknown.value.status == 401
    assert state(session, workflow_id) == "AWAITING_APPROVAL"


def test_only_reviewed_incidents_and_only_once(
    make_session: list[DemoSession],
) -> None:
    session = make_session[0]
    session.submit("s11-restart")
    for scenario_id in ("s11-restart", "s11-b-scale", "anything"):
        with pytest.raises(HostingRefused, match="incident_unavailable"):
            session.submit(scenario_id)
    assert len(session.incidents()) == len(INCIDENTS) - 1


def test_closed_session_serves_nothing(make_session: list[DemoSession]) -> None:
    session = make_session[0]
    session.close()
    session.close()
    with pytest.raises(ApiError) as gone:
        session.client("alice").me()
    assert gone.value.code == "unreachable"
    with pytest.raises(HostingRefused, match="session_closed"):
        session.submit("s11-restart")


def test_discarded_session_is_released(tmp_path: Path) -> None:
    pool = SessionPool(tmp_path / "pool")
    directory = pool.create().directory
    assert len(pool) == 0 and not directory.exists()


def test_pool_bounds_expiry_and_eviction(tmp_path: Path) -> None:
    clock = Clock()
    pool = SessionPool(tmp_path / "pool", limit=2, monotonic=clock)
    first, second = pool.create(), pool.create()
    with pytest.raises(HostingRefused, match="capacity"):
        pool.create()
    clock.now = hosted_demo.EVICTABLE_IDLE_SECONDS
    second.touch()
    third = pool.create()
    assert first.closed and not second.closed and len(pool) == 2
    clock.now += hosted_demo.IDLE_SECONDS
    assert second.expired() and third.expired()
    fourth = pool.create()
    assert second.closed and third.closed and len(pool) == 1
    fourth.close()


def test_maximum_age_applies_to_an_active_session(tmp_path: Path) -> None:
    clock = Clock()
    session = DemoSession(tmp_path / "age", monotonic=clock)
    clock.now = hosted_demo.MAX_AGE_SECONDS
    session.touch()
    assert session.expired()
    session.close()


def test_expired_visitor_session_is_replaced() -> None:
    app = submit(visitor(), "s11-restart")
    old = held(app)
    old.created -= hosted_demo.MAX_AGE_SECONDS
    app.run()
    assert old.closed and held(app) is not old
    assert any("expired" in m for m in errors(app))


@pytest.mark.parametrize("mode", ["live", "LIVE", "", "other"])
def test_any_other_mode_is_refused_before_composition(
    monkeypatch: pytest.MonkeyPatch, isolated_host: Path, mode: str
) -> None:
    with pytest.raises(HostingRefused, match="mode_refused"):
        require_deterministic({"TRACK2_MODE": mode})
    monkeypatch.setenv("TRACK2_MODE", "live")
    app = AppTest.from_file(str(ENTRY), default_timeout=TIMEOUT).run()
    assert any("deterministic mode only" in m for m in errors(app))
    assert not app.button and not app.selectbox
    assert not isolated_host.exists()


def test_hosted_config_keeps_the_theme_and_hides_developer_details() -> None:
    def load(path: str) -> dict[str, object]:
        return tomllib.loads((ROOT / path).read_text(encoding="utf-8"))

    hosted = load(".streamlit/config.toml")
    assert hosted["theme"] == load("ui/.streamlit/config.toml")["theme"]
    assert hosted["client"] == {"toolbarMode": "viewer", "showErrorDetails": "none"}


def test_hosted_requirements_match_the_lockfile() -> None:
    lock = tomllib.loads((ROOT / "uv.lock").read_text(encoding="utf-8"))
    packages = {p["name"]: p for p in lock["package"]}
    project = packages["dm-aiep-capstone-track-02"]
    pending = [d["name"] for d in project["dependencies"]]
    closure: dict[str, str] = {}
    while pending:
        name = pending.pop()
        if name not in closure:
            closure[name] = packages[name]["version"]
            pending += [d["name"] for d in packages[name].get("dependencies", [])]
    pins: dict[str, str] = {}
    hashes = 0
    for line in (ROOT / "cloud" / "requirements.txt").read_text("utf-8").splitlines():
        if "==" in line and not line.startswith(("#", " ")):
            name, version = line.split(" ")[0].split("==")
            pins[name] = version
        hashes += line.strip().startswith("--hash=sha256:")
    assert set(pins) <= set(closure)
    assert all(closure[name] == version for name, version in pins.items())
    # Only platform-conditional packages may be absent from the export.
    assert set(closure) - set(pins) <= {"colorama"}
    assert hashes >= len(pins)
