"""S14 serve entrypoint and client gateway-header tests.

Deterministic (E2). DETERMINISTIC. NOT LIVE. Loopback sockets only.
"""

import json
import subprocess
import sys
import urllib.request
from pathlib import Path
from threading import Event, Thread
from types import FrameType
from typing import Any

import pytest

from track2 import serve as serve_module
from track2.client import (
    GATEWAY_HEADER,
    ApiClient,
    ApiError,
    metadata_id_token_provider,
)
from track2.serve import (
    ServeConfig,
    ServeRefused,
    build_config,
    serve,
    with_health,
)

ROOT = Path(__file__).resolve().parents[1]
TOKEN = "eyJhbGciOiJSUzI1NiJ9.canary-s14-gateway-token.sig-9f2"
AUDIENCE = "https://track2-api-abc123-uc.a.run.app"


# --- configuration -----------------------------------------------------------


def test_sv01_defaults_are_deterministic_loopback_and_seeded() -> None:
    config = build_config({})
    assert (config.host, config.port, config.seed) == ("127.0.0.1", 8080, True)


@pytest.mark.parametrize("mode", ["live", "LIVE", "production", "", "x"])
def test_sv02_any_non_deterministic_mode_is_refused(mode: str) -> None:
    with pytest.raises(ServeRefused) as refused:
        build_config({"TRACK2_MODE": mode})
    assert refused.value.reason == "mode_refused"


@pytest.mark.parametrize("port", ["0", "65536", "-1", "http", "80 80", ""])
def test_sv03_invalid_ports_are_refused(port: str) -> None:
    with pytest.raises(ServeRefused, match="port_invalid"):
        build_config({"PORT": port})


def test_sv04_non_loopback_needs_both_opt_ins() -> None:
    with pytest.raises(ServeRefused, match="fixture_identity_acknowledgement"):
        build_config({"TRACK2_BIND_ALL": "1"})
    assert build_config({"TRACK2_ACK_FIXTURE_IDENTITIES": "1"}).host == "127.0.0.1"
    both = {"TRACK2_BIND_ALL": "1", "TRACK2_ACK_FIXTURE_IDENTITIES": "1"}
    assert build_config(both).host == "0.0.0.0"
    assert build_config({**both, "TRACK2_SEED": "0"}).seed is False


def test_sv05_main_refuses_live_before_composing_anything(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def forbidden(*_a: Any, **_k: Any) -> None:
        raise AssertionError("composed in a refused mode")

    monkeypatch.setattr(serve_module, "serve", forbidden)
    monkeypatch.setattr(serve_module, "LocalStack", forbidden)
    assert serve_module.main([], {"TRACK2_MODE": "live"}) == 2
    assert "refused: mode_refused" in capsys.readouterr().err


def test_sv06_module_entry_point_exits_2_for_live_mode() -> None:
    import os

    env = {**os.environ, "PYTHONPATH": str(ROOT / "src"), "TRACK2_MODE": "live"}
    done = subprocess.run(
        [sys.executable, "-m", "track2.serve"],
        check=False,
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert done.returncode == 2
    assert "mode_refused" in done.stderr
    assert "listening" not in done.stdout


def test_sv07_termination_signals_set_the_stop_event(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import signal

    handlers: dict[int, Any] = {}
    monkeypatch.setattr(
        signal, "signal", lambda num, handler: handlers.setdefault(int(num), handler)
    )
    seen: list[Event] = []

    def fake_serve(config: ServeConfig, stop: Event, ready: Any = None) -> None:
        seen.append(stop)
        frame: FrameType | None = None
        handlers[int(signal.SIGTERM)](int(signal.SIGTERM), frame)
        assert stop.is_set()

    monkeypatch.setattr(serve_module, "serve", fake_serve)
    assert serve_module.main([], {}) == 0
    assert seen and int(signal.SIGINT) in handlers


# --- running server ----------------------------------------------------------


class Running:
    def __init__(self, data: Path) -> None:
        self.stop = Event()
        self.port: list[int] = []
        self.ready = Event()
        config = ServeConfig("127.0.0.1", 0, data, True)

        def started(port: int) -> None:
            self.port.append(port)
            self.ready.set()

        self.thread = Thread(target=serve, args=(config, self.stop, started))
        self.thread.start()
        assert self.ready.wait(60)

    @property
    def base(self) -> str:
        return f"http://127.0.0.1:{self.port[0]}"

    def close(self) -> None:
        self.stop.set()
        self.thread.join(30)
        assert not self.thread.is_alive()


@pytest.fixture
def running(tmp_path: Path) -> Any:
    server = Running(tmp_path / "data")
    try:
        yield server
    finally:
        server.close()


def test_sv08_health_is_fixed_and_the_api_still_authenticates(running: Running) -> None:
    with urllib.request.urlopen(running.base + "/healthz", timeout=10) as reply:
        assert reply.status == 200
        assert reply.read() == b"ok\n"
    me = ApiClient(running.base, "alice").me()
    assert (me.mode.value, me.fixture_identity) == ("deterministic", True)
    _, workflows = ApiClient(running.base, "avery").list_workflows()
    assert len(workflows) == 2  # the two SYNTHETIC seeded workflows


def test_sv09_forged_platform_header_grants_no_identity(running: Running) -> None:
    request = urllib.request.Request(
        running.base + "/v1/me", headers={GATEWAY_HEADER: "Bearer forged"}
    )
    with pytest.raises(urllib.error.HTTPError) as error:
        urllib.request.urlopen(request, timeout=10)
    assert error.value.code == 401
    # A gateway header never replaces the application bearer.
    request = urllib.request.Request(
        running.base + "/v1/me",
        headers={
            GATEWAY_HEADER: "Bearer forged",
            "Authorization": "Bearer local-fixture.vera",
        },
    )
    with urllib.request.urlopen(request, timeout=10) as reply:
        assert json.loads(reply.read())["principal_id"] == "vera"


def test_sv10_health_leaks_nothing_and_only_get_is_special(running: Running) -> None:
    request = urllib.request.Request(running.base + "/healthz", method="POST", data=b"")
    with pytest.raises(urllib.error.HTTPError) as error:
        urllib.request.urlopen(request, timeout=10)
    assert error.value.code in {401, 404, 405}
    assert serve_module.HEALTH_BODY == b"ok\n"


def test_sv11_stop_closes_the_runtime_and_removes_the_run_directory(
    tmp_path: Path,
) -> None:
    server = Running(tmp_path / "data")
    runs = list((tmp_path / "data").glob("run-*"))
    assert len(runs) == 1
    server.close()
    assert list((tmp_path / "data").glob("run-*")) == []


def test_sv12_health_wrapper_delegates_other_paths() -> None:
    calls: list[str] = []

    def app(environ: Any, start: Any) -> list[bytes]:
        calls.append(environ["PATH_INFO"])
        start("204 No Content", [])
        return [b""]

    wrapped = with_health(app)
    statuses: list[str] = []

    def start(status: str, headers: list[tuple[str, str]], *_rest: Any) -> Any:
        statuses.append(status)
        return lambda data: None

    wrapped({"PATH_INFO": "/v1/me", "REQUEST_METHOD": "GET"}, start)
    assert calls == ["/v1/me"] and statuses == ["204 No Content"]


# --- client gateway header ---------------------------------------------------


class FakeResponse:
    def __init__(self, status: int, body: bytes) -> None:
        self.status = status
        self._body = body

    def read(self, amount: int = -1, /) -> bytes:
        return self._body[:amount] if amount >= 0 else self._body


class MetadataOpener:
    def __init__(self, status: int = 200, body: bytes = TOKEN.encode()) -> None:
        self.requests: list[urllib.request.Request] = []
        self._reply = FakeResponse(status, body)

    def open(self, request: urllib.request.Request, timeout: float) -> Any:
        self.requests.append(request)
        return self._reply


def test_gw01_provider_uses_the_fixed_metadata_host_and_caches() -> None:
    opener = MetadataOpener()
    clock = [0.0]
    provide = metadata_id_token_provider(
        AUDIENCE, opener=opener, monotonic=lambda: clock[0]
    )
    assert provide() == {GATEWAY_HEADER: "Bearer " + TOKEN}
    provide()
    assert len(opener.requests) == 1
    url = opener.requests[0].full_url
    assert url.startswith("http://metadata.google.internal/computeMetadata/v1/")
    assert "audience=https%3A%2F%2Ftrack2-api-abc123-uc.a.run.app" in url
    assert opener.requests[0].get_header("Metadata-flavor") == "Google"
    clock[0] = 46 * 60
    provide()
    assert len(opener.requests) == 2


@pytest.mark.parametrize(
    "audience",
    ["http://x.run.app", "https://x.run.app/?a=1", "https://u:p@x.run.app", "x", ""],
)
def test_gw02_audience_must_be_a_plain_https_service_url(audience: str) -> None:
    with pytest.raises(ValueError):
        metadata_id_token_provider(audience)


@pytest.mark.parametrize(
    ("status", "body"),
    [(500, b"x"), (200, b""), (200, b"bad token with spaces"), (200, b"a" * 9000)],
)
def test_gw03_bad_metadata_replies_fail_closed_without_leaking(
    status: int, body: bytes
) -> None:
    provide = metadata_id_token_provider(AUDIENCE, opener=MetadataOpener(status, body))
    with pytest.raises(ApiError) as error:
        provide()
    assert error.value.code == "gateway_token_unavailable"
    assert TOKEN not in str(error.value)


class RecordingOpener:
    def __init__(self) -> None:
        self.requests: list[urllib.request.Request] = []

    def open(self, request: urllib.request.Request, timeout: float) -> Any:
        self.requests.append(request)
        body = json.dumps(
            {"mode": "deterministic", "principal_id": "alice", "kind": "human"}
        ).encode()
        return FakeResponse(200, body)


def test_gw04_client_sends_only_the_gateway_header_beside_its_own_bearer() -> None:
    api = RecordingOpener()
    provide = metadata_id_token_provider(AUDIENCE, opener=MetadataOpener())
    client = ApiClient(AUDIENCE, "alice", opener=api, headers_provider=provide)
    client.me()
    sent = {k.lower(): v for k, v in api.requests[0].header_items()}
    assert sent["authorization"] == "Bearer local-fixture.alice"
    assert sent[GATEWAY_HEADER.lower()] == "Bearer " + TOKEN
    assert TOKEN not in repr(client)


def test_gw05_a_provider_may_not_set_any_other_header() -> None:
    api = RecordingOpener()
    client = ApiClient(
        AUDIENCE,
        "alice",
        opener=api,
        headers_provider=lambda: {"Authorization": "Bearer attacker"},
    )
    with pytest.raises(ApiError) as error:
        client.me()
    assert error.value.code == "gateway_header_refused"
    assert api.requests == []


def test_gw06_default_client_sends_no_gateway_header() -> None:
    api = RecordingOpener()
    ApiClient("http://127.0.0.1:1", "alice", opener=api).me()
    assert all(
        k.lower() != GATEWAY_HEADER.lower() for k, _ in api.requests[0].header_items()
    )
