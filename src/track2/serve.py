"""Container entrypoint for the deterministic reference deployment (S14).

DETERMINISTIC — SIMULATED TARGET SYSTEM — NOT A LIVE PROVIDER. NOT PRODUCTION.

``python -m track2.serve`` composes the same deterministic lifecycle runtime
as ``track2.local_run`` (through ``LocalStack``), seeds the SYNTHETIC
workflows, and serves the existing WSGI API with the governed recovery pump.
It exists so the container image has one reviewed entrypoint. It adds no
route to the API: ``/healthz`` is answered by this wrapper with a fixed body.

Safety rules (each is tested):

- Only deterministic mode exists here. Any other ``TRACK2_MODE`` (live
  included) is refused before anything is composed.
- The default bind address is loopback. A non-loopback bind needs
  ``TRACK2_BIND_ALL=1`` **and** ``TRACK2_ACK_FIXTURE_IDENTITIES=1``: the API
  accepts the public-knowledge local fixture identities, so the platform must
  admit only IAM-authenticated callers (never a public ingress). The
  acknowledgement is an operator statement, not authentication.
- State is ephemeral SQLite in a fresh directory per start. Nothing here is
  a production state store, identity provider, or secret manager.
"""

import argparse
import os
import shutil
import signal
import sys
import tempfile
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from threading import Event
from types import FrameType
from wsgiref.simple_server import WSGIServer, make_server
from wsgiref.types import StartResponse, WSGIApplication, WSGIEnvironment

from track2.contracts import Mode
from track2.local_run import LABEL, LOOPBACK, LocalStack, _QuietHandler

ALL_INTERFACES = "0.0.0.0"
DEFAULT_PORT = 8080
HEALTH_BODY = b"ok\n"


class ServeRefused(ValueError):
    """Start-up refused; carries only a stable, sanitized reason code."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


@dataclass(frozen=True)
class ServeConfig:
    """Validated server configuration."""

    host: str
    port: int
    data_dir: Path
    seed: bool


def build_config(env: Mapping[str, str]) -> ServeConfig:
    """Validate the process environment.

    Raises:
        ServeRefused: Non-deterministic mode, a bad port, or a non-loopback
            bind without both explicit opt-ins.
    """
    if env.get("TRACK2_MODE", Mode.DETERMINISTIC.value) != Mode.DETERMINISTIC.value:
        raise ServeRefused("mode_refused")
    raw_port = env.get("PORT", str(DEFAULT_PORT))
    if not raw_port.isdecimal() or not 1 <= int(raw_port) <= 65535:
        raise ServeRefused("port_invalid")
    bind_all = env.get("TRACK2_BIND_ALL", "") == "1"
    if bind_all and env.get("TRACK2_ACK_FIXTURE_IDENTITIES", "") != "1":
        raise ServeRefused("fixture_identity_acknowledgement_required")
    data = env.get("TRACK2_DATA_DIR", "")
    data_dir = Path(data) if data else Path(tempfile.gettempdir()) / "track2-data"
    return ServeConfig(
        host=ALL_INTERFACES if bind_all else LOOPBACK,
        port=int(raw_port),
        data_dir=data_dir,
        seed=env.get("TRACK2_SEED", "1") != "0",
    )


def with_health(app: WSGIApplication) -> WSGIApplication:
    """Answer ``GET /healthz`` with a fixed body; delegate everything else."""

    def wrapped(environ: WSGIEnvironment, start: StartResponse) -> list[bytes]:
        if environ.get("PATH_INFO") == "/healthz" and environ.get("REQUEST_METHOD") in {
            "GET",
            "HEAD",
        }:
            start(
                "200 OK",
                [
                    ("Content-Type", "text/plain; charset=utf-8"),
                    ("Content-Length", str(len(HEALTH_BODY))),
                    ("Cache-Control", "no-store"),
                ],
            )
            return [HEALTH_BODY]
        return list(app(environ, start))

    return wrapped


def serve(
    config: ServeConfig,
    stop: Event,
    ready: Callable[[int], None] | None = None,
) -> None:
    """Compose, seed, and serve until ``stop`` is set; then close everything."""
    config.data_dir.mkdir(parents=True, exist_ok=True)
    work = Path(tempfile.mkdtemp(prefix="run-", dir=config.data_dir))
    stack = LocalStack(work)
    try:
        if config.seed:
            stack.seed()
        server: WSGIServer = make_server(
            config.host,
            config.port,
            with_health(stack.runtime.security.api),
            handler_class=_QuietHandler,
        )
        server.timeout = 0.25
        try:
            if ready is not None:
                ready(server.server_port)
            while not stop.is_set():
                server.handle_request()
                stack.pump()
        finally:
            server.server_close()
    finally:
        stack.close()
        shutil.rmtree(work, ignore_errors=True)


def main(argv: list[str] | None = None, env: Mapping[str, str] | None = None) -> int:
    """Command-line entry point; exit 0 on a clean stop, 2 on a refusal."""
    parser = argparse.ArgumentParser(prog="track2.serve", description=LABEL)
    parser.parse_args(argv)
    try:
        config = build_config(os.environ if env is None else env)
    except ServeRefused as refused:
        print(f"refused: {refused.reason}", file=sys.stderr)
        return 2
    stop = Event()

    def request_stop(_signum: int, _frame: FrameType | None) -> None:
        stop.set()

    signal.signal(signal.SIGTERM, request_stop)
    signal.signal(signal.SIGINT, request_stop)
    print(LABEL, flush=True)
    serve(
        config,
        stop,
        ready=lambda port: print(f"listening on {config.host}:{port}", flush=True),
    )
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
