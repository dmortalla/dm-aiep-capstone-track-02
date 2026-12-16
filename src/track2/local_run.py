"""One-command local launch of the API and the Streamlit UI (S13, DEP-01).

DETERMINISTIC — SIMULATED TARGET SYSTEM — NOT A LIVE PROVIDER.

Run from the repository root::

    $env:PYTHONPATH = "src"
    .\\.venv\\Scripts\\python.exe -m track2.local_run

This composes the deterministic lifecycle runtime (live mode is refused and
no flag or environment variable can enable it), seeds two SYNTHETIC workflows
up to ``AWAITING_APPROVAL``, serves the existing WSGI API on 127.0.0.1 only,
and starts the Streamlit UI on 127.0.0.1. Between requests a server-side pump
runs the governed recovery path, so an ``APPROVED`` workflow is dispatched to
the simulated flow and independently verified. The UI never does either.

Deterministic offset clock: the fixture identities are valid only on
2026-11-19 UTC, and the fixed fixture clock would make the API rate limit
(60 requests per principal per 60 seconds) permanent. The clock therefore
starts at the fixture time and advances with elapsed monotonic seconds, so a
session lasts about eleven hours before fixture credentials expire.
"""

import argparse
import os
import shutil
import subprocess
import sys
import tempfile
import time
from collections.abc import Callable
from datetime import datetime, timedelta
from pathlib import Path
from threading import Event
from wsgiref.simple_server import WSGIRequestHandler, WSGIServer, make_server
from wsgiref.types import WSGIApplication

from track2.composition import (
    LifecycleRuntime,
    compose_lifecycle_runtime,
    deterministic_now,
    synthetic_dispatch_secrets,
)
from track2.contracts import Mode
from track2.orchestration_demo import submit
from track2.ports import SecretsPort

ROOT = Path(__file__).resolve().parents[2]
EVIDENCE = ROOT / "EVIDENCE"
UI_APP = ROOT / "ui" / "app.py"
LOOPBACK = "127.0.0.1"
LABEL = "DETERMINISTIC — SIMULATED TARGET SYSTEM — NOT A LIVE PROVIDER"
TENANT = "tenant-a"
SEED_SCENARIOS = ("s11-restart", "s11-scale")
"""SYNTHETIC scenarios seeded to AWAITING_APPROVAL (s11-restart is SCN-01)."""
DEFAULT_API_PORT = 8765
DEFAULT_UI_PORT = 8501


class OffsetClock:
    """Fixture start time plus elapsed monotonic seconds (deterministic start)."""

    def __init__(self) -> None:
        self._base = deterministic_now()
        self._start = time.monotonic()

    def __call__(self) -> datetime:
        return self._base + timedelta(seconds=time.monotonic() - self._start)


class _QuietHandler(WSGIRequestHandler):
    def log_message(self, format: str, *args: object) -> None:
        """Do not log request lines (no tokens, no paths)."""


class LocalStack:
    """The deterministic runtime plus its API server and pump."""

    def __init__(
        self,
        work: Path,
        *,
        mode: Mode = Mode.DETERMINISTIC,
        secrets: SecretsPort | None = None,
        faults: tuple[str, ...] = (),
    ) -> None:
        """Compose the runtime in ``work`` (a repository-local directory).

        Raises:
            ValueError: Any mode other than deterministic.
        """
        if mode is not Mode.DETERMINISTIC:
            raise ValueError("The local UI stack is deterministic only")
        work.mkdir(parents=True, exist_ok=True)
        self.clock = OffsetClock()
        self.runtime: LifecycleRuntime = compose_lifecycle_runtime(
            work / "wf.sqlite3",
            work / "ledger.sqlite3",
            secrets=secrets if secrets is not None else synthetic_dispatch_secrets(),
            faults=faults,
            clock=self.clock,
        )

    def seed(self, scenarios: tuple[str, ...] = SEED_SCENARIOS) -> list[str]:
        """Create SYNTHETIC workflows and run them to the approval request."""
        orchestration = self.runtime.policy_runtime.orchestration
        created: list[str] = []
        for scenario_id in scenarios:
            scenario = orchestration.scenarios.get(scenario_id)
            workflow_id = submit(orchestration, TENANT, dict(scenario.signal))
            orchestration.orchestrator.advance(TENANT, workflow_id)
            self.runtime.policy_runtime.policy.evaluate(TENANT, workflow_id)
            created.append(workflow_id)
        return created

    def pump(self) -> bool:
        """Run governed recovery once; True if it did any work. Never raises."""
        try:
            done = self.runtime.recover()
        except Exception:  # noqa: BLE001 - the pump must never stop the server.
            return False
        return any(done.values())

    def serve(
        self,
        port: int,
        stop: Event,
        ready: Callable[[int], None] | None = None,
        wrap: Callable[[WSGIApplication], WSGIApplication] | None = None,
    ) -> None:
        """Serve the API on loopback, pumping between requests, until ``stop``.

        ``wrap`` lets evidence tooling observe responses (never change them).
        """
        app: WSGIApplication = self.runtime.security.api
        if wrap is not None:
            app = wrap(app)
        server: WSGIServer = make_server(
            LOOPBACK, port, app, handler_class=_QuietHandler
        )
        server.timeout = 0.25
        try:
            if ready is not None:
                ready(server.server_port)
            while not stop.is_set():
                server.handle_request()
                self.pump()
        finally:
            server.server_close()

    def close(self) -> None:
        """Release worker pools."""
        self.runtime.close()


def ui_command(api_port: int, ui_port: int) -> tuple[list[str], dict[str, str]]:
    """The Streamlit command and environment (loopback, no telemetry)."""
    command = [
        sys.executable,
        "-m",
        "streamlit",
        "run",
        str(UI_APP),
        "--server.headless",
        "true",
        "--server.address",
        LOOPBACK,
        "--server.port",
        str(ui_port),
        "--browser.gatherUsageStats",
        "false",
        "--server.fileWatcherType",
        "none",
    ]
    env = dict(os.environ)
    env["TRACK2_API_URL"] = f"http://{LOOPBACK}:{api_port}"
    src = str(ROOT / "src")
    env["PYTHONPATH"] = src + os.pathsep + env.get("PYTHONPATH", "")
    return command, env


def main(argv: list[str] | None = None) -> int:
    """Start the API and the UI; stop both on Ctrl+C."""
    parser = argparse.ArgumentParser(prog="track2.local_run", description=LABEL)
    parser.add_argument("--port", type=int, default=DEFAULT_API_PORT)
    parser.add_argument("--ui-port", type=int, default=DEFAULT_UI_PORT)
    parser.add_argument("--no-ui", action="store_true", help="serve the API only")
    args = parser.parse_args(argv)
    EVIDENCE.mkdir(exist_ok=True)
    work = Path(tempfile.mkdtemp(prefix="s13-local-", dir=EVIDENCE))
    stack = LocalStack(work)
    stop = Event()
    ui: subprocess.Popen[bytes] | None = None
    try:
        workflows = stack.seed()
        print(LABEL)
        print(f"Seeded {len(workflows)} SYNTHETIC workflows: {', '.join(workflows)}")
        print(f"API: http://{LOOPBACK}:{args.port}  (loopback only)")
        if not args.no_ui:
            command, env = ui_command(args.port, args.ui_port)
            ui = subprocess.Popen(command, cwd=ROOT, env=env)
            print(f"UI:  http://{LOOPBACK}:{args.ui_port}")
        print("Press Ctrl+C to stop.")
        stack.serve(args.port, stop)
    except KeyboardInterrupt:
        pass
    finally:
        stop.set()
        if ui is not None and ui.poll() is None:
            ui.terminate()
            try:
                ui.wait(timeout=10)
            except subprocess.TimeoutExpired:
                ui.kill()
        stack.close()
        shutil.rmtree(work, ignore_errors=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
