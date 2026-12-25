"""Hosting profile for the public, single-process demonstration.

DETERMINISTIC — SIMULATED TARGET SYSTEM — NOT A LIVE PROVIDER. NOT PRODUCTION.

A free Streamlit host runs one process and no sidecar API. This module gives
each visitor session its own deterministic lifecycle runtime (``LocalStack``)
and connects the typed client to that runtime's WSGI API **in process**: no
socket is opened and no visitor request can reach another session's runtime.
Authentication, authorization, approval binding, policy, dispatch and
verification are the same code the local and container deployments run.

Safety rules (each is tested):

- Only deterministic mode exists. Any other ``TRACK2_MODE`` is refused.
- Every session has its own databases, secrets, and directory, removed when
  the session is closed or discarded.
- A visitor can submit only the reviewed synthetic incidents, each once per
  session; there is no free text.
- Concurrent sessions, session idle time, and session age are all bounded.
"""

import io
import shutil
import tempfile
import time
import weakref
from collections.abc import Callable, Mapping
from pathlib import Path
from threading import Lock, RLock
from urllib.error import URLError
from urllib.parse import urlsplit
from urllib.request import Request
from wsgiref.types import WSGIEnvironment

from track2.client import ApiClient, HostedIncident
from track2.contracts import Mode
from track2.local_run import LocalStack

BASE_URL = "http://127.0.0.1"
"""A label only: requests are passed to the session's WSGI app, not sent."""
MAX_SESSIONS = 20
IDLE_SECONDS = 20 * 60
"""An idle session is discarded after this long."""
MAX_AGE_SECONDS = 2 * 60 * 60
"""Well inside the fixture credential lifetime (about eleven hours)."""
EVICTABLE_IDLE_SECONDS = 2 * 60
"""At capacity, only a session idle at least this long may be displaced."""
MAX_PUMP_PASSES = 5

INCIDENTS = (
    HostedIncident(
        "s11-restart",
        "Payments API returning HTTP 503 errors",
        "Restart, approval, independent verification: ends VERIFIED.",
    ),
    HostedIncident(
        "s11-scale",
        "Checkout latency above objective",
        "Scale out, approval, independent verification: ends VERIFIED.",
    ),
    HostedIncident(
        "s11-rollback",
        "Errors after the latest release",
        "Higher risk: needs two independent approvers (avery, then ari).",
    ),
    HostedIncident(
        "s11-clear-cache",
        "Stale responses served",
        "Cache clear, approval, independent verification: ends VERIFIED.",
    ),
    HostedIncident(
        "s11-agent-not-verified",
        "Payments API still failing (verifier disagrees)",
        "The verification agent does not confirm the fix: ends ESCALATED.",
    ),
)
"""Reviewed synthetic incidents a visitor may submit (fixture scenario IDs)."""


class HostingRefused(RuntimeError):
    """Refused; carries only a stable, sanitized reason code."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


def require_deterministic(env: Mapping[str, str]) -> None:
    """Refuse any execution mode other than deterministic.

    Raises:
        HostingRefused: ``TRACK2_MODE`` asks for anything else.
    """
    if env.get("TRACK2_MODE", Mode.DETERMINISTIC.value) != Mode.DETERMINISTIC.value:
        raise HostingRefused("mode_refused")


class _Reply:
    def __init__(self, status: int, body: bytes) -> None:
        self.status = status
        self._body = io.BytesIO(body)

    def read(self, amt: int = -1, /) -> bytes:
        return self._body.read(amt)


class _InProcessOpener:
    """The client's transport: call the session's WSGI application directly."""

    def __init__(self, session: DemoSession) -> None:
        self._session = session

    def open(self, request: Request, timeout: float) -> _Reply:
        return self._session.call(request)


def _release(stack: LocalStack, directory: Path) -> None:
    try:
        stack.close()
    finally:
        shutil.rmtree(directory, ignore_errors=True)


class DemoSession:
    """One visitor's private deterministic runtime."""

    def __init__(
        self, root: Path, *, monotonic: Callable[[], float] = time.monotonic
    ) -> None:
        root.mkdir(parents=True, exist_ok=True)
        self.directory = Path(tempfile.mkdtemp(prefix="session-", dir=root))
        self._stack = LocalStack(self.directory)
        self._monotonic = monotonic
        self.created = self.last_used = monotonic()
        self._lock = RLock()
        self._submitted: dict[str, str] = {}
        # Runs once: on close(), or when a disconnected session is discarded.
        self._finalize = weakref.finalize(self, _release, self._stack, self.directory)

    @property
    def closed(self) -> bool:
        return not self._finalize.alive

    def expired(self) -> bool:
        now = self._monotonic()
        return (
            now - self.last_used >= IDLE_SECONDS
            or now - self.created >= MAX_AGE_SECONDS
        )

    def idle_seconds(self) -> float:
        return self._monotonic() - self.last_used

    def touch(self) -> None:
        self.last_used = self._monotonic()

    def client(self, handle: str) -> ApiClient:
        """The typed client for one simulated identity in this session only."""
        return ApiClient(BASE_URL, handle, opener=_InProcessOpener(self))

    def call(self, request: Request) -> _Reply:
        """Serve one client request, then run governed recovery after a write.

        Raises:
            URLError: The session is closed.
        """
        data = request.data if isinstance(request.data, bytes) else b""
        environ: WSGIEnvironment = {
            "REQUEST_METHOD": request.get_method(),
            "PATH_INFO": urlsplit(request.full_url).path,
            "QUERY_STRING": urlsplit(request.full_url).query,
            "CONTENT_LENGTH": str(len(data)),
            "wsgi.input": io.BytesIO(data),
        }
        for name, value in request.header_items():
            key = name.upper().replace("-", "_")
            if key == "CONTENT_LENGTH":
                continue
            environ[key if key == "CONTENT_TYPE" else "HTTP_" + key] = value
        statuses: list[int] = []

        def start(
            status: str, headers: list[tuple[str, str]], exc_info: object = None
        ) -> Callable[[bytes], object]:
            statuses.append(int(status.split(" ", 1)[0]))
            return lambda chunk: None

        with self._lock:
            if self.closed:
                raise URLError("session closed")
            body = b"".join(self._stack.runtime.security.api(environ, start))
            if request.get_method() == "POST":
                self._settle()
        return _Reply(statuses[0], body)

    def _settle(self) -> None:
        # What the local server's pump does between requests: dispatch approved
        # work to the simulated flow and verify it independently.
        for _ in range(MAX_PUMP_PASSES):
            if not self._stack.pump():
                return

    def incidents(self) -> tuple[HostedIncident, ...]:
        """The reviewed incidents not yet submitted in this session."""
        return tuple(i for i in INCIDENTS if i.scenario_id not in self._submitted)

    def title(self, workflow_id: str) -> str:
        """The catalog title of a workflow submitted in this session."""
        for incident in INCIDENTS:
            if self._submitted.get(incident.scenario_id) == workflow_id:
                return incident.title
        return ""

    def submit(self, scenario_id: str) -> str:
        """Intake one synthetic incident and run it to its approval request.

        The simulated monitoring source submits it (not the selected identity),
        then the deterministic agents triage, contextualize and plan, and the
        policy engine evaluates the plan.

        Raises:
            HostingRefused: Unknown or repeated incident, or a closed session.
        """
        with self._lock:
            if self.closed:
                raise HostingRefused("session_closed")
            if scenario_id not in {i.scenario_id for i in self.incidents()}:
                raise HostingRefused("incident_unavailable")
            (workflow_id,) = self._stack.seed((scenario_id,))
            self._submitted[scenario_id] = workflow_id
        return workflow_id

    def close(self) -> None:
        """Release the runtime and delete this session's files."""
        with self._lock:
            self._finalize()


class SessionPool:
    """Capacity accounting for live sessions; holds no visitor data itself.

    References are weak, so a session that Streamlit discards is released
    without the pool keeping it alive.
    """

    def __init__(
        self,
        root: Path,
        *,
        limit: int = MAX_SESSIONS,
        monotonic: Callable[[], float] = time.monotonic,
    ) -> None:
        self.root = root
        self._limit = limit
        self._monotonic = monotonic
        self._sessions: weakref.WeakSet[DemoSession] = weakref.WeakSet()
        self._lock = Lock()

    def __len__(self) -> int:
        return sum(1 for s in list(self._sessions) if not s.closed)

    def create(self) -> DemoSession:
        """A new private session, evicting expired or long-idle ones first.

        Raises:
            HostingRefused: Every slot is held by a recently active session.
        """
        with self._lock:
            live = [s for s in list(self._sessions) if not s.closed]
            for session in [s for s in live if s.expired()]:
                session.close()
                live.remove(session)
            if len(live) >= self._limit:
                oldest = max(live, key=DemoSession.idle_seconds)
                if oldest.idle_seconds() < EVICTABLE_IDLE_SECONDS:
                    raise HostingRefused("capacity")
                oldest.close()
            session = DemoSession(self.root, monotonic=self._monotonic)
            self._sessions.add(session)
        return session


def default_root(env: Mapping[str, str]) -> Path:
    """Where session files live: ``TRACK2_DATA_DIR`` or the system temp dir."""
    data = env.get("TRACK2_DATA_DIR", "")
    return Path(data) if data else Path(tempfile.gettempdir()) / "track2-hosted"
