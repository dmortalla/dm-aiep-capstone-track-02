"""Reviewer-executable S13 UI smoke demonstration (SCN-01, E3).

DETERMINISTIC — SIMULATED TARGET SYSTEM — NOT A LIVE PROVIDER.

Run from the repository root::

    $env:PYTHONPATH = "src"
    .\\.venv\\Scripts\\python.exe -m track2.ui_demo

The real Streamlit script ``ui/app.py`` is executed by Streamlit's headless
``AppTest`` runner against the real API (loopback socket, real WSGI app, real
deterministic lifecycle runtime, server-side pump). Every UI action goes
through the typed client. Connections to any non-loopback host are refused for
the whole run. A synthetic canary embedded in the runtime secrets must appear
in no API payload and no rendered element (a positive control proves the
scanner works).

Writes ``EVIDENCE/s13-ui-smoke.json`` (mode label, pass or fail per check, and
a normalized digest that two runs must share) and ``EVIDENCE/s13-ui-summary.md``.
Workflow identifiers are random per run and are not written to the results.
"""

import argparse
import hashlib
import json
import os
import re
import shutil
import socket
import sys
import tempfile
import time
from collections.abc import Callable, Iterable, Iterator
from contextlib import contextmanager
from pathlib import Path
from threading import Event, Thread
from typing import Any, TextIO
from wsgiref.types import StartResponse, WSGIApplication, WSGIEnvironment

from streamlit.testing.v1 import AppTest

from track2.client import ApiClient, ApiError, Review
from track2.composition import synthetic_dispatch_secrets
from track2.contracts import Mode
from track2.local_run import EVIDENCE, LABEL, ROOT, LocalStack

DEFAULT_OUTPUT = EVIDENCE / "s13-ui-smoke.json"
SUMMARY_NAME = "s13-ui-summary.md"
CANARY = "s13-ui-canary-5c1e"
"""Non-secret marker embedded in the synthetic secrets; must never be output."""
LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
TIMEOUT = 30


def normalized_digest(results: dict[str, object]) -> str:
    """SHA-256 of the canonical results without the digest field itself."""
    body = {k: v for k, v in results.items() if k != "normalized_digest"}
    canonical = json.dumps(body, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


class _Guard:
    """Refuse every connection that is not to loopback; count attempts."""

    def __init__(self) -> None:
        self.refused = 0


@contextmanager
def loopback_only() -> Iterator[_Guard]:
    """Deny non-loopback connects and name lookups for the block."""
    guard = _Guard()
    originals: list[tuple[Any, str, Any]] = []

    def host_of(address: object) -> str:
        if isinstance(address, tuple) and address:
            return str(address[0])
        return str(address)

    def wrap_connect(original: Callable[..., Any]) -> Callable[..., Any]:
        def connect(self: object, address: object, *args: Any, **kw: Any) -> Any:
            if host_of(address) not in LOOPBACK_HOSTS:
                guard.refused += 1
                raise RuntimeError("non-loopback network access refused")
            return original(self, address, *args, **kw)

        return connect

    def wrap_lookup(original: Callable[..., Any]) -> Callable[..., Any]:
        def lookup(host: object, *args: Any, **kw: Any) -> Any:
            if str(host) not in LOOPBACK_HOSTS:
                guard.refused += 1
                raise RuntimeError("non-loopback name lookup refused")
            return original(host, *args, **kw)

        return lookup

    for name in ("connect", "connect_ex"):
        original = getattr(socket.socket, name)
        originals.append((socket.socket, name, original))
        setattr(socket.socket, name, wrap_connect(original))
    originals.append((socket, "getaddrinfo", socket.getaddrinfo))
    socket.getaddrinfo = wrap_lookup(socket.getaddrinfo)
    try:
        yield guard
    finally:
        for owner, name, original in originals:
            setattr(owner, name, original)


class UiHarness:
    """A seeded stack served on loopback, with the UI script under AppTest."""

    def __init__(self, work: Path, *, faults: tuple[str, ...] = ()) -> None:
        self.stack = LocalStack(
            work, secrets=synthetic_dispatch_secrets(marker=CANARY), faults=faults
        )
        self.workflow_ids = self.stack.seed()
        self.payloads: list[str] = []
        self._stop = Event()
        ports: list[int] = []
        self._thread = Thread(
            target=self.stack.serve,
            args=(0, self._stop, ports.append, self._tap),
            daemon=True,
        )
        self._thread.start()
        deadline = time.monotonic() + TIMEOUT
        while not ports and time.monotonic() < deadline:
            time.sleep(0.02)
        if not ports:
            raise RuntimeError("API server did not start")
        self.base_url = f"http://127.0.0.1:{ports[0]}"
        os.environ["TRACK2_API_URL"] = self.base_url

    def _tap(self, app: WSGIApplication) -> WSGIApplication:
        """Record every response body the API sends (UI and clients alike)."""

        def tapped(environ: WSGIEnvironment, start: StartResponse) -> Iterable[bytes]:
            body = list(app(environ, start))
            self.payloads.append(b"".join(body).decode("utf-8", "replace"))
            return body

        return tapped

    def client(self, handle: str) -> ApiClient:
        """A typed client for the harness API."""
        return ApiClient(self.base_url, handle)

    def app(self) -> AppTest:
        """A fresh UI session (the real ``ui/app.py``)."""
        script = str((ROOT / "ui" / "app.py").resolve())
        return AppTest.from_file(script, default_timeout=TIMEOUT).run()

    def wait_for(self, workflow_id: str, state: str, handle: str = "alice") -> bool:
        """Poll the API until the server-side pump reaches ``state``."""
        deadline = time.monotonic() + TIMEOUT
        client = self.client(handle)
        while time.monotonic() < deadline:
            _, rows = client.list_workflows()
            if any(r.workflow_id == workflow_id and r.status == state for r in rows):
                return True
            time.sleep(0.2)
        return False

    def close(self) -> None:
        """Stop the server and release the runtime."""
        self._stop.set()
        self._thread.join(timeout=10)
        self.stack.close()


def rendered_text(app: AppTest) -> str:
    """Every text a UI session rendered (element protos and dataframes)."""
    parts: list[str] = []

    def walk(node: Any) -> None:
        children = getattr(node, "children", None)
        if children is not None:
            for child in children.values():
                walk(child)
            return
        frame = getattr(node, "value", None)
        to_string = getattr(frame, "to_string", None)
        if callable(to_string):
            parts.append(str(to_string()))
        proto = getattr(node, "proto", None)
        if proto is not None:
            # Embedded images are base64 noise that could satisfy a short needle.
            parts.append(re.sub(r"data:image/[^\"' )>]+", "data:image", str(proto)))

    walk(app.main)
    walk(app.sidebar)  # expected empty: the UI has no sidebar
    return "\n".join(parts)


def contains_canary(text: str) -> bool:
    """True if the canary marker appears."""
    return CANARY in text


def select_identity(app: AppTest, handle: str) -> AppTest:
    """Switch the signed-in identity (the server decides what it may do)."""
    return app.selectbox(key="identity").select(handle).run()


def open_workflow(app: AppTest, workflow_id: str) -> AppTest:
    """Open one workflow in the detail view."""
    box = app.selectbox(key="workflow")
    return box.select(workflow_id).run()


def errors(app: AppTest) -> list[str]:
    """Rendered error texts."""
    return [str(e.value) for e in app.error]


def _scenarios(h: UiHarness, checks: list[dict[str, object]]) -> None:
    scn01, other = h.workflow_ids

    def record(check_id: str, title: str, requirement: str, passed: bool) -> None:
        checks.append(
            {
                "id": check_id,
                "title": title,
                "requirement": requirement,
                "passed": bool(passed),
            }
        )
        print(f"[{'PASS' if passed else 'FAIL'}] {check_id}: {title}")

    alice = h.app()
    banner = [str(i.value) for i in alice.info]
    record(
        "banner",
        "Mode banner shows the server mode and deterministic label",
        "FR-09, UI-03, DM-03",
        not alice.exception and any(LABEL in b for b in banner),
    )
    tables = [t.value for t in alice.dataframe]
    record(
        "list-and-queue",
        "Workflow list and approval queue show both seeded workflows",
        "FR-09, UI-03",
        len(tables) >= 2
        and len(tables[0]) == 2
        and len(tables[1]) == 2
        and set(tables[1]["status"]) == {"AWAITING_APPROVAL"},
    )
    alice = open_workflow(alice, scn01)
    text = rendered_text(alice)
    record(
        "detail-views",
        "Timeline, agent outputs with citations, policy decision, approval, audit",
        "FR-09, UI-03, SCN-01",
        [t.label for t in alice.tabs]
        == [
            "Timeline",
            "Agent outputs",
            "Policy decisions",
            "Approval",
            "Verification",
            "Audit",
        ]
        and "kb://runbooks/payments-api-503" in text
        and "approval_required" in text
        and "AWAITING_APPROVAL" in text
        and "agent_step_recorded" in text,
    )

    vera = select_identity(h.app(), "vera")
    vera = open_workflow(vera, scn01)
    vera.button(key="approve").click().run()
    vera_msgs = errors(vera)
    direct = _direct_viewer_post(h, scn01)
    still_waiting = h.wait_for(scn01, "AWAITING_APPROVAL")
    record(
        "viewer-refused",
        "Viewer approval is refused by the server (UI message and direct API 403)",
        "UI-02, SEC-03",
        any("403" in m and "forbidden" in m for m in vera_msgs)
        and direct == 403
        and still_waiting,
    )

    operator = open_workflow(select_identity(h.app(), "alice"), scn01)
    operator.button(key="approve").click().run()
    record(
        "operator-refused",
        "Operator approval is refused by the server",
        "UI-02, SEC-03",
        any("403" in m for m in errors(operator))
        and h.wait_for(scn01, "AWAITING_APPROVAL"),
    )

    bob = select_identity(h.app(), "bob")
    bob_rows = [t.value for t in bob.dataframe]
    cross = _cross_tenant(h, scn01)
    record(
        "tenant-isolation",
        "Tenant-b sees no tenant-a workflow and cannot read (404) or approve (refused)",
        "SEC-02, UI-02",
        all(len(t) == 0 for t in bob_rows[:2])
        and cross[0] == 404
        and cross[1] in (403, 404),
    )

    avery = open_workflow(select_identity(h.app(), "avery"), scn01)
    avery.button(key="approve").click().run()
    accepted = [str(s.value) for s in avery.success]
    reached = h.wait_for(scn01, "VERIFIED")
    avery = open_workflow(select_identity(h.app(), "avery"), scn01)
    final_text = rendered_text(avery)
    record(
        "scn01-verified",
        "Approver approves in the UI; pump dispatches and verification reaches VERIFIED",
        "FR-09, SCN-01, UI-03",
        any("accepted approve" in m for m in accepted)
        and reached
        and "VERIFIED" in final_text
        and "restart_service" in final_text
        and "observation_healthy" in final_text,
    )

    other_state = _state(h, other)
    record(
        "other-unchanged",
        "The second seeded workflow is untouched and still awaits approval",
        "FR-05",
        other_state == "AWAITING_APPROVAL",
    )

    payload_blob = "\n".join(h.payloads)
    ui_text = "\n".join(rendered_text(a) for a in (alice, vera, operator, bob, avery))
    control = contains_canary(payload_blob + ui_text + CANARY)
    record(
        "secret-canary",
        "Canary absent from every API payload and rendered element (control detects)",
        "SEC-06(c)",
        control
        and not contains_canary(payload_blob)
        and not contains_canary(ui_text)
        and len(h.payloads) > 10,
    )


def _direct_viewer_post(h: UiHarness, workflow_id: str) -> int:
    """A viewer POSTs a valid binding (read by an approver) straight to the API."""
    request = h.client("avery").approval_request(workflow_id)
    try:
        h.client("vera").decide(workflow_id, "approve", request)
    except ApiError as error:
        return error.status
    return 200


def _cross_tenant(h: UiHarness, workflow_id: str) -> tuple[int, int]:
    codes: list[int] = []
    bob = h.client("bob")
    for call in (
        lambda: bob.review(workflow_id),
        lambda: bob.approval_request(workflow_id),
    ):
        try:
            call()
            codes.append(200)
        except ApiError as error:
            codes.append(error.status)
    return codes[0], codes[1]


def _state(h: UiHarness, workflow_id: str) -> str:
    review: Review = h.client("alice").review(workflow_id)
    return str(review.workflow.get("state"))


def run(output: Path, *, runtime_dir: Path | None = None) -> bool:
    """Run once, refusing to replace either existing evidence artifact."""
    summary = output.parent / SUMMARY_NAME
    if output.exists() or summary.exists() or output.resolve() == summary.resolve():
        raise FileExistsError("Use a new run-specific evidence directory")
    output.parent.mkdir(parents=True, exist_ok=True)
    # Exclusive creation also closes the check/create race. A failed run may
    # leave reserved empty files; these are never represented as passing evidence.
    with (
        output.open("x", encoding="utf-8") as result_file,
        summary.open("x", encoding="utf-8") as summary_file,
    ):
        return _run(result_file, summary_file, runtime_dir=runtime_dir)


def _run(
    result_file: TextIO, summary_file: TextIO, *, runtime_dir: Path | None
) -> bool:
    """Execute against isolated runtime state after reserving evidence paths."""
    EVIDENCE.mkdir(exist_ok=True)
    work = runtime_dir or Path(tempfile.mkdtemp(prefix="s13-ui-demo-", dir=EVIDENCE))
    checks: list[dict[str, object]] = []
    print(LABEL)
    try:
        with loopback_only() as guard:
            harness = UiHarness(work)
            try:
                _scenarios(harness, checks)
            finally:
                harness.close()
            refused = guard.refused
    finally:
        shutil.rmtree(work, ignore_errors=True)
    checks.append(
        {
            "id": "network",
            "title": "No non-loopback connection was attempted",
            "requirement": "DEP-06",
            "passed": refused == 0,
        }
    )
    print(
        f"[{'PASS' if refused == 0 else 'FAIL'}] network: non-loopback attempts={refused}"
    )
    passed = all(bool(c["passed"]) for c in checks)
    results: dict[str, object] = {
        "label": LABEL,
        "mode": Mode.DETERMINISTIC.value,
        "scenario": "SCN-01 via ui/app.py",
        "checks": checks,
        "passed": sum(1 for c in checks if c["passed"]),
        "total": len(checks),
        "overall": "PASS" if passed else "FAIL",
    }
    results["normalized_digest"] = normalized_digest(results)
    result_file.write(json.dumps(results, indent=2) + "\n")
    lines = [f"# S13 UI smoke ({results['overall']})", "", LABEL, ""]
    lines += [
        f"- {'PASS' if c['passed'] else 'FAIL'} `{c['id']}` {c['title']} ({c['requirement']})"
        for c in checks
    ]
    lines += ["", f"normalized digest: `{results['normalized_digest']}`", ""]
    summary_file.write("\n".join(lines))
    print(
        f"overall={results['overall']} ({results['passed']}/{results['total']} checks)"
    )
    print(f"digest={results['normalized_digest']}")
    return passed


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=LABEL)
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    sys.exit(0 if run(parser.parse_args().output) else 1)
