"""S04 deterministic durable-workflow demonstration (no keys, no network).

Run from the repository root:

    python -m track2.workflow_demo

The demonstration drives the real system: signals go through the WSGI API
with fixture bearer identities, state and audit live in SQLite files, and
interruption and recovery happen in separate operating-system processes
(``python -m track2.workflow_demo child ...``) that exit abruptly mid-workflow.
The simulator's side-effect ledger is its own SQLite file, so the single side
effect is proven from durable storage, not from any process's memory.

Everything here is DETERMINISTIC: fixture identities, a trusted lifecycle
fixture standing in for S07/S08/S11 event producers, and a simulated action
receiver. It is not live Power Automate, GCP persistence, or production.
"""

import argparse
import io
import json
import os
import subprocess
import sys
from collections.abc import Callable
from datetime import datetime, timedelta
from pathlib import Path
from tempfile import mkdtemp

from track2.composition import WorkflowRuntime, compose_workflow_runtime
from track2.dispatch import dispatch_key
from track2.workflow import WorkflowEvent

INTERRUPTED_EXIT = 75
"""Exit status of a child process that was deliberately interrupted."""

_FIXTURE = "local-fixture."
_TO_APPROVED = (
    WorkflowEvent.TRIAGE_COMPLETED,
    WorkflowEvent.CONTEXT_COMPLETED,
    WorkflowEvent.PLAN_PROPOSED,
    WorkflowEvent.POLICY_EVALUATED,
    WorkflowEvent.APPROVAL_REQUIRED,
    WorkflowEvent.APPROVAL_GRANTED,
)
_TO_NO_ACTION = (
    WorkflowEvent.TRIAGE_COMPLETED,
    WorkflowEvent.CONTEXT_COMPLETED,
    WorkflowEvent.PLAN_PROPOSED,
    WorkflowEvent.POLICY_EVALUATED,
    WorkflowEvent.NO_ACTION_REQUIRED,
)


def _interrupt(point: str) -> Callable[[str], None]:
    def hook(reached: str) -> None:
        if reached == point:
            sys.stdout.flush()
            os._exit(INTERRUPTED_EXIT)  # Abrupt: no cleanup, no commit.

    return hook


# --- child-process commands (used by the demo and the restart tests) --------


def _child(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(prog="track2.workflow_demo child")
    parser.add_argument(
        "command", choices=["advance-approved", "dispatch", "recover", "inspect"]
    )
    parser.add_argument("--db", type=Path, required=True)
    parser.add_argument("--ledger", type=Path, required=True)
    parser.add_argument("--tenant", default="tenant-a")
    parser.add_argument("--workflow")
    parser.add_argument("--interrupt-at")
    parser.add_argument("--faults", default="")
    args = parser.parse_args(argv)
    faults = [f for f in args.faults.split(",") if f]
    checkpoint = _interrupt(args.interrupt_at) if args.interrupt_at else None
    runtime = compose_workflow_runtime(
        args.db, args.ledger, faults=faults, checkpoint=checkpoint
    )
    if args.command == "advance-approved":
        runtime.fixture.advance(args.tenant, args.workflow, _TO_APPROVED)
        if args.interrupt_at == "after_approved":
            os._exit(INTERRUPTED_EXIT)
        return 0
    if args.command == "dispatch":
        outcome = runtime.coordinator.dispatch(args.tenant, args.workflow)
        print(json.dumps({"state": outcome.state.value, "reason": outcome.reason}))
        return 0
    if args.command == "recover":
        outcomes = runtime.coordinator.recover()
        print(
            json.dumps(
                [
                    {
                        "workflow_id": o.workflow_id,
                        "state": o.state.value,
                        "attempts": o.attempts,
                        "reason": o.reason,
                    }
                    for o in outcomes
                ]
            )
        )
        return 0
    snapshot = runtime.service.get(args.tenant, args.workflow)
    key = (
        dispatch_key(snapshot.workflow_id, "step-1", snapshot.plan_hash)
        if snapshot.plan_hash
        else None
    )
    print(
        json.dumps(
            {
                "state": snapshot.state.value,
                "version": snapshot.version,
                "effects": runtime.simulator.effect_count(key) if key else 0,
                "calls": runtime.simulator.calls(key) if key else [],
            }
        )
    )
    return 0


def run_child(
    command: str, database: Path, ledger: Path, *extra: str
) -> subprocess.CompletedProcess[str]:
    """Run one child command in a fresh Python process."""
    env = dict(os.environ)
    src = str(Path(__file__).resolve().parents[1])
    env["PYTHONPATH"] = src + os.pathsep + env.get("PYTHONPATH", "")
    return subprocess.run(
        [
            sys.executable,
            "-m",
            "track2.workflow_demo",
            "child",
            command,
            "--db",
            str(database),
            "--ledger",
            str(ledger),
            *extra,
        ],
        capture_output=True,
        text=True,
        env=env,
        timeout=60,
        check=False,
    )


# --- the reviewer demonstration ----------------------------------------------


class _Demo:
    def __init__(self, workdir: Path) -> None:
        self.workdir = workdir
        self.db = workdir / "workflows.sqlite3"
        self.ledger = workdir / "simulator-ledger.sqlite3"
        self.checks: list[dict[str, object]] = []
        self.steps: list[dict[str, object]] = []

    def runtime(self, faults: tuple[str, ...] = ()) -> WorkflowRuntime:
        return compose_workflow_runtime(self.db, self.ledger, faults=faults)

    def api(
        self,
        method: str,
        path: str,
        handle: str,
        body: dict[str, object] | None = None,
        key: str | None = None,
    ) -> tuple[int, dict[str, object]]:
        data = b"" if body is None else json.dumps(body).encode("utf-8")
        environ: dict[str, object] = {
            "REQUEST_METHOD": method,
            "PATH_INFO": path,
            "QUERY_STRING": "",
            "CONTENT_LENGTH": str(len(data)) if data else "",
            "CONTENT_TYPE": "application/json" if data else "",
            "wsgi.input": io.BytesIO(data),
            "HTTP_AUTHORIZATION": "Bearer " + _FIXTURE + handle,
        }
        if key is not None:
            environ["HTTP_IDEMPOTENCY_KEY"] = key
        status: list[int] = []

        def start(
            line: str, headers: list[tuple[str, str]], exc: object = None
        ) -> None:
            status.append(int(line.split(" ", 1)[0]))

        app = self.runtime().security.api
        payload: dict[str, object] = json.loads(b"".join(app(environ, start)))  # type: ignore[arg-type]
        payload.pop("mode", None)
        return status[0], payload

    def child(self, command: str, *extra: str) -> tuple[int, str]:
        result = run_child(command, self.db, self.ledger, *extra)
        return result.returncode, result.stdout.strip()

    def check(self, name: str, passed: bool, detail: object = None) -> None:
        self.checks.append({"check": name, "passed": passed, "detail": detail})
        print(
            f"  [{'PASS' if passed else 'FAIL'}] {name}"
            + (f": {detail}" if detail is not None else "")
        )

    def section(self, title: str) -> None:
        print(f"\n== {title}")


def _signal(kind: str, event_id: str, title: str, severity: str) -> dict[str, object]:
    return {
        "kind": kind,
        "source": "pagerduty-fixture",
        "source_event_id": event_id,
        "title": title,
        "severity": severity,
        "service": "svc-a-web",
    }


def run(output: Path, workdir: Path) -> bool:
    """Run the full S04 demonstration and write a results file.

    Args:
        output: Machine-readable results file.
        workdir: New directory for this run's SQLite files.

    Returns:
        True if every check passed.
    """
    workdir.mkdir(parents=True)
    demo = _Demo(workdir)
    print("S04 durable workflow demonstration  mode=DETERMINISTIC")
    print(
        "  identities: local fixtures | approvals/agents: trusted fixture | "
        "action receiver: simulator with durable ledger"
    )

    demo.section("1. Intake through the API (POST /v1/signals)")
    incident = _signal(
        "incident", "INC-2041", "Checkout API p95 latency above SLO", "high"
    )
    status, created = demo.api(
        "POST", "/v1/signals", "svc-signal-a", incident, "intake-key-0001"
    )
    wf1 = str(created.get("workflow_id"))
    print(f"  incident INC-2041 from machine source svc-signal-a -> {status} {created}")
    demo.check(
        "incident accepted and workflow created",
        status == 201 and created.get("state") == "RECEIVED",
        wf1,
    )
    demo.check(
        "tenant and origin come from the verified principal",
        created.get("tenant_id") == "tenant-a"
        and created.get("submitted_by") == "svc-signal-a",
    )

    demo.section("2. Duplicate protection")
    status, replay = demo.api(
        "POST", "/v1/signals", "svc-signal-a", incident, "intake-key-0001"
    )
    demo.check(
        "same client key replays the stored outcome",
        status == 201 and replay.get("replayed") is True,
    )
    status, dup = demo.api(
        "POST", "/v1/signals", "svc-signal-a", incident, "intake-key-0002"
    )
    demo.check(
        "same source event with a new key creates no second workflow",
        status == 200
        and dup.get("duplicate") is True
        and dup.get("workflow_id") == wf1,
    )
    changed = dict(incident, title="Different request body")
    status, conflict = demo.api(
        "POST", "/v1/signals", "svc-signal-a", changed, "intake-key-0001"
    )
    demo.check(
        "client key reused for a different request is refused",
        status == 409,
        conflict.get("error"),
    )
    status, other = demo.api("POST", "/v1/signals", "bob", incident, "intake-key-0001")
    demo.check(
        "tenant-b's identical source event is a separate workflow (tenant-scoped namespace)",
        status == 201
        and other.get("workflow_id") != wf1
        and other.get("tenant_id") == "tenant-b",
    )

    demo.section("3. Tenant isolation and authorization")
    status, foreign = demo.api("GET", f"/v1/workflows/{wf1}/detail", "bob")
    demo.check(
        "tenant-b cannot read tenant-a's workflow", status == 404, foreign.get("error")
    )
    status, _ = demo.api("GET", f"/v1/workflows/{wf1}/audit", "bob")
    demo.check("tenant-b cannot read tenant-a's audit", status == 404)
    status, viewer = demo.api(
        "POST",
        f"/v1/workflows/{wf1}/escalations",
        "vera",
        {"expected_version": 1},
        "esc-key-0000001",
    )
    demo.check("viewer cannot escalate", status == 403, viewer.get("reason"))

    demo.section("4. Lifecycle progression (trusted deterministic fixture events)")
    ticket = _signal("ticket", "TCK-0077", "Rotate expiring TLS certificate", "low")
    alert = _signal("alert", "ALR-0009", "Worker queue depth rising", "medium")
    wf2 = str(
        demo.api("POST", "/v1/signals", "alice", ticket, "intake-key-0003")[1][
            "workflow_id"
        ]
    )
    wf3 = str(
        demo.api("POST", "/v1/signals", "svc-signal-a", alert, "intake-key-0004")[1][
            "workflow_id"
        ]
    )
    closed = demo.runtime().fixture.advance("tenant-a", wf2, _TO_NO_ACTION)
    print("  ticket", wf2, "->", " -> ".join(s.state.value for s in closed))
    demo.check(
        "no-action plan closes safely", closed[-1].state.value == "CLOSED_NO_ACTION"
    )

    demo.section("5. Refused operations are audited and change nothing")
    status, invalid = demo.api(
        "POST",
        f"/v1/workflows/{wf2}/escalations",
        "alice",
        {"expected_version": closed[-1].version},
        "esc-key-0000002",
    )
    demo.check(
        "escalating a terminal workflow is an invalid transition",
        status == 409,
        invalid.get("error"),
    )
    status, stale = demo.api(
        "POST",
        f"/v1/workflows/{wf1}/escalations",
        "alice",
        {"expected_version": 99},
        "esc-key-0000003",
    )
    demo.check(
        "stale expected_version is a version conflict",
        status == 409,
        stale.get("error"),
    )

    demo.section("6. Interruption in separate processes")
    code, _ = demo.child(
        "advance-approved", "--workflow", wf1, "--interrupt-at", "after_approved"
    )
    demo.check(
        "process A killed right after APPROVED (REL-01 case A)",
        code == INTERRUPTED_EXIT,
        f"exit {code}",
    )
    code, _ = demo.child("advance-approved", "--workflow", wf3)
    code, _ = demo.child(
        "dispatch", "--workflow", wf3, "--interrupt-at", "after_effect"
    )
    demo.check(
        "process B killed while EXECUTING: intent persisted, effect applied, "
        "outcome not recorded (REL-01 case B)",
        code == INTERRUPTED_EXIT,
        f"exit {code}",
    )
    _, inspected1 = demo.child("inspect", "--workflow", wf1)
    _, inspected3 = demo.child("inspect", "--workflow", wf3)
    s1, s3 = json.loads(inspected1), json.loads(inspected3)
    print(
        f"  fresh process sees {wf1}: {s1['state']} | {wf3}: {s3['state']}, simulator effects={s3['effects']}"
    )
    demo.check(
        "durable state after interruption",
        s1["state"] == "APPROVED" and s3["state"] == "EXECUTING",
    )

    demo.section("7. Recovery in a fresh process")
    code, recovered = demo.child("recover")
    print("  recovered:", recovered)
    _, after1 = demo.child("inspect", "--workflow", wf1)
    _, after3 = demo.child("inspect", "--workflow", wf3)
    a1, a3 = json.loads(after1), json.loads(after3)
    demo.check(
        "case A resumed from APPROVED and dispatched once",
        a1["state"] == "VERIFYING" and a1["effects"] == 1,
    )
    demo.check(
        "case B resumed with the same idempotency key: still exactly one side effect",
        a3["state"] == "VERIFYING" and a3["effects"] == 1,
        a3["calls"],
    )

    demo.section("8. Bounded timeout and retry")
    retry_sig = _signal("alert", "ALR-0010", "Disk usage warning", "medium")
    perm_sig = _signal("alert", "ALR-0011", "Cache node unreachable", "high")
    exhaust_sig = _signal("alert", "ALR-0012", "Batch job stalled", "low")
    results = {}
    for name, sig, faults, key in (
        (
            "timeout_then_transient_then_ok",
            retry_sig,
            ("timeout", "transient"),
            "intake-key-0005",
        ),
        ("permanent_failure", perm_sig, ("permanent",), "intake-key-0006"),
        (
            "retries_exhausted",
            exhaust_sig,
            ("timeout", "timeout", "timeout"),
            "intake-key-0007",
        ),
    ):
        wid = str(
            demo.api("POST", "/v1/signals", "svc-signal-a", sig, key)[1]["workflow_id"]
        )
        runtime = demo.runtime(faults)
        runtime.fixture.advance("tenant-a", wid, _TO_APPROVED)
        outcome = runtime.coordinator.dispatch("tenant-a", wid)
        results[name] = (outcome.state.value, outcome.attempts, outcome.reason)
        print(
            f"  {name}: {outcome.state.value} after {outcome.attempts} attempt(s), reason={outcome.reason}"
        )
    demo.check(
        "transient faults retried within bound",
        results["timeout_then_transient_then_ok"][:2] == ("VERIFYING", 3),
    )
    demo.check(
        "permanent failure escalates without retry",
        results["permanent_failure"] == ("ESCALATED", 1, "permanent_failure"),
    )
    demo.check(
        "exhausted retries escalate",
        results["retries_exhausted"] == ("ESCALATED", 3, "retries_exhausted"),
    )

    demo.section("9. Final workflow and sanitized audit trail (through the API)")
    status, detail = demo.api("GET", f"/v1/workflows/{wf3}/detail", "vera")
    print("  ", detail.get("workflow"))
    status, timeline = demo.api("GET", f"/v1/workflows/{wf3}/audit", "vera")
    events = timeline.get("events", [])
    assert isinstance(events, list)
    for event in events:
        print(
            f"   #{event['sequence']:>3} {event['event_type']:<26} {event['from_state']!s:<17} -> "
            f"{event['to_state']!s:<17} actor={event['actor_kind']}:{event['actor_id']} "
            f"reason={event['reason']}"
        )
    kinds = [e["event_type"] for e in events]
    demo.check(
        "audit shows creation, recovery, and completion in order",
        kinds[0] == "workflow_created"
        and "dispatch_recovered" in kinds
        and kinds[-1] == "transition_applied",
    )
    status, tenant_audit = demo.api("GET", "/v1/workflow-audit", "adam")
    tenant_events = tenant_audit.get("events", [])
    assert isinstance(tenant_events, list)
    demo.check(
        "tenant admin reads tenant-wide workflow audit; only own tenant",
        status == 200 and {e["tenant_id"] for e in tenant_events} == {"tenant-a"},
        f"{len(tenant_events)} events",
    )
    status, _ = demo.api("GET", "/v1/workflow-audit", "alice")
    demo.check("non-admin tenant-wide audit read refused", status == 403)
    runtime = demo.runtime()
    effects = runtime.simulator.effect_count()
    demo.check(
        "simulator ledger: one effect per dispatched workflow",
        effects == 3,
        f"{effects} effects",
    )

    demo.section("10. Audit retention (GOV-05)")
    terminal_history = runtime.service.audit("tenant-a", wf2)
    duplicate_status, duplicate = demo.api(
        "POST", "/v1/signals", "alice", ticket, "intake-key-retention"
    )
    later = runtime.service.retention.retention_days + 30
    now = datetime.fromisoformat(runtime.service.now())
    purged = runtime.service.enforce_retention(now + timedelta(days=later))
    remaining = runtime.service.audit("tenant-a", wf3)
    print(
        f"  policy={runtime.service.retention.retention_days} days; purged {purged} expired duplicate events"
    )
    demo.check(
        "retention prunes terminal duplicates and preserves lifecycle audit",
        duplicate_status == 200
        and duplicate.get("duplicate") is True
        and purged == 1
        and len(remaining) == len(events)
        and runtime.service.audit("tenant-a", wf2) == terminal_history,
    )

    passed = all(bool(c["passed"]) for c in demo.checks)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(
        json.dumps(
            {
                "mode": "deterministic",
                "evidence_class": "E2/E3 deterministic (not live, not deployed)",
                "workflows": {"incident": wf1, "ticket": wf2, "alert": wf3},
                "checks": demo.checks,
                "final_audit_trail": events,
            },
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )
    print(
        f"\noverall={'PASS' if passed else 'FAIL'} ({sum(1 for c in demo.checks if c['passed'])}/{len(demo.checks)} checks)"
    )
    return passed


def main(argv: list[str] | None = None) -> int:
    """Entry point: the demonstration, or a child command."""
    args = list(sys.argv[1:] if argv is None else argv)
    if args[:1] == ["child"]:
        return _child(args[1:])
    output = Path("EVIDENCE/s04-workflow-demo.json")
    output.parent.mkdir(exist_ok=True)
    workdir = Path(mkdtemp(prefix="s04-demo-", dir=output.parent)) / "run"
    print(f"SQLite evidence: {workdir}")
    return 0 if run(output, workdir) else 1


if __name__ == "__main__":
    raise SystemExit(main())
