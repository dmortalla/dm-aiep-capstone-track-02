"""S12 reviewer-executable demonstration (OBS, EVAL, SEC-07, SLO, COST).

Run from the repository root with the locked environment::

    $env:PYTHONPATH = "src"
    .\\.venv\\Scripts\\python.exe scripts\\s12_evidence.py

DETERMINISTIC — SIMULATED TARGET SYSTEM — FIXTURE MODEL — NOT A LIVE PROVIDER.
No keys, no provider, no cloud, and every socket is blocked for the whole run.
This script lives outside ``src`` because it uses the dev-only OpenTelemetry
SDK with in-memory exporters (the runtime ships the API only).

It runs the real governed SCN-01 lifecycle with telemetry, prints the span
tree, checks metric coverage, runs a failure path, scans every telemetry and
log output for a canary secret (with a positive control), runs the budget
exhaustion tests, runs the evaluation harness, and writes
``EVIDENCE/s12-results.json`` (mode label, pass or fail per check, and a
normalized digest that two consecutive runs must share) plus a summary.
"""

import hashlib
import json
import shutil
import socket
import sys
import tempfile
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

from opentelemetry.sdk.metrics import MeterProvider
from opentelemetry.sdk.metrics.export import InMemoryMetricReader
from opentelemetry.sdk.trace import ReadableSpan, TracerProvider
from opentelemetry.sdk.trace.export import SimpleSpanProcessor
from opentelemetry.sdk.trace.export.in_memory_span_exporter import (
    InMemorySpanExporter,
)

from track2.composition import compose_lifecycle_runtime, synthetic_dispatch_secrets
from track2.evaluation import (
    NOTICE,
    drive_lifecycle,
    normalized_digest,
    render_report,
    run_suite,
)
from track2.observability import Redactor, StructuredLog
from track2.policy import APPROVAL_MAC_KEY
from track2.workflow import WorkflowState

ROOT = Path(__file__).resolve().parents[1]
OUTPUT = ROOT / "EVIDENCE" / "s12-results.json"
MODE = "deterministic"
REQUIRED_SPANS = (
    "scenario.scn01",
    "intake.submit_signal",
    "orchestration.run",
    "agent.step",
    "tool.call",
    "retrieval.search",
    "policy.evaluate",
    "approval.decide",
    "dispatch.authorize",
    "dispatch.step",
    "verification.verify",
)
REQUIRED_METRICS = (
    "track2.stage.duration",
    "track2.errors",
    "track2.verification.failures",
    "track2.agent.step.duration",
    "track2.agent.steps",
    "track2.approvals.pending",
    "track2.dispatch.attempts",
    "gen_ai.client.token.usage",
    "track2.agent.cost.estimate",
)


@contextmanager
def network_blocked() -> Iterator[None]:
    """Fail any connection attempt for the whole run (DM-01, DEP-06).

    Connection points are replaced, not the ``socket`` class itself, so a
    lazily imported module that subclasses it (``ssl``) still loads.
    """
    points: tuple[tuple[Any, str], ...] = (
        (socket.socket, "connect"),
        (socket.socket, "connect_ex"),
        (socket, "create_connection"),
        (socket, "getaddrinfo"),
    )
    originals = [(owner, name, getattr(owner, name)) for owner, name in points]

    def deny(*args: object, **kwargs: object) -> object:
        raise AssertionError("network access attempted")

    for owner, name in points:
        setattr(owner, name, deny)
    try:
        yield
    finally:
        for owner, name, original in originals:
            setattr(owner, name, original)


class Obs:
    """In-memory exporters; nothing leaves the process."""

    def __init__(self) -> None:
        self.exporter = InMemorySpanExporter()
        self.traces = TracerProvider()
        self.traces.add_span_processor(SimpleSpanProcessor(self.exporter))
        self.reader = InMemoryMetricReader()
        self.meters = MeterProvider(metric_readers=[self.reader])

    def spans(self) -> list[ReadableSpan]:
        return list(self.exporter.get_finished_spans())

    def metric_names(self) -> set[str]:
        data = self.reader.get_metrics_data()
        if data is None:
            return set()
        return {
            m.name
            for r in data.resource_metrics
            for s in r.scope_metrics
            for m in s.metrics
        }

    def metrics_json(self) -> str:
        data = self.reader.get_metrics_data()
        return "" if data is None else data.to_json()


def span_tree(spans: list[ReadableSpan]) -> list[str]:
    """The span tree as indented names (no ids, no timing), in start order."""
    children: dict[int | None, list[ReadableSpan]] = {}
    for span in spans:
        parent = span.parent.span_id if span.parent is not None else None
        children.setdefault(parent, []).append(span)
    lines: list[str] = []

    def walk(parent: int | None, depth: int) -> None:
        for span in sorted(
            children.get(parent, []), key=lambda s: (s.start_time or 0, s.name)
        ):
            outcome = (span.attributes or {}).get("track2.outcome")
            suffix = f" [{outcome}]" if outcome else ""
            lines.append("  " * depth + span.name + suffix)
            walk(span.context.span_id, depth + 1)

    walk(None, 0)
    return lines


class Report:
    """Collects checks and prints them."""

    def __init__(self) -> None:
        self.checks: list[dict[str, object]] = []
        self.transcript: list[str] = []

    def say(self, line: str = "") -> None:
        self.transcript.append(line)
        print(line)

    def check(self, name: str, passed: bool, detail: str = "") -> None:
        self.checks.append({"check": name, "passed": bool(passed), "detail": detail})
        self.say(
            f"  [{'PASS' if passed else 'FAIL'}] {name}"
            + (f" ({detail})" if detail else "")
        )


def run(output: Path = OUTPUT) -> bool:
    """Run the demonstration; return True when every check passed."""
    report = Report()
    canary = "canary-s12-" + hashlib.sha256(str(ROOT).encode()).hexdigest()[:16]
    work = Path(tempfile.mkdtemp(prefix="s12-", dir=output.parent))
    output.parent.mkdir(parents=True, exist_ok=True)
    report.say(f"S12 observability, evaluation, cost, and SLO demonstration  {NOTICE}")
    report.say(
        "  FIXTURE MODEL, SIMULATED TARGET SYSTEM, sockets blocked. Not E4. Not E5."
    )
    runtimes: list[Any] = []
    try:
        with network_blocked():
            obs = Obs()
            tracer = obs.traces.get_tracer("s12-evidence")
            meter = obs.meters.get_meter("s12-evidence")
            secrets = synthetic_dispatch_secrets(marker=canary)
            key = secrets.get(APPROVAL_MAC_KEY) or ""
            logs: list[str] = []
            log = StructuredLog(logs.append, redactor=Redactor(secret_values=[key]))

            report.say("\n== 1. SCN-01 lifecycle with telemetry (intake to VERIFIED)")
            good = compose_lifecycle_runtime(
                work / "good.sqlite3",
                work / "good-ledger.sqlite3",
                secrets=secrets,
                tracer=tracer,
                meter=meter,
            )
            runtimes.append(good)
            with tracer.start_as_current_span("scenario.scn01"):
                tenant, workflow_id, state = drive_lifecycle(good, "s11-restart")
            log.emit(
                "scn01.completed", tenant=tenant, workflow=workflow_id,
                state=state.value, note=f"mac={key}",
            )  # fmt: skip
            report.check("SCN-01 reaches VERIFIED", state is WorkflowState.VERIFIED)
            spans = obs.spans()
            tree = span_tree(spans)
            for line in tree:
                report.say("    " + line)
            names = {s.name for s in spans}
            report.check(
                "span tree covers intake, agents, retrieval, tools, policy, approval, dispatch, verification",
                all(n in names for n in REQUIRED_SPANS),
                f"{len(spans)} spans",
            )
            report.check(
                "one trace, every span parented",
                len({s.context.trace_id for s in spans}) == 1
                and sum(1 for s in spans if s.parent is None) == 1,
            )
            report.check(
                "every span carries workflow, tenant, and mode",
                all(
                    {"track2.mode"} <= set(s.attributes or {})
                    and bool(
                        {"track2.workflow.id", "track2.workflow"}
                        & set(s.attributes or {})
                    )
                    and bool(
                        {"track2.tenant.id", "track2.tenant"} & set(s.attributes or {})
                    )
                    and (s.attributes or {}).get("track2.mode") == MODE
                    for s in spans
                    if s.name != "scenario.scn01"
                ),
            )

            report.say("\n== 2. Failure path: a false success is never verified")
            bad = compose_lifecycle_runtime(
                work / "bad.sqlite3",
                work / "bad-ledger.sqlite3",
                secrets=secrets,
                tracer=tracer,
                meter=meter,
                faults=["false_success"],
            )
            runtimes.append(bad)
            _, _, bad_state = drive_lifecycle(bad, "s11-restart")
            report.check(
                "false success escalates and is counted as a verification failure",
                bad_state is WorkflowState.ESCALATED
                and "track2.verification.failures" in obs.metric_names(),
                bad_state.value,
            )
            try:
                good.verification.verify(tenant, workflow_id)
            except Exception as error:  # noqa: BLE001 - the error counter is the point
                log.emit(
                    "verify.refused",
                    "error",
                    workflow=workflow_id,
                    reason=type(error).__name__,
                )

            report.say("\n== 3. Metrics (OBS-02)")
            present = obs.metric_names()
            report.check(
                "latency, errors, pending approvals, action success, verification failures, tokens, cost",
                all(m in present for m in REQUIRED_METRICS),
                f"{len(present)} metrics",
            )

            report.say("\n== 4. Canary secret (SEC-06b, SEC-07)")
            audits = "".join(
                repr(e.as_view())
                for rt in (good, bad)
                for e in rt.service.audit("tenant-a")
            )
            haystack = (
                "".join(s.to_json() for s in obs.spans())
                + obs.metrics_json()
                + "".join(logs)
                + audits
            )
            report.check(
                "canary is in play (in the approval MAC key) and the key is absent from all output",
                canary in key and canary not in haystack and key not in haystack,
            )
            leak = StructuredLog(lambda line: None)
            planted = leak.emit("probe.leak", note=canary)
            report.check(
                "positive control: an unredacted leak is detected", canary in planted
            )

            report.say("\n== 5. Budget exhaustion with a fake provider (COST-01)")
            import pytest

            code = pytest.main(
                ["-q", "-p", "no:cacheprovider", "--basetemp", str(work / "pytest"),
                 str(ROOT / "tests" / "test_s12_cost.py"), "-k", "ceiling or q7"]
            )  # fmt: skip
            report.check(
                "token, call, and run ceilings stop provider calls and escalate; Q7 holds",
                code == 0,
                f"pytest exit {int(code)}",
            )

            report.say(
                "\n== 6. Evaluation harness, thresholds, SLO baseline (EVAL-01, EVAL-02, SLO-01)"
            )
            results = run_suite(work / "eval")
            report.say("    " + render_report(results).splitlines()[2])
            for check in results["thresholds"]:
                observed = check["observed"]
                report.check(
                    f"threshold {check['metric']} {check['op']} {check['target']}",
                    bool(check["passed"]),
                    "n/a" if observed is None else f"{observed:.3f}",
                )
            for name in ("workflow_success_rate", "api_latency_p95_ms"):
                report.check(f"SLO {name}", bool(results["slo"][name]["passed"]))
            report.check(
                "report and results carry the mode label and a NOT EVIDENCED live section",
                results["mode"] == MODE
                and results["live"]["status"] == "NOT EVIDENCED"
                and "NOT EVIDENCED" in render_report(results),
            )

        overall = all(bool(c["passed"]) for c in report.checks)
        digest_source = {
            "checks": [
                {"check": c["check"], "passed": c["passed"]} for c in report.checks
            ],
            "span_tree": tree,
            "evaluation_digest": normalized_digest(results),
        }
        digest = hashlib.sha256(
            json.dumps(digest_source, sort_keys=True).encode("utf-8")
        ).hexdigest()
        report.say(f"\noverall={'PASS' if overall else 'FAIL'}  digest={digest}")
        report.say(
            "Evidence class: Builder-run unless a Reviewer reproduces it on a clean checkout (E3)."
        )
        output.write_text(
            json.dumps(
                {
                    "mode": MODE,
                    "notice": NOTICE,
                    "overall": "PASS" if overall else "FAIL",
                    "checks": report.checks,
                    "span_tree": tree,
                    "evaluation": {
                        "suite_version": results["suite_version"],
                        "overall": results["overall"],
                        "metrics": results["metrics"],
                        "slo": results["slo"],
                    },
                    "normalized_digest": digest,
                },
                indent=2,
            )
            + "\n",
            encoding="utf-8",
        )
        if canary in output.read_text(encoding="utf-8"):
            raise AssertionError("canary leaked into the results file")
        return overall
    finally:
        for runtime in runtimes:
            runtime.close()
        shutil.rmtree(work, ignore_errors=True)


def main() -> int:
    """Entry point."""
    return 0 if run() else 1


if __name__ == "__main__":
    sys.exit(main())
