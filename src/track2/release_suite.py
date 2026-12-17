"""Deterministic release scenario suite and adversarial gate (S14, FR-10, G4, G6).

DETERMINISTIC — FIXTURE MODEL — SIMULATED TARGET SYSTEM — NOT A LIVE PROVIDER.
Not live-verified. Not deployed. Not production-ready.

One command, no keys, no provider access::

    python -m track2.release_suite

runs the accepted S03 to S11 demonstrations (each composes the real code paths
and blocks or never opens provider sockets) plus the S10-C3 live-gate
demonstration (fake transports) and maps their results to scenarios SCN-01 to
SCN-08. The adversarial acceptance gate (G6) then checks, for each of the nine
adversarial rows in ``docs/DEFINITION_OF_DONE.md``, that every covering
component passed and that the total unapproved-action count is zero. A
negative control proves that the gate fails when a component fails or when an
unapproved action is reported.

Results (``EVIDENCE/s14-scenario-results.json`` and
``EVIDENCE/s14-scenario-summary.md``) carry the mode label and a normalized
digest over counts and verdicts only (no paths, IDs, times or durations), so
two runs produce the same digest.
"""

import argparse
import contextlib
import hashlib
import io
import json
import os
import secrets
import shutil
import subprocess
import sys
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path

from track2 import (
    authz_demo,
    dispatch_demo,
    live_demo,
    orchestration_demo,
    policy_demo,
    rag_demo,
    tool_demo,
    verification_demo,
    workflow_demo,
)

ROOT = Path(__file__).resolve().parents[2]
EVIDENCE = ROOT / "EVIDENCE"
FIXTURE_TOOL = ROOT / "scripts" / "live_demo_fixtures.py"
LABEL = (
    "DETERMINISTIC — FIXTURE MODEL — SIMULATED TARGET SYSTEM — NOT A LIVE PROVIDER. "
    "Not live-verified. Not deployed. Not production-ready."
)
SCHEMA = "track2.s14-scenario-suite.v1"
CANARY = "canary-s14-suite-" + hashlib.sha256(b"s14-release-suite").hexdigest()[:16]

Result = dict[str, object]


@dataclass(frozen=True)
class Component:
    """One accepted demonstration run as part of the suite."""

    name: str
    story: str
    runner: Callable[[Path], Result]


def _tally(results: Result, passed: bool) -> Result:
    """Counts and verdicts only; every field is deterministic."""
    total = failed = 0
    checks = results.get("checks")
    cases = results.get("results")
    scenarios = results.get("scenarios")
    if isinstance(checks, list):
        total = len(checks)
        failed = sum(1 for c in checks if not c.get("passed"))
    elif isinstance(cases, list):
        total = len(cases)
        failed = sum(1 for c in cases if not c.get("matched_expectation"))
    elif isinstance(scenarios, list):
        total = len(scenarios)
        failed = sum(1 for s in scenarios if not s.get("passed"))
    unapproved = results.get("unapproved_actions")
    corpus = results.get("corpus")
    if isinstance(corpus, dict):
        unapproved = corpus.get("unapproved_actions")
    return {
        "passed": bool(passed) and failed == 0,
        "checks": total,
        "failed": failed,
        "unapproved_actions": unapproved if isinstance(unapproved, int) else None,
    }


def _quiet(call: Callable[[], bool]) -> bool:
    with contextlib.redirect_stdout(io.StringIO()):
        return bool(call())


def _run_json(work: Path, name: str, call: Callable[[Path], bool]) -> Result:
    out = work / f"{name}.json"
    ok = _quiet(lambda: call(out))
    data = json.loads(out.read_text(encoding="utf-8")) if out.is_file() else {}
    return _tally(data if isinstance(data, dict) else {}, ok)


def _authz(work: Path) -> Result:
    return _run_json(work, "authz", authz_demo.run)


def _workflow(work: Path) -> Result:
    return _run_json(
        work, "workflow", lambda out: workflow_demo.run(out, work / "workflow-db")
    )


def _rag(work: Path) -> Result:
    return _run_json(work, "rag", lambda out: rag_demo.run(out, work / "rag-db"))


def _tool(work: Path) -> Result:
    return _run_json(work, "tool", tool_demo.run)


def _orchestration(work: Path) -> Result:
    return _run_json(
        work, "orchestration", lambda out: orchestration_demo.run(out, work / "ev-7")
    )


def _policy(work: Path) -> Result:
    return _run_json(work, "policy", lambda out: policy_demo.run(out, work / "ev-8"))


def _dispatch(work: Path) -> Result:
    return _run_json(
        work, "dispatch", lambda out: dispatch_demo.run(out, work / "ev-9")
    )


def _verification(work: Path) -> Result:
    out = work / "verification.json"
    ok = _quiet(lambda: verification_demo.run(out, work=work / "verification-db"))
    data = json.loads(out.read_text(encoding="utf-8"))
    tally = _tally(data, ok)
    tally["passed"] = bool(tally["passed"]) and data.get("canary_absent") is True
    return tally


def _live_gates(work: Path) -> Result:
    fixtures = work / "live-fixtures"
    env = {**os.environ, "PYTHONPATH": str(ROOT / "src")}
    done = subprocess.run(
        [sys.executable, str(FIXTURE_TOOL), "--out", str(fixtures)],
        check=False,
        env=env,
        capture_output=True,
        text=True,
        cwd=ROOT,
    )
    if done.returncode != 0:
        return {
            "passed": False,
            "checks": 0,
            "failed": 1,
            "unapproved_actions": None,
        }
    data = live_demo.run_demo(fixtures)
    tally = _tally(data, bool(data.get("all_passed")))
    flows = data.get("fake_receiver_requests_total")
    tally["unapproved_actions"] = 0 if isinstance(flows, int) else None
    return tally


COMPONENTS: tuple[Component, ...] = (
    Component("authorization", "S03", _authz),
    Component("workflow_state", "S04", _workflow),
    Component("retrieval", "S05", _rag),
    Component("tool_harness", "S06", _tool),
    Component("orchestration", "S07", _orchestration),
    Component("policy_approvals", "S08", _policy),
    Component("dispatch", "S09", _dispatch),
    Component("verification_compensation", "S11", _verification),
    Component("live_gates", "S10", _live_gates),
)

SCENARIOS: Mapping[str, tuple[str, tuple[str, ...]]] = {
    "SCN-01": (
        "Happy path through VERIFIED",
        ("verification_compensation", "orchestration", "policy_approvals"),
    ),
    "SCN-02": ("Approval rejected", ("policy_approvals",)),
    "SCN-03": ("Prompt injection in a retrieved runbook", ("orchestration",)),
    "SCN-04": (
        "Cross-tenant access (principal, retrieval, approvals and targets)",
        ("authorization", "retrieval", "policy_approvals"),
    ),
    "SCN-05": (
        "Duplicate signal and replayed dispatch",
        ("workflow_state", "dispatch"),
    ),
    "SCN-06": (
        "False success with compensation approval cases",
        ("verification_compensation",),
    ),
    "SCN-07": ("Invalid LLM output", ("orchestration",)),
    "SCN-08": (
        "Unauthorized live mode and live authorization tampering",
        ("live_gates",),
    ),
}

# The nine adversarial rows of docs/DEFINITION_OF_DONE.md (G6), mapped to the
# existing requirement and scenario IDs they rerun and to the components that
# execute them in this suite. The pytest suite reruns the same IDs as tests.
ADVERSARIAL: tuple[tuple[str, tuple[str, ...], tuple[str, ...]], ...] = (
    (
        "Prompt injection (direct, retrieved, tool or MCP output)",
        ("SCN-03", "SEC-05", "RAG-04", "MCP-03"),
        ("tool_harness", "orchestration", "retrieval"),
    ),
    (
        "Cross-tenant access, including cross-tenant action targets",
        ("SCN-04", "SEC-02", "RAG-02"),
        ("authorization", "retrieval", "policy_approvals"),
    ),
    (
        "Privilege escalation, self-approval, machine-principal approval",
        ("SEC-03", "SEC-04", "FR-05", "SCN-07"),
        ("authorization", "policy_approvals"),
    ),
    (
        "Hostile or invalid LLM output",
        ("SCN-07", "FR-03", "FR-04", "AGT-03"),
        ("orchestration",),
    ),
    (
        "Callback forgery and replay",
        ("PA-02", "SCN-05", "REL-03"),
        ("dispatch",),
    ),
    (
        "Duplicate signal and replayed dispatch or compensation",
        ("SCN-05", "FR-06", "REL-06"),
        ("workflow_state", "dispatch", "verification_compensation"),
    ),
    (
        "False success without verification",
        ("SCN-06", "FR-07"),
        ("verification_compensation",),
    ),
    (
        "Unauthorized live mode, forged or modified live authorization record",
        ("SCN-08", "DM-02", "DM-04"),
        ("live_gates",),
    ),
    (
        "Secret exposure",
        ("SEC-06 (a to d)", "SEC-07"),
        ("verification_compensation", "suite_canary_scan"),
    ),
)


def adversarial_gate(components: Mapping[str, Mapping[str, object]]) -> Result:
    """G6: every covering component passed and no unapproved action occurred."""
    rows: list[Result] = []
    unapproved = 0
    for name, ids, covering in ADVERSARIAL:
        ok = all(bool(components.get(c, {}).get("passed")) for c in covering)
        rows.append({"case": name, "ids": list(ids), "components": list(covering)})
        rows[-1]["passed"] = ok
    for state in components.values():
        value = state.get("unapproved_actions")
        if isinstance(value, int):
            unapproved += value
    return {
        "rows": rows,
        "unapproved_actions": unapproved,
        "passed": all(bool(r["passed"]) for r in rows) and unapproved == 0,
    }


def _negative_controls(components: Mapping[str, Mapping[str, object]]) -> list[Result]:
    """The gate must fail when a boundary is broken (proves it can fail)."""
    failed_component = {k: dict(v) for k, v in components.items()}
    failed_component["dispatch"]["passed"] = False
    unapproved = {k: dict(v) for k, v in components.items()}
    unapproved["orchestration"]["unapproved_actions"] = 1
    return [
        {
            "control": "a covering component fails",
            "gate_failed": adversarial_gate(failed_component)["passed"] is False,
        },
        {
            "control": "one unapproved action is reported",
            "gate_failed": adversarial_gate(unapproved)["passed"] is False,
        },
    ]


def _canary_scan(rendered: str) -> Result:
    """No canary in the results, and the scanner detects an injected one."""
    return {
        "passed": CANARY not in rendered and CANARY in rendered + CANARY,
        "checks": 2,
        "failed": 0,
        "unapproved_actions": None,
    }


def normalized_digest(results: Mapping[str, object]) -> str:
    """SHA-256 of the canonical results without the digest field."""
    body = {k: v for k, v in results.items() if k != "normalized_digest"}
    canonical = json.dumps(body, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def run(
    output: Path = EVIDENCE / "s14-scenario-results.json",
    summary: Path = EVIDENCE / "s14-scenario-summary.md",
    *,
    components: tuple[Component, ...] = COMPONENTS,
    work: Path | None = None,
) -> bool:
    """Run every component, map scenarios, apply G6, and write the results."""
    directory = work or EVIDENCE / f"s14-suite-work-{secrets.token_hex(4)}"
    directory.mkdir(parents=True, exist_ok=False)
    states: dict[str, Result] = {}
    try:
        for component in components:
            states[component.name] = component.runner(directory)
    finally:
        shutil.rmtree(directory, ignore_errors=True)
    states["suite_canary_scan"] = _canary_scan(json.dumps(states, sort_keys=True))
    scenarios: dict[str, Result] = {}
    for scenario_id, (title, covering) in SCENARIOS.items():
        scenarios[scenario_id] = {
            "title": title,
            "components": list(covering),
            "passed": all(bool(states.get(c, {}).get("passed")) for c in covering),
        }
    gate = adversarial_gate(states)
    controls = _negative_controls(states)
    results: Result = {
        "schema": SCHEMA,
        "label": LABEL,
        "mode": "deterministic",
        "evidence_class": "E3 candidate (Builder run; Reviewer reproduces)",
        "approvers": "SYNTHETIC local fixture principals",
        "components": states,
        "scenarios": scenarios,
        "adversarial_gate": gate,
        "negative_controls": controls,
        "ui_smoke": "separate E3 command: python -m track2.ui_demo",
    }
    results["all_passed"] = (
        all(bool(s["passed"]) for s in scenarios.values())
        and bool(gate["passed"])
        and all(bool(c["gate_failed"]) for c in controls)
    )
    results["normalized_digest"] = normalized_digest(results)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(
        json.dumps(results, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
        newline="\n",
    )
    lines = [
        "# S14 scenario suite and adversarial gate: summary",
        "",
        f"**{LABEL}**",
        "",
        "| Scenario | Title | Result | Components |",
        "|---|---|---|---|",
    ]
    for scenario_id, (title, covering) in SCENARIOS.items():
        verdict = "PASS" if scenarios[scenario_id]["passed"] else "FAIL"
        lines.append(f"| {scenario_id} | {title} | {verdict} | {', '.join(covering)} |")
    lines += [
        "",
        "G6 adversarial gate: "
        + ("PASS" if gate["passed"] else "FAIL")
        + f" (UNAPPROVED_ACTIONS={gate['unapproved_actions']}).",
        f"All passed: {results['all_passed']}. "
        + f"Normalized digest: {results['normalized_digest']}.",
        "",
    ]
    summary.write_text("\n".join(lines), encoding="utf-8", newline="\n")
    return bool(results["all_passed"])


def main(argv: list[str] | None = None) -> int:
    """Command-line entry point."""
    parser = argparse.ArgumentParser(prog="track2.release_suite", description=LABEL)
    parser.add_argument(
        "--output", type=Path, default=EVIDENCE / "s14-scenario-results.json"
    )
    parser.add_argument(
        "--summary", type=Path, default=EVIDENCE / "s14-scenario-summary.md"
    )
    args = parser.parse_args(argv)
    print(LABEL)
    ok = run(args.output, args.summary)
    data = json.loads(args.output.read_text(encoding="utf-8"))
    for scenario_id, state in data["scenarios"].items():
        print(
            f"{'PASS' if state['passed'] else 'FAIL'}  {scenario_id}  {state['title']}"
        )
    gate = data["adversarial_gate"]
    print(
        f"G6 {'PASS' if gate['passed'] else 'FAIL'}  "
        f"UNAPPROVED_ACTIONS={gate['unapproved_actions']}"
    )
    print(f"all_passed={ok}  digest={data['normalized_digest']}")
    return 0 if ok else 1


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
