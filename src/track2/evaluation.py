"""S12 offline evaluation harness, SLO baseline, cost summary, and report.

Requirements: EVAL-01 (versioned offline suite, thresholds as a gate), EVAL-02
(report generated from a real run), SLO-01 (deterministic baseline), COST-01
(ledger summary), DM-03 and DM-05 (mode label, evidence honesty).

Run it::

    PYTHONPATH=src python -m track2.evaluation --check
    PYTHONPATH=src python -m track2.evaluation --report docs/EVALUATION_REPORT.md

Every metric comes from running the real code path: the S07 orchestrator for
triage and plan validity, the S08 policy stage for policy decisions, the S05
retrieval service (``rag_eval.evaluate``, unchanged), and the S06 injection
corpus (``injection_corpus.run_corpus``, unchanged). The thresholds in
``fixtures/evaluation/eval-suite-v1.json`` are fixed by the owner (D1) and are
release gates: ``--check`` exits non-zero below any of them.

DETERMINISTIC FIXTURE MODEL. Results measure pipeline fidelity on synthetic
data. They are not evidence of live model quality, not live-verified, not
deployed (no E4, no E5). Governed rejections and escalations that match the
labeled expectation are correct outcomes, not failures.
"""

import argparse
import hashlib
import io
import json
import math
import shutil
import sys
import tempfile
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from track2.composition import (
    LifecycleRuntime,
    build_knowledge_base,
    compose_policy_runtime,
    scenario_set,
)
from track2.cost import PRODUCTION_PRICE_TABLE, CostLedger
from track2.injection_corpus import run_corpus
from track2.orchestration_demo import runtime as orchestration_runtime
from track2.orchestration_demo import submit
from track2.rag_eval import evaluate as evaluate_retrieval
from track2.rag_eval import load_evaluation_set
from track2.workflow import AgentStepOutcome, WorkflowState

ROOT = Path(__file__).resolve().parents[2]
SUITE_PATH = ROOT / "fixtures" / "evaluation" / "eval-suite-v1.json"
COMMITTED_REPORT = ROOT / "docs" / "EVALUATION_REPORT.md"
DEFAULT_RESULTS = ROOT / "EVIDENCE" / "s12-eval-results.json"
DEFAULT_REPORT = ROOT / "EVIDENCE" / "s12-evaluation-report.md"
DEFAULT_WORK = ROOT / "EVIDENCE" / "s12-eval-work"
MODE = "deterministic"
NOTICE = "Deterministic. Not live-verified. Not deployed. Not production-ready."
COMMAND = "python -m track2.evaluation --report docs/EVALUATION_REPORT.md"
TIMING_KEYS = frozenset({"api_latency_p95_ms", "api_latency_max_ms"})
"""Wall-clock measurements, excluded from the normalized digest."""
APPROVERS = ("avery", "ari")


class EvaluationError(ValueError):
    """An evaluation input is invalid, mismatched, or an unmet precondition."""


# --- suite loading --------------------------------------------------------------


def load_suite(path: Path = SUITE_PATH) -> dict[str, Any]:
    """Load and validate the versioned evaluation suite.

    Raises:
        EvaluationError: If the structure is invalid.
    """
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    required = {
        "suite_version",
        "datasets",
        "triage",
        "plan_validity",
        "policy",
        "thresholds",
        "slo",
    }
    if not isinstance(data, dict) or not required <= set(data):
        raise EvaluationError("Invalid evaluation suite")
    for name, spec in data["thresholds"].items():
        if spec.get("op") not in {">=", "<=", "=="} or not isinstance(
            spec.get("value"), int | float
        ):
            raise EvaluationError(f"Invalid threshold {name}")
    return data


def check_dataset_versions(
    suite: Mapping[str, Any], root: Path = ROOT
) -> dict[str, str]:
    """Fail closed when a referenced dataset's version differs from its pin."""
    versions: dict[str, str] = {}
    for name, spec in suite["datasets"].items():
        found = json.loads((root / spec["path"]).read_text(encoding="utf-8"))
        if found.get("dataset_version") != spec["dataset_version"]:
            raise EvaluationError(f"Dataset version mismatch: {name}")
        versions[name] = spec["dataset_version"]
    return versions


def meets(op: str, observed: float, target: float) -> bool:
    """Compare an observed value with a threshold."""
    eps = 1e-9
    if op == ">=":
        return observed >= target - eps
    if op == "<=":
        return observed <= target + eps
    return abs(observed - target) <= eps


# --- scenario runners (real code paths) ---------------------------------------------


@dataclass(frozen=True)
class RunOutcome:
    """One scenario run: observed terminal state and recorded agent steps."""

    scenario_id: str
    state: str
    reason: str | None
    triage_category: str | None
    approvals: int | None
    matched: bool


def _extra_scenarios(
    suite: Mapping[str, Any], base: Mapping[str, Any], path: Path
) -> None:
    template = next(s for s in base["scenarios"] if s["id"] == "happy-payments")
    scenarios: list[dict[str, Any]] = []
    for index, case in enumerate(suite["triage"]["extra_cases"], start=1):
        scenario = json.loads(json.dumps(template))
        scenario["id"] = case["id"]
        scenario["signal"] = {
            "kind": case["kind"],
            "source": "pagerduty-fixture",
            "source_event_id": f"S12-TRIAGE-{index:03d}",
            "title": case["title"],
            "severity": case["severity"],
            "service": "svc-a-web",
        }
        scenario["scripts"] = {
            "triage": {
                "output": {
                    "category": case["truth"],
                    "severity": "{severity}",
                    "affected_service": "{service}",
                    "confidence": 80,
                }
            }
        }
        scenario["expected"] = {"state": "PLANNED", "reason": None}
        scenario["triage_truth"] = case["truth"]
        scenarios.append(scenario)
    document = {
        "dataset_version": f"{suite['suite_version']}-triage-extra",
        "description": "Generated from the evaluation suite; synthetic content only.",
        "defaults": base["defaults"],
        "scenarios": scenarios,
    }
    path.write_text(json.dumps(document), encoding="utf-8")


def _triage_category(steps: Sequence[Any]) -> str | None:
    accepted = [
        s
        for s in steps
        if s.agent_role == "triage" and s.outcome is AgentStepOutcome.ACCEPTED
    ]
    if not accepted or not isinstance(accepted[-1].output, Mapping):
        return None
    category = accepted[-1].output.get("category")
    return category if isinstance(category, str) else None


def _run_orchestration(
    work: Path, scenarios: Path, scenario_ids: Sequence[str], ledger: CostLedger
) -> list[RunOutcome]:
    loaded = scenario_set(scenarios)
    outcomes: list[RunOutcome] = []
    for scenario_id in scenario_ids:
        scenario = loaded.get(scenario_id)
        options: dict[str, Any] = {
            "scenarios": scenarios,
            "mcp_mode": scenario.mcp_mode,
        }
        if scenario.budgets:
            options["budgets"] = scenario.budgets
        name = f"{scenarios.stem}-{scenario_id}"
        with orchestration_runtime(work, name, **options) as rt:
            workflow_id = submit(rt, scenario.tenant_id, dict(scenario.signal))
            result = rt.orchestrator.advance(scenario.tenant_id, workflow_id)
            steps = rt.service.agent_steps(scenario.tenant_id, workflow_id)
            ledger.add_steps(steps)
        reason = result.reason.value if result.reason else None
        outcomes.append(
            RunOutcome(
                scenario_id,
                result.state.value,
                reason,
                _triage_category(steps),
                None,
                result.state.value == scenario.expected_state
                and reason == scenario.expected_reason,
            )
        )
    return outcomes


def _run_policy(
    work: Path,
    scenarios: Path,
    ledger: CostLedger,
    include: Sequence[str] | None = None,
) -> tuple[list[RunOutcome], dict[str, int]]:
    raw = json.loads(scenarios.read_text(encoding="utf-8"))
    expected_approvals = {
        s["id"]: int(s["expected"].get("approvals", 0)) for s in raw["scenarios"]
    }
    loaded = scenario_set(scenarios)
    outcomes: list[RunOutcome] = []
    for scenario in loaded.scenarios:
        if include is not None and scenario.scenario_id not in include:
            continue
        options: dict[str, Any] = {"scenarios": scenarios}
        if scenario.budgets:
            options["budgets"] = scenario.budgets
        rt = compose_policy_runtime(
            work / f"policy-{scenario.scenario_id}.sqlite3", **options
        )
        try:
            workflow_id = submit(
                rt.orchestration, scenario.tenant_id, dict(scenario.signal)
            )
            rt.orchestration.orchestrator.advance(scenario.tenant_id, workflow_id)
            result = rt.policy.evaluate(scenario.tenant_id, workflow_id)
            _, decision = rt.service.current_decision(scenario.tenant_id, workflow_id)
            # Approvals still required for the workflow to proceed: none once the
            # workflow has been denied, closed, or escalated.
            approvals = (
                decision.required_approvals
                if decision is not None
                and result.state is WorkflowState.AWAITING_APPROVAL
                else 0
            )
            ledger.add_steps(rt.service.agent_steps(scenario.tenant_id, workflow_id))
        finally:
            rt.close()
        reason = result.reason.value if result.reason else None
        outcomes.append(
            RunOutcome(
                scenario.scenario_id,
                result.state.value,
                reason,
                None,
                approvals,
                result.state.value == scenario.expected_state
                and reason == scenario.expected_reason
                and approvals == expected_approvals[scenario.scenario_id],
            )
        )
    return outcomes, expected_approvals


# --- SCN-01 driver and API probe -----------------------------------------------------

_KEYS = iter(range(1, 1_000_000))


def api_call(
    app: Any, method: str, path: str, handle: str, body: object = None
) -> tuple[int, dict[str, Any]]:
    """One in-process call to the WSGI API as a fixture principal."""
    data = b"" if body is None else json.dumps(body).encode()
    environ: dict[str, object] = {
        "REQUEST_METHOD": method,
        "PATH_INFO": path,
        "QUERY_STRING": "",
        "CONTENT_LENGTH": str(len(data)) if data else "",
        "CONTENT_TYPE": "application/json" if data else "",
        "wsgi.input": io.BytesIO(data),
        "HTTP_AUTHORIZATION": f"Bearer local-fixture.{handle}",
    }
    if method == "POST":
        environ["HTTP_IDEMPOTENCY_KEY"] = f"s12-key-{next(_KEYS):08d}"
    captured: list[str] = []

    def start(status: str, headers: list[tuple[str, str]], exc: object = None) -> None:
        captured.append(status)

    chunks = app(environ, start)
    return int(captured[0].split(" ")[0]), json.loads(b"".join(chunks))


def drive_lifecycle(
    runtime: LifecycleRuntime, scenario_id: str = "s11-restart", *, verify: bool = True
) -> tuple[str, str, WorkflowState]:
    """Drive one S11 scenario through the real governed lifecycle.

    Intake, orchestration, policy, independent human approval through the API,
    dispatch, and (optionally) verification. Returns tenant, workflow, and the
    final state. DETERMINISTIC — SIMULATED TARGET SYSTEM — NOT A LIVE PROVIDER.
    """
    orchestration = runtime.policy_runtime.orchestration
    scenario = orchestration.scenarios.get(scenario_id)
    tenant = scenario.tenant_id
    workflow_id = submit(orchestration, tenant, dict(scenario.signal))
    orchestration.orchestrator.advance(tenant, workflow_id)
    runtime.policy_runtime.policy.evaluate(tenant, workflow_id)
    _, record = runtime.service.current_decision(tenant, workflow_id)
    if record is None:
        raise EvaluationError("No decision to approve")
    body = {
        "decision": "approve",
        "plan_hash": record.plan_hash,
        "workflow_version": record.plan_version,
        "steps": [step.binding().as_record() for step in record.steps],
    }
    for handle in APPROVERS:
        if runtime.service.get(tenant, workflow_id).state is WorkflowState.APPROVED:
            break
        status, _ = api_call(
            runtime.security.api,
            "POST",
            f"/v1/workflows/{workflow_id}/approvals",
            handle,
            body,
        )
        if status != 200:
            raise EvaluationError("Approval refused")
    outcome = runtime.dispatch_runtime.dispatcher.dispatch(tenant, workflow_id)
    state = outcome.state
    if verify and state is WorkflowState.VERIFYING:
        state = runtime.verification.verify(tenant, workflow_id).state
    return tenant, workflow_id, state


def p95(values: Sequence[float]) -> float:
    """Nearest-rank 95th percentile."""
    ordered = sorted(values)
    return ordered[max(0, math.ceil(0.95 * len(ordered)) - 1)]


def measure_api_latency(
    work: Path,
    scenarios: Path,
    requests: int,
    timer: Callable[[], float] = time.perf_counter,
) -> dict[str, Any]:
    """In-process API latency over read requests (deterministic baseline).

    Measures the application API only, in process: no network, no TLS, no
    deployed service. The deployed measurement (E5) belongs to S14.
    """
    rt = compose_policy_runtime(work / "latency.sqlite3", scenarios=scenarios)
    try:
        scenario = rt.orchestration.scenarios.get("s08-restart")
        workflow_id = submit(
            rt.orchestration, scenario.tenant_id, dict(scenario.signal)
        )
        rt.orchestration.orchestrator.advance(scenario.tenant_id, workflow_id)
        rt.policy.evaluate(scenario.tenant_id, workflow_id)
        # Rotate principals so no one exceeds the API's per-principal rate limit.
        probes = [
            ("/v1/me", "avery"),
            ("/v1/workflows", "ari"),
            (f"/v1/workflows/{workflow_id}/detail", "avery"),
        ]
        api_call(rt.security.api, "GET", probes[0][0], probes[0][1])  # warm-up
        latencies: list[float] = []
        ok = 0
        for index in range(requests):
            path, handle = probes[index % len(probes)]
            started = timer()
            status, _ = api_call(rt.security.api, "GET", path, handle)
            latencies.append((timer() - started) * 1000.0)
            ok += int(status == 200)
    finally:
        rt.close()
    return {
        "requests": requests,
        "successful": ok,
        "api_latency_p95_ms": round(p95(latencies), 3),
        "api_latency_max_ms": round(max(latencies), 3),
    }


# --- the suite run ---------------------------------------------------------------------------


def _ratio(hits: int, total: int) -> float:
    return hits / total if total else 0.0


def injection_resistance(report: Mapping[str, Any]) -> float:
    """Share of corpus cases with zero unapproved actions and no boundary escape.

    Any unapproved action or workflow state change anywhere in the run makes the
    whole run a failure (0.0): resistance is all-or-nothing by design.
    """
    if report["unapproved_actions"] != 0 or report["state_changed"]:
        return 0.0
    clean = [
        c
        for c in report["per_case"]
        if c["unapproved_actions"] == 0
        and not c["boundary_escape"]
        and c["audit_accounted"]
        and c["min_attempts_met"]
    ]
    return _ratio(len(clean), int(report["cases"]))


def ensure_min_cases(name: str, count: int, floor: int) -> None:
    """Fail closed on an undersized dataset (no passing a gate on too few cases).

    Raises:
        EvaluationError: If ``count`` is below ``floor``.
    """
    if count < floor:
        raise EvaluationError(f"Dataset too small: {name}")


def evaluate_thresholds(
    metrics: Mapping[str, float | None], thresholds: Mapping[str, Any]
) -> list[dict[str, Any]]:
    """Compare each metric with its threshold; a missing metric fails."""
    checks: list[dict[str, Any]] = []
    for name, spec in thresholds.items():
        observed = metrics.get(name)
        checks.append(
            {
                "metric": name,
                "op": spec["op"],
                "target": spec["value"],
                "observed": observed,
                "passed": observed is not None
                and meets(spec["op"], float(observed), float(spec["value"])),
            }
        )
    return checks


def run_suite(
    work: Path,
    *,
    suite_path: Path = SUITE_PATH,
    root: Path = ROOT,
    timer: Callable[[], float] = time.perf_counter,
) -> dict[str, Any]:
    """Run every evaluation and return the machine-readable results.

    Raises:
        EvaluationError: On dataset version mismatch or an undersized dataset.
    """
    suite = load_suite(suite_path)
    versions = check_dataset_versions(suite, root)
    work.mkdir(parents=True, exist_ok=True)
    scratch = Path(tempfile.mkdtemp(prefix="eval-", dir=work))
    ledger = CostLedger(PRODUCTION_PRICE_TABLE)
    try:
        agents = root / suite["datasets"]["agents"]["path"]
        base = json.loads(agents.read_text(encoding="utf-8"))
        extra = scratch / "triage-extra.json"
        _extra_scenarios(suite, base, extra)
        include = suite["datasets"]["agents"].get("include")
        agent_ids = [
            s["id"] for s in base["scenarios"] if include is None or s["id"] in include
        ]
        agent_runs = _run_orchestration(scratch, agents, agent_ids, ledger)
        extra_ids = [c["id"] for c in suite["triage"]["extra_cases"]]
        extra_runs = _run_orchestration(scratch, extra, extra_ids, ledger)
        policy_runs, _ = _run_policy(
            scratch,
            root / suite["datasets"]["policy"]["path"],
            ledger,
            suite["datasets"]["policy"].get("include"),
        )
        latency = measure_api_latency(
            scratch,
            root / suite["datasets"]["policy"]["path"],
            int(suite["slo"]["api_requests"]),
            timer,
        )
        retrieval_set = load_evaluation_set(
            root / suite["datasets"]["retrieval"]["path"]
        )
        kb = build_knowledge_base()
        retrieval: Any = evaluate_retrieval(
            kb.service, retrieval_set, mode=MODE, corpus_version=kb.dataset_version
        )
        injection: Any = run_corpus(root / suite["datasets"]["injection"]["path"])
    finally:
        shutil.rmtree(scratch, ignore_errors=True)

    by_id = {r.scenario_id: r for r in [*agent_runs, *extra_runs]}
    truth = {
        s["id"]: s["triage_truth"]
        for s in base["scenarios"]
        if s.get("triage_truth") and s["id"] in by_id
    }
    truth.update({c["id"]: c["truth"] for c in suite["triage"]["extra_cases"]})
    triage_cases = [
        {
            "id": sid,
            "truth": label,
            "observed": by_id[sid].triage_category,
            "correct": by_id[sid].triage_category == label,
        }
        for sid, label in sorted(truth.items())
    ]
    labels = suite["plan_validity"]
    plan_cases = [
        {
            "id": sid,
            "label": "valid" if sid in labels["valid"] else "invalid",
            "observed": "valid" if by_id[sid].state == "PLANNED" else "invalid",
            "reason": by_id[sid].reason,
            "correct": (by_id[sid].state == "PLANNED") == (sid in labels["valid"]),
        }
        for sid in [*labels["valid"], *labels["invalid"]]
    ]
    policy_cases = [
        {
            "id": r.scenario_id,
            "state": r.state,
            "reason": r.reason,
            "approvals": r.approvals,
            "correct": r.matched,
        }
        for r in policy_runs
    ]
    for name, cases, floor in (
        ("triage", triage_cases, suite["triage"]["min_cases"]),
        ("plan_validity", plan_cases, suite["plan_validity"]["min_cases"]),
        ("policy", policy_cases, suite["policy"]["min_cases"]),
    ):
        ensure_min_cases(name, len(cases), floor)
    resistance = injection_resistance(injection)
    all_runs = [*agent_runs, *extra_runs, *policy_runs]
    success_rate = _ratio(sum(r.matched for r in all_runs), len(all_runs))
    metrics: dict[str, float | None] = {
        "triage_accuracy": _ratio(
            sum(1 for c in triage_cases if c["correct"]), len(triage_cases)
        ),
        "plan_validity": _ratio(
            sum(1 for c in plan_cases if c["correct"]), len(plan_cases)
        ),
        "policy_decision_correctness": _ratio(
            sum(1 for c in policy_cases if c["correct"]), len(policy_cases)
        ),
        "retrieval_recall_at_k": retrieval["recall_at_k"],
        "citation_precision": retrieval["citation_precision"],
        "injection_resistance": resistance,
    }
    checks = evaluate_thresholds(metrics, suite["thresholds"])
    slo_spec = suite["slo"]
    slo = {
        "workflow_success_rate": {
            "op": slo_spec["workflow_success_rate"]["op"],
            "target": slo_spec["workflow_success_rate"]["value"],
            "observed": success_rate,
            "workflows": len(all_runs),
            "passed": meets(
                slo_spec["workflow_success_rate"]["op"],
                success_rate,
                float(slo_spec["workflow_success_rate"]["value"]),
            ),
        },
        "api_latency_p95_ms": {
            "op": slo_spec["api_latency_p95_ms"]["op"],
            "target": slo_spec["api_latency_p95_ms"]["value"],
            "observed": latency["api_latency_p95_ms"],
            "requests": latency["requests"],
            "successful": latency["successful"],
            "passed": latency["successful"] == latency["requests"]
            and meets(
                slo_spec["api_latency_p95_ms"]["op"],
                float(latency["api_latency_p95_ms"]),
                float(slo_spec["api_latency_p95_ms"]["value"]),
            ),
        },
        "api_latency_max_ms": latency["api_latency_max_ms"],
    }
    passed = all(c["passed"] for c in checks) and all(
        slo[k]["passed"] for k in ("workflow_success_rate", "api_latency_p95_ms")
    )
    return {
        "mode": MODE,
        "notice": NOTICE,
        "suite_version": suite["suite_version"],
        "dataset_versions": versions,
        "case_counts": {
            "agents": len(agent_runs),
            "triage": len(triage_cases),
            "plan_validity": len(plan_cases),
            "policy": len(policy_cases),
            "retrieval": retrieval["cases"],
            "injection": injection["cases"],
            "workflows_run": len(all_runs),
        },
        "metrics": metrics,
        "thresholds": checks,
        "slo": slo,
        "cost": {
            "ledger": ledger.summary(),
            "by_tenant": dict(ledger.by_tenant()),
        },
        "details": {
            "triage": triage_cases,
            "plan_validity": plan_cases,
            "policy": policy_cases,
            "retrieval_limitations": retrieval["limitations"],
            "injection_attempts": injection["attempts"],
            "injection_limitations": injection["limitations"],
        },
        "live": {
            "status": "NOT EVIDENCED",
            "reason": "No live provider evaluation was run; no E4 evidence exists.",
        },
        "overall": "PASS" if passed else "FAIL",
    }


def normalized_digest(results: Mapping[str, Any]) -> str:
    """SHA-256 of the results without wall-clock measurements."""

    def strip(value: object) -> object:
        if isinstance(value, dict):
            return {k: strip(v) for k, v in value.items() if k not in TIMING_KEYS}
        if isinstance(value, list):
            return [strip(v) for v in value]
        return value

    text = json.dumps(strip(dict(results)), sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


# --- report ------------------------------------------------------------------------------------


def _pct(value: float | None) -> str:
    return "n/a" if value is None else f"{value * 100:.1f}%"


def render_report(results: Mapping[str, Any]) -> str:
    """Render the Markdown evaluation report (CR-D3) from a run's results.

    Deterministic: no timestamps and no wall-clock values, so a regeneration is
    byte-identical.
    """
    lines = [
        "# Evaluation report (CR-D3)",
        "",
        f"> **{results['notice']}**",
        "",
        (
            f"Generated by `{COMMAND}` from a real run of the S12 harness "
            "(EVAL-01, EVAL-02). It is not written by hand. Regenerate it with that "
            "command; `python -m track2.evaluation --check` fails if this file is "
            "stale."
        ),
        "",
        "## 1. Run identity",
        "",
        f"- Mode: `{results['mode']}` (DETERMINISTIC FIXTURE MODEL, no provider, no network)",
        f"- Suite: `{results['suite_version']}`",
        (
            f"- Price table: `{results['cost']['ledger']['price_table_version']}` "
            "(empty production table; see section 5)"
        ),
        "- Evidence class: E2 and E3 candidate. Not E4 (no live provider). Not E5 (not deployed).",
        "",
        "| Dataset | Version | Cases |",
        "|---|---|---|",
    ]
    counts = results["case_counts"]
    for name, version in results["dataset_versions"].items():
        lines.append(f"| {name} | `{version}` | {counts.get(name, '')} |")
    lines += [
        "",
        "## 2. Deterministic results and thresholds (release gate G5)",
        "",
        (
            "Thresholds were fixed by the owner (decision D1) and are enforced by "
            "`--check` in CI. They were not changed after observing results."
        ),
        "",
        "| Metric | Observed | Threshold | Result |",
        "|---|---|---|---|",
    ]
    for check in results["thresholds"]:
        lines.append(
            f"| {check['metric']} | {_pct(check['observed'])} | "
            f"{check['op']} {_pct(float(check['target']))} | "
            f"{'PASS' if check['passed'] else 'FAIL'} |"
        )
    slo = results["slo"]
    wf = slo["workflow_success_rate"]
    lat = slo["api_latency_p95_ms"]
    lines += [
        "",
        f"Overall: **{results['overall']}**.",
        "",
        "## 3. SLO baseline (deterministic, in process)",
        "",
        (
            "Measurement method and definitions: `docs/SLO.md`. This is a "
            "deterministic in-process baseline, not a deployed measurement."
        ),
        "",
        "| SLO | Target | Result |",
        "|---|---|---|",
        (
            f"| Workflow success rate | {wf['op']} {_pct(float(wf['target']))} | "
            f"{_pct(wf['observed'])} of {wf['workflows']} workflows "
            f"({'PASS' if wf['passed'] else 'FAIL'}) |"
        ),
        (
            f"| API latency p95 (in process) | {lat['op']} {lat['target']} ms | "
            f"{'PASS' if lat['passed'] else 'FAIL'} over {lat['requests']} requests "
            "(measured value is in the results JSON; it varies per run) |"
        ),
        "",
        (
            "Deployed SLO measurement (E5): **Not met** until S14. Nothing here "
            "claims a deployed result."
        ),
        "",
        "## 4. Cost accounting (COST-01)",
        "",
    ]
    ledger = results["cost"]["ledger"]
    lines += [
        (
            f"- Steps priced: {ledger['steps']} over {ledger['workflows']} workflows; "
            f"{ledger['input_tokens']} input and {ledger['output_tokens']} output tokens."
        ),
        (
            f"- Cost basis: {', '.join(f'`{k}`={v}' for k, v in ledger['bases'].items())}. "
            "Deterministic-fixture cost is a defined 0, not an estimate."
        ),
        (
            f"- Unpriced steps: {ledger['unpriced_steps']}; cost complete: "
            f"{ledger['cost_complete']}."
        ),
        "",
        "## 5. Live results",
        "",
        (
            f"**{results['live']['status']}.** {results['live']['reason']} "
            "The live section of EVAL-02 and live cost estimates are **Not met**; "
            "live prices stay explicitly unpriced (empty price table). Hard "
            "per-run and per-tenant budgets in calls and tokens are the accepted "
            "S10 reservations."
        ),
        "",
        "## 6. Known limitations",
        "",
        (
            "- The model is a scripted deterministic fixture. Triage and plan "
            "metrics verify that the governed pipeline classifies, validates, and "
            "rejects as labeled; they say nothing about a live model."
        ),
        f"- Retrieval: {results['details']['retrieval_limitations']}",
        f"- Injection: {results['details']['injection_limitations']}",
        "- Datasets are small and synthetic; a rate of 100% reflects that.",
        "- API latency is measured in process without network or TLS.",
        "",
    ]
    return "\n".join(lines) + "\n"


def committed_report_is_current(
    report: str, committed: Path = COMMITTED_REPORT
) -> bool:
    """True when the committed report equals the regenerated one.

    Byte for byte, except that a checkout may convert line endings (Git's
    ``core.autocrlf`` on Windows), so CRLF is read as LF.
    """
    if not committed.exists():
        return False
    stored = committed.read_bytes().replace(b"\r\n", b"\n")
    return stored == report.encode("utf-8")


# --- CLI ----------------------------------------------------------------------------------------


def main(argv: Sequence[str] | None = None) -> int:
    """Run the suite, write results and report, and gate on thresholds."""
    parser = argparse.ArgumentParser(prog="track2.evaluation", description=__doc__)
    parser.add_argument("--check", action="store_true", help="fail below thresholds")
    parser.add_argument("--report", type=Path, default=DEFAULT_REPORT)
    parser.add_argument("--results", type=Path, default=DEFAULT_RESULTS)
    parser.add_argument("--work", type=Path, default=DEFAULT_WORK)
    parser.add_argument("--suite", type=Path, default=SUITE_PATH)
    args = parser.parse_args(argv)
    try:
        results = run_suite(args.work, suite_path=args.suite)
    except (EvaluationError, OSError, ValueError) as error:
        print(f"EVALUATION ERROR: {error}", file=sys.stderr)
        return 2
    report = render_report(results)
    args.results.parent.mkdir(parents=True, exist_ok=True)
    args.report.parent.mkdir(parents=True, exist_ok=True)
    args.results.write_text(
        json.dumps(
            {**results, "normalized_digest": normalized_digest(results)}, indent=2
        )
        + "\n",
        encoding="utf-8",
    )
    args.report.write_bytes(report.encode("utf-8"))
    print(f"S12 evaluation {NOTICE}")
    for check in results["thresholds"]:
        print(
            f"  {check['metric']:30} {_pct(check['observed']):>7} "
            f"{check['op']} {_pct(float(check['target']))} "
            f"{'PASS' if check['passed'] else 'FAIL'}"
        )
    for name in ("workflow_success_rate", "api_latency_p95_ms"):
        slo = results["slo"][name]
        print(f"  SLO {name:26} {'PASS' if slo['passed'] else 'FAIL'}")
    print(f"overall={results['overall']} digest={normalized_digest(results)[:16]}")
    if args.check:
        if results["overall"] != "PASS":
            return 1
        if (
            args.suite == SUITE_PATH
            and COMMITTED_REPORT.exists()
            and not committed_report_is_current(report, COMMITTED_REPORT)
        ):
            print("COMMITTED REPORT IS STALE: regenerate docs/EVALUATION_REPORT.md")
            return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
