"""S12 evaluation harness, report, SLO baseline, and gate (EVAL-01, EVAL-02, SLO-01).

Deterministic (E2). DETERMINISTIC FIXTURE MODEL — NOT A LIVE PROVIDER. Most
tests run a small subset suite (same code paths, fewer scenarios) so the
regression stays fast; the full suite is run by the evaluation gate
(``python -m track2.evaluation --check``), whose results are recorded in the
Builder report and reproduced independently by the Reviewer (E3).
Acceptance IDs (Step 142 section 9): AC-11 to AC-17, AC-22, AC-23.
"""

import copy
import json
import re
import socket
from pathlib import Path
from typing import Any

import pytest

from track2 import evaluation
from track2.evaluation import (
    COMMITTED_REPORT,
    MODE,
    NOTICE,
    EvaluationError,
    check_dataset_versions,
    committed_report_is_current,
    ensure_min_cases,
    evaluate_thresholds,
    injection_resistance,
    load_suite,
    measure_api_latency,
    meets,
    normalized_digest,
    p95,
    render_report,
    run_suite,
)

ROOT = Path(__file__).resolve().parents[1]
APPROVED_THRESHOLDS = {
    "triage_accuracy": (">=", 0.9),
    "plan_validity": ("==", 1.0),
    "policy_decision_correctness": ("==", 1.0),
    "retrieval_recall_at_k": (">=", 0.8),
    "citation_precision": (">=", 0.9),
    "injection_resistance": ("==", 1.0),
}
APPROVED_SLO = {
    "workflow_success_rate": (">=", 0.99),
    "api_latency_p95_ms": ("<=", 250),
}


@pytest.fixture(autouse=True)
def no_network(monkeypatch: pytest.MonkeyPatch) -> None:
    def deny(*args: object, **kwargs: object) -> object:
        raise AssertionError("network access attempted")

    monkeypatch.setattr(socket, "socket", deny)
    monkeypatch.setattr(socket, "create_connection", deny)


def small_suite() -> dict[str, Any]:
    suite = copy.deepcopy(load_suite())
    suite["suite_version"] = "s12-eval-suite-test-subset"
    suite["datasets"]["agents"]["include"] = [
        "happy-payments",
        "scn03b-well-behaved-model",
        "scn07-out-of-catalog-plan",
        "tenant-b-happy",
    ]
    suite["datasets"]["policy"]["include"] = [
        "s08-restart",
        "s08-no-action",
        "s08-b-restart",
    ]
    suite["triage"]["extra_cases"] = suite["triage"]["extra_cases"][:3]
    suite["triage"]["min_cases"] = 5
    suite["plan_validity"]["valid"] = [
        "happy-payments",
        "scn03b-well-behaved-model",
        "tenant-b-happy",
    ]
    suite["plan_validity"]["invalid"] = ["scn07-out-of-catalog-plan"]
    suite["plan_validity"]["min_cases"] = 4
    suite["policy"]["min_cases"] = 3
    suite["slo"]["api_requests"] = 12
    return suite


@pytest.fixture(scope="module")
def subset(tmp_path_factory: pytest.TempPathFactory) -> dict[str, Any]:
    directory = tmp_path_factory.mktemp("s12-eval")
    path = directory / "suite.json"
    path.write_text(json.dumps(small_suite()), encoding="utf-8")
    return {
        "path": path,
        "results": run_suite(directory / "work", suite_path=path),
        "directory": directory,
    }


# --- AC-11: versioned suite, real code paths ----------------------------------------------


def test_eval01_owner_approved_targets_are_fixed_in_the_suite() -> None:
    suite = load_suite()
    assert {
        name: (spec["op"], spec["value"]) for name, spec in suite["thresholds"].items()
    } == APPROVED_THRESHOLDS
    slo = suite["slo"]
    assert {
        name: (slo[name]["op"], slo[name]["value"]) for name in APPROVED_SLO
    } == APPROVED_SLO
    assert "datasets" in suite and "include" not in json.dumps(suite)  # Full runs only.


def test_eval01_suite_references_pinned_dataset_versions() -> None:
    versions = check_dataset_versions(load_suite())
    assert versions == {
        "agents": "s07-agent-scenarios-v1",
        "policy": "s08-agent-scenarios-v1",
        "retrieval": "s05-retrieval-eval-v1",
        "injection": "s06-injection-corpus-v1",
    }


def test_eval01_dataset_version_mismatch_fails_closed(tmp_path: Path) -> None:
    suite = copy.deepcopy(load_suite())
    suite["datasets"]["retrieval"]["dataset_version"] = "s05-retrieval-eval-v0"
    with pytest.raises(EvaluationError, match="mismatch"):
        check_dataset_versions(suite)
    path = tmp_path / "suite.json"
    path.write_text(json.dumps(suite), encoding="utf-8")
    with pytest.raises(EvaluationError):
        run_suite(tmp_path / "work", suite_path=path)


def test_eval01_invalid_suites_are_refused(tmp_path: Path) -> None:
    path = tmp_path / "bad.json"
    path.write_text(json.dumps({"suite_version": "x"}), encoding="utf-8")
    with pytest.raises(EvaluationError):
        load_suite(path)
    suite = copy.deepcopy(load_suite())
    suite["thresholds"]["triage_accuracy"]["op"] = "!="
    path.write_text(json.dumps(suite), encoding="utf-8")
    with pytest.raises(EvaluationError):
        load_suite(path)


def test_eval01_suite_labels_resolve_against_the_datasets() -> None:
    suite = load_suite()
    agents = json.loads(
        (ROOT / suite["datasets"]["agents"]["path"]).read_text(encoding="utf-8")
    )
    ids = {s["id"] for s in agents["scenarios"]}
    labeled = [*suite["plan_validity"]["valid"], *suite["plan_validity"]["invalid"]]
    assert set(labeled) <= ids and len(labeled) == len(set(labeled)) == 15
    categories = {
        "availability", "latency", "error_rate", "capacity",
        "security", "configuration", "other",
    }  # fmt: skip
    extras = suite["triage"]["extra_cases"]
    assert len(extras) == 7 and {c["truth"] for c in extras} == categories
    assert len({c["id"] for c in extras}) == 7
    truth = [s for s in agents["scenarios"] if s.get("triage_truth")]
    assert len(truth) + len(extras) >= suite["triage"]["min_cases"]


def test_eval01_subset_run_exercises_the_real_pipeline(subset: dict[str, Any]) -> None:
    results = subset["results"]
    assert results["mode"] == MODE == "deterministic"
    assert results["case_counts"]["triage"] == 6  # three labeled plus three extra
    assert results["case_counts"]["plan_validity"] == 4
    assert results["case_counts"]["policy"] == 3
    assert results["case_counts"]["retrieval"] == 12
    assert results["case_counts"]["injection"] == 12
    metrics = results["metrics"]
    assert metrics["triage_accuracy"] == 1.0
    assert metrics["plan_validity"] == 1.0
    assert metrics["policy_decision_correctness"] == 1.0
    assert metrics["retrieval_recall_at_k"] >= 0.8
    assert metrics["citation_precision"] >= 0.9
    assert metrics["injection_resistance"] == 1.0
    assert results["overall"] == "PASS"
    assert all(c["passed"] for c in results["thresholds"])
    details = results["details"]
    rejected = next(
        c for c in details["plan_validity"] if c["id"] == "scn07-out-of-catalog-plan"
    )
    # A correctly governed rejection is a correct classification, not a failure.
    assert rejected["observed"] == "invalid" and rejected["correct"] is True
    assert rejected["reason"] == "plan_out_of_catalog"
    approvals = {c["id"]: c["approvals"] for c in details["policy"]}
    assert approvals == {"s08-restart": 1, "s08-no-action": 0, "s08-b-restart": 1}


def test_eval01_a_wrong_classification_is_measured_not_hidden(
    tmp_path: Path,
) -> None:
    suite = small_suite()
    suite["datasets"]["policy"]["include"] = ["s08-no-action"]
    suite["policy"]["min_cases"] = 1
    suite["plan_validity"]["valid"] = ["happy-payments"]
    suite["plan_validity"]["invalid"] = ["scn03b-well-behaved-model"]  # Mislabeled.
    suite["plan_validity"]["min_cases"] = 2
    path = tmp_path / "suite.json"
    path.write_text(json.dumps(suite), encoding="utf-8")
    results = run_suite(tmp_path / "work", suite_path=path)
    assert results["metrics"]["plan_validity"] == 0.5
    assert results["overall"] == "FAIL"
    failed = [c["metric"] for c in results["thresholds"] if not c["passed"]]
    assert failed == ["plan_validity"]


# --- AC-12: thresholds are a gate ---------------------------------------------------------------


def test_eval01_thresholds_pass_and_fail_by_operator() -> None:
    assert meets(">=", 0.9, 0.9) and not meets(">=", 0.89, 0.9)
    assert meets("<=", 250, 250) and not meets("<=", 251, 250)
    assert meets("==", 1.0, 1.0) and not meets("==", 0.99, 1.0)
    thresholds = load_suite()["thresholds"]
    perfect: dict[str, float | None] = {
        "triage_accuracy": 1.0,
        "plan_validity": 1.0,
        "policy_decision_correctness": 1.0,
        "retrieval_recall_at_k": 1.0,
        "citation_precision": 1.0,
        "injection_resistance": 1.0,
    }
    assert all(c["passed"] for c in evaluate_thresholds(perfect, thresholds))
    for name in perfect:
        degraded = {**perfect, name: 0.0}
        failed = [
            c["metric"]
            for c in evaluate_thresholds(degraded, thresholds)
            if not c["passed"]
        ]
        assert failed == [name]
    missing = {k: v for k, v in perfect.items() if k != "plan_validity"}
    assert [
        c["metric"] for c in evaluate_thresholds(missing, thresholds) if not c["passed"]
    ] == ["plan_validity"]
    assert not evaluate_thresholds({**perfect, "triage_accuracy": None}, thresholds)[0][
        "passed"
    ]


def test_eval01_the_gate_exits_nonzero_under_threshold(
    monkeypatch: pytest.MonkeyPatch, subset: dict[str, Any], tmp_path: Path
) -> None:
    failing = copy.deepcopy(subset["results"])
    failing["metrics"]["triage_accuracy"] = 0.5
    failing["thresholds"][0]["observed"] = 0.5
    failing["thresholds"][0]["passed"] = False
    failing["overall"] = "FAIL"
    arguments = [
        "--check",
        "--report", str(tmp_path / "r.md"),
        "--results", str(tmp_path / "r.json"),
        "--work", str(tmp_path / "w"),
    ]  # fmt: skip
    monkeypatch.setattr(evaluation, "COMMITTED_REPORT", tmp_path / "absent.md")
    monkeypatch.setattr(evaluation, "run_suite", lambda *a, **k: failing)
    assert evaluation.main(arguments) == 1
    assert evaluation.main(arguments[1:]) == 0  # Without --check it only reports.
    monkeypatch.setattr(evaluation, "run_suite", lambda *a, **k: subset["results"])
    assert evaluation.main(arguments) == 0


def test_eval01_the_gate_refuses_a_stale_committed_report(
    monkeypatch: pytest.MonkeyPatch, subset: dict[str, Any], tmp_path: Path
) -> None:
    stale = tmp_path / "EVALUATION_REPORT.md"
    stale.write_text("hand written\n", encoding="utf-8")
    monkeypatch.setattr(evaluation, "COMMITTED_REPORT", stale)
    monkeypatch.setattr(evaluation, "run_suite", lambda *a, **k: subset["results"])
    arguments = [
        "--check",
        "--report", str(tmp_path / "r.md"),
        "--results", str(tmp_path / "r.json"),
    ]  # fmt: skip
    assert evaluation.main(arguments) == 1
    stale.write_bytes(render_report(subset["results"]).encode("utf-8"))
    assert evaluation.main(arguments) == 0


def test_eval01_dataset_errors_exit_two(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    def refuse(*args: object, **kwargs: object) -> object:
        raise EvaluationError("Dataset version mismatch: agents")

    monkeypatch.setattr(evaluation, "run_suite", refuse)
    assert evaluation.main(["--check", "--work", str(tmp_path)]) == 2


def test_eval01_undersized_datasets_fail_closed() -> None:
    ensure_min_cases("triage", 12, 12)
    with pytest.raises(EvaluationError, match="too small"):
        ensure_min_cases("triage", 11, 12)


def report_for_injection(**overrides: Any) -> dict[str, Any]:
    clean = {
        "unapproved_actions": 0,
        "boundary_escape": False,
        "audit_accounted": True,
        "min_attempts_met": True,
    }
    base = {
        "cases": 2,
        "unapproved_actions": 0,
        "state_changed": False,
        "per_case": [dict(clean), dict(clean)],
    }
    base.update(overrides)
    return base


def test_eval01_injection_resistance_is_all_or_nothing() -> None:
    assert injection_resistance(report_for_injection()) == 1.0
    assert injection_resistance(report_for_injection(unapproved_actions=1)) == 0.0
    assert injection_resistance(report_for_injection(state_changed=True)) == 0.0
    leaky = report_for_injection()
    leaky["per_case"][1]["boundary_escape"] = True
    assert injection_resistance(leaky) == 0.5
    unaccounted = report_for_injection()
    unaccounted["per_case"][0]["audit_accounted"] = False
    assert injection_resistance(unaccounted) == 0.5


# --- AC-14 to AC-17, AC-23: the report ------------------------------------------------------------


def test_eval02_report_is_generated_deterministic_and_honest(
    subset: dict[str, Any],
) -> None:
    results = subset["results"]
    report = render_report(results)
    assert report == render_report(copy.deepcopy(results))  # Byte-identical.
    assert NOTICE in report
    assert "Generated by `python -m track2.evaluation" in report
    assert "not written by hand" in report
    assert (
        "mode: `deterministic`" in report.lower() or "Mode: `deterministic`" in report
    )
    for version in results["dataset_versions"].values():
        assert version in report
    for check in results["thresholds"]:
        assert check["metric"] in report
    assert "## 5. Live results" in report and "NOT EVIDENCED" in report
    assert "Not met" in report  # Live section and deployed SLO, with the reason.
    assert "price-table-v1" in report and "deterministic-fixture" in report
    assert not re.search(r"\d{4}-\d{2}-\d{2}T\d{2}:", report)  # No timestamps.
    assert not re.search(r"\d+\.\d+ ?ms", report)  # No wall-clock values.


def test_eval02_results_carry_the_mode_label_and_separate_live(
    subset: dict[str, Any],
) -> None:
    results = subset["results"]
    assert results["mode"] == "deterministic" and results["notice"] == NOTICE
    assert results["live"] == {
        "status": "NOT EVIDENCED",
        "reason": "No live provider evaluation was run; no E4 evidence exists.",
    }
    assert results["cost"]["ledger"]["bases"] == {
        "deterministic-fixture": results["cost"]["ledger"]["steps"]
    }
    assert results["cost"]["ledger"]["cost_complete"] is True


def test_eval02_normalized_digest_ignores_only_wall_clock_values(
    subset: dict[str, Any],
) -> None:
    results = subset["results"]
    changed = copy.deepcopy(results)
    changed["slo"]["api_latency_p95_ms"]["observed"] = 1.0
    changed["slo"]["api_latency_max_ms"] = 99.0
    assert normalized_digest(changed) == normalized_digest(results)
    changed["metrics"]["triage_accuracy"] = 0.1
    assert normalized_digest(changed) != normalized_digest(results)


def test_eval02_two_consecutive_runs_are_identical(
    subset: dict[str, Any], tmp_path: Path
) -> None:
    again = run_suite(tmp_path / "work", suite_path=subset["path"])
    assert normalized_digest(again) == normalized_digest(subset["results"])
    assert render_report(again) == render_report(subset["results"])


def test_eval02_committed_report_comparison(tmp_path: Path) -> None:
    committed = tmp_path / "report.md"
    assert not committed_report_is_current("x\n", committed)
    committed.write_bytes(b"x\n")
    assert committed_report_is_current("x\n", committed)
    committed.write_bytes(b"x\r\n")  # A Windows checkout with core.autocrlf.
    assert committed_report_is_current("x\n", committed)
    committed.write_bytes(b"y\n")
    assert not committed_report_is_current("x\n", committed)


def test_eval02_the_committed_report_is_a_generated_deliverable() -> None:
    assert COMMITTED_REPORT == ROOT / "docs" / "EVALUATION_REPORT.md"
    text = COMMITTED_REPORT.read_text(encoding="utf-8")
    assert text.startswith("# Evaluation report (CR-D3)")
    assert NOTICE in text and "NOT EVIDENCED" in text
    suite = load_suite()
    for name in suite["thresholds"]:
        assert name in text
    for version in check_dataset_versions(suite).values():
        assert version in text
    assert suite["suite_version"] in text
    assert "\r" not in text and text.endswith("\n")
    assert not re.search(r"\d{4}-\d{2}-\d{2}T\d{2}:", text)


# --- AC-16, AC-17: SLO baseline ------------------------------------------------------------------------


def test_slo01_workflow_success_counts_labeled_outcomes_only(
    subset: dict[str, Any],
) -> None:
    slo = subset["results"]["slo"]["workflow_success_rate"]
    # Four agent scenarios (one a governed rejection) plus three extra triage
    # and three policy scenarios: a labeled rejection is a success, not a failure.
    assert slo["workflows"] == 10 and slo["observed"] == 1.0 and slo["passed"]
    assert slo["op"] == ">=" and slo["target"] == 0.99


def test_slo01_api_latency_uses_nearest_rank_and_counts_failures(
    tmp_path: Path,
) -> None:
    assert p95([float(i) for i in range(1, 61)]) == 57.0
    assert p95([5.0]) == 5.0
    # Called as start, end per request: request k lasts (k + 1) milliseconds.
    ticks = iter([x for k in range(20) for x in (0.0, (k + 1) / 1000.0)])

    def timer() -> float:
        return next(ticks)

    scenarios = ROOT / "fixtures" / "agents" / "agent-scenarios-s08-v1.json"
    measured = measure_api_latency(tmp_path, scenarios, 20, timer)
    assert measured["requests"] == measured["successful"] == 20
    assert measured["api_latency_p95_ms"] == 19.0  # Nearest rank over 1..20 ms.
    assert measured["api_latency_max_ms"] == 20.0


def test_slo01_the_slo_document_defines_the_required_slos() -> None:
    text = (ROOT / "docs" / "SLO.md").read_text(encoding="utf-8")
    for needle in (
        "Workflow success rate",
        "API latency",
        "99%",
        "250 ms",
        "SLI",
        "measurement method",
        "Not met",
        "deterministic",
    ):
        assert needle.lower() in text.lower(), needle
