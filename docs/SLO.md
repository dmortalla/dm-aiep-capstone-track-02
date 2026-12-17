# Service level objectives (SLO-01)

Status: **Implemented, deterministic baseline only.** The targets below are project targets approved by the owner at Step 143 (decision D1). The course sets none (Q-02). This document is hand-authored; the measurements it points to are produced by the harness (`python -m track2.evaluation`) and recorded in [EVALUATION_REPORT.md](EVALUATION_REPORT.md).

> Deterministic. Not live-verified. Not deployed. Not production-ready. The deployed measurement (E5) is **Not met** until S14.

## Objectives

| ID | SLO | Target | Window |
|---|---|---|---|
| SLO-WF | Workflow success rate | >= 99% | The deterministic evaluation run (all scenario workflows) |
| SLO-API | API latency, p95 | <= 250 ms | 60 in-process read requests per run |

## SLIs and measurement method

### SLO-WF: workflow success rate

- **SLI.** Workflows that reach their labeled expected terminal outcome, divided by workflows run.
- **Success.** The observed terminal state and reason equal the scenario's labeled expectation (and, for policy scenarios, the labeled number of approvals still required). A *correctly governed* rejection, denial, or escalation that matches its label is a **success**: refusing a hostile plan is the system working. A workflow that ends in a different state or reason than labeled is a **failure**.
- **Data source.** Every scenario workflow the evaluation harness runs through the real S07 orchestrator and S08 policy stage: S07 scenarios (27), the seven extra triage scenarios, and S08 scenarios (20), 54 in total (dataset versions in the report).
- **Computation.** `matched / total` per run, reported with the count.
- **Exclusions.** Workflows beyond `AWAITING_APPROVAL` (approval, dispatch, verification) are exercised by the S09 to S11 scenario tests and the S12 span-tree test, not by this SLI. Live workflows are excluded (no live run exists).

### SLO-API: API latency p95

- **SLI.** The 95th percentile (nearest rank) of wall-clock latency of an in-process API call.
- **Data source.** The application API called in process (WSGI callable) for `GET /v1/me`, `GET /v1/workflows`, and `GET /v1/workflows/{id}/detail`, 60 requests rotated across two fixture approvers (so the API's own per-principal rate limit is never the measured effect), after one unmeasured warm-up request.
- **Computation.** Per-request time from `time.perf_counter` around the call; p95 by nearest rank. All requests must return HTTP 200 for the SLO to pass.
- **Exclusions.** No network, TLS, load balancer, container, or cold start. The target is deliberately generous for a loopback, in-process call so the check is not timing-flaky; a number under it says only that the application path is not the bottleneck on the build machine.
- **Reporting.** The pass/fail is in the report and the measured value is in the results JSON (`EVIDENCE/s12-eval-results.json`). The value varies per run and is excluded from the normalized reproducibility digest; the pass/fail is not.

## Evidence classes

| Claim | Class | Status |
|---|---|---|
| SLO definitions and method (this document) | E0 | Done |
| Deterministic baseline measurement | E3 (E2 for the mechanics) | Builder-run; independent clean-checkout reproduction is a Reviewer obligation |
| Deployed measurement | E5 | **Not met**: nothing is deployed. S14-C1 is a deterministic milestone with no E5; the procedure to obtain it is `docs/DEPLOYMENT_GUIDE.md` (NOT EXECUTED) |

## What would change a target

A target changes only by owner decision, recorded in this document and in `fixtures/evaluation/eval-suite-v1.json`, and never after observing a result in order to pass. A test (`tests/test_s12_evaluation.py`) pins the approved values.
