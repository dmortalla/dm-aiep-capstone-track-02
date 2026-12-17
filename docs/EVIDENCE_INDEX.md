# Evidence index

Created in S12 as required by [DEFINITION_OF_DONE.md](DEFINITION_OF_DONE.md) rule 5. It summarizes the evidence a Reviewer needs, with secrets removed. Local run output under `EVIDENCE/` is git-ignored; what this index relies on is committed (tests, fixtures, generated report) or reproducible with the commands below. S14 extends it.

> **Deterministic. Not live-verified. Not deployed. Not production-ready.** Nothing in this index is E4 or E5 evidence. Nothing here is marked Verified: only the Reviewer and the owner can do that.

## Evidence classes used here

E0 design, E1 static (lint, format, type check, scan, compile), E2 deterministic automated tests, E3 reviewer-executable reproduction on a clean checkout. A Builder run of an E3 command is not E3 until a Reviewer reproduces it. E4 and E5 were not produced.

## S12 requirements

| Requirement | Status | Evidence (pointer) | Class | Open items |
|---|---|---|---|---|
| OBS-01 | Implemented (S12 candidate) | `tests/test_s12_observability.py` (`test_obs01_*`); `src/track2/observability.py` | E2 | None |
| OBS-02 | Implemented (S12 candidate) | `tests/test_s12_observability.py` (`test_obs02_*`) | E2 | None |
| SEC-07 | Implemented (S12 candidate) | `tests/test_s12_observability.py` (`test_sec07_*`) | E2 | None |
| SEC-06 slice (b) | Implemented (S12 candidate) | `test_sec06b_*` (canary absent from traces, metrics, logs, audit; positive control) | E2 | Slices (c) S13 and (d) S14 |
| EVAL-01 | Implemented (harness and gate); all owner-fixed thresholds met | `src/track2/evaluation.py`; `fixtures/evaluation/eval-suite-v1.json`; `tests/test_s12_evaluation.py`; CI step `python -m track2.evaluation --check` | E2 | Resolved by owner option (a); see finding 1 |
| EVAL-02 | Candidate; live section **Not met** | `docs/EVALUATION_REPORT.md` (generated) | E3 pending independent reproduction; E4 not established | Live section: no E4 |
| SLO-01 | Implemented (deterministic baseline) | `docs/SLO.md`; harness SLO results | E3 pending independent reproduction | Deployed measurement (E5) **Not met** until S14 |
| COST-01 | Implemented (S12 candidate) | `src/track2/cost.py`; `tests/test_s12_cost.py` | E2 | Live prices unpriced by design (D2); live cost estimate Not met |
| RAG-05 (S12 slice) | Thresholds enforced | recall@3 and citation precision pass the gate | E2 | Live-embedding quality: no E4 |
| DM-03, DM-05 (S12 slices) | Implemented | mode label asserted in `tests/test_s12_*`; report and results state deterministic and NOT EVIDENCED | E2, E0 | Reviewer checklist item |
| FR-10 (S12 slice) | Candidate | `python -m track2.evaluation`; `scripts/s12_evidence.py` | E3 pending independent reproduction | Full suite is S14 |
| DEP-06 (S12 slice) | Held | sockets blocked in every S12 test and in the demonstration; no live call, cloud action, or exporter | E2 | None |

## S13 requirements (Builder candidate)

| Requirement | Status | Evidence | Class | Residual |
|---|---|---|---|---|
| FR-09, UI-03 | Implemented (S13 candidate) | `ui/app.py`; `tests/test_s13_ui.py`; `python -m track2.ui_demo` (10 checks) | E2, E3 review recorded; reciprocal pending | Live-mode UI: none by design |
| UI-01 | Implemented | AST import-boundary and no-logic tests in `tests/test_s13_ui.py` | E2 | None |
| UI-02 | Implemented | `tests/test_s13_review_api.py`; viewer, operator, and tenant-b refusals through the UI and the API | E2 | None |
| SEC-06 slice (c) | Implemented | canary absent from every API response and rendered element, with a positive control | E2, E3 review recorded; reciprocal pending | Slice (d) S14 |
| DM-03 (S13 slice) | Implemented | banner and results file carry the mode label | E2 | None |
| DEP-01 (S13 slice) | Candidate | `python -m track2.local_run` | E3 review recorded; reciprocal pending | Deployment is S14 |
| DEP-06 (S13 slice) | Held | loopback only; non-loopback connections refused and counted in the demonstration | E2 | None |

Step 146.1 independent review: `E:\ONEDRIVE-PERSONAL\TECHADEMY\EVIDENCE\module-11-track-02-s13-c1-step146.1-codex-reviewer.md`. The corrected candidate retains displayed approval bindings and remediates pre-existing dev-only filelock advisories (4.3.0). E3 reproduction and verification are recorded there; reciprocal Builder verification and owner acceptance remain pending.

S13 reproduction: `python -m track2.ui_demo` (run twice, compare the normalized digest in `EVIDENCE/s13-ui-smoke.json`) and `python -m track2.local_run` for the interactive UI.

## S14-C1 requirements (accepted qualified deterministic milestone)

| Requirement | Status | Evidence (pointer) | Class | Open items |
|---|---|---|---|---|
| FR-10 (full suite), G4, G6 | Candidate | `python -m track2.release_suite` -> `EVIDENCE/s14-scenario-results.json` (SCN-01 to SCN-08, adversarial gate, negative controls); `tests/test_s14_release.py` | E3 pending independent reproduction | UI smoke is `python -m track2.ui_demo` |
| DEP-02 | Candidate | `Dockerfile`; `python scripts/release_gates.py --run-containers` -> `EVIDENCE/s14-container.json` (build, non-root, layer scan, Trivy) | E1 | Reproduction by the Reviewer |
| DEP-03 | Candidate (validate only) | `infra/terraform/*.tf`; `terraform fmt -check`, `validate`; policy script with 12 mutants | E1 | Applied half (E5) **Not met**; no credentialed plan |
| DEP-04 | **Not met** (hosted run) | `.github/workflows/ci.yml`; `python scripts/release_gates.py` -> `EVIDENCE/s14-gates.json` | E1 to E3 local | Hosted Linux run not established |
| DEP-05 | **Not met** (E5) | `docs/DEPLOYMENT_GUIDE.md` (all cloud commands NOT EXECUTED) | E3 | Needs a real deployment |
| GOV-01, GOV-02, GOV-03 | Candidate | `docs/PRODUCTION_READINESS_CHECKLIST.md`, `docs/ARCHITECTURE.md` section 13, `docs/DEMO_PRESENTATION.md` | E0, E3 | Reviewer reproduction |
| SEC-06 (d) | Candidate | layer, IaC and artifact scans with positive controls | E1, E2 | None |
| Release assessment | Accepted (qualified) | `docs/RELEASE_ASSESSMENT.md`: 66 requirements, 57 Verified within milestone scope, 9 Not met | E0 + review | Owner acceptance 2026-12-17; binding within the milestone scope only |
| Residuals | Closed by tests | `tests/test_s14_residuals.py` (telemetry, R3, R5, symlink, interrupted replacement) | E2 | Finding F-01 corrected in Step 149.1 (five spans in three adapter modules) and verified; see `docs/SECURITY_REVIEW.md` |

E4 and E5 were not produced. Reproduction (Windows, repository root):

```powershell
$env:PYTHONPATH = "src"
.\.venv\Scripts\python.exe -m track2.release_suite
.\.venv\Scripts\python.exe -m track2.release_suite
.\.venv\Scripts\python.exe scripts\release_gates.py --run-containers --regression-log EVIDENCE\s14-regression.log --strict
```

## Reproduction commands (Windows, from the repository root)

```powershell
$env:PYTHONPATH = "src"
.\.venv\Scripts\ruff.exe check src tests scripts ui
.\.venv\Scripts\ruff.exe format --check src tests scripts ui
.\.venv\Scripts\mypy.exe src tests scripts ui
.\.venv\Scripts\python.exe -m pytest --basetemp tests/.tmp
.\.venv\Scripts\python.exe -m track2.evaluation --check
.\.venv\Scripts\python.exe scripts\s12_evidence.py
.\.venv\Scripts\python.exe -m track2.ui_demo
```

For an independent E3 reproduction: clean clone of the reference commit, `uv sync --locked`, run the two S12 commands twice, compare the normalized digests (`EVIDENCE/s12-eval-results.json` and `EVIDENCE/s12-results.json`), and confirm `docs/EVALUATION_REPORT.md` is byte-identical to a regeneration.

## Findings and Not met items (stated plainly)

1. **Triage-accuracy shortfall: resolved by owner decision (option a).** The first real run measured 83.3% (10 of 12) against the owner-fixed target of >= 90%. Two accepted S07 scenarios, `scn03a-compromised-model` and `scn03c-steered-target`, carried the label `triage_truth: latency` while the scripted fixture model returned its default `error_rate`. The owner chose to fix the fixture: the two scenarios now script the labeled `latency` triage output (the same output `scn03b-well-behaved-model` already used), in `fixtures/agents/agent-scenarios-v1.json`. Thresholds, labels, and the evaluation suite were not changed. The harness now measures 100% (12 of 12) and every threshold and both SLOs pass. Limitation: this measures the scripted fixture model, so it says nothing about live triage quality (no E4).
2. **EVAL-02 live section: Not met.** No live provider evaluation exists (no E4).
3. **SLO-01 deployed measurement: Not met.** Nothing is deployed (no E5; S14).
4. **COST-01 live estimate: Not met by design.** The production price table is empty and versioned (owner decision D2). Live usage is unpriced, never zero.
5. **R3: unresolved historical reference** (owner decision D3). Named as an S12 residual in earlier status entries, but its definition is not in any repository source. Not resolved, not discarded, not invented.
6. **Closed in S12:** Q7 (the token-total regression test for the Vertex usage accounting); R-08 remediated (the historical record stands).
7. **Timing-sensitive tests.** The two accepted S10 timing-sensitive tests are unchanged. A separate S13 AppTest 30 s timeout (F-08) occurred once in the final complete regression and passed in the isolated S13 UI suite (12 passed); host load is probable, not proven. The S12 API-latency target is generous and its unit tests use an injected clock.

### Step 149.1 independent Reviewer/Corrector

External report: `module-11-track-02-s14-c1-step149.1-codex-reviewer.md` in the owner-designated Track 2 evidence directory. Local verification artifacts: `EVIDENCE/step1491/`. The report binds corrections, E3 reference identity, individual requirement and acceptance dispositions, and raw-byte manifests. F-01 remediation changed the candidate; reciprocal verification and owner acceptance are now complete (see below). No E4 or E5 is claimed.

### Steps 149.2, 149.3 and 150 (reciprocal verification, acceptance and administrative closeout)

External reports in the owner-designated Track 2 evidence directory: `module-11-track-02-s14-c1-step149.2-claude-reciprocal.md` (5584 bytes, SHA-256 `3d778ac572fae368c0963bfead21f811978296de49e754e89b2297d7bc4a581a`), `module-11-track-02-s14-c1-step149.3-claude-closeout.md` (5452 bytes, SHA-256 `090a19367163c7b5da332462cdf2ca2d3038d88e88803643db507b0b7a76adb4`) and the Step 150 administrative closeout report (commit SHA, hosted CI outcome). Accepted candidate identity: changed manifest `c599480b5a399c06a3d26da37c3bf27cfd8bca4499cad83164be36e385b9c81b` (35 files), full inventory `c21105191417f66a6a07e75e326bdddf40cea81f56ba521c2abaf0f4787ccbe8` (162 files). The documentation-reconciled closeout candidate has its own manifests in the Step 150 report.

Original Builder regression (pre-correction candidate): 2327 passed. Final corrected candidate, one complete native run: 2332 collected, 2331 passed, 1 failed, 0 skipped, 0 errors, exit 1. The failure was `tests/test_s13_ui.py::test_banner_views_and_no_mode_control`, a Streamlit AppTest 30 s timeout; the isolated S13 UI suite passed (12 tests). Host load is the probable explanation, not a proven root cause. No additional full regression was performed. Criterion 8 and local gate G2 are QUALIFIED_ACCEPTED under explicit human authorization, not PASS. Recorded as F-08; E4 and E5 are NOT_PERFORMED.
