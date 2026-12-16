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
7. **Timing-sensitive tests.** The two accepted S10 timing-sensitive tests are unchanged. The S12 API-latency target is generous and its unit tests use an injected clock.
