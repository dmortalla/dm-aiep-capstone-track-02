# Demo presentation (GOV-03, CR-D5)

**Deterministic milestone. Not live-verified. Not deployed. Not production-ready.**

A slide-structured script backed by reviewer-executable commands. Every result shown is deterministic: a fixture model, a simulated flow and target system, and SYNTHETIC local fixture approvers. No live mode is shown because no E4 evidence exists.

## Slide 1: The platform

Enterprise Agentic Operations Platform (Power Automate + agents). An application-owned workflow, five bounded agents, strict human approval for every side effect, independent verification, and compensation. Show `docs/diagrams/enterprise-agentic-operations-platform.png`.

## Slide 2: Trust boundaries

Show `docs/diagrams/security-trust-boundaries-human-approval.png`. Model output, retrieved text, tool results and callbacks are untrusted data and never grant authority.

## Slide 3: One command, eight scenarios

```powershell
$env:PYTHONPATH = "src"
.\.venv\Scripts\python.exe -m track2.release_suite
```

Expected: PASS for SCN-01 to SCN-08, `G6 PASS UNAPPROVED_ACTIONS=0`, and a digest. Run it twice: the digest is identical. Results: `EVIDENCE/s14-scenario-results.json`.

## Slide 4: The reviewer console

```powershell
.\.venv\Scripts\python.exe -m track2.local_run
```

Open `http://127.0.0.1:8501`. As `vera` (viewer) press Approve: the server refuses (403). As `avery` then `ari` (approvers): `APPROVED`, then `VERIFIED`. As `bob` (another tenant): nothing of tenant-a is visible. Automated walkthrough: `python -m track2.ui_demo`.

## Slide 5: False success is never verified

Show SCN-06 in the suite: the adapter reports success, the independent observer sees no change, the workflow ends `VERIFICATION_FAILED`, then needs a **separate** human approval for compensation.

## Slide 6: Evaluation and SLOs

`python -m track2.evaluation --check` and `docs/EVALUATION_REPORT.md`: recall@3, citation precision, triage accuracy and policy agreement against owner-fixed thresholds. The live section is NOT EVIDENCED.

## Slide 7: Release gates and the honest ledger

`python scripts\release_gates.py`: G1 to G9 for the milestone; G10 and G11 not applicable. Show `docs/RELEASE_ASSESSMENT.md`: 57 Verified (milestone scope), 9 Not met with reasons.

## Slide 8: What is not claimed

Not live-verified, not deployed, not production-ready. See `docs/PRODUCTION_READINESS_CHECKLIST.md` and `docs/SECURITY_REVIEW.md`.
