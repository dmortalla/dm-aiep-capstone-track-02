# Release notes: Track 2 Enterprise Agentic Operations Platform (S14-C1)

**Deterministic milestone. Not live-verified. Not deployed. Not production-ready.**

Release class: **deterministic milestone** (gates G1 to G9). Accepted by the owner on 2026-12-17 as a qualified deterministic milestone on baseline `a515d29` (independent Reviewer, reciprocal verification, human acceptance); the commit SHA is recorded in the external Step 150 closeout report. Statuses are binding within the milestone scope only (see `RELEASE_ASSESSMENT.md`).

## What this release contains

- The deterministic platform delivered by stories S02 to S13: typed contracts, identity and tenant isolation, durable workflow state, RAG, the tool and MCP harness, five bounded agents, policy and human approvals, Power Automate dispatch against a simulator, verification and compensation, observability, evaluation, cost and SLO baselines, and the Streamlit reviewer and operator interface.
- S14 additions: one reviewed container entrypoint (`python -m track2.serve`), a two-target `Dockerfile` (non-root, digest-pinned), a Terraform reference definition (not applied), the release gate runner (`scripts/release_gates.py`), the full scenario suite and adversarial gate (`python -m track2.release_suite`), the deployment guide, the readiness checklist, the release assessment, the demo presentation and the security review.
- Residual closures: orchestrator exception-message telemetry hardening, native regression tests for R3 and R5, symlink and reparse refusal tests, and interrupted fixture replacement behavior.

## Not met requirements

Nine of 66 requirements are Not met. Each needs evidence that does not exist:

- **FR-06**: no E4 run of a real Power Automate flow (simulator half has E2).
- **PA-03**: live half needs an E4 flow run of the shared contract.
- **PA-04**: no real flow run (no tenant, licence, live binding, operator harness or live authorization record).
- **RAG-05**: live embedding retrieval quality has no E4 evidence.
- **EVAL-02**: the live section of the evaluation report is NOT EVIDENCED.
- **SLO-01**: no deployed measurement (E5).
- **DEP-03**: infrastructure is validated (E1) but not applied (no E5); no credentialed plan was run.
- **DEP-04**: no hosted Linux pipeline run had been established when this was accepted (the closeout push run is recorded in the external Step 150 report), and the full-release gates G10 and G11 do not apply.
- **DEP-05**: the deployment guide was not executed against a real deployment (no E5).

## Limitations to read before relying on anything here

- Identities are local fixture identities with public-knowledge tokens. They are not enterprise authentication and not independent human approval. A deployment of this reference is only acceptable behind IAM-only ingress.
- State is ephemeral SQLite on a single instance; there is no managed database, vector store, managed-secret integration or tracing export.
- The server is a single-threaded standard-library WSGI server with a per-process rate limiter.
- No live provider (Vertex AI, Power Automate) was called by any S14 work. No cloud resource was created and no spend occurred.
- The two S10 timing-sensitive tests are unchanged and may be sensitive to machine load. A separate S13 Streamlit AppTest 30 s timeout (F-08) occurred once in the final complete regression (2332 collected, 2331 passed, 1 failed, exit 1) and passed in the isolated S13 UI suite (12 passed); host load is probable, not proven. Criterion 8 and gate G2 are QUALIFIED_ACCEPTED by explicit human authorization, not PASS.

## Reproduce

See `README.md` (S14 section) and `docs/EVIDENCE_INDEX.md`: `python -m track2.release_suite` (twice, same digest), `python scripts/release_gates.py`, and the single-invocation regression `python -m pytest --basetemp tests/.tmp -q -p no:cacheprovider` with `PYTHONPATH=src`.
