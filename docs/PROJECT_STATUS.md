# Project Status

Historical S01 status (2026-11-12): S01 candidate revision 3 (corrections C1 to C12, final review conditions R-1 to R-6, two architecture infographics, and low-severity corrections applied), S01 architecture baseline accepted by the owner on 2026-11-12 (see Acceptance record below). Not yet committed.

## Acceptance record

- **Decision.** On 2026-11-12 the owner approved: "Accept the Module 11 Track 2 S01 architecture baseline and authorize promotion of all 12 ADRs to Accepted. Do not stage or commit."
- **Independent Reviewer recommendation.** ACCEPT.
- **ADRs.** All 12 promoted from Proposed to Accepted. Only the status line of each ADR changed.
- **Evidence class.** This record is supplied conversation evidence. It is not independently verified repository history and it is not a signed acceptance artifact. The S01 files are untracked and uncommitted.
- **Not claimed.** No runtime implementation, no deployment, no live run, and no Verified requirement. S02 has not started. All earlier evidence limitations remain, including unverified Mermaid rendering and Q-01 to Q-06.

## S02 candidate update (2026-11-15)

S02 implementation is in progress and pending independent review. It provides a minimal deterministic fixture and contract foundation; it does not implement later-story functionality. Local dependency vulnerability scanning is blocked pending network authorization. No requirement is marked Verified. The acceptance record above describes the S01 state when recorded.

## S03 chunk 1 candidate update (2026-11-19)

S03 chunk 1 (identity, tenant isolation, RBAC, central authorization, agent and service authority limits, stdlib WSGI API boundary with input limits, deterministic fixture inventory, and a no-key demonstration) is implemented as a candidate on baseline `2a9855876f5a23b3522770dfe27851f977162ebf`, pending independent review. Fixture identities are local-profile reviewer identities only; no live identity provider exists and live mode stays refused. The HTTP layer uses the Python standard library (WSGI) with no new dependency; the framework choice in Q-05 remains open. Chunk 2 was not started at that point. No requirement is marked Verified.

## S03 chunk 2 candidate update (2026-11-19)

S03 chunk 2 is implemented as a candidate on baseline `0a64c6904ff45540d9a8eb13c1a81b60c972f4cb` (chunk 1 commit), pending independent review. It adds:

- **Approval authority (FR-05 contribution).** The caller must be a human approver in the workflow's tenant and independent of the workflow's submitter, triggers, and plan editors. The independence check reads application-owned participation snapshots and fails closed on expired or invalid evidence. This is point-in-time eligibility. Recording an approval and binding it to a plan hash, version, target, action, and expiry remain S08.
- **Separation of duties.** `admin` and `approver` are mutually exclusive. A principal holding both loses every human-only power, and a grant that would create the pair is refused. This is a tightening, recorded here.
- **Authorization audit (FR-08 and GOV-05 contributions).** An in-process, append-only log records authorization decisions and pre-authorization rejections. Unconflicted admins receive tenant-local sequence numbers and cross-tenant reasons shown as not-found. Audit writes precede protected operations. An ALLOW records the authorization decision at evaluation time. The fixture checks role-grant preconditions again before committing the write. Durable audit of transitions, joined state and audit persistence, and retention remain S04.
- **Tests and demonstration.** Adversarial, concurrency, and integration tests, and an extended demonstration with sanitized audit export.

Deferred: S08 approval workflow, S09 callbacks and dispatch, S10 live identity and inventory sources. No requirement is marked Verified.

## S04 candidate update (2026-11-20)

S04 (durable workflow state and idempotency) is implemented as one candidate on baseline `bddadea8a97001756d5ea0dcbce316f6b3abf4be` (the S03 commit), pending independent review. The owner approved SQLite for local durability; the production database is undecided.

- **Workflow engine.** The final state machine is a single transition table. State is persisted in SQLite and advanced only by version compare-and-set. Humans may only escalate. Agents, tools, callbacks, and adapter replies have no path to change state.
- **Audit.** Durable lifecycle audit is append-only and committed atomically with state. Admins read tenant-wide audit, and workflow readers see a workflow's own timeline. Both views number entries within the returned scope. Configurable retention (default 365 days) prunes only expired duplicate-intake events attached to terminal workflows. Workflows and their lifecycle history are retained.
- **Intake.** `POST /v1/signals` takes typed alerts, incidents, and tickets with an authenticated submitter. The tenant comes from the principal. Source events are deduplicated per tenant, and a required `Idempotency-Key` is bound to the exact request.
- **Recovery.** Dispatch intent is persisted before the external call. Retries are bounded and counted durably; permanent failures and exhausted retries escalate. Real-process interruption after `APPROVED` and while `EXECUTING` recovers with one side effect in the simulator's own durable ledger.
- **Demonstration.** `python -m track2.workflow_demo` (25 checks).

Approval and adapter events in S04 come from a labeled trusted deterministic fixture. Recorded approvals are S08, real dispatch is S09, and verification and compensation are S11. No requirement is marked Verified.

## S05 candidate update (2026-11-22)

S05 (production RAG) is implemented as one candidate on baseline `7725355d85d067a59d478959f34943c51474444a` (the S04 commit), pending independent review.

- **Ingestion.** A versioned fixture corpus (`s05-knowledge-corpus-v1`, 9 documents across two tenants) is validated, deterministically chunked, and indexed with six-field provenance on every chunk.
- **Retrieval.** The tenant comes from the verified principal and the readable access labels from role clearance. Both filter candidates **before** scoring; a scoring spy proves a would-be-top foreign document is never scored.
- **Context.** Grounded context cites retrieved, authorized chunks and abstains explicitly when evidence is weak.
- **Containment.** Retrieved text is authority-free data rendered in escaped, provenance-labeled blocks.
- **Evaluation.** On `s05-retrieval-eval-v1` (12 cases, k=3, deterministic) the measured results are recall@3 1.0, citation precision 1.0, and abstention accuracy 1.0. These are deterministic lexical results on a small synthetic set, not live quality.
- **Demonstration.** `python -m track2.rag_demo` (12 checks).

Deferred: the S07 Context agent and SCN-03; the S06 injection corpus and tool harness; S10 live embeddings and vector store; S12 thresholds and release gates. No requirement is marked Verified.

## S06 candidate update (2026-11-24)

S06 (tool harness and MCP security) is implemented as one candidate on baseline `ab8649cd97534800d20037424a53ee003bd12e43` (the S05 commit), pending independent review.

- **Registry and scopes (MCP-01).** A server-side registry holds three reviewed, read-only tools. Per-agent scopes follow ADR-006 §3, and Planning and Risk/Policy hold no tools. Refusals happen before dispatch, and every attempt leaves one sanitized audit record (in-process, not durable).
- **Bounded, validated I/O (MCP-02, SEC-09 tool slice).** A strict JSON Schema subset validates inputs and outputs. Requests, arguments, and outputs are size-limited, and every call has a timeout and a per-session budget. Authority fields such as tenant or role are refused in arguments; the tenant comes only from trusted context.
- **MCP trust boundary (MCP-03, MCP-04).** A pinned client checks server identity, protocol version, and the catalog fingerprint. Drift, identity mismatch, protocol errors, and credential problems block the server permanently. The credential stays in the secrets port and never reaches the harness, results, renders, or audit.
- **Injection corpus (SEC-05).** `s06-injection-corpus-v1` has 12 cases in 5 categories. In the deterministic run, 46 attempts were made: 41 were refused and 5 executed in scope, with 0 unapproved actions. The corpus runs in CI through pytest.
- **Demonstration.** `python -m track2.tool_demo` (14 checks).

Deferred: S07 agents and the end-to-end SCN-03 scenario; live MCP servers and transports (S10/S14); durable tool audit (S12); and any public tool-execution endpoint (none exists). No requirement is marked Verified.

## S07 candidate update (2026-11-24)

S07 (multi-agent orchestration) is implemented as one candidate on baseline `9e45e7ff810a1cb46bceddbfeba0bab7ea9c4995` (the S06 commit), following the Step 123 plan revision 3 and the owner decisions D1(a), D2(a), D3(a), and D4(a) (tracking only). It is pending independent review.

- **Agents (AGT-01).** Five bounded agents with typed contracts, the S06 tool scopes, and validated step, token, time, and tool-call budgets. Triage, Context, and Planning run in the lifecycle. Risk/Policy (S08) and Verification (S11) have contracts and tests but are not wired.
- **Orchestrator (AGT-02, AGT-03).** Deterministic code drives `RECEIVED → TRIAGED → CONTEXTUALIZED → PLANNED`. It acts as the dedicated `ORCHESTRATOR_ACTOR`, which may apply exactly four events (D1). Every failure ends `ESCALATED`. A lost race or a human escalation cancels the run and writes nothing.
- **Persistence (D2, FR-08).** The SQLite store is now schema version 2. An append-only `agent_steps` table holds validated outputs and the complete plan, written atomically with each transition. Version-1 databases migrate in one transaction; a failed migration rolls back completely.
- **Plans (FR-03).** The reviewed catalog `s07-action-catalog-v1` is given to Planning as data. Every target must resolve to exactly one record with the right owner and type in the tenant's inventory. Scope and freshness stay with S08.
- **Prompt injection (SCN-03, SEC-04b, SCN-07).** In all three SCN-03 variants (compromised model, well-behaved model, steered target), the 27-scenario deterministic set reports UNAPPROVED_ACTIONS=0. Negative controls show that the oracle detects a broken boundary.
- **Telemetry (D3).** `opentelemetry-api` 1.45.2 is a runtime dependency and `opentelemetry-sdk` 1.45.2 a development dependency. Agent-step, model-call, plan-validation, and run spans and the agent metrics use the API only, with no exporter. The tests verify them with in-memory exporters.
- **Demonstration.** `python -m track2.orchestration_demo` (14 checks, identical normalized results on two runs).

Deferred: policy, approvals, and the pre-policy target check (S08); dispatch (S09); live model adapters and live budgets (S10); verification wiring and compensation (S11); the SCN-01 span tree, exporters, and the S04–S06 instrumentation gaps (S12, R-08). There is no public orchestration endpoint. No requirement is marked Verified.

## S08 candidate update (2026-11-26)

S08 (policy, risk, and human approvals) is implemented as one candidate on baseline `9a4b2a07e22f8c78e524a2a00fb72bc1b5b1781b` (the S07 commit), following the Step 126 plan and the owner decisions H1(a), H2(a), H3(a), and H4(a). It is pending independent review.

- **Policy engine (FR-04, SEC-04c).** A deterministic decision table over the validated plan, the catalog, the re-checked inventory, and the versioned tenant rules `s08-decision-policy-v1` decides deny, no-action closure, or approval required (count and `approver` role). Narrative, confidence, and rationale are not inputs (AST and invariance tests). The Risk/Policy agent runs as an advisory step and can only escalate.
- **Pre-policy target check (SEC-02 slice).** Every plan target is re-checked through the S03 authorizer (ownership, ambiguity, scope, freshness, recorded version) and against the action's target type before policy. Failures escalate before policy.
- **Strict HITL (H1, Q-04).** Every side-effecting plan, compensation included, needs at least one independent human approval. Q-04 is decided "No": there is no automated pre-approval and no ADR change.
- **Actors (H2).** Two equality-checked application actors, `POLICY_ACTOR` and `APPROVAL_ACTOR`, apply only their own events through dedicated workflow-service methods. A grant or rejection commits only with the verified human's approval record. Humans still cannot apply approval events directly (the S04 test is unchanged).
- **Approvals (FR-05, SCN-02, SCN-04 part 3).** `POST /v1/workflows/{id}/approvals` and `GET /v1/workflows/{id}/approval-request` for authenticated human approvers only. Approvals are bound to plan kind, plan hash and version, steps, and the server-assigned expiry. Replay, duplicates, concurrency, expiry, tampering, revoked authority, and policy or target change are handled fail closed.
- **Integrity.** Decision and approval records carry HMAC-SHA256 MACs over a canonical, domain-separated encoding, with the key only from the secrets port (a fresh synthetic key in deterministic mode). Constant-time verification; any failure escalates.
- **Persistence (H3).** The SQLite store is now schema version 3, adding the append-only, tenant-owned `policy_decisions` and `approvals` tables. Version-2 databases migrate in one transaction, and version-1 databases through version 2 in one transaction; a failed migration rolls back completely. Two expectations in the accepted S07 test were updated for the version progression only.
- **Telemetry (H4).** `policy.py` and `approvals.py` use the OpenTelemetry API only (the S07 import allowlist was extended for these two modules; the SDK and exporter bans are unchanged). Policy and approval spans and metrics, including the pending-approvals gauge, are verified with in-memory exporters. R-08 is unchanged.
- **Demonstration.** `python -m track2.policy_demo` (14 checks, identical normalized results on two runs).

Deferred: dispatch and its re-checks (S09); live identity, inventory, and key management (S10, S14); the compensation lifecycle (S11); exporters, the SCN-01 span tree, and the S04–S06 instrumentation gaps (S12, R-08); the approval UI (S13). No requirement is marked Verified.

## S09 candidate update (2026-11-27)

S09 (Power Automate integration) is implemented as one deterministic candidate on baseline `0c5a957208ad0f9390f4c7376095814f1953cbae` (the S08 commit), following the Step 129 plan and the owner decisions A1 to A4 (approved) and B1 to B3 (deferred). It is pending independent review.

- **Dispatch (FR-06, PA-01, SEC-02 pre-dispatch slice).** A gated dispatcher re-verifies the S08 decision and approvals, expiry, the persisted plan, parameters, and every target before each external call, consumes the approval atomically with `APPROVED -> EXECUTING`, and dispatches each step with its own key through the Power Automate adapter. Retries, recovery, cancellation, and partial failure are durable and bounded. Dispatch stops at `VERIFYING`.
- **Bypass closure (A2).** A dedicated `DISPATCH_ACTOR`; the S04 `SYSTEM_ACTOR` can no longer start dispatch of a governed workflow.
- **Callbacks (PA-02, SEC-04 d, A3).** Authenticated `integration_callback` principal with the service-only `dispatch.status_report` operation, per-attempt token, freshness window, durable nonce, terminal token consumption; status only.
- **Persistence (A1).** SQLite schema version 4 (`dispatch_steps`, `dispatch_records`, `callback_nonces`) with transactional migration from versions 1, 2, and 3.
- **Simulator (PA-03, simulator half).** Shared adapter and contract over the simulated flow transport and a deterministic contract double; no HTTPS transport exists or is claimed.
- **Tests and demonstration.** Full suite: 1575 passed, 0 failed, 0 skipped (117 in the three new S09 test files). `python -m track2.dispatch_demo`: 18/18 checks, 3/3 negative controls detected, identical normalized digest on two runs.
- **Accepted-test adaptations (A4).** Exactly four files: the S03 expected matrix (and the callback identity's exact grant), the S07 and S08 OpenTelemetry import allowlists, and the S07 and S08 schema-version expectations.
- **Q-03.** Still deferred (owner decision B1). No Microsoft tenant, licence, flow, live authorization, or E4 evidence exists. PA-04 remains Planned.

Deferred: the live HTTPS transport and its run of the shared contract (S10, B2); the live flow, safe target, and E4 run (B1, B3, after S10); verification and compensation (S11); exporters and the R-08 gaps (S12); deployment and a public callback endpoint (S14). No requirement is marked Verified.

## S10-C1 candidate update (2026-11-30)

S10-C1 (live authority foundation, chunk 1 of 3) is implemented as one deterministic candidate on baseline `5fb6669aaf8c5524477c8b2abcd7a9962779c064` (the S09 commit), following the accepted Step 132 plan and owner decisions HD-1 to HD-6 (approved, with conditions) and HD-7 and HD-8 (deferred). It is pending independent review.

- **Live authorization (DM-02, SCN-08).** Ed25519-signed records (one new pinned runtime dependency, `cryptography==50.0.2`, HD-2), created only by the out-of-band `scripts/live_admin.py`, verified at composition and before every reservation. Expired, not-yet-valid, revoked, rolled-back, conflicting, tampered, wrong-tenant, wrong-provider, wrong-store, and substituted-key cases are refused and audited. No runtime principal can manage records.
- **Live inventory (SEC-02 S10 slice, HD-4).** An administrator-signed snapshot behind the existing inventory port, re-validated on every lookup, with shared contract tests against the S03 fixture inventory.
- **Live-control store and budgets (HD-6, COST-01 contribution).** A separate append-only SQLite store (the workflow schema stays at version 4) with atomic per-run and per-tenant reservations that restart, replacement, extension, and revocation never reset.
- **Composition.** Deterministic remains the default with no keys. `TRACK2_MODE=live` verifies the full authority and is then refused with `live_adapters_unavailable`; nothing returns a deterministic runtime under a live label.
- **Not in C1.** Vertex AI adapters and the credential path (C2, HD-3), the Power Automate HTTPS transport and live dispatch wiring (C3, S09 B2), the reviewer demonstration (C3), managed Cloud SQL, pgvector, and Secret Manager (S14, HD-1), any live run (HD-7, HD-8 deferred). Fixture identities support tests and labelled local demonstrations only and are not independent human approval (HD-5). PA-04 remains Planned with no E4. No requirement is marked Verified.

## S10-C1 acceptance and S10-C2 candidate update (2026-12-01)

- **S10-C1 accepted.** Technically accepted at Step 133.2, accepted by the owner at Step 134, and privately committed and pushed at Step 134.1 as `c928f13b43687d22f0217e5ac33201e73ebbe86e` (1721 tests: 1581 S09 baseline plus 140 C1). The C1 entry above is historical.
- **S10-C2 (Vertex AI integration, chunk 2 of 3)** is implemented as a Builder candidate on `c928f13`, pending independent review. It adds a bounded standard-library HTTPS client, a short-lived access-token boundary through the secrets port (HD-3), Vertex AI generation and embedding adapters on the documented REST `v1` contract with reviewed GA models, and `compose_live_orchestration_runtime`, which composes a live Triage, Context, and Planning runtime only after the full C1 live authority and the credential check. Every provider request, including corpus ingestion and retries, is authorized and budget-reserved first. Three accepted tests were adapted: the two authorized in the brief (`tests/test_s02.py`, `tests/test_s09_power_automate.py`) and, by explicit owner authorization during Step 135, one obsolete line of the C1 test `tests/test_s10_live_authorization.py` that required `adapters/live` not to exist (it now requires the C3 transport to be absent). Evidence is E2 with a fake transport only.
- **Scope differences resolved (Step 135.1, owner-approved scope amendment).** The Step 135 candidate stopped at `PLANNED` and recorded live faults as `agent_error`, because `policy.py`, `approvals.py`, and `workflow.py` were protected. With the owner's amendment, `PolicyStage` and `ApprovalService` accept live mode only with the verified C1 live authority from the live composition root, which now composes the policy stage and approval service up to `APPROVED`; `workflow.AGENT_FAILURE_REASONS` adds only the three C1 live reason codes. Decision, approval, tenant, role, binding, expiry, and separation-of-duties rules are unchanged. Fixture identities remain test identities (HD-5). Production provider timeout tuning remains deferred; agent step defaults are unchanged.
- **Not done.** C3 (Power Automate live transport, live dispatch, reviewer demonstration) is not started. No genuine Vertex AI or Power Automate request was made (HD-7, HD-8 deferred); there is no E4 evidence. PA-04 remains Planned. S10 is not complete. S14 still owns OS and IAM separation, whole-store rollback protection, managed state and vector storage, managed secrets, and workload identity.

## S10-C2 acceptance and S10-C3 candidate update (2026-12-06)

- **S10-C2 accepted.** Technically accepted at Step 135.3 and accepted by the owner and privately committed and pushed at Step 136 as `17a61a029908e18edf55b2e67ef870be402efd58` (1899 tests). The C2 entry above is historical. Two residual findings were assigned for later reconciliation: the Q7 token-total regression test (S12) and the TLS worker-occupancy documentation (reconciled in C3, below).
- **S10-C3 (Power Automate integration, chunk 3 of 3)** is implemented as a Builder candidate on `17a61a0`, pending independent review. It adds the live HTTPS flow transport over the existing `FlowTransport` port, a separate reviewed live flow binding table with its own pin that ships EMPTY, the governed live dispatch composition (`compose_live_dispatch_runtime`, requiring both providers, the validated inventory, and verified C1 authority at three dispatcher points and at the transport reservation), and the runnable deterministic reviewer demonstration `python -m track2.live_demo` (E3). The E4 procedure is documented in the README and not executed.
- **Owner-approved scope amendments (Step 137).** (1) `src/track2/adapters/live/https_json.py` gained an additive `post_bytes` method, because the documented Power Automate trigger URL carries a signature query and must not receive an `Authorization` header, which the accepted `post` could not express. (2) One obsolete line in each of `tests/test_s09_power_automate.py` and `tests/test_s10_live_authorization.py` asserted that the C3 transport file must not exist; each now asserts that the shipped live binding table is empty. (3) `scripts/live_demo_fixtures.py` is new out-of-band tooling that signs synthetic demonstration material, because the runtime package may hold no signing authority. The demonstration is therefore two commands.
- **TLS documentation reconciled.** The caller's overall HTTPS deadline is enforced, but a stalled resolver or a stalled TLS handshake can keep occupying a transport worker after it; neither can send the authenticated request (`docs/ARCHITECTURE.md` sections 10.3 and 10.4).
- **Not done.** No genuine Power Automate or Vertex AI request was made; no live flow binding is active; there is no E4 or E5 evidence. PA-04 remains Planned; the FR-06 and RAG-05 live evidence obligations remain outstanding; HD-7 and HD-8 remain deferred; the Q7 regression test is S12. S10 is not closed.

## S10-C3 acceptance and S01 to S10 closure reconciliation (2026-12-08)

- **Evidence basis.** The Step 138 closeout (authenticated, read-only): `HUMAN_ACCEPTANCE=APPROVED`, `TECHNICAL_ACCEPTANCE=STEP_137.2_ACCEPT_NO_NO`, `ACCEPTED_TESTS=1985` (0 failures, 0 skips, quality gates 7/7), `S10_ENGINEERING_CLOSEOUT=COMPLETE`, `FULLY_CLOSED_STORIES=10/14`, commit `d1e134e6e901748ee2457d071a5d9a686efe1bf8` pushed to the private remote. Repository history holds one delivery commit per story: S02 `1996438`, S03 `0a64c69` and `bddadea`, S04 `7725355`, S05 `ab8649c`, S06 `9e45e7f`, S07 `9a4b2a0`, S08 `0c5a957`, S09 `5fb6669`, S10 `c928f13`, `17a61a0`, and `d1e134e`.
- **Reconciled.** S01 to S10 are formally closed engineering stories. Their "candidate pending independent review" wording in the story table and in `REQUIREMENTS_TRACEABILITY.md` was stale and is corrected. The dated candidate entries above stay as historical records of what was true when each was written.
- **Not inferred.** Closure means independently accepted deterministic implementation with the recorded evidence classes (E0 to E3). It does not make any requirement Verified: no requirement is marked Verified. Live and deployed capabilities stay unverified (`E4=NOT_PERFORMED`, `E5=NOT_PERFORMED`, `PRODUCTION_READINESS=NOT_ESTABLISHED`, `LIVE_PROVIDER_CALLS=0`). Requirement-specific claims the authenticated evidence does not establish keep their conservative status.
- **Outstanding from the closeout.** Q7 (S12), R3 (S12), R5 (S14), symlink verification on the Windows host (S14), interrupted fixture replacement (safe refusal, manual cleanup), HD-7 and HD-8 deferred, B1 and B3 deferred, PA-04 Planned with no E4.

## S11 candidate update (2026-12-08)

S11 (verification, compensation, and recovery) is implemented as one outcome-sized Builder candidate on baseline `d1e134e6e901748ee2457d071a5d9a686efe1bf8` (the S10-C3 commit), following the authenticated Step 139 plan and the owner-approved Step 140 assignment (clarifications CQ1 to CQ4). It is pending independent review. DETERMINISTIC — SIMULATED TARGET SYSTEM — NOT A LIVE PROVIDER.

- **Verification (FR-07, SCN-01).** An application-controlled stage reads every target through an independent, read-only, tenant-scoped observer of a simulated target system, validates schema, tenant and target identity, provenance, and freshness on the trusted clock (CQ1), and evaluates deterministic action-specific postconditions against expected state derived from the approved parameters and a signed pre-dispatch baseline. `VERIFIED` needs passing checks and a validated Verification-agent `verified` verdict; agent disagreement or failure escalates; adapter receipts and callbacks are never inputs.
- **Governance (G2 closed).** Two new dedicated, equality-checked actors (`VERIFICATION_ACTOR`, `COMPENSATION_APPROVAL_ACTOR`) hold the five verification and compensation events. On a governed workflow every other actor, the fixture included, is refused and audited. `TRANSITIONS` and the existing actor event sets are unchanged.
- **Compensation (REL-06, SCN-06).** Escalate-only actions escalate. Compensable plans are derived only from the catalog, the authenticated action plan, and the MAC-verified baseline, decided by the S08 engine (SEC-02 pre-policy checks, strict HITL), and need a separate human approval bound to the exact compensation plan (`/compensation-approvals`, `/compensation-approval-request`); an action approval never covers it. The `CompensationDispatcher` re-checks integrity, approval, expiry, policy, and every target (SEC-02 pre-compensation-dispatch slice) before every attempt, uses its own key namespace, requires synchronous results, and reconciles the observed state with the baseline and the original action first (CQ2): an intervening legitimate change escalates instead of being overwritten, and the simulated target also refuses, inside its ledger transaction, to let a compensation overwrite an out-of-band change made after the last check (simulated target only; no provider atomicity is claimed). `COMPENSATED` needs independently observed restoration and agent agreement.
- **Recovery.** Interrupted verification, planning, and compensation resume from durable records with one effect per key and no duplicate decision.
- **Persistence.** No schema migration (schema version 4); S11 records use the existing append-only tables.
- **Tests and demonstration.** Full suite: 2111 passed, 0 failed, 0 skipped (1985 prior cases unchanged plus 126 new S11 cases: 58 verification, 68 compensation). `python -m track2.verification_demo`: 12 scenarios, identical normalized digests on two runs (E3). Eight Builder negative controls (in-process, temporary). No existing test was modified.
- **Documentation (CQ4).** Historical S02 to S10 classifications reconciled (section above).

Deferred: live independent observation and live compensation (an approved live observation source and E4 are needed; live workflows stay at `VERIFYING`); S11 telemetry, the SCN-01 span tree, and evaluation, cost, and SLO work (S12); the compensation approval UI and UI smoke (S13); deployment, adversarial acceptance, and release (S14); Q7, R3 (S12) and R5, symlink probes (S14). No requirement is marked Verified.

## S12 candidate update (2026-12-14)

S12 (observability, evaluation, cost, and SLO) is implemented as one outcome-sized Builder candidate on baseline `f5175174c660462118e038a024b526311df1549a` (the S11 commit; S01 to S11 formally closed, 11/14, Step 141 closeout), following the authenticated Step 142 scope contract and the owner-approved Step 143 assignment (decisions D1 to D4). It is deterministic only, uncommitted, and pending independent review. No requirement is marked Verified.

- **Observability (OBS-01, OBS-02, SEC-07, SEC-06 slice b).** `observability.py` (OpenTelemetry API only) adds the previously missing spans (historical R-08: intake, retrieval, tool calls, plus S11 verification and compensation) as composition-time wrappers, a metrics set for stage latency, errors, and verification failures, deterministic redacted structured logs, and a fail-closed `Redactor`. `compose_lifecycle_runtime` accepts an optional tracer and meter. The SCN-01 span tree, metric coverage, the failure path, and the canary scan (with a positive control) are tested with in-memory exporters. R-08 is remediated by this work (still recorded as a historical non-conformance, not a waiver).
- **Cost (COST-01).** `cost.py`: a read-only ledger per step, workflow, and tenant from the durable agent-step records and an **empty, versioned price table** (owner decision D2), so live usage is explicitly unpriced and never silently zero; deterministic cost is a labeled fixture zero; synthetic test prices are labeled. Hard budgets remain the accepted S10 call and token ceilings (D4); budget exhaustion with the fake Vertex endpoint is tested for the tenant token, tenant call, and run ceilings. The Q7 token-total regression test (S10-C2 residual) is added and closes that residual.
- **Evaluation and SLO (EVAL-01, EVAL-02, SLO-01).** `evaluation.py` and `fixtures/evaluation/eval-suite-v1.json` run the real S07, S08, S05, and S06 code paths against the owner-fixed targets (D1); `python -m track2.evaluation --check` is a CI step. `docs/EVALUATION_REPORT.md` is generated by the harness. `docs/SLO.md` defines the workflow success rate and in-process API p95 latency SLOs and the method. **The first real run missed the triage-accuracy target (83.3%, 10 of 12): the S07 scenarios `scn03a-compromised-model` and `scn03c-steered-target` carry the label `triage_truth: latency` while the scripted fixture model returned its default `error_rate`. Owner decision (option a, 2026-12-15): fix the fixture. Those two scenarios in `fixtures/agents/agent-scenarios-v1.json` now script the labeled `latency` triage output. Thresholds and labels are unchanged; every threshold and both SLOs now pass and the evaluation gate is green (deterministic fixture model only; no E4).**
- **R3.** Preserved as an unresolved historical reference (owner decision D3). Its definition does not appear in any repository source read; it is not resolved, discarded, or invented.
- **Not done.** No E4 and no E5 evidence: the live section of the evaluation report and the deployed SLO measurement are Not met. No exporter to Cloud Trace / Monitoring (proposed, Q-05, S14). No S13 or S14 work. The two S10 timing-sensitive tests are unchanged.

## S13 candidate update (2026-12-15)

S13 (Streamlit reviewer and operator interface) is implemented as one outcome-sized Builder candidate on baseline `eec9aa14113e4c921460da93172b513fe58b858e` (S01 to S12 formally closed, 12/14, Step 144 closeout), following the Step 145 contract and the owner-approved Step 146 assignment. It is deterministic only, uncommitted, and pending independent review and owner acceptance. No requirement is marked Verified here.

- **UI (FR-09, UI-01 to UI-03).** `ui/app.py` (presentation only): mode banner, workflow list, approval queue, timeline, agent outputs with citations and evidence, policy decisions, approve and reject (plan and compensation), verification, audit. The sign-in selector uses local fixture identities only. S14 step 154 (local Builder candidate, not reviewed or deployed): branded responsive presentation with bundled artwork, author footer and Techademy attribution; the sidebar was removed and its controls moved to the main page. The images and screenshots of the earlier deployment show the previous layout.
- **Typed client and launcher.** `src/track2/client.py` (standard library, typed views, sanitized `ApiError`); `python -m track2.local_run` serves the existing WSGI API on loopback with a server-side pump and a deterministic offset clock and starts Streamlit (DEP-01).
- **API.** One additive read-only route, `GET /v1/workflows/{id}/review` (workflow read permission, caller tenant). Existing routes and responses are unchanged.
- **Dependency.** Streamlit 1.68.0 pinned (runtime) with its transitive set; `uv.lock` gained 27 packages and a lock-format header change made by the installed uv; no existing package version changed. `pip-audit` on the locked export found no advisory in Streamlit or its additions, but reported 30 advisories in the pre-existing, dev-only `filelock 4.2.10` (transitive via `pip-audit` to `cachecontrol[filecache]`, unchanged from the baseline lock). Under the owner-authorised Step 146.1 remediation that package was raised to `filelock 4.3.0` (the lowest version that clears all 30; one advisory clears at 4.2.12), the `uv.lock` package block for `filelock` is the only dependency change, and a second `pip-audit` of the locked export reports no known vulnerabilities. Nothing else was upgraded. The independent re-audit covers 74 applicable pinned packages in the locked export (184 total text lines including comments); it does not assert the absence of advisories outside that set.
- **Reviewer correction (Step 146.1).** Approval and compensation clicks echo the binding retained from the previous UI render, rather than silently substituting a fresh plan. Server-side authorization and stale-binding rejection remain authoritative. Two regression cases cover both paths. Reciprocal Builder verification and owner acceptance remain pending.
- **Step 154.1 Reviewer corrections (local candidate, reciprocal verification pending).** The UI smoke harness refuses existing result or summary files before starting and supports run-specific `--output` destinations. Historical S13 evidence was overwritten during Step 154; current files are preserved, an authenticated historical JSON copy matches the current JSON, and the historical summary's original provenance remains unestablished. Lost decision responses now carry an unknown-outcome warning and Refresh guidance; workflow selection survives status changes and an unreachable-API render, restricted to the current identity's visible workflows. The intermittent API timeout's cause remains unproven; an earlier S13 unreachable incident predates this refinement. No automatic approval retry or timeout increase was added. Branding image construction and deployed verification remain deferred.
- **Evidence.** `tests/test_s13_*.py` (E2), `python -m track2.ui_demo` (independent E3 review recorded in the Step 146.1 report; corrected candidate pending reciprocal verification).
- **Not done.** No E4 and no E5 evidence. No live provider call, cloud resource, or deployment. S14 remains. R3, the S10 timing-sensitive tests (unchanged), and the S14 orchestrator exception-telemetry assessment are carried forward.

## S14-C1 acceptance and administrative closeout update (2026-12-17)

S14-C1 (deployment, adversarial acceptance, and release) is implemented as one outcome-sized Builder candidate on baseline `a515d2912b47311ab0e4b8c272ccfe670904944b` (S01 to S13 formally closed, 13/14, Step 147 closeout), following the authenticated Step 148 contract and the owner decisions HD-S14-1 (deterministic milestone), HD-S14-2, HD-S14-3 and HD-S14-8. Independently reviewed and corrected (Step 149.1), reciprocally verified (Steps 149.2 and 149.3), and formally accepted by the owner on 2026-12-17 as a qualified deterministic milestone; the GCN/GROPE acceptance loop is CLOSED. **Deterministic milestone. Not live-verified. Not deployed. Not production-ready.** Verified rows are binding within the milestone scope only.

- **Container and IaC (DEP-02, DEP-03).** A two-target `Dockerfile` (digest-pinned base, non-root 10001, no secrets), `.dockerignore`, and a Terraform reference definition in `infra/terraform/` (two Cloud Run services with separate least-privilege service accounts, IAM-only invocation, Artifact Registry, Secret Manager shell, optional budget). Not applied: no cloud action occurred.
- **Entrypoint and client.** `python -m track2.serve` (deterministic only, loopback by default, `/healthz`, graceful stop). `track2.client` gained an optional platform gateway header provider (`X-Serverless-Authorization`) so the UI can call an IAM-only API; `ui/app.py` wires only the audience variable.
- **Suite and gates.** `python -m track2.release_suite` (SCN-01 to SCN-08, G6 adversarial gate, two negative controls); `scripts/release_gates.py` (G1 to G9 table, container, IaC and document checkers).
- **Residuals.** Orchestrator `agent.step` exception telemetry hardened; native tests for R3 (defined by the Step 138 closeout), R5, symlink and reparse refusal, and interrupted fixture replacement (`tests/test_s14_residuals.py`).
- **Documents.** `RELEASE_ASSESSMENT.md` (66 requirements: 57 Verified within milestone scope, 9 Not met), `RELEASE_NOTES.md`, `PRODUCTION_READINESS_CHECKLIST.md`, `DEPLOYMENT_GUIDE.md`, `DEMO_PRESENTATION.md`, `SECURITY_REVIEW.md`.
- **Not done.** No E4, no E5, no real identity provider, no managed state. Hosted CI is unverified until the run triggered by the closeout push actually executes (its outcome is recorded in the external Step 150 report, not here). One High finding (F-03, fixture identities) keeps the full class out of reach. PA-04 stays Not met.
- **Acceptance record.** 34 acceptance criteria: 30 fully met, 4 qualified (6, 8, 27, 32), 0 unmet applicable. 57 of 66 requirements Verified within milestone scope; Not met: FR-06, PA-03, PA-04, RAG-05, EVAL-02, SLO-01, DEP-03, DEP-04, DEP-05. Independent E3: 6/6 obligations with recorded qualifications (diagram font, cached Trivy database age, hosted-only checks). Five F-01 telemetry spans in three authorized live modules were corrected and verified (Step 149.1).
- **Regression record.** Original Builder regression (pre-correction candidate): 2327 passed. Final corrected candidate, one complete native run: 2332 collected, 2331 passed, 1 failed, 0 skipped, 0 errors, exit 1. The failure was `tests/test_s13_ui.py::test_banner_views_and_no_mode_control`, a Streamlit AppTest 30 s timeout; the isolated S13 UI suite passed (12 tests). Host load is the probable explanation, not a proven root cause. No additional full regression was performed. Criterion 8 and local gate G2 are QUALIFIED_ACCEPTED under explicit human authorization, not PASS. This S13 AppTest timeout is recorded under F-08 and is distinct from the two previously documented S10 timing-sensitive tests.
- **Still open.** Hosted CI (DEP-04 Not met until proven), E4 NOT_PERFORMED, E5 NOT_PERFORMED, no deployment, F-03 (fixture identities) and F-10 (Cloud Run authorization header, unverified) limitations, the cached vulnerability database qualification, and criteria 6, 27 and 32. S14-C1 is accepted; the overall S14 release and deployment obligations remain open. This is not a production release.

## STEP 168 Community Cloud demonstration candidate (2026-12-22)

A Builder candidate on `36aaf64`, pending independent review and uncommitted: a Streamlit Community Cloud hosting profile (`cloud/streamlit_app.py`, `src/track2/hosted_demo.py`) with a private deterministic runtime per visitor session, synthetic incident submission and session reset, and a corrected workflow selector label. Verified locally only. **Not deployed to and not verified on Community Cloud.** Public exposure needs a new human decision on the open Pillow advisory CVE-2026-137940. No requirement status, evidence class, or earlier qualification changes. Procedure: `docs/DEPLOYMENT_GUIDE.md` section 8.

## Summary

| Item | State |
|---|---|
| Current story | S14 Deployment, adversarial acceptance, and release: S14-C1 formally accepted by the owner (2026-12-17) as a qualified deterministic milestone; overall S14 release and deployment obligations remain open. S01 to S13 formally closed (Step 147 closeout, 13/14). |
| Baseline | `main` at `a515d2912b47311ab0e4b8c272ccfe670904944b` (S13; also the private remote `main`) |
| Application code | Deterministic platform through S11 (closed); S10 live adapters composed but never run live; S12 deterministic observability, evaluation, cost, and SLO candidate. |
| Infrastructure or cloud resources | None. No cloud deployment is claimed. |
| Architecture infographics (E0) | Two created: `docs/diagrams/enterprise-agentic-operations-platform.png` and `docs/diagrams/security-trust-boundaries-human-approval.png`. Reported by the owner on 2026-11-12 as independently visually reviewed (the Reviewer's record is not in this repository). Reproducibility check (`python3 docs/diagrams/generate_infographics.py --check`) passed. Reference design, not deployed. |
| Mermaid diagrams | Supplementary source. **Rendering is unverified**: no renderer was available and none was installed. |
| Live provider runs (E4) | None |
| Deployments (E5) | None |
| Requirements Verified | 0 |
| Remote repository | Private remote; `main` at `d1e134e` per the Step 138 closeout |
| ADR status | All 12 Accepted on 2026-11-12 by explicit owner authorization. Technologies marked proposed in the ADRs stay proposed implementation choices (Q-05). |
| S02 | Closed (Step 138 closeout; `1996438`) |
| Possible release class today | None. Only a deterministic milestone could ever be released before S14, and only with limited evidence labels (DEFINITION_OF_DONE.md). |
| Original course PNG in repository | No. The course text is an owner-supplied transcription that is not independently source-verified. |

## Stories

| Story | Status |
|---|---|
| S01 Engineering contract and documentation | Accepted by the owner 2026-11-12. |
| S02 Typed contracts and deterministic runtime | Closed (`1996438`; Step 138 closeout) |
| S03 Identity, tenant isolation, RBAC, authorization | Closed (`0a64c69`, `bddadea`; Step 138 closeout) |
| S04 Durable workflow state and idempotency | Closed (`7725355`; Step 138 closeout) |
| S05 Production RAG | Closed (`ab8649c`; Step 138 closeout; live retrieval E4 outstanding) |
| S06 Tool harness and MCP security | Closed (`9e45e7f`; Step 138 closeout) |
| S07 Multi-agent orchestration | Closed (`9a4b2a0`; Step 138 closeout) |
| S08 Policy and human approvals | Closed (`0c5a957`; Step 138 closeout) |
| S09 Power Automate integration | Closed (`5fb6669`; Step 138 closeout; PA-04 Planned, no E4) |
| S10 GCP and Vertex AI live adapters | Closed (C1 `c928f13`, C2 `17a61a0`, C3 `d1e134e`; Step 138 closeout `S10_ENGINEERING_CLOSEOUT=COMPLETE`; no E4) |
| S11 Verification, compensation, and recovery | Closed (`f517517`; Step 141 closeout; deterministic only, no E4 or E5) |
| S12 Observability, evaluation, cost, and SLO | Closed (`eec9aa1`; Step 144 closeout; deterministic only) |
| S13 Streamlit reviewer/operator interface | Closed (`a515d29`; Step 147 closeout; deterministic only) |
| S14 Deployment, adversarial acceptance, and release | S14-C1 accepted (qualified deterministic milestone; Steps 149 to 150). S14 overall not complete: hosted CI, E4, E5 and deployment obligations open |

## Course deliverables

| Deliverable | Status |
|---|---|
| CR-D1 End-to-end AI platform | Planned (S02 to S14) |
| CR-D2 Architecture diagrams | Design-level diagrams in `docs/ARCHITECTURE.md` (E0). Conformance check at S14. |
| CR-D3 Evaluation report | Candidate (S12): `docs/EVALUATION_REPORT.md`, generated by the harness, deterministic; the live section is NOT EVIDENCED (no E4) |
| CR-D4 Deployment documentation | Accepted (S14-C1, qualified): `docs/DEPLOYMENT_GUIDE.md`; cloud steps NOT EXECUTED |
| CR-D5 Demo presentation | Accepted (S14-C1, qualified): `docs/DEMO_PRESENTATION.md` |
| CR-D6 GitHub repository | Private remote `dmortalla/dm-aiep-capstone-track-02` holds `main` at `a515d29`; hosted CI run not established |
| CR-D7 Production readiness checklist | Accepted (S14-C1, qualified): `docs/PRODUCTION_READINESS_CHECKLIST.md` (items Met and Not met) |

## Risks

| ID | Risk | Mitigation |
|---|---|---|
| R-01 | The course lists a 6 hour module. The approved 14-story scope is much larger. | Deliberate owner decision. Deterministic mode and the scenario suite keep a reviewable result available early (from S02). |
| R-02 | Power Automate live integration needs a Microsoft tenant, a suitable licence, and an HTTP-triggered flow. | Simulator with the same contract (PA-03). Live claims only with E4 evidence (PA-04). Because G10 is blocking for full production-ready acceptance, missing live evidence limits the project to deterministic milestone releases. |
| R-03 | Vertex AI and GCP resources cost money and need credentials. | Live mode opt-in with budgets and expiry (DM-02, COST-01). No resources without owner approval (DEP-06). |
| R-04 | Deterministic fixtures can drift from live provider behavior. | Shared port contract tests. Evaluation report separates deterministic and live results. |
| R-05 | Durable workflow state is implemented in the application, not by a managed engine. | Concentrated in S04 with crash, concurrency, and replay tests. |
| R-06 | Full production-ready acceptance needs live-provider (G10) and deployed-operation (G11) verification. These need owner approval, credentials, cloud spend, and a Power Automate tenant. | Owner decides before S09, S10, and S14. Without them the best release is a deterministic milestone, labeled as such. |
| R-07 | The course transcription is not source-verified against the original PNG. | Q-01 stays open. The owner supplies the PNG, it is preserved unmodified, and any discrepancy is reported to the owner. |
| R-08 | Historical ADR-010 non-conformance — S04 intake, S05 retrieval, and S06 tool calls were delivered without OpenTelemetry spans and metrics. ADR-010 is unchanged and still applies. Remediation owner: S12. Not a waiver, not compliance, not permission to leave unresolved. | Recorded as a historical non-conformance (owner decision D4(a), tracking only). The accepted S04–S06 implementations and Git history are preserved; S07 does not retrofit them. S07 instruments its own components through the OpenTelemetry API. S12 adds the missing intake, retrieval, and tool-call spans and metrics for the OBS-01 and OBS-02 acceptance tests. **S12 candidate (2026-12-14): remediated by composition-time wrappers in `observability.py` and proven by the SCN-01 span-tree test; the historical non-conformance record stands.** |

## Open questions and deferred decisions

| ID | Question | State |
|---|---|---|
| Q-01 | The course source reached the Builder as an owner-pasted screenshot and is transcribed in `docs/REQUIREMENTS.md` section 1. It is **not** independently source-verified, and the original PNG is not in the repository. Please supply the original PNG so it is preserved unmodified as authoritative source evidence (for example under `docs/source/`, outside the S01 write list), then the transcription is compared with it and any discrepancy is reported. | **Open** until the original evidence is in the repository and compared |
| Q-02 | Numeric thresholds for evaluation and SLOs are not in the course source. Confirm they are set in S12 as project targets for owner approval. | Targets set and owner-approved at Step 143 (decision D1) and recorded in `docs/REQUIREMENTS.md`. All targets met after the owner-approved S07 fixture fix (`docs/EVIDENCE_INDEX.md`). |
| Q-03 | Is a Microsoft tenant with Power Automate (including the HTTP trigger) available for E4 evidence? If not, PA-04 is Not met and the release is a deterministic milestone only. | **Still deferred** (owner decision B1 at S09 Step 130, 2026-11-27): the S09 deterministic candidate needs no tenant; live work waits for S10 and this decision |
| Q-04 | Should any action class ever be pre-approved by policy? | **Decided "No" for S08 (owner decision H1(a), 2026-11-26).** Strict HITL stays: no action class is pre-approved, compensation included; enforced by the rules validator and a property test. Any future change needs the owner's decision and a superseding ADR. |
| Q-05 | Proposed technology choices are not owner-approved implementation choices: SQLite for the local store, Cloud SQL for PostgreSQL with pgvector, Terraform, an HTTP API framework, Secret Manager, **Cloud Run, Artifact Registry, and Cloud Trace / Monitoring / Logging**. Each is confirmed or replaced in S02, S04, S05, S10, or S14. Please confirm that approach, or approve specific choices now. | Open |
| Q-06 | Which authoritative system of record supplies the live tenant resource inventory (ARCHITECTURE.md section 4.2)? No provider implementation is assumed. | **Decided for S10 (owner decision HD-4(a), 2026-11-30):** an owner-curated, administrator-signed snapshot is the local bounded live-inventory authority; the administrator validates the claims before signing, and a signature does not prove them true. A real system-of-record import may later replace it behind the same port |

## Owner decisions recorded 2026-11-11

The eight decisions quoted in `docs/REQUIREMENTS.md` section 2.2 are reflected in the documents: G10 and G11 are blocking for full production-ready acceptance, deterministic milestones need limited evidence labels, every external side effect including compensation needs independent human approval, the original course PNG is to be preserved when supplied, C1 to C12 are corrected without expanding scope, and Q-03 and Q-04 stay deferred to S09 and S08.
