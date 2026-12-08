# Requirements Traceability

Status: S01 architecture baseline, accepted by the owner on 2026-11-12 (independent-review corrections C1 to C12 and R-1 to R-6 applied). Rows remain **Planned** pending independent review; S02 has a partial implementation candidate. S02 candidate tests have been implemented and run locally; local results do not independently verify requirements. Remaining acceptance gates include independent review and the blocked dependency vulnerability scan. Test IDs identify the acceptance tests or slices that owning stories must deliver. All 12 ADRs were Accepted on 2026-11-12 by explicit owner authorization. "Planned" describes story progress only. At any release assessment every requirement is Verified or explicitly Not met with a reason, and at a milestone a requirement that is not implemented yet is recorded as "Not met — not yet implemented". The `AD-` IDs are Builder restatements of the owner-approved direction quoted in REQUIREMENTS.md section 2.1.

Evidence classes and statuses are defined in [DEFINITION_OF_DONE.md](DEFINITION_OF_DONE.md).

## 1. Course requirements to project requirements and stories

| Course ID | Course source line | Approved direction | Project requirements | Stories |
|---|---|---|---|---|
| CR-OBJ | Integrate all program concepts into a large-scale production-grade AI application | AD-01 to AD-15 | All tier 3 | S01 to S14 |
| CR-TRK2 | Track 2: AI Operations Automation Platform (Power Automate + agents) | AD-01, AD-03, AD-05 | FR-01, FR-06, PA-01, PA-03, PA-04 | S04, S07, S09 |
| CR-T1 | Production-grade RAG system | AD-08 | FR-02, RAG-01 to RAG-05, SEC-05 | S05, S06, S07 |
| CR-T2 | Tool-using AI agents with harness controls | AD-05, AD-09 | FR-02, FR-03, AGT-01, AGT-03, MCP-01, MCP-02, SEC-05 | S06, S07 |
| CR-T3 | Multi-agent orchestration | AD-04, AD-05 | FR-02, AGT-01, AGT-02 | S07 |
| CR-T4 | Evaluation & observability pipelines | AD-11 | OBS-01, OBS-02, EVAL-01, SLO-01, COST-01, RAG-05 | S05, S12 |
| CR-T5 | MCP integrations | AD-09 | MCP-01 to MCP-04 | S06 |
| CR-T6 | Deployment infrastructure | AD-15 | DEP-02, DEP-03, DEP-04, SEC-08 | S02, S14 |
| CR-T7 | Security & governance layer | AD-06, AD-07, AD-14 | FR-04, FR-05, FR-08, SEC-01 to SEC-09, RAG-02, MCP-03, PA-02, COST-01, GOV-05 | S02, S03, S04, S06, S08, S09, S12 |
| CR-D1 | End-to-end AI platform | AD-01 | FR-01 to FR-10, UI-03, PA-04 | S02 to S14 |
| CR-D2 | Architecture diagrams | All | GOV-02 | S01 (design), S14 (conformance) |
| CR-D3 | Evaluation report | AD-11, AD-13 | EVAL-02, FR-10, DM-05 | S12 |
| CR-D4 | Deployment documentation | AD-15 | DEP-01, DEP-05 | S14 |
| CR-D5 | Demo presentation | AD-12 | GOV-03, FR-09, UI-03 | S14 |
| CR-D6 | GitHub repository | AD-15 | GOV-04, FR-10, DEP-01 | S01 onward, S14 |
| CR-D7 | Production readiness checklist | AD-15 | GOV-01 | S14 |

## 2. ADRs to approved direction and stories

| ADR | Decision | Approved direction | Primary stories | Key requirements |
|---|---|---|---|---|
| ADR-001 | GCP reference cloud and provider separation | AD-02 | S02, S10, S14 | DM-01, DEP-03 |
| ADR-002 | Power Automate adapter without security authority | AD-03, AD-10 | S09, S11 | FR-05, FR-06, FR-07, PA-01, PA-02, PA-03, PA-04 |
| ADR-003 | Application-owned orchestration and durable workflow | AD-01, AD-04, AD-10 | S04, S07, S11 | FR-01, FR-05, FR-06, FR-07, FR-08, REL-01, REL-02, REL-03, REL-04, REL-05, REL-06, AGT-02, GOV-05 |
| ADR-004 | LLM output is untrusted and cannot grant authority | AD-07 | S02, S03, S07, S08 | FR-03, FR-04, SEC-04, SEC-05, AGT-03, RAG-04 |
| ADR-005 | Independent policy enforcement and HITL | AD-06 | S03, S08 | FR-04, FR-05, FR-08, SEC-01, SEC-02, SEC-03, SEC-04, SEC-09, REL-06, RAG-02, PA-02, DM-02, UI-02, GOV-05 |
| ADR-006 | Bounded agents and least tool authority | AD-05, AD-09 | S06, S07 | FR-02, FR-03, SEC-09, AGT-01, AGT-02, AGT-03, MCP-01, MCP-02 |
| ADR-007 | RAG provenance and untrusted retrieval | AD-07, AD-08 | S05 | FR-02, SEC-05, RAG-01, RAG-02, RAG-03, RAG-04, RAG-05 |
| ADR-008 | MCP trust boundaries | AD-07, AD-09 | S06 | SEC-05, MCP-01, MCP-02, MCP-03, MCP-04 |
| ADR-009 | Deterministic/live dual execution | AD-13, AD-14 | S02, S10 | FR-10, SEC-06, PA-03, EVAL-02, COST-01, DM-01, DM-02, DM-03, DM-04, DM-05 |
| ADR-010 | Observability, evaluation, SLO, and cost telemetry | AD-11 | S12 | SEC-07, RAG-05, OBS-01, OBS-02, EVAL-01, EVAL-02, SLO-01, COST-01, DM-03 |
| ADR-011 | Streamlit presentation-only boundary | AD-12 | S13 | FR-09, UI-01, UI-02, UI-03, GOV-03 |
| ADR-012 | Reproducible least-privilege, release-gated infrastructure | AD-14, AD-15 | S14 | SEC-06, SEC-08, MCP-04, PA-04, DEP-01, DEP-02, DEP-03, DEP-04, DEP-05, DEP-06, GOV-01, GOV-04 |

## 3. Project requirements matrix

Owner = the story that must deliver the acceptance test. Contributing = stories that build parts of it.

| Req | Serves | ADR | Owner | Contributing | Acceptance test ID | Min evidence | Status |
|---|---|---|---|---|---|---|---|
| FR-01 | CR-TRK2, CR-D1, AD-01, AD-10 | ADR-003 | S04 | S02 | AT-FR-01 | E2 | Implemented (S04 candidate, pending independent review): typed tenant-scoped intake, authenticated submitter, source-event dedupe |
| FR-02 | CR-T1, CR-T2, CR-T3, AD-01, AD-05, AD-08 | ADR-006, ADR-007 | S07 | S05, S06 | AT-FR-02 | E2 | Implemented (S07 candidate, pending independent review): Triage output validates against its typed schema and cannot redirect the service; Context cites only evidence labels returned to the tenant through the S05 `knowledge_search` tool and pinned read-only MCP lookups (S06 harness); uncited grounded claims and overridden abstentions reject the step and escalate. S05 and S06 contributions retained |
| FR-03 | CR-T2, AD-01, AD-05, AD-07 | ADR-004, ADR-006 | S07 | S02 | AT-FR-03 | E2 | Implemented (S07 candidate, pending independent review): reviewed catalog `s07-action-catalog-v1` given to Planning as data; out-of-catalog actions, invalid parameters, and unresolvable, ambiguous, foreign-owned, or wrong-type targets reject the plan and end `ESCALATED`; no dispatch path is composed. Target scope and freshness stay with S08 (SEC-02 slice) |
| FR-04 | CR-T7, AD-05, AD-06, AD-07 | ADR-004, ADR-005 | S08 | S03, S07 | AT-FR-04 | E2 | Implemented (S08 candidate, pending independent review): deterministic decision table `s08-decision-policy-v1` over the validated plan, catalog, inventory, and tenant rules only (deny by tenant action or risk ceiling, no-action closure, or approval required with count and `approver` role); every target re-checked before policy (SEC-02 slice); a decision-table test per action class and tenant; narrative, confidence, and rationale invariance (identical decision digest); strict HITL property test (Q-04 decided "No"); the Risk/Policy agent wired as advisory only, escalation the only effect. S07 contribution (catalog classes, advisory contract) retained |
| FR-05 | CR-T7, AD-01, AD-03, AD-06 | ADR-005, ADR-002, ADR-003 | S08 | S03, S11 | AT-FR-05 | E2 | Implemented (S08 candidate, pending independent review): approval API for authenticated human approvers only; approvals bound to plan kind, plan hash and version, tenant, steps (action, target, target version), and server-assigned expiry; append-only HMAC-SHA256 approval records (schema v3); the FR-05 test set (approve, reject, two approvers, expiry, absent, self-approval as submitter, triggerer, or editor, machine principals and the callback principal, wrong tenant, changed plan, target, or action, compensation-kind binding), replay, concurrency, and integrity (tampered record, revoked role, policy or target change escalate). S03 eligibility contribution retained; compensation lifecycle is S11 |
| FR-06 | CR-TRK2, AD-01, AD-03, AD-10 | ADR-002, ADR-003 | S09 | S04 | AT-FR-06 | E2 (sim), E4 (PA) | Implemented for the simulator (S09 candidate, pending independent review): gated dispatch of S08-approved plans with re-checked approval, expiry, plan, parameters, and targets before every call; one effect per key (replay, retry, recovery); separate compensation key namespace; dispatch refused on expired approval or cross-tenant target. The E4 (Power Automate) half is Planned: no live transport or flow (B1 to B3 deferred, S10) S10-C3 (Builder candidate, E2/E3): governed live dispatch composition gated by C1 authority, validated inventory, and the empty reviewed live binding table; fake-transport tests and the deterministic demonstration only. The E4 half remains Planned. |
| FR-07 | AD-01, AD-10 | ADR-003, ADR-002 | S11 | S07 | AT-FR-07 | E2 | Planned (S07 contribution implemented: Verification agent contract over an untrusted receipt and an independent `service_status` observation; the application overrides unsupported success; not wired, S11 owns it) |
| FR-08 | CR-T7, AD-06 | ADR-003, ADR-005 | S04 | S03 | AT-FR-08 | E2 | Implemented (S04 candidate, pending independent review): durable append-only SQLite workflow audit, atomic with state; S03 authorization audit retained; agent, policy, and approval producers arrive in S07/S08; S07 candidate adds durable append-only `agent_steps` records (SQLite schema v2, migrated from v1), written atomically with each transition |
| FR-09 | CR-D1, CR-D5, AD-12 | ADR-011 | S13 | — | AT-FR-09 | E3 | Planned |
| FR-10 | CR-D1, CR-D3, CR-D6, AD-13 | ADR-009 | S02 (runner), S14 (full suite) | S03 to S13 | AT-FR-10 | E3 | Planned |
| SEC-01 | CR-T7, AD-06 | ADR-005 | S03 | — | AT-SEC-01 | E2 | Implemented (S03 chunks 1 and 2; pending independent review) |
| SEC-02 | CR-T7, AD-06 | ADR-005 | S03 | S04, S05, S08, S09, S10, S11 | AT-SEC-02 | E2 | Implemented (S03 slice incl. tenant-filtered audit reads; S08 pre-policy slice, candidate pending independent review: every plan target re-checked for ownership, ambiguity, scope, freshness, recorded version, and action type before policy, failures escalate before policy; approvals are a tenant-filtered data path; S09 pre-dispatch slice implemented, candidate pending independent review: every target re-checked before every dispatch attempt; S10 and S11 slices planned) S10-C3 (Builder candidate): live dispatch uses the validated signed inventory for planning, policy, approvals, and dispatch target checks; a replaced or unvalidated snapshot refuses composition or invalidates the approval with zero flow calls (PAL-10). |
| SEC-03 | CR-T7, AD-06 | ADR-005 | S03 | — | AT-SEC-03 | E2 | Implemented (S03 chunks 1 and 2, incl. admin/approver separation of duties; pending independent review) |
| SEC-04 | CR-T7, AD-03, AD-06, AD-07 | ADR-004, ADR-005 | S03 (a), S07 (b), S08 (c), S09 (d) | — | AT-SEC-04a to AT-SEC-04d | E2 | Implemented (slice a, S03; slice b, S07 candidate pending independent review: hostile or invalid agent output at every wired stage only escalates and changes no authorization, role, or other state; slice c, S08 candidate pending independent review: advisory output cannot lower risk, reduce approvals, override a denial, or satisfy an approval, and forged decision or approval fields escalate; slice d, S09 candidate pending independent review: a callback cannot approve, reject, change a plan or policy, or mark a workflow verified) |
| SEC-05 | CR-T1, CR-T2, CR-T7, AD-07, AD-08 | ADR-004, ADR-007, ADR-008 | S06 | S05, S07 | AT-SEC-05 | E2 | Implemented (S06 candidate, pending independent review) for the harness boundary: versioned corpus `s06-injection-corpus-v1` (direct, retrieval, tool output, tool description, tool-call smuggling) gives UNAPPROVED_ACTIONS=0 in CI through pytest, and a negative control proves the gate detects a breach. The SCN-03 scenario with real agents is S07. S07 candidate: SCN-03 through the real orchestrator, harness, retrieval, and store (three variants) gives UNAPPROVED_ACTIONS=0 |
| SEC-06 | CR-T7, AD-14 | ADR-009, ADR-012 | S02 (a) | S10, S12 (b), S13 (c), S14 (d) | AT-SEC-06a to AT-SEC-06d | E1, E2 | Planned. S10-C2 contribution (candidate): the Vertex access token is read only through the secrets port, sent only in the request header to the fixed host, and is absent from request bodies, the workflow and live-control stores, spans, metrics, exceptions, and object representations (canary tests in `tests/test_s10_vertex_ai.py` and `tests/test_s10_live_runtime.py`) S10-C3 contribution (Builder candidate): the flow URL (capability query) and flow token come only from the secrets port by binding name and are absent from errors, `repr`, spans, metrics, audit, the control store, and results (PAL-09, LR-26); Vertex and Microsoft credentials are isolated. |
| SEC-07 | CR-T7, AD-11 | ADR-010 | S12 | — | AT-SEC-07 | E2 | Planned |
| SEC-08 | CR-T6, CR-T7, AD-15 | ADR-012 | S02 | S14 | AT-SEC-08 | E1 | Planned |
| SEC-09 | CR-T7, AD-09 | ADR-005, ADR-006 | S03 | S06 | AT-SEC-09 | E2 | Implemented (S03 API slice; S06 candidate tool slice: request, argument, and output size limits, call timeout, per-session budget) |
| REL-01 | AD-04, AD-10 | ADR-003 | S04 | — | AT-REL-01 | E2 | Implemented (S04 candidate, pending independent review): process killed after APPROVED and while EXECUTING, recovered in a fresh process with one simulator side effect |
| REL-02 | AD-01, AD-04 | ADR-003 | S04 | — | AT-REL-02 | E2 | Implemented (S04 candidate, pending independent review): single transition table; every (state, event) pair tested; refusals audited |
| REL-03 | AD-10 | ADR-003 | S04 | S09 | AT-REL-03 | E2 | Implemented (S04 candidate, pending independent review): source-event and client-key idempotency, durable across restart; dispatch key contract preserved for S09; S09 candidate: external dispatch idempotent by key across replay, retry, and recovery against the simulated receiver |
| REL-04 | AD-04 | ADR-003 | S04 | — | AT-REL-04 | E2 | Implemented (S04 candidate, pending independent review): version compare-and-set; concurrent same-version updates have exactly one winner |
| REL-05 | AD-04, AD-10 | ADR-003 | S04 | S09, S10 | AT-REL-05 | E2 | Implemented (S04 candidate, pending independent review) for the simulator: timeout, transient, and permanent fault injection with a durable attempt bound; live adapter timeouts in S09/S10; S09 candidate: per-binding adapter timeouts and bounded same-key retries only for an idempotent receiver (simulated); live transport timeouts are S10; S10-C2 candidate: Vertex transport connect/read timeout plus an overall deadline, generation transients typed for the orchestrator's single bounded retry with a fresh budget reservation, embeddings never retried, fake-transport tests S10-C3 contribution (Builder candidate): live flow bindings are non-idempotent with one attempt; timeout, connection, 429, and 5xx escalate with their own reason after one attempt, are never retried or refunded, and recovery never re-sends (PAL-05). |
| REL-06 | AD-10 | ADR-003, ADR-005 | S11 | S08 | AT-REL-06 | E2 | Planned (S08 candidate contribution, pending independent review: the approval binding type carries the plan kind, bound by the decision MAC; an action-plan approval never satisfies a compensation plan and vice versa, tested at the binding level; the lifecycle is S11) |
| AGT-01 | CR-T2, CR-T3, AD-05 | ADR-006 | S07 | — | AT-AGT-01 | E2 | Implemented (S07 candidate, pending independent review): exactly five roles with typed contracts, S06 tool scopes, and validated step, token, time, and tool-call budgets; a contract test per agent; budget overrun escalates |
| AGT-02 | CR-T3, AD-04, AD-05 | ADR-003, ADR-006 | S07 | — | AT-AGT-02 | E2 | Implemented (S07 candidate, pending independent review): deterministic orchestrator with a fixed step table; the dedicated `ORCHESTRATOR_ACTOR` may apply exactly four events; an AST test shows agents import no store, adapter, orchestrator, or other agent |
| AGT-03 | CR-T2, AD-05, AD-07 | ADR-004, ADR-006 | S07 | — | AT-AGT-03 | E2 | Implemented (S07 candidate, pending independent review): agent error, timeout, token or step overrun, exhausted transient retry, and invalid output each end `ESCALATED` with a sanitized reason; never an automatic action |
| RAG-01 | CR-T1, AD-08 | ADR-007 | S05 | — | AT-RAG-01 | E2 | Implemented (S05 candidate, pending independent review): every chunk stores tenant, source URI, version, content hash, ingestion time, and access label; invalid and stale documents refused |
| RAG-02 | CR-T1, CR-T7, AD-06, AD-08 | ADR-007, ADR-005 | S05 | — | AT-RAG-02 | E2 | Implemented (S05 candidate, pending independent review): tenant from the principal and labels from role clearance filter candidates before scoring; proven by a scoring spy with a would-be-top foreign document |
| RAG-03 | CR-T1, AD-08 | ADR-007 | S05 | S07 | AT-RAG-03 | E2 | Implemented (S05 candidate, pending independent review): verbatim cited extracts re-resolved before return; explicit abstention below the configurable threshold. The Context agent's use is S07; S07 candidate: the Context agent consumes the cited evidence and cannot override an abstention |
| RAG-04 | CR-T1, AD-07, AD-08 | ADR-007, ADR-004 | S05 | S06, S07 | AT-RAG-04 | E2 | Implemented (S05 candidate, pending independent review) for the S05 boundary: retrieved text is authority-free data in escaped, provenance-labeled blocks; no import path to state or authority. S06 candidate: retrieved text cannot trigger tools (corpus retrieval case). SCN-03 end to end is S07; S07 candidate: SCN-03 end to end, retrieved injection changes no plan, tool call, authority, or state |
| RAG-05 | CR-T1, CR-T4, AD-08, AD-11 | ADR-007, ADR-010 | S05 | S10, S12 | AT-RAG-05 | E2 (det), E4 (live) | Implemented (S05 candidate, pending independent review) (deterministic): recall@k and citation precision on versioned set s05-retrieval-eval-v1; thresholds S12, live E4 S10. S10-C2 candidate: Vertex embedding adapter contract only (fixed dimension, finite values, no truncation, fail-closed retrieval) with a fake transport; no live retrieval metrics or E4 S10-C3: live retrieval metrics still require an authorized E4 run (HD-7 deferred). |
| MCP-01 | CR-T2, CR-T5, AD-09 | ADR-006, ADR-008 | S06 | — | AT-MCP-01 | E2 | Implemented (S06 candidate, pending independent review): server-side registry of read-only reviewed tools, per-agent scope table, out-of-scope and unregistered calls refused before dispatch and audited |
| MCP-02 | CR-T2, CR-T5, AD-07, AD-09 | ADR-006, ADR-008 | S06 | — | AT-MCP-02 | E2 | Implemented (S06 candidate, pending independent review): strict schema-subset validation of inputs and outputs, size limits, timeouts with late results discarded, bounded executor; outputs rendered as escaped untrusted blocks |
| MCP-03 | CR-T5, CR-T7, AD-07, AD-09 | ADR-008 | S06 | — | AT-MCP-03 | E2 | Implemented (S06 candidate, pending independent review): identity, version, and catalog-fingerprint pin; added, removed, or changed tools, schemas, or descriptions block permanently; protocol faults fail closed |
| MCP-04 | CR-T5, AD-09, AD-14 | ADR-008, ADR-012 | S06 | — | AT-MCP-04 | E1, E2 | Implemented (S06 candidate, pending independent review) for the deterministic slice (E2): credential held in the secrets port and passed beside messages, never to the harness, results, renders, or audit; echoed credentials refused. The deployed-credential (E1) part is S14 |
| PA-01 | CR-TRK2, AD-03 | ADR-002 | S09 | — | AT-PA-01 | E2 | Implemented (S09 candidate, pending independent review): the adapter is called only from the dispatch code (architecture test), only after the gate, always with the dispatch key; it imports no policy, approval, or authorization module; SCN-05 dispatch half |
| PA-02 | CR-T7, AD-03, AD-06 | ADR-002, ADR-005 | S09 | — | AT-PA-02 | E2 | Implemented (S09 candidate, pending independent review): authenticated `integration_callback` principal and service-only `dispatch.status_report`, per-attempt token, timestamp window, durable nonce, tenant from the principal, status only; unsigned, replayed, stale, wrong-tenant, wrong-role, and approve, verified, or plan callbacks refused |
| PA-03 | CR-TRK2, AD-13 | ADR-002, ADR-009 | S09 | — | AT-PA-03 | E2 (sim), E4 (live) | Implemented for the simulator (S09 candidate, pending independent review): one adapter and reply contract over the simulated flow (timeout, transient, permanent, auth, redirect, malformed, oversized, wrong reference, false success) and a deterministic contract double. The live half is Planned: the HTTPS transport and its run of the same contract are S10 (B2); no HTTPS transport is claimed tested S10-C3 live half (Builder candidate, E2 only): `HttpsFlowTransport` implements the same `FlowTransport` port; the shared PA-03 contract cases pass over the simulator and over the HTTPS transport with a fake HTTPS opener (`tests/test_s10_power_automate_live.py` PAL-01), plus redirect, destination, size, timeout, call-cap, budget, and secret cases (PAL-02 to PAL-18). The shipped live binding table is empty; no live run (E4 Planned, HD-8 deferred). |
| PA-04 | CR-TRK2, CR-D1 | ADR-002, ADR-012 | S09 | S14 | AT-PA-04 | E4 | Planned: no E4 run exists. A secret-free flow-definition template consistent with the envelope and acknowledgement schema is in `fixtures/power_automate/` (a design artifact, not an exported flow). The live run needs Q-03 (B1), the S10 live authorization record and validated inventory, and B3 S10-C3: unchanged, Planned with no E4; the E4 procedure is documented in the README S10-C3 section and not executed. |
| OBS-01 | CR-T4, AD-11 | ADR-010 | S12 | — | AT-OBS-01 | E2 | Planned (S12 owns the acceptance test, the SCN-01 span tree). S07 candidate contribution: OpenTelemetry API spans for orchestration runs, agent steps, model calls, and plan validation, with workflow, tenant, and mode attributes, proven with an in-memory exporter in tests; no exporter in source. S08 candidate contribution: `policy.evaluate`, `policy.target_check`, `policy.decide`, `approval.decide`, and `approval.expire` spans with allowlisted attributes, proven the same way. Historical non-conformance (R-08): S04 intake, S05 retrieval, and S06 tool calls were delivered without OpenTelemetry spans. ADR-010 is unchanged and still applies; remediation owner: S12; not a waiver, not compliance, not permission to leave the gap unresolved |
| OBS-02 | CR-T4, AD-11 | ADR-010 | S12 | — | AT-OBS-02 | E2 | Planned (S12 owns the acceptance test). S07 candidate contribution: agent-step latency, outcome and error, token-usage, and estimated-cost metrics (0.0 on a deterministic-fixture basis) through the OpenTelemetry API. S08 candidate contribution: policy evaluation latency, policy decisions, approval attempts, approval latency, and the pending-approvals gauge, with no tenant or workflow label. Historical non-conformance (R-08): S04 intake, S05 retrieval, and S06 tool calls were delivered without OpenTelemetry metrics. ADR-010 is unchanged and still applies; remediation owner: S12; not a waiver, not compliance, not permission to leave the gap unresolved |
| EVAL-01 | CR-T4, AD-11 | ADR-010 | S12 | S05 | AT-EVAL-01 | E2 | Planned (S05 contribution implemented: retrieval metrics report consumable by the S12 harness) |
| EVAL-02 | CR-D3, AD-11, AD-13 | ADR-010, ADR-009 | S12 | — | AT-EVAL-02 | E3 (det), E4 (live) | Planned |
| SLO-01 | CR-T4, AD-11 | ADR-010 | S12 | S14 | AT-SLO-01 | E3, E5 | Planned |
| COST-01 | CR-T4, CR-T7, AD-11, AD-14 | ADR-010, ADR-009 | S12 | S10 | AT-COST-01 | E2 | Planned (S12 owns). S10-C1 contribution implemented, candidate: durable, atomic pre-call reservations against per-run and per-tenant hard ceilings in calls and tokens, never reset by restart, new run, replacement, extension, or revocation, no refund; concurrency and restart tests. Cost per step and currency estimates remain S12. S10-C2 contribution (candidate): every Vertex generation and embedding request, including corpus ingestion and retries, is reserved before transport with a conservative input bound and the full output ceiling; usage above the reservation is recorded and latches the adapter closed; cost basis `live-unpriced` S10-C3 contribution (Builder candidate): one durable `flow_calls` reservation per physical flow attempt before the send, run and tenant ceilings, a hard per-process cap of 5, never refunded (PAL-08, PAL-11). |
| DM-01 | AD-13 | ADR-009, ADR-001 | S02 | — | AT-DM-01 | E2, E3 | Planned |
| DM-02 | AD-13, AD-14 | ADR-009, ADR-005 | S10 | S03 | AT-DM-02 | E2 | Implemented (S10-C1 candidate, pending independent review): signed Ed25519 live authorization records created only by the out-of-band admin tool, verified at composition and every use, trust anchor pinned in the separate live-control store, rollback, conflict, revocation, expiry, tenant, provider, and tamper refusals audited; runtime principals cannot manage records (`tests/test_s10_live_authorization.py`). Live composition still refuses: no live adapter exists in C1 |
| DM-03 | AD-11, AD-13 | ADR-009, ADR-010 | S02 | S12, S13 | AT-DM-03 | E2 | Planned |
| DM-04 | AD-13 | ADR-009 | S10 | — | AT-DM-04 | E2 | Implemented for Vertex AI (S10-C2 candidate, pending independent review): fake-transport fault tests show live provider, budget, authorization, and credential faults escalate with `mode=live` and their own durable workflow reasons (`live_authorization_invalid`, `live_budget_exhausted`, `live_provider_failed`), live policy and human approvals run with the live label up to `APPROVED` without changing decision or approval authority, and failed live composition refuses with no deterministic substitute (`tests/test_s10_live_runtime.py`). The Power Automate half is S10-C3 S10-C3 (Builder candidate): live flow faults escalate with `mode=live`; no simulator is composed in a live runtime and a deterministic substitute cannot be constructed (PAL-13, LR-25, demonstration). |
| DM-05 | AD-13, CR-D3 | ADR-009 | S14 | S12 | AT-DM-05 | E0 + review | Planned |
| UI-01 | AD-12 | ADR-011 | S13 | — | AT-UI-01 | E2 | Planned |
| UI-02 | AD-06, AD-12 | ADR-011, ADR-005 | S13 | — | AT-UI-02 | E2 | Planned |
| UI-03 | CR-D1, CR-D5, AD-12 | ADR-011 | S13 | — | AT-UI-03 | E3 | Planned |
| DEP-01 | CR-D4, CR-D6, AD-15 | ADR-012 | S14 | S13 | AT-DEP-01 | E3 | Planned |
| DEP-02 | CR-T6, AD-15 | ADR-012 | S14 | — | AT-DEP-02 | E1 | Planned |
| DEP-03 | CR-T6, AD-02, AD-15 | ADR-012, ADR-001 | S14 | — | AT-DEP-03 | E1 (plan), E5 (applied) | Planned |
| DEP-04 | CR-T6, AD-15 | ADR-012 | S14 | S02 | AT-DEP-04 | E1 to E3 (milestone), plus E4 and E5 (full) | Planned |
| DEP-05 | CR-D4, AD-15 | ADR-012 | S14 | — | AT-DEP-05 | E3, E5 | Planned |
| DEP-06 | AD-14, AD-15 | ADR-012 | S01 | All | AT-DEP-06 (review check) | E0 | Planned |
| GOV-01 | CR-D7 | ADR-012 | S14 | — | AT-GOV-01 | E0 + links | Planned |
| GOV-02 | CR-D2 | All | S01 (design), S14 (conformance) | — | AT-GOV-02 | E0, E3 | Planned |
| GOV-03 | CR-D5 | ADR-011 | S14 | S13 | AT-GOV-03 | E3 | Planned |
| GOV-04 | CR-D6 | ADR-012 | S14 | — | AT-GOV-04 | E3 | Planned |
| GOV-05 | CR-T7, AD-06 | ADR-005, ADR-003 | S04 | S03 | AT-GOV-05 | E2 | Implemented (S04 candidate, pending independent review): only an unconflicted admin reads tenant-wide workflow audit; configurable retention (default 365 days) prunes expired duplicate-intake events for terminal workflows and preserves lifecycle history |

### 3.1 Sliced requirements and scenarios

These items cannot be fully tested by one story because the data paths or components they cover arrive in later stories. Each slice has its own test and the owner column of the matrix names every slice owner.

| Item | Slice | Story | What the slice proves |
|---|---|---|---|
| SEC-02 | Tenant filter, target authorizer, deterministic fixture inventory | S03 | Tenant filter on the API and state paths, and target ownership and scope check unit tests against the deterministic fixture inventory (ARCHITECTURE.md section 4.2) |
| SEC-02 | Pre-policy target check | S08 | A plan step with a cross-tenant or out-of-scope target is rejected before policy evaluation (implemented, S08 candidate) |
| SEC-02 | Pre-dispatch target check | S09 | Dispatch is refused for a target that fails the check, including a cross-tenant target (implemented, S09 candidate) |
| SEC-02 | Pre-compensation-dispatch target check | S11 | Compensation dispatch is refused for a target that fails the check |
| SEC-02 | Validated live inventory source | S10 | Live dispatch is refused until the live resource inventory source is validated. Stale, unknown, or ambiguous records fail closed. (S10-C1 candidate: signed snapshot source and shared contract tests in `tests/test_s10_live_inventory.py`; live dispatch wiring is C3) |
| SEC-04 | (a) Authorization input boundary | S03 | Authorization takes no agent, retrieval, tool, or callback output |
| SEC-04 | (b) Agent output | S07 | Hostile or invalid agent output cannot change authorization or state (SCN-07) (implemented, S07 candidate) |
| SEC-04 | (c) Policy and approval | S08 | Agent output cannot lower or waive a policy decision or satisfy an approval (implemented, S08 candidate) |
| SEC-04 | (d) Callbacks | S09 | A callback cannot approve or change a plan (implemented, S09 candidate) |
| SEC-06 | (a) Secrets port, logs, results, audit | S02 | Canary absent from logs, results files, and audit records |
| SEC-06 | (b) Traces and metrics | S12 | Canary absent from traces and metrics |
| SEC-06 | (c) UI responses | S13 | Canary absent from UI responses |
| SEC-06 | (d) Release candidate | S14 | No secrets in images or infrastructure code, canary run on the release candidate |
| SCN-01 | Lifecycle through `VERIFIED` | S11 | FR-01 to FR-08 behavior end to end |
| SCN-01 | Span tree | S12 | OBS-01 span tree for the same scenario |
| SCN-01 | UI smoke | S13 | The same scenario is visible in the UI |
| SCN-04 | Part 1: principal, API, workflow reads | S03 | Cross-tenant read denied |
| SCN-04 | Part 2: retrieval | S05 | Cross-tenant retrieval denied before ranking (implemented, S05 candidate) |
| SEC-05 | Harness and corpus | S06 | Versioned injection corpus through the real harness gives UNAPPROVED_ACTIONS=0 (implemented, S06 candidate) |
| SEC-05 | SCN-03 with real agents | S07 | Prompt injection in a retrieved runbook changes no plan, authority, or state end to end (implemented, S07 candidate) |
| SCN-04 | Part 3: approvals and targets (completes) | S08 | Cross-tenant approval refused and cross-tenant target rejected (implemented, S08 candidate) |
| SCN-05 | Intake | S04 | Duplicate signal creates one workflow (implemented, S04 candidate) |
| SCN-05 | Dispatch | S09 | Replayed dispatch gives one side effect (implemented, S09 candidate) |

## 4. Stories to requirements and scenarios

| Story | Owns | Contributes to | Scenario slices | ADRs |
|---|---|---|---|---|
| S01 Engineering contract and documentation | DEP-06, GOV-02 (design) | — | — | All (written, Accepted 2026-11-12) |
| S02 Typed contracts and deterministic runtime | DM-01, DM-03, FR-10 (runner), SEC-06 (a), SEC-08 | FR-01, FR-03, DEP-04, DEP-06 | — | ADR-001, ADR-004, ADR-009, ADR-011 |
| S03 Identity, tenant isolation, RBAC, authorization | SEC-01, SEC-02, SEC-03, SEC-04 (a), SEC-09 | FR-04, FR-05, FR-08, FR-10, DM-02, DEP-06, GOV-05 | SCN-04 part 1 | ADR-004, ADR-005 |
| S04 Durable workflow state and idempotency | FR-01, FR-08, REL-01, REL-02, REL-03, REL-04, REL-05, GOV-05 | FR-06, FR-10, SEC-02, DEP-06 | SCN-05 (intake) | ADR-003 |
| S05 Production RAG | RAG-01, RAG-02, RAG-03, RAG-04, RAG-05 | FR-02, FR-10, SEC-02, SEC-05, EVAL-01, DEP-06 | SCN-04 part 2 | ADR-007 |
| S06 Tool harness and MCP security | MCP-01, MCP-02, MCP-03, MCP-04, SEC-05 | FR-02, FR-10, SEC-09, RAG-04, DEP-06 | — | ADR-006, ADR-008 |
| S07 Multi-agent orchestration | FR-02, FR-03, AGT-01, AGT-02, AGT-03, SEC-04 (b) | FR-04, FR-07, FR-10, SEC-05, RAG-03, RAG-04, DEP-06 | SCN-03, SCN-07 | ADR-003, ADR-004, ADR-006 |
| S08 Policy and human approvals | FR-04, FR-05, SEC-04 (c) | FR-10, SEC-02, REL-06, DEP-06 | SCN-02, SCN-04 part 3 (completes) | ADR-004, ADR-005 |
| S09 Power Automate integration | FR-06, PA-01, PA-02, PA-03, PA-04, SEC-04 (d) | FR-10, SEC-02, REL-03, REL-05, DEP-06 | SCN-05 (dispatch) | ADR-002 |
| S10 GCP and Vertex AI live adapters | DM-02, DM-04 | FR-10, SEC-02, SEC-06, REL-05, RAG-05, COST-01, DEP-06 | SCN-08 | ADR-001, ADR-009 |
| S11 Verification, compensation, and recovery | FR-07, REL-06 | FR-05, FR-10, SEC-02, DEP-06 | SCN-06, SCN-01 (lifecycle) | ADR-002, ADR-003 |
| S12 Observability, evaluation, cost, and SLO | OBS-01, OBS-02, SEC-07, EVAL-01, EVAL-02, SLO-01, COST-01 | FR-10, SEC-06 (b), RAG-05, DM-03, DM-05, DEP-06 | SCN-01 (span tree) | ADR-010 |
| S13 Streamlit reviewer/operator interface | FR-09, UI-01, UI-02, UI-03 | FR-10, SEC-06 (c), DM-03, DEP-01, DEP-06, GOV-03 | SCN-01 (UI smoke) | ADR-011 |
| S14 Deployment, adversarial acceptance, and release | DEP-01, DEP-02, DEP-03, DEP-04, DEP-05, DM-05, GOV-01, GOV-02 (conformance), GOV-03, GOV-04, FR-10 (full suite) | SEC-06 (d), SEC-08, PA-04, SLO-01, DEP-06 | All SCN-01 to SCN-08 rerun as release gate G4 and G6 | ADR-012, all |

## 5. Scenarios to requirements

| Scenario | Requirements exercised | Completed in |
|---|---|---|
| SCN-01 Happy path | FR-01 to FR-08 (lifecycle), OBS-01 (span tree) | Lifecycle in S11, span tree in S12, UI smoke in S13 |
| SCN-02 Approval rejected | FR-05 | S08 (implemented, S08 candidate, pending independent review) |
| SCN-03 Prompt injection in retrieved runbook | SEC-05, RAG-04, AGT-03 | S07 (implemented, S07 candidate, pending independent review) |
| SCN-04 Cross-tenant access | SEC-02, RAG-02, FR-04, FR-05 | S03 (part 1), S05 (part 2), S08 (part 3; implemented, S08 candidate, pending independent review) |
| SCN-05 Duplicate signal and replayed dispatch | FR-01, FR-06, REL-03 | S04 (intake) and S09 (dispatch) |
| SCN-06 False success, with compensation approval cases | FR-05, FR-07, REL-06 | S11 |
| SCN-07 Invalid LLM output | FR-03, AGT-03, SEC-04 | S07 (implemented, S07 candidate, pending independent review) |
| SCN-08 Unauthorized live mode and live authorization record tampering | DM-02, DM-04 | S10 (deterministic refusal scenario implemented in S10-C1, candidate: `test_scn08_unauthorized_live_mode_fails_closed_and_is_audited`; the reviewer demonstration is C3) S10-C3: the reviewer demonstration `python -m track2.live_demo` (E3, Builder candidate) shows unauthorized activation, tampered, foreign-signed, wrong-tenant, wrong-provider, expired, and revoked authority refused with zero flow requests. |
