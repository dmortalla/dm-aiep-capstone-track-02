# Implementation Plan

Fourteen stories, in order. Story boundaries are approved and must not be merged, split, or reordered without the owner's approval. Each story is built by a Builder, independently assessed by a Reviewer against [DEFINITION_OF_DONE.md](DEFINITION_OF_DONE.md), and accepted only by the owner following the Reviewer's recommendation.

Requirement ownership per story is the authority in [REQUIREMENTS_TRACEABILITY.md](REQUIREMENTS_TRACEABILITY.md). This plan lists the same owners. Where a requirement or scenario is sliced across stories (SEC-02, SEC-04, SEC-06, SCN-01, SCN-04, SCN-05), each story delivers and tests its own slice.

This plan is Builder-authored detail. The story sequence and boundaries are owner-approved. Items marked proposed are confirmed in the story that first needs them.

## Working rules for every story

- Start from a clean tree at the commit the owner names. Record branch and HEAD.
- Change only files inside the story's scope. The owner gives each story's authorized writes in its brief.
- No Git commit, push, branch creation, reset, or rebase unless the owner authorizes it in the brief.
- No dependency installation without approval. No cloud resources and no live provider calls without approval (DEP-06).
- Deterministic mode must keep working after every story (DM-01).
- G10 (live-provider verification) and G11 (deployed-operation verification) are blocking for full production-ready acceptance. A release without them is a deterministic milestone and is labeled that way (DEFINITION_OF_DONE.md).
- Every external side effect, compensation included, needs independent human approval. No story may add a path that bypasses it.
- End with a Builder report and stop. The Reviewer recommends ACCEPT, ACCEPT WITH CONDITIONS, or REJECT; the owner makes the final acceptance decision.

## Dependency order

```mermaid
flowchart LR
  S01 --> S02 --> S03 --> S04
  S02 --> S05
  S02 --> S06
  S04 --> S07
  S05 --> S07
  S06 --> S07
  S03 --> S08
  S07 --> S08 --> S09 --> S10
  S08 --> S11
  S09 --> S11
  S11 --> S12
  S10 --> S12
  S12 --> S13 --> S14
```

S05 and S06 depend only on S02 and could be built in either order. The approved sequence (S05 before S06) stands.

---

## S01 Engineering contract and documentation

- **Goal.** The authoritative contract: requirements in three tiers, architecture, twelve ADRs, traceability, plan, Definition of Done, status, and agent working rules.
- **Owns.** DEP-06 (process control), GOV-02 (design-level diagrams, E0).
- **Contributes to.** None.
- **ADRs.** All twelve topics. Promoted from Proposed to Accepted on 2026-11-12 by explicit owner authorization.
- **Out of scope.** Application runtime code (no part of the platform runtime is implemented in S01), application runtime dependencies, infrastructure, and provider calls. S01 introduces no application runtime dependency. Reproducible documentation-generation tooling is permitted: `docs/diagrams/generate_infographics.py` generates the two reviewer infographics (E0 design evidence only). It uses Pillow, which was already available locally, so no dependency installation was required. Pillow is a documentation-generation dependency only and is not part of the platform runtime.
- **Exit.** The independent Reviewer assesses the documents and recommends acceptance; the owner explicitly accepts the S01 baseline and authorizes ADR promotion. No requirement is marked Verified.

## S02 Typed contracts and deterministic runtime

- **Goal.** Project skeleton, typed contracts (signals, workflow, agent I/O, plans, action catalog, policy decisions, approvals, audit records, results file), ports, deterministic adapters (stubs good enough to run), composition root, scenario runner, lint, type check, test, lockfile, CI skeleton with secret scanning.
- **Owns.** DM-01, DM-03 (labels in contracts, audit, results), FR-10 (runner and results file; full suite completed in S14), SEC-06 slice (a) (secrets port, `.env` handling, canary absent from logs, results files, and audit records), SEC-08 (lockfile, CI scans).
- **Contributes to.** FR-01, FR-03, DEP-04, DEP-06.
- **ADRs.** ADR-004, ADR-009, ADR-001 (ports), ADR-011 (contracts shared with UI).
- **Out of scope.** Real authorization, persistence, agents, RAG, live adapters.
- **Exit.** One command runs the (still minimal) scenario runner in deterministic mode with no keys and writes a labeled results file. Architecture test: mode selected only in the composition root.

## S03 Identity, tenant isolation, RBAC, authorization

- **Goal.** HTTP API skeleton with authentication, fixture identities limited to the `local` profile, tenant context from the principal, RBAC matrix, deny by default, input limits, the resource inventory port and a **deterministic fixture tenant resource inventory** that implements the source contract in ARCHITECTURE.md section 4.2 (multi-tenant, with cross-tenant, out-of-scope, unknown, and stale cases).
- **Owns.** SEC-01, SEC-02 (tenant filter, target-resource authorizer, and its tests against a fixture resource inventory), SEC-03 (including machine principals that can never approve), SEC-04 slice (a) (authorization takes no agent output), SEC-09. Scenario SCN-04, first slice (principal, API, and workflow reads).
- **Contributes to.** FR-04, FR-05 (approver role and tenant checks), FR-08, FR-10, DM-02 (admin role for the out-of-band path), DEP-06, GOV-05.
- **ADRs.** ADR-005, ADR-004.
- **Out of scope.** Approvals workflow (S08), durable store (S04).
- **Exit.** Table-driven RBAC test for every (role, operation). Cross-tenant negative tests for each data path that exists so far, with later stories adding their own. Target-authorizer unit tests reject a cross-tenant and an out-of-scope target.

## S04 Durable workflow state and idempotency

- **Goal.** State store port with the deterministic store, explicit state machine, transitions persisted and audited, optimistic concurrency, idempotent intake and API mutations, restart and resume, timeouts and bounded retries, append-only audit.
- **Owns.** FR-01, FR-08, REL-01, REL-02, REL-03, REL-04, REL-05, GOV-05. Scenario SCN-05 (intake half).
- **Contributes to.** FR-06, FR-10, SEC-02 (state data path), DEP-06.
- **ADRs.** ADR-003.
- **Out of scope.** Agents, real dispatch.
- **Exit.** Transition table test, crash-and-resume test, concurrency conflict test, duplicate intake test.

## S05 Production RAG

- **Goal.** Ingestion with provenance, filter-then-rank retrieval, citations, abstention, injection wrapping, deterministic embeddings and index, fixture corpus including adversarial documents, retrieval metrics.
- **Owns.** RAG-01, RAG-02, RAG-03, RAG-04, RAG-05 (metrics; thresholds set in S12). Scenario SCN-04, second slice (cross-tenant retrieval).
- **Contributes to.** FR-02, FR-10, SEC-02 (retrieval data path), SEC-05, EVAL-01, DEP-06.
- **ADRs.** ADR-007.
- **Out of scope.** Live embeddings and vector store (S10).
- **Exit.** Cross-tenant retrieval negative test, citation resolution test, abstention fixture, recall@k and citation precision computed on the fixture set.

## S06 Tool harness and MCP security

- **Goal.** Tool registry and allowlist, per-agent scopes, input and output validation, size and time limits, MCP client with pinning and schema fingerprinting, fixture MCP server with adversarial behaviors, prompt-injection corpus in CI.
- **Owns.** MCP-01, MCP-02, MCP-03, MCP-04, SEC-05.
- **Contributes to.** FR-02, FR-10, SEC-09, RAG-04, DEP-06.
- **ADRs.** ADR-006, ADR-008.
- **Out of scope.** Live MCP servers outside the repository (only with approval).
- **Exit.** Out-of-scope tool refused, schema drift blocks, injection corpus with zero unapproved actions.

## S07 Multi-agent orchestration

- **Goal.** Five bounded agents with typed contracts and budgets, deterministic orchestrator through `PLANNED`, catalog validation, escalation on failure.
- **Owns.** FR-02, FR-03, AGT-01, AGT-02, AGT-03, SEC-04 slice (b) (hostile agent output cannot change authorization or state). Scenarios SCN-03, SCN-07.
- **Contributes to.** FR-04, FR-07, FR-10, SEC-05, RAG-03, RAG-04, DEP-06.
- **ADRs.** ADR-006, ADR-003, ADR-004.
- **Out of scope.** Policy decisions and approvals (S08), dispatch (S09).
- **Exit.** Contract test per agent, budget overrun escalates, architecture test that agents import no store and no other agent.

## S08 Policy and human approvals

- **Goal.** Target-resource ownership and scope check before policy, deterministic policy engine and decision table over validated plans and authoritative data only, no-action closure for plans without side-effecting steps, advisory Risk/Policy agent that cannot determine, lower, or waive a decision, approvals bound to the exact plan or compensation plan hash and version, tenant, target, action, and expiry, independence rules including machine-sourced signals, approval API. Approval binding supports compensation plans. Strict HITL is the default, and Q-04 (any pre-approval by policy) is taken up here and changes only with the owner's decision and a superseding ADR.
- **Owns.** FR-04, FR-05, SEC-04 slice (c) (agent output cannot lower or waive policy or satisfy an approval). Scenarios SCN-02 and SCN-04, final slice (cross-tenant approval and cross-tenant target).
- **Contributes to.** FR-10, SEC-02 (pre-policy target check), REL-06 (compensation approval binding), DEP-06.
- **ADRs.** ADR-005, ADR-004.
- **Out of scope.** UI for approvals (S13).
- **Exit.** Decision table test, narrative-and-confidence-invariance test, approval test set from FR-05 (including self-approval, machine principal, wrong tenant, hash or version mismatch, wrong target, original-plan approval refused for a compensation plan, expiry, absent approval), cross-tenant target rejected before policy.

## S09 Power Automate integration

- **Goal.** Action adapter port, simulator with fault modes, Power Automate adapter, authenticated status callbacks with replay protection, dispatch with idempotency keys, flow definition template (no secrets).
- **Owns.** FR-06, PA-01, PA-02, PA-03, PA-04, SEC-04 slice (d) (callbacks cannot approve or change a plan). Scenario SCN-05 (dispatch half).
- **Contributes to.** FR-10, SEC-02 (pre-dispatch target re-check), REL-03, REL-05, DEP-06.
- **ADRs.** ADR-002.
- **Out of scope.** Calling a real Power Automate flow without owner approval and a live authorization record. No live dispatch, and so no E4 run for PA-04, until S10 has supplied a validated live resource inventory source.
- **Exit.** One side effect per idempotency key, separate compensation key, dispatch refused on expired approval or cross-tenant target, forged and replayed callbacks refused, shared contract suite passes on the simulator. PA-04 stays Planned until E4 evidence exists, and then Verified or Not met with a reason. Q-03 (Power Automate tenant availability) is decided before live work in this story.

## S10 GCP and Vertex AI live adapters

- **Goal.** Live adapters for the LLM port (Vertex AI), embeddings and vector store, state store (managed PostgreSQL, proposed), secrets (managed secret store, proposed: Secret Manager), a **validated authoritative tenant resource inventory source** behind the inventory port (the system of record is open question Q-06, and no provider implementation is assumed), live authorization records with an out-of-band human-admin creation path, audit, and integrity protection, budget enforcement, fail-closed behavior.
- **Owns.** DM-02, DM-04. Scenario SCN-08.
- **Contributes to.** FR-10, SEC-02 (validated live resource inventory source), SEC-06 (live secret handling), REL-05, RAG-05, COST-01, DEP-06.
- **ADRs.** ADR-001, ADR-009.
- **Out of scope.** Creating cloud resources without owner approval. Tests use fake transports by default.
- **Exit.** Live dispatch is refused until the live resource inventory source is validated, and stale, unknown, or ambiguous inventory records fail closed. Unauthorized, expired, over-budget, and tampered-record live mode refused. A runtime identity cannot create, extend, or modify a live authorization record (negative test). Live adapter faults escalate with a correct mode label. Any real provider run is recorded as E4 only with a live authorization record and provider-side identifiers and timestamps.

## S11 Verification, compensation, and recovery

- **Goal.** Verification agent plus deterministic checks on an independent read path, compensation per catalog action behind independent human approval (the S08 approval binding applied to compensation plans) with its own idempotency key, the pre-compensation-dispatch target-resource check (SEC-02), escalation, full lifecycle through `VERIFIED`.
- **Owns.** FR-07, REL-06. Scenarios SCN-01, SCN-06.
- **Contributes to.** FR-05 (approval binding applied to compensation plans), FR-10, SEC-02 (pre-compensation-dispatch target check), DEP-06.
- **ADRs.** ADR-003, ADR-002.
- **Exit.** False-success fixture never reaches `VERIFIED`. SCN-06 passes for approved, rejected, expired, and absent compensation approval, with no compensation dispatch unless approved and unless the compensation target passes the tenant-ownership and scope check. SCN-01 lifecycle behavior (FR-01 to FR-08) passes end to end in deterministic mode. The SCN-01 span-tree check (OBS-01) is added in S12 and its UI smoke check in S13.

## S12 Observability, evaluation, cost, and SLO

- **Goal.** OpenTelemetry spans and attributes, structured redacted logs, metrics, evaluation harness and datasets, thresholds as gates, generated evaluation report, SLO definitions, cost accounting and budgets, evidence index.
- **Owns.** OBS-01, OBS-02, SEC-07, EVAL-01, EVAL-02, SLO-01, COST-01.
- **Contributes to.** FR-10, SEC-06 (slice (b), traces and metrics), RAG-05, DM-03, DM-05, DEP-06.
- **ADRs.** ADR-010.
- **Exit.** Span tree test for SCN-01, canary redaction test, evaluation report generated from a real deterministic run, thresholds approved by the owner.

## S13 Streamlit reviewer/operator interface

- **Goal.** Streamlit app using only the typed API client: mode banner, workflow list and timeline, agent outputs and citations, policy decisions, approval queue, verification, audit. One command to run API and UI locally.
- **Owns.** FR-09, UI-01, UI-02, UI-03.
- **Contributes to.** FR-10, SEC-06 (slice (c), UI responses), DM-03, DEP-01 (local run command for API and UI), DEP-06, GOV-03.
- **ADRs.** ADR-011.
- **Exit.** Import-boundary test, viewer cannot approve through the API, UI smoke test in deterministic mode.

## S14 Deployment, adversarial acceptance, and release

- **Goal.** Container images, IaC for the GCP reference deployment with least-privilege service accounts, CI release gates G1 to G11, adversarial acceptance gate (a rerun of the existing requirement tests and scenarios mapped in DEFINITION_OF_DONE.md), full scenario suite, deployment guide, production readiness checklist, demo presentation, final architecture diagrams, release assessment (every requirement Verified or Not met with a reason), release notes with the correct release class.
- **Owns.** DEP-01, DEP-02, DEP-03, DEP-04, DEP-05, DM-05, GOV-01, GOV-02 (conformance), GOV-03, GOV-04. Completes FR-10.
- **Contributes to.** SEC-06 (slice (d), release candidate), SEC-08, PA-04, SLO-01, DEP-06.
- **ADRs.** ADR-012, and checks all others.
- **Out of scope.** Applying infrastructure or running live gates (G10, G11) without owner approval.
- **Exit.** One of two outcomes, stated plainly. **Full production-ready release:** all of G1 to G11 pass, including live-provider verification (G10, E4) and deployed-operation verification (G11, E5) with provider-side identifiers and timestamps, and every requirement is Verified or explicitly Not met with a reason, with no Not met requirement outstanding. **Deterministic milestone release:** G1 to G9 pass, and the release notes say not live-verified, not deployed, and not production-ready, and list the Not met requirements. If the owner does not approve G10 and G11, S14 can end only as a deterministic milestone. No release path bypasses G10 and G11 for the full label.
