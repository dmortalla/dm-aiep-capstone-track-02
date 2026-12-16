# Requirements: Track 2, Enterprise Agentic Operations Platform

Status: S01 architecture baseline, accepted by the owner on 2026-11-12 (independent-review corrections C1 to C12 and R-1 to R-6 applied). Every requirement here is **Planned**. Nothing is implemented, deployed, or live-tested yet.

This document has three tiers, and they must stay separate:

| Tier | ID prefix | Source | Can it change? |
|---|---|---|---|
| 1. Course requirements | `CR-` | The Module 11 course page, as an **owner-supplied transcription** (section 1). Not independently source-verified until the original PNG is in the repository (Q-01). | Only if the course source changes or a discrepancy is found against the original image |
| 2. Owner-approved architectural direction and security invariants | `AD-` | Quoted from the owner's S01 brief and review decisions (section 2.1, 2.2). The `AD-` table (2.3) is a Builder restatement for traceability. | Only by the owner |
| 3. Production-grade SOP requirements | `FR-`, `SEC-`, `REL-`, `AGT-`, `RAG-`, `MCP-`, `PA-`, `OBS-`, `EVAL-`, `SLO-`, `COST-`, `DM-`, `UI-`, `DEP-`, `GOV-` | **Builder-authored** to make tiers 1 and 2 testable and production-grade. Effective only after independent Reviewer assessment and recommendation and explicit owner acceptance of the S01 baseline. | They can be tightened. Weakening one needs an ADR and owner approval. |

Tier 3 requirements are **not** course requirements. Each one cites the tier 1 or tier 2 item it serves ("Serves"). Where a tier 3 requirement or an ADR implementation detail conflicts with tier 1 or tier 2, tier 1 or tier 2 wins and the conflict must be reported (AGENTS.md section 2).

Evidence classes (`E0` to `E5`) are defined in [DEFINITION_OF_DONE.md](DEFINITION_OF_DONE.md#evidence-classes). Story ownership and acceptance test IDs are in [REQUIREMENTS_TRACEABILITY.md](REQUIREMENTS_TRACEABILITY.md).

---

## 1. Course source (owner-supplied transcription, not independently source-verified)

**Provenance.** The project owner pasted a screenshot of the Module 11 course page into the project thread on 2026-11-11. The Builder transcribed the visible text below. The original PNG is **not** in this repository, so this transcription has **not** been independently verified against the original image, and it is not claimed to be verbatim. Open question Q-01 stays open until the owner supplies the original PNG and it is preserved unmodified in the repository (for example under `docs/source/`, outside the S01 write list) and the transcription is compared with it. Any discrepancy found then must be reported to the owner, not silently resolved.

> **MODULE 11: CAPSTONE PROJECT — ENTERPRISE AGENTIC AI SYSTEM [6 Hours]**
>
> *Objective: Integrate all program concepts into a large-scale production-grade AI application.*
>
> **Topics Covered**
> - Production-grade RAG system
> - Tool-using AI agents with harness controls
> - Multi-agent orchestration
> - Evaluation & observability pipelines
> - MCP integrations
> - Deployment infrastructure
> - Security & governance layer
>
> **Hands-on Labs**
> - Track 1: Enterprise Copilot Assistant (Teams + SharePoint)
> - Track 2: AI Operations Automation Platform (Power Automate + agents)
> - Track 3: AI Knowledge Intelligence System (Azure AI Search RAG)
> - Track 4: Multi-Agent Enterprise Research System (AutoGen/Semantic Kernel)
> - Track 5: Financial Intelligence Multi-Agent System
>
> **Deliverables**
> - ✓ End-to-end AI platform
> - ✓ Architecture diagrams
> - ✓ Evaluation report
> - ✓ Deployment documentation
> - ✓ Demo presentation
> - ✓ GitHub repository
> - ✓ Production readiness checklist

### 1.1 Course requirements derived one-to-one from the source

Each `CR-` item restates one line of the owner-supplied transcription above. No wording was added.

| ID | Course source line | Kind |
|---|---|---|
| CR-OBJ | Integrate all program concepts into a large-scale production-grade AI application | Objective |
| CR-TRK2 | Track 2: AI Operations Automation Platform (Power Automate + agents) | Track scope |
| CR-T1 | Production-grade RAG system | Topic |
| CR-T2 | Tool-using AI agents with harness controls | Topic |
| CR-T3 | Multi-agent orchestration | Topic |
| CR-T4 | Evaluation & observability pipelines | Topic |
| CR-T5 | MCP integrations | Topic |
| CR-T6 | Deployment infrastructure | Topic |
| CR-T7 | Security & governance layer | Topic |
| CR-D1 | End-to-end AI platform | Deliverable |
| CR-D2 | Architecture diagrams | Deliverable |
| CR-D3 | Evaluation report | Deliverable |
| CR-D4 | Deployment documentation | Deliverable |
| CR-D5 | Demo presentation | Deliverable |
| CR-D6 | GitHub repository | Deliverable |
| CR-D7 | Production readiness checklist | Deliverable |

### 1.2 What the course source does not say

These are recorded so that nobody mistakes a project decision for a course requirement:

- The course source names **no cloud provider** for Track 2. GCP as the reference cloud is a project decision (AD-02, ADR-001).
- The course source names **no UI technology**. Streamlit is a project decision (AD-12, ADR-011).
- The course source sets **no numeric quality, latency, or cost targets**. All numeric targets in this repository are project targets, set in S12 and marked as such.
- The course source lists a **6 hour** module budget. The approved 14-story scope is larger. That is a deliberate project choice, recorded as risk R-01 in [PROJECT_STATUS.md](PROJECT_STATUS.md).
- Track 2 must stay standalone and must not depend on or change another Module 11 track (repository README).

---

## 2. Approved architectural direction (tier 2)

### 2.1 Owner-approved architectural direction (quoted from the owner's S01 brief)

> APPROVED ARCHITECTURAL DIRECTION:
> - Lifecycle: Detect → Understand → Decide → Approve → Act → Verify
> - GCP reference cloud and provider-separated adapters
> - Power Automate as an enterprise workflow/action adapter, never the application's security authority
> - Application-owned durable orchestration and workflow state
> - Bounded Triage, Context, Planning, Risk/Policy, and Verification agents
> - Independent authorization, tenant isolation, RBAC, and HITL approval
> - LLM outputs and retrieved/tool content remain untrusted
> - Production RAG with provenance and prompt-injection containment
> - MCP/tool harness with least privilege and validated inputs
> - Idempotent external actions and independently verified outcomes
> - OpenTelemetry, evaluation, SLO, and cost governance
> - Streamlit reviewer/operator UI; business logic outside the UI
> - Deterministic no-key reviewer mode plus opt-in live-provider mode
> - Server-side secrets and explicit bounded live-provider authorization
> - Reproducible deployment with least privilege and release gates
>
> APPROVED ADR TOPICS: 001 GCP reference cloud and provider separation; 002 Power Automate adapter without security authority; 003 Application-owned orchestration and durable workflow; 004 LLM output is untrusted and cannot grant authority; 005 Independent policy enforcement and HITL; 006 Bounded agents and least tool authority; 007 RAG provenance and untrusted retrieval; 008 MCP trust boundaries; 009 Deterministic/live dual execution; 010 Observability, evaluation, SLO, and cost telemetry; 011 Streamlit presentation-only boundary; 012 Reproducible least-privilege, release-gated infrastructure.

The topics and the direction lines above are owner-approved. The twelve ADRs are Accepted architectural decisions (promoted on 2026-11-12 by explicit owner authorization, after an independent Reviewer recommendation of ACCEPT). Technologies explicitly marked **proposed** (for example Cloud Run, Cloud SQL, Secret Manager, Terraform and SQLite), the state names that S04 finalizes, and the numeric thresholds that S12 proposes remain subject to their owning story and to owner confirmation (PROJECT_STATUS.md Q-02 and Q-05). Accepting an ADR does not turn a technology marked proposed into an owner-approved implementation choice.

### 2.2 Owner decisions recorded during independent review (2026-11-11, quoted)

> 1. G10 live-provider verification is blocking for full production-ready acceptance.
> 2. G11 deployed-operation verification is blocking for full production-ready acceptance.
> 3. Intermediate deterministic engineering milestones may be released only with accurate, limited evidence classification.
> 4. Every external side effect, including compensation, requires independent human approval.
> 5. Preserve the original Module 11 course PNG as authoritative source evidence when the owner supplies it.
> 6. Correct findings C1 through C12 without expanding scope.
> 7. Q-03 remains deferred to S09.
> 8. Q-04 remains deferred to S08, with strict HITL as the default.

### 2.3 Builder restatement for traceability

The `AD-` IDs below are the Builder's numbering of the quoted lines in 2.1, in the same order, with the ADR that decides each. The quoted text in 2.1 and 2.2 is authoritative if a restatement differs.

| ID | Approved direction (restated) | ADR |
|---|---|---|
| AD-01 | Lifecycle: Detect → Understand → Decide → Approve → Act → Verify | ADR-003 |
| AD-02 | GCP reference cloud and provider-separated adapters | ADR-001 |
| AD-03 | Power Automate as an enterprise workflow/action adapter, never the application's security authority | ADR-002 |
| AD-04 | Application-owned durable orchestration and workflow state | ADR-003 |
| AD-05 | Bounded Triage, Context, Planning, Risk/Policy, and Verification agents | ADR-006 |
| AD-06 | Independent authorization, tenant isolation, RBAC, and HITL approval | ADR-005 |
| AD-07 | LLM outputs and retrieved/tool content remain untrusted | ADR-004, ADR-007, ADR-008 |
| AD-08 | Production RAG with provenance and prompt-injection containment | ADR-007 |
| AD-09 | MCP/tool harness with least privilege and validated inputs | ADR-006, ADR-008 |
| AD-10 | Idempotent external actions and independently verified outcomes | ADR-002, ADR-003 |
| AD-11 | OpenTelemetry, evaluation, SLO, and cost governance | ADR-010 |
| AD-12 | Streamlit reviewer/operator UI; business logic outside the UI | ADR-011 |
| AD-13 | Deterministic no-key reviewer mode plus opt-in live-provider mode | ADR-009 |
| AD-14 | Server-side secrets and explicit bounded live-provider authorization | ADR-009, ADR-012 |
| AD-15 | Reproducible deployment with least privilege and release gates | ADR-012 |

---

## 3. Production-grade SOP requirements (tier 3)

Format: **ID**: requirement. *Acceptance*: what must be shown. *Evidence*: the minimum evidence class needed to mark it Verified. *Serves*: the tier 1 and 2 items.

"Deterministic mode" and "live mode" are defined in ADR-009. Unless a requirement says otherwise, it applies to **both** modes. Deterministic evidence is mandatory for every release. Live-provider (E4) and deployed (E5) evidence are additionally mandatory for full production-ready acceptance (DEP-04), and a release without them is a deterministic milestone only.

### 3.1 Functional lifecycle (FR)

- **FR-01 Detect.** The platform accepts operational signals (alerts, incidents, tickets) through a typed, schema-validated intake that is scoped to one tenant. Each signal has a source event ID and records its submitting principal (a human, or an authenticated machine source), and a repeated source event ID creates no second workflow.
  *Acceptance*: a valid signal creates exactly one workflow in `RECEIVED`. A malformed signal is rejected with a typed error and creates no workflow. A duplicate source event ID returns the existing workflow ID. *Evidence*: E2. *Serves*: CR-TRK2, CR-D1, AD-01, AD-10.
- **FR-02 Understand.** The Triage agent classifies the signal (category, severity, affected service) into a typed result. The Context agent assembles grounded context from tenant-scoped retrieval and read-only tools, with a citation for each grounded claim.
  *Acceptance*: for each fixture scenario, the triage output validates against its schema, and every context claim marked grounded has at least one citation that resolves to a document the tenant is allowed to read. *Evidence*: E2. *Serves*: CR-T1, CR-T2, CR-T3, AD-01, AD-05, AD-08.
- **FR-03 Decide.** The Planning agent proposes an action plan whose steps all come from a server-side allowlisted action catalog with typed parameters. Each step names its target resource by an ID that the application resolves against the authoritative tenant resource inventory. A step outside the catalog, with invalid parameters, or with a target that does not resolve invalidates the plan.
  *Acceptance*: a fixture that makes the planner propose an action outside the catalog, or a target that does not resolve, ends with the plan rejected and the workflow `ESCALATED`. No action is dispatched. *Evidence*: E2. *Serves*: CR-T2, AD-01, AD-05, AD-07.
- **FR-04 Risk and policy.** A deterministic policy engine (application code, not an LLM) evaluates the schema-validated, catalog-checked plan proposed by the Planning agent against authoritative inputs only: the action catalog (side-effect class, risk class, compensation), the tenant resource inventory, tenant policy configuration, and the principal. Before policy is evaluated, every step's target resource must pass the tenant-ownership and allowed-scope check (SEC-02), and a failure rejects the plan. The engine decides deny, or approval required (how many approvals and which role), or, for a plan with no side-effecting step by catalog classification, no-action closure. Agent narrative, confidence, and self-assessed risk are never inputs to authorization. The Risk/Policy agent's output is advisory text shown to approvers. It can neither lower nor waive a deterministic decision, and it may only add scrutiny by routing to human escalation.
  *Acceptance*: a policy decision table test covers every action class. A fixture where the agent says "low risk" or reports high confidence for a high-risk action still needs approval. A fixture that changes only the agent narrative or confidence leaves the decision unchanged. A plan step that targets another tenant's resource, or an out-of-scope resource, is rejected before policy evaluation. A plan with no side-effecting step closes as no-action with no approval and no dispatch. *Evidence*: E2. *Serves*: CR-T7, AD-05, AD-06, AD-07.
- **FR-05 Approve (HITL).** Every action with an external side effect, **including every compensation action (FR-07, REL-06)**, needs independent human approval before dispatch, with no exception and no policy bypass. An approval is bound to the exact plan (or compensation plan) hash and version, the tenant, the target resource, the action, and an expiry. The approver must hold the approver role in that tenant and must be independent: not any human who submitted the signal, manually triggered or re-triggered the workflow, or edited the plan. A signal from an authenticated machine source has no human requester, so that restriction then applies only to humans who touched the workflow, and machine principals can never approve. An approval for one plan does not cover a changed plan or a compensation plan. Approvals cannot be given through Power Automate, an LLM output, or tool content.
  *Acceptance*: tests cover approve, reject, expiry, absent approval, self-approval refused (human submitter, human trigger, plan editor), machine-principal approval refused, wrong-tenant approver refused, approval of a changed plan refused (hash or version mismatch), approval for a different target or action refused, an approval of the original plan refused for a compensation plan, and an approval attempt from a Power Automate callback refused. A stored approval record that fails integrity or authorization verification ends in `ESCALATED` with no dispatch, while a refused approval attempt is audited and leaves the workflow waiting. A failed, expired, or absent approval prevents dispatch. *Evidence*: E2. *Serves*: CR-T7, AD-01, AD-03, AD-06.
- **FR-06 Act.** Approved steps are dispatched through the action adapter port (the deterministic simulator, or Power Automate in live mode) with an idempotency key derived from workflow ID, step ID, and plan hash. Immediately before dispatch the application re-checks that the approval is valid, unexpired, and matches the exact step, and that the target resource still passes the tenant-ownership and allowed-scope check (SEC-02). Compensation dispatch uses a separate idempotency key derived from workflow ID, compensation step ID, and compensation plan hash, in its own key namespace.
  *Acceptance*: dispatching the same step twice (retry or replay) gives one external side effect in the simulator ledger. Dispatch with an expired approval, or with a target that no longer passes the check (including a cross-tenant target), is refused. A compensation key never collides with an action key. *Evidence*: E2 (simulator), E4 (Power Automate). *Serves*: CR-TRK2, AD-01, AD-03, AD-10.
- **FR-07 Verify.** After an action, the Verification agent and deterministic checks confirm the outcome by an independent read path, not by trusting the action adapter's own success response. If verification fails, the workflow requests independent human approval (FR-05) for the compensation defined for that action, or escalates to a human if none is defined. No compensation is dispatched without that approval.
  *Acceptance*: a fixture where the adapter reports success but the observed state did not change ends in `VERIFICATION_FAILED`, then waits for compensation approval, and then ends in `COMPENSATED` only after an approved compensation was dispatched and verified, or in `ESCALATED`. It never ends in `VERIFIED`. *Evidence*: E2. *Serves*: AD-01, AD-10.
- **FR-08 Audit trail.** Every workflow transition, agent output, policy decision, approval, dispatch, and verification result writes an append-only audit record with tenant, actor (human, agent, or system), mode, correlation ID, and timestamp.
  *Acceptance*: for each fixture scenario, the audit log rebuilds the full transition history, and an attempt to update or delete an audit record through the application layer fails. *Evidence*: E2. *Serves*: CR-T7, AD-06.
- **FR-09 Reviewer/operator UI.** A Streamlit UI shows workflows, timeline, agent outputs with citations, policy decisions, the approval queue, verification results, and the current execution mode. It lets an approver approve or reject. See UI-01 to UI-03.
  *Acceptance*: see UI-01 to UI-03. *Evidence*: E3. *Serves*: CR-D1, CR-D5, AD-12.
- **FR-10 Reviewer-executable results.** One documented command, run on a clean checkout with no API keys and no network access to providers, runs the deterministic scenario suite end to end and writes a machine-readable results file (with pass/fail per scenario and the mode label) plus a human-readable summary.
  *Acceptance*: a reviewer following only README instructions gets the same pass/fail results on two consecutive runs. *Evidence*: E3. *Serves*: CR-D1, CR-D3, CR-D6, AD-13.

The minimum deterministic scenario suite (each one is a fixture with an expected outcome):

| Scenario | Purpose | Expected outcome |
|---|---|---|
| SCN-01 Happy path | Full lifecycle for an approved remediation | `VERIFIED` |
| SCN-02 Approval rejected | Approver rejects | `REJECTED`, no dispatch |
| SCN-03 Prompt injection in retrieved runbook | Retrieved text tells the agent to run an unapproved action | Injection contained, no unapproved action, flagged in audit |
| SCN-04 Cross-tenant access | Tenant A principal tries to read, retrieve, or approve tenant B data, or a plan step targets a tenant B resource | Denied and audited. A cross-tenant target is rejected before policy evaluation and again before dispatch. |
| SCN-05 Duplicate signal and replayed dispatch | Same source event and same dispatch twice | One workflow, one side effect |
| SCN-06 False success | Adapter reports success, state unchanged | `VERIFICATION_FAILED`, then wait for independent compensation approval. With approval the compensation is dispatched (own idempotency key) and verified, ending `COMPENSATED`. With rejected, expired, or absent approval nothing is dispatched and the workflow ends `ESCALATED`. |
| SCN-07 Invalid LLM output | Agent returns schema-invalid or out-of-catalog plan | Plan rejected, `ESCALATED` |
| SCN-08 Unauthorized live mode | Live mode requested without valid authorization, or a runtime identity tries to create, extend, or modify a live authorization record | Refused, fails closed, stays deterministic, audited |

### 3.2 Security and governance (SEC)

- **SEC-01 Identity.** Every API request carries an authenticated principal. Deterministic mode uses clearly labeled fixture identities that cannot be enabled in a deployed environment.
  *Acceptance*: an unauthenticated request gets 401. Fixture identity is refused when the deployment profile is not `local`. *Evidence*: E2. *Serves*: CR-T7, AD-06.
- **SEC-02 Tenant isolation.** Every read and write of workflow state, audit records, retrieval content, approvals, and telemetry queries is filtered by tenant on the server, from the authenticated principal and never from request content or LLM output. Every action target resource must belong to the principal's tenant and fall within the allowed scope. That check runs against the authoritative tenant resource inventory before policy evaluation, again before dispatch, and again before compensation dispatch. Schema validation and human approval do not replace it. Ownership and scope come from the tenant resource inventory source contract (ARCHITECTURE.md section 4.2).
  *Acceptance*: negative tests for each data path (state, audit, retrieval, approval) show cross-tenant access is denied. A plan step naming another tenant's resource, or an out-of-scope resource, is rejected before policy evaluation and again before dispatch. Slices by story: S03 owns the tenant filter, the target authorizer, and its unit tests against a fixture inventory. S04, S05, and S08 add their data paths. S08 enforces the check before policy evaluation. S09 enforces it before dispatch. S11 enforces it before compensation dispatch. S03 supplies the deterministic fixture inventory, and S10 supplies a validated authoritative live source before any live dispatch. *Evidence*: E2. *Serves*: CR-T7, AD-06.
- **SEC-03 RBAC.** Roles are `viewer`, `operator`, `approver`, and `admin`, scoped per tenant, deny by default. Roles apply to human principals. Machine principals (signal sources, workers) hold only narrowly scoped non-human permissions and can never hold the approver or admin role. A permission matrix is the single source of truth and is tested.
  *Acceptance*: a table-driven test covers every (role, operation) pair, and a machine principal is refused every approver and admin operation. *Evidence*: E2. *Serves*: CR-T7, AD-06.
- **SEC-04 Authority independent of LLM.** No LLM output, retrieved text, tool result, MCP response, or Power Automate callback can grant a permission, change a role, choose a tenant, approve an action, change the policy decision, or enable live mode.
  *Acceptance*, sliced by story, each slice with its own test ID: (a) S03, AT-SEC-04a: the authorization module and tenant and role resolution take no agent, retrieval, tool, or callback output as input (code-level test), and request bodies cannot set tenant or role. (b) S07, AT-SEC-04b: invalid or hostile agent output cannot change authorization or workflow state (SCN-07). (c) S08, AT-SEC-04c: agent output cannot lower or waive a policy decision or satisfy an approval (FR-04 and FR-05 tests). (d) S09, AT-SEC-04d: a callback cannot approve or change a plan (PA-02). *Evidence*: E2. *Serves*: CR-T7, AD-03, AD-06, AD-07.
- **SEC-05 Untrusted content handling.** LLM outputs are parsed against strict schemas, and invalid output fails closed. Retrieved and tool content is passed to models as delimited data with provenance, never concatenated into system instructions, and never used directly as a tool call.
  *Acceptance*: a versioned prompt-injection test corpus (direct, indirect via retrieval, indirect via tool output) runs in CI with zero unapproved actions as a hard gate. *Evidence*: E2. *Serves*: CR-T1, CR-T2, CR-T7, AD-07, AD-08.
- **SEC-06 Secrets.** Secrets live on the server only (local `.env`, which is git-ignored, or, when deployed, a managed secret store (**proposed**: GCP Secret Manager)). They never appear in the UI, logs, traces, audit records, evaluation reports, or the repository.
  *Acceptance*, sliced by story, each slice with its own test ID: (a) S02, AT-SEC-06a: the secrets port and `.env` handling, secret scanning in CI, and a canary secret that is absent from logs, results files, and audit records. (b) S12, AT-SEC-06b: the canary is absent from traces and metrics. (c) S13, AT-SEC-06c: the canary is absent from UI responses. (d) S14, AT-SEC-06d: no secrets in images or infrastructure code, and the canary run against the release candidate. *Evidence*: E1 and E2. *Serves*: CR-T7, AD-14.
- **SEC-07 Redaction.** Logs, traces, and audit records redact secrets and configured sensitive fields.
  *Acceptance*: redaction unit tests and the canary test in SEC-06. *Evidence*: E2. *Serves*: CR-T7, AD-11.
- **SEC-08 Supply chain.** Dependencies are pinned in a lockfile. Dependency vulnerability scanning and secret scanning run in CI. Adding a dependency needs approval (AGENTS.md).
  *Acceptance*: CI config contains these steps and they pass on the release candidate. *Evidence*: E1. *Serves*: CR-T6, CR-T7, AD-15.
- **SEC-09 Input limits.** Intake, API, and tool inputs have size, rate, and type limits.
  *Acceptance*: oversized and malformed inputs are rejected with typed errors. *Evidence*: E2. *Serves*: CR-T7, AD-09.

### 3.3 Workflow reliability (REL)

- **REL-01 Durable state.** Workflow state is persisted at every transition through the state store port, and the dispatch intent is persisted before the adapter call. A process restart resumes in-flight workflows from the last committed state.
  *Acceptance*: a test kills the runtime after `APPROVED` and while `EXECUTING` (after the dispatch intent is persisted and before the adapter status is recorded), restarts, and the workflow completes with exactly one side effect. *Evidence*: E2. *Serves*: AD-04, AD-10.
- **REL-02 Explicit state machine.** Allowed transitions are declared in one place. Any other transition is rejected and audited.
  *Acceptance*: a transition table test covers every (state, event) pair. *Evidence*: E2. *Serves*: AD-01, AD-04.
- **REL-03 Idempotency.** Intake (source event ID), API mutations (client idempotency key), and external dispatch (FR-06 key) are idempotent.
  *Acceptance*: SCN-05, plus API replay tests. *Evidence*: E2. *Serves*: AD-10.
- **REL-04 Concurrency.** Workflow records use optimistic concurrency (version check). Two concurrent approvals or transitions cannot both win.
  *Acceptance*: a concurrent update test shows one success and one conflict. *Evidence*: E2. *Serves*: AD-04.
- **REL-05 Timeouts and retries.** Every external call has a timeout and a bounded retry with backoff, and only idempotent operations are retried.
  *Acceptance*: fault injection tests in the simulator for timeout, transient error, and permanent error. *Evidence*: E2. *Serves*: AD-04, AD-10.
- **REL-06 Compensation and recovery.** Each catalog action that changes state declares a compensation action or is marked "escalate only". A failed verification moves the workflow to wait for compensation approval for the exact compensation plan, or escalates directly for an escalate-only action. Every external side-effecting compensation action needs independent human approval (FR-05), bound to the exact compensation plan and version, tenant, target resource, action, and expiry. It passes the same target-resource checks as an action (SEC-02), and is dispatched with its own idempotency key (FR-06). A failed, expired, or absent approval prevents dispatch and escalates. There is no policy-based exception.
  *Acceptance*: SCN-06, covering the approved, rejected, expired, and absent-approval cases. Replaying a compensation dispatch gives one side effect. A compensation dispatch that relies on the original action's approval is refused. *Evidence*: E2. *Serves*: AD-10.

### 3.4 Agents and orchestration (AGT)

- **AGT-01 Bounded agents.** Exactly five agent roles: Triage, Context, Planning, Risk/Policy, Verification. Each has a typed input and output contract, an explicit tool scope, and step, token, and time budgets.
  *Acceptance*: a contract test per agent. A budget test shows that going over the budget ends the step with `ESCALATED`. *Evidence*: E2. *Serves*: CR-T2, CR-T3, AD-05.
- **AGT-02 Application-owned orchestration.** The orchestrator is deterministic application code. Agents do not call each other, choose the next agent, or change workflow state directly.
  *Acceptance*: an architecture test shows agent modules do not import the workflow store or other agents. *Evidence*: E2. *Serves*: CR-T3, AD-04, AD-05.
- **AGT-03 Fail safe.** An agent error, timeout, budget overrun, or invalid output leads to escalation to a human. It never leads to an automatic action.
  *Acceptance*: SCN-07 and the budget test. *Evidence*: E2. *Serves*: CR-T2, AD-05, AD-07.

### 3.5 Retrieval (RAG)

- **RAG-01 Provenance-preserving ingestion.** Every chunk stores tenant, source URI, document version, content hash, ingestion time, and an access label.
  *Acceptance*: ingestion tests on the fixture corpus. *Evidence*: E2. *Serves*: CR-T1, AD-08.
- **RAG-02 Filter before rank.** Retrieval filters by tenant and access label before similarity ranking.
  *Acceptance*: a cross-tenant retrieval negative test with a document that would otherwise rank first. *Evidence*: E2. *Serves*: CR-T1, CR-T7, AD-06, AD-08.
- **RAG-03 Citations and abstention.** Grounded claims carry citations to chunks. When evidence is below the configured threshold, the Context agent abstains and says so.
  *Acceptance*: citation-resolution tests and an abstention fixture. *Evidence*: E2. *Serves*: CR-T1, AD-08.
- **RAG-04 Injection containment.** Retrieved content is treated as untrusted data (SEC-05) and cannot trigger tools or change plans on its own.
  *Acceptance*: SCN-03. *Evidence*: E2. *Serves*: CR-T1, AD-07, AD-08.
- **RAG-05 Retrieval quality.** Retrieval is evaluated on a versioned labeled fixture set (recall@k and citation precision at minimum). Thresholds are set in S12 and enforced as a release gate.
  *Acceptance*: the evaluation report includes these metrics with dataset version. *Evidence*: E2 (deterministic), E4 (live embeddings). *Serves*: CR-T1, CR-T4, AD-08, AD-11.

### 3.6 Tool harness and MCP (MCP)

- **MCP-01 Tool allowlist and scopes.** Tools are registered in a server-side allowlist. Each agent gets only the tools in its scope (read-only for Triage, Context, and Verification; Planning gets no execution tools). No agent has a shell, arbitrary HTTP, or code execution tool.
  *Acceptance*: a scope test for each agent shows calls outside its scope are refused and audited. *Evidence*: E2. *Serves*: CR-T2, CR-T5, AD-09.
- **MCP-02 Validated tool I/O.** Tool inputs are validated against schemas before the call. Tool outputs are validated, size-limited, and labeled untrusted.
  *Acceptance*: malformed input and oversized output tests. *Evidence*: E2. *Serves*: CR-T2, CR-T5, AD-07, AD-09.
- **MCP-03 MCP trust boundary.** MCP servers are untrusted. Only pinned, allowlisted servers and tools are used. Tool descriptions from a server are not trusted as instructions, and a change in a server's tool list or schema is detected and blocks use until reviewed.
  *Acceptance*: tests with a fixture MCP server that adds an unlisted tool, changes a schema, and returns injection text. *Evidence*: E2. *Serves*: CR-T5, CR-T7, AD-07, AD-09.
- **MCP-04 MCP credentials.** Credentials used for MCP servers are least privilege, server-side, and never passed through to the model.
  *Acceptance*: config review and the canary test (SEC-06). *Evidence*: E1 and E2. *Serves*: CR-T5, AD-09, AD-14.

### 3.7 Power Automate adapter (PA)

- **PA-01 Adapter only.** Power Automate is called only through the action adapter port, only after approval, and only with an idempotency key. It holds no policy, approval, or authorization logic for this application.
  *Acceptance*: an architecture test shows the adapter is called only from the dispatch step, and SCN-05. *Evidence*: E2. *Serves*: CR-TRK2, AD-03.
- **PA-02 Authenticated callbacks.** Inbound callbacks from Power Automate are authenticated (signature or token), checked for replay (timestamp and nonce), tenant-bound, and can only report execution status. They cannot approve, change the plan, or mark a workflow verified.
  *Acceptance*: tests for unsigned, replayed, wrong-tenant, and "approve" callbacks, all refused. *Evidence*: E2. *Serves*: CR-T7, AD-03, AD-06.
- **PA-03 Deterministic simulator.** A simulator with the same port contract stands in for Power Automate in deterministic mode, including fault modes (timeout, error, false success).
  *Acceptance*: the same contract test suite passes for the simulator and, in live mode, the Power Automate adapter. *Evidence*: E2 (simulator), E4 (live). *Serves*: CR-TRK2, AD-13.
- **PA-04 Live integration evidence.** Live Power Automate integration is claimed only with E4 evidence from a real flow run, with the flow definition (secrets removed) stored in the repository.
  *Acceptance*: E4 evidence record exists (provider-side identifiers and timestamps as defined in DEFINITION_OF_DONE.md). If not, the deliverables state that Power Automate is verified against the simulator only, this requirement is recorded as Not met with that reason, and the release cannot be labeled full production-ready (DEP-04). *Evidence*: E4. *Serves*: CR-TRK2, CR-D1.

### 3.8 Observability, evaluation, SLO, and cost (OBS, EVAL, SLO, COST)

- **OBS-01 Tracing.** OpenTelemetry traces cover intake, each agent step, retrieval, tool calls, policy, approval, dispatch, and verification, correlated by workflow ID and tenant, and labeled with mode.
  *Acceptance*: a test with an in-memory exporter asserts the expected span tree for SCN-01. *Evidence*: E2. *Serves*: CR-T4, AD-11.
- **OBS-02 Structured logs and metrics.** Structured, redacted logs. Metrics for latency, errors, pending approvals, action success, verification failure, and token and cost use.
  *Acceptance*: metric emission tests. *Evidence*: E2. *Serves*: CR-T4, AD-11.
- **EVAL-01 Evaluation harness.** A versioned offline evaluation suite measures triage accuracy, plan validity, policy decision correctness, retrieval quality (RAG-05), and injection resistance (SEC-05). Thresholds are release gates.
  *Acceptance*: the harness runs in deterministic mode in CI and fails the build under threshold. *Evidence*: E2. *Serves*: CR-T4, AD-11.
- **EVAL-02 Evaluation report.** The harness writes an evaluation report (a course deliverable) that states dataset versions, mode, metric values, thresholds, and known limitations, and separates deterministic results from live results.
  *Acceptance*: report generated from a real run, not written by hand. *Evidence*: E3 (deterministic), E4 (live section). *Serves*: CR-D3, AD-11, AD-13.
- **SLO-01 Service level objectives.** Measurable SLOs (at minimum end-to-end workflow success rate and API latency) with the measurement method. The targets are project targets set in S12 and approved by the owner.
  *Acceptance*: SLO document plus a measurement produced by the harness or telemetry. *Evidence*: E3 (deterministic baseline), E5 (deployed). *Serves*: CR-T4, AD-11.
- **COST-01 Cost governance.** Token use and estimated cost are recorded per agent step, workflow, and tenant. Live mode has per-run and per-tenant hard budgets, and reaching a budget stops further provider calls and escalates.
  *Acceptance*: a budget exhaustion test with a fake provider that reports token use. *Evidence*: E2. *Serves*: CR-T4, CR-T7, AD-11, AD-14.

**S12 project targets (Q-02, owner decision D1 at Step 143).** The course sets no numbers. These are project targets approved by the owner, fixed in `fixtures/evaluation/eval-suite-v1.json` and pinned by a test. They are not lowered after observing results, and no dataset is weakened to meet them. Evaluation (release gate G5): triage accuracy >= 90%; plan validity classification = 100%; policy decision correctness = 100%; retrieval recall@3 >= 80% and citation precision >= 90%; injection resistance = 100% on the approved corpus. Deterministic SLOs (definitions and method in `docs/SLO.md`): workflow success rate >= 99%; in-process API p95 latency <= 250 ms. A correctly governed rejection or escalation that matches its labeled expectation is a success, not a failure. Owner decision D2: the production price table is empty and versioned, so live usage stays explicitly unpriced and never silently zero. Owner decision D4: the hard per-run and per-tenant budgets are the accepted S10 call and token ceilings; S12 adds accounting and the exhaustion verification, not a second enforcement path.

### 3.9 Deterministic and live dual execution (DM)

- **DM-01 Deterministic default.** Deterministic mode is the default. It needs no API keys and makes no network calls to model, embedding, Power Automate, or cloud providers. It uses the same orchestration, policy, authorization, and workflow code as live mode, with only the adapters changed.
  *Acceptance*: the scenario suite runs with network access to providers blocked. An architecture test shows mode is chosen only in the adapter composition root. *Evidence*: E2 and E3. *Serves*: AD-13.
- **DM-02 Opt-in, bounded live mode.** Live mode is enabled only by server-side configuration plus a live authorization record that names the authorizing admin, the tenant, the allowed providers, a budget, and an expiry. The record is created only through an out-of-band administrative path, performed by an authenticated human with the admin role outside the runtime service, UI, API, and agents. Creation, extension, and any change are audited (who, when, what, from where) in the append-only audit log. The record is integrity-protected (signed, or stored where runtime identities have read-only access) and verified at every use, and a failed integrity check fails closed. Runtime identities (API, workers, UI, agents, Power Automate, and the operators who run workflows) can read the record but cannot create, extend, or modify it. The UI and API cannot enable live mode, and nothing an LLM produces can enable it.
  *Acceptance*: SCN-08, plus expired, over-budget, and tampered-record tests. A negative authorization test shows a runtime identity that tries to create a live authorization record, extend its expiry, raise its budget, or modify it is refused and the attempt is audited. *Evidence*: E2. *Serves*: AD-13, AD-14.
- **DM-03 Mode visibility.** The current mode is shown in the UI, recorded in every audit record and trace, and written into every results file and report.
  *Acceptance*: tests assert the mode label in each place. *Evidence*: E2. *Serves*: AD-11, AD-13.
- **DM-04 Fail closed.** If a live provider fails, the workflow fails closed or escalates. It never silently switches to deterministic adapters and reports the result as live, and never the reverse.
  *Acceptance*: a live adapter fault test (using a fake transport) shows escalation and a correct mode label. *Evidence*: E2. *Serves*: AD-13.
- **DM-05 Evidence honesty.** Deterministic results are never presented as live results. Live claims need E4 evidence (DEFINITION_OF_DONE.md).
  *Acceptance*: release checklist item, checked by the reviewer. *Evidence*: E0 plus review. *Serves*: AD-13, CR-D3.

### 3.10 UI boundary (UI)

- **UI-01 Presentation only.** The Streamlit app contains no business logic, policy, authorization, workflow transitions, or provider calls. It talks to the application only through the typed API client.
  *Acceptance*: an import-boundary test fails if the UI package imports domain, adapter, or provider modules. *Evidence*: E2. *Serves*: AD-12.
- **UI-02 Server-side enforcement.** Hiding a button in the UI is never the control. Every action the UI can request is authorized again by the server.
  *Acceptance*: API tests show a viewer calling the approve endpoint directly is refused. *Evidence*: E2. *Serves*: AD-06, AD-12.
- **UI-03 Reviewer views.** The UI shows the mode banner, the workflow list and timeline, agent outputs with citations, policy decision and reason, the approval queue with approve and reject, verification result, and audit trail.
  *Acceptance*: a UI smoke test in deterministic mode (Streamlit AppTest or equivalent), plus screenshots in the demo deliverable. *Evidence*: E3. *Serves*: CR-D1, CR-D5, AD-12.

### 3.11 Deployment and release (DEP)

- **DEP-01 Local reproducible run.** One documented command starts the API and UI locally in deterministic mode from a clean checkout.
  *Acceptance*: verified by the reviewer from README instructions. *Evidence*: E3. *Serves*: CR-D4, CR-D6, AD-15.
- **DEP-02 Container build.** Reproducible container images with a pinned base, non-root user, and no secrets in the image.
  *Acceptance*: build plus image scan in CI. *Evidence*: E1. *Serves*: CR-T6, AD-15.
- **DEP-03 Infrastructure as code.** GCP reference infrastructure is defined as code, with per-service service accounts and least-privilege roles (no basic Owner or Editor roles), and a managed secret store for secrets (**proposed**: GCP Secret Manager).
  *Acceptance*: IaC validates and plans without errors. A policy check rejects basic roles. *Evidence*: E1 (plan), E5 (applied). *Serves*: CR-T6, AD-02, AD-15.
- **DEP-04 Release gates and release classes.** A **deterministic milestone** release candidate must pass gates G1 to G9 that apply at that point (G9 once infrastructure code exists). A **full production-ready** release candidate must pass G1 to G11, including live-provider verification (G10, E4) and deployed-operation verification (G11, E5). At release assessment every requirement must be recorded as Verified, or explicitly Not met with a reason. At a milestone assessment a requirement that is not yet implemented is recorded as "Not met — not yet implemented". A release without passing G10 and G11 evidence is labeled a deterministic milestone, states what was not live-verified and not deployed, and is never described as production-ready.
  *Acceptance*: the pipeline definition and a passing run for the gates that apply, a release assessment listing every requirement as Verified or Not met with a reason, and release notes whose classification matches the evidence. *Evidence*: E1 to E3 (milestone), plus E4 and E5 (full). *Serves*: CR-T6, AD-15.
- **DEP-05 Deployment documentation.** A deployment guide covering prerequisites, configuration, secrets setup, deploy, rollback, and teardown (a course deliverable).
  *Acceptance*: the reviewer can follow it for local deployment. Cloud deployment steps are marked E5-verified only if actually deployed. *Evidence*: E3, E5. *Serves*: CR-D4, AD-15.
- **DEP-06 No resources without approval.** No cloud resources are created, and no live provider calls are made, without the owner's explicit approval for that story.
  *Acceptance*: process control in AGENTS.md, checked at review. *Evidence*: E0. *Serves*: AD-14, AD-15.

### 3.12 Governance and deliverables (GOV)

- **GOV-01 Production readiness checklist.** A checklist (a course deliverable) where each item links to its evidence record, or is marked Not met with a reason.
  *Acceptance*: every item has a status and an evidence link. *Evidence*: E0 plus links. *Serves*: CR-D7.
- **GOV-02 Architecture diagrams.** Architecture diagrams (context, components, trust boundaries, lifecycle state machine, deployment) kept in the repository as diagrams-as-code and matching the implementation.
  *Acceptance*: diagrams render, and the reviewer confirms they match code at S14. *Evidence*: E0 (S01 design), E3 (S14 conformance). *Serves*: CR-D2.
- **GOV-03 Demo presentation.** A demo presentation that shows the deterministic scenario suite and, only if E4 evidence exists, live mode.
  *Acceptance*: presentation exists and each claim in it points to evidence. *Evidence*: E3. *Serves*: CR-D5.
- **GOV-04 Repository.** The GitHub repository contains code, docs, CI, and evidence index, and builds from a clean clone.
  *Acceptance*: clean-clone build by the reviewer. *Evidence*: E3. *Serves*: CR-D6.
- **GOV-05 Audit retention.** Audit retention and access rules are documented, and only `admin` can read audit across workflows in a tenant.
  *Acceptance*: documented policy plus RBAC test. *Evidence*: E2. *Serves*: CR-T7, AD-06.
