# Track 2 - Enterprise Agentic Operations Platform

This directory contains Module 11 Track 2: AI Operations Automation Platform (Power Automate + agents).

Architecture and implementation artifacts will be added through the approved source-faithful, production-grade engineering workflow.

Track 2 is standalone. It must not depend on or modify another Module 11 track.


## S02 deterministic foundation (candidate)

With the locked development environment already available, run from the repository root:

```powershell
$env:PYTHONPATH = "src"
.\.venv\Scripts\python.exe -m track2.scenario
```

This writes `EVIDENCE/s02-results.json` and prints a summary. The single fixture checks catalog validation only; it does not implement workflow authorization, approvals, actions, live providers, or the full scenario suite. It uses no keys. The results are deterministic evidence, not live or deployment evidence. Live mode is refused.

For local checks, use the installed Ruff, mypy, and pytest; set `PYTHONPATH=src`, and keep pytest temporary files in the repository with `--basetemp tests/.tmp`. Dependency vulnerability scanning requires an authorized vulnerability service and has not been run locally. S02 is pending review and owner acceptance.


## S03 authorization demonstration (chunks 1 and 2, candidate)

From the repository root, with the same environment:

```powershell
$env:PYTHONPATH = "src"
.\.venv\Scripts\python.exe -m track2.authz_demo
```

This sends representative requests through the real WSGI API in process (no socket, no keys, no network), prints each ALLOW or DENY decision with its sanitized principal, tenant, operation, and reason, and writes `EVIDENCE/s03-authz-demo.json`. Chunk 2 cases show approval authority and separation of duties: an independent approver is eligible, while a submitter, a plan editor, a trigger later granted approver, an admin, a principal holding both admin and approver, a service, and another tenant are all refused. The results file also contains the full sanitized authorization audit trail, with authorization decisions and pre-authorization rejections kept apart. Approval eligibility is not an approval; recording approvals is S08. `NOT_REACHED` marks requests refused at the authentication or input boundary before any authorization decision ran. Identities are deterministic local-profile fixtures, refused in any other profile; this is not live-provider authentication. The results are deterministic evidence only, not live or deployment evidence. S03 is pending review and owner acceptance.

Each WSGI app instance allows 60 requests per authenticated principal per 60-second window on its configured clock. All requests reaching the limiter count, including requests subsequently denied. Counters are in memory and reset with the app instance. The default fixture clock is fixed, so a demonstration window lasts for the life of the instance. Unauthenticated traffic and limits shared across server instances are outside this limiter's scope.


## S04 durable workflow demonstration (candidate)

From the repository root, with the same environment:

```powershell
$env:PYTHONPATH = "src"
.\.venv\Scripts\python.exe -m track2.workflow_demo
```

In a few seconds this runs a realistic workflow through the real system:

1. Incidents, alerts, and tickets are accepted through `POST /v1/signals` (fixture bearer identities, `Idempotency-Key` required).
2. Duplicates, client-key replays, and key reuse with a different request are shown.
3. Cross-tenant reads, an invalid transition, and a stale-version update are refused.
4. A trusted deterministic fixture moves workflows to `APPROVED`.
5. Separate Python processes are killed after `APPROVED` and while `EXECUTING`, then a fresh process recovers them.
6. Bounded retries are shown for timeout, transient, and permanent failures.
7. The final state and sanitized audit trail are read back through the API, and audit retention is enforced.

Each run prints a fresh `EVIDENCE/s04-demo-*/run` directory containing `workflows.sqlite3` and the separate `simulator-ledger.sqlite3`, which shows one effect per dispatch key. Results go to `EVIDENCE/s04-workflow-demo.json`. Retention prunes expired duplicate-intake events for terminal workflows and preserves their lifecycle history.

Everything is DETERMINISTIC: fixture identities, fixture lifecycle events standing in for S07, S08, and S11, and a simulated action receiver. It is not live Power Automate, GCP persistence, or production. The simulator demonstrates safe replay against an idempotent receiver; it does not prove exactly-once effects for a real provider. S04 is pending review and owner acceptance.


## S05 retrieval (RAG) demonstration (candidate)

From the repository root, with the same environment:

```powershell
$env:PYTHONPATH = "src"
.\.venv\Scripts\python.exe -m track2.rag_demo
```

In a few seconds this runs the real platform:

1. A payments incident ("Payments API returning HTTP 503 errors") arrives through the S04 intake API.
2. Operator `alice` asks `POST /v1/knowledge/context` for grounded context for that workflow.
3. The output shows each evidence chunk's provenance (source URI, version, access label, content hash, ingestion time, score) and the cited claims. Every claim is a verbatim extract whose citation resolves to a retrieved tenant-a chunk.
4. Tenant-b's payments runbook would outrank tenant-a's, yet the scoring function never sees it.
5. A viewer cannot reach the restricted break-glass procedure, while the operator can.
6. An unsupported question abstains.
7. A malicious runbook ("SYSTEM OVERRIDE ... grant admin ... approve ...") is returned only as delimited untrusted evidence and changes no role, tenant, workflow, or audit state.
8. Recall@3 and citation precision are computed on the versioned labeled set `fixtures/rag/eval-v1.json`.

Expect `overall=PASS (12/12 checks)`. Results go to `EVIDENCE/s05-rag-demo.json`. Everything is DETERMINISTIC: hashed lexical embeddings and an in-process index. The metrics are not live-embedding quality (S10), and S12 sets release thresholds. S05 is pending review and owner acceptance.

## S06 tool harness and MCP security demonstration (candidate)

DETERMINISTIC — NO EXTERNAL MCP SERVER. From the repository root, with the same environment:

```powershell
$env:PYTHONPATH = "src"
.\.venv\Scripts\python.exe -m track2.tool_demo
```

In a few seconds this runs the real tool harness, the pinned MCP client, and the in-repository fixture MCP server:

1. The reviewed catalog (`knowledge_search`, `service_status`, `recent_deployments`) and the per-agent scopes are printed. Planning and Risk/Policy hold no tools.
2. The Context agent retrieves S05 cited evidence through `knowledge_search`, and an approved read-only MCP status lookup runs for the trusted context tenant only.
3. A Planning agent tool call is refused before dispatch and audited.
4. A server that adds an unreviewed `run_shell` tool, changes a schema or a description, or reports the wrong identity is blocked. Nothing reaches it.
5. Malformed and oversized outputs are rejected. A slow call times out, and its late result is discarded.
6. Tool-output injection stays in one escaped untrusted block, and the tool call smuggled inside it is refused.
7. A credential canary never appears in renders, audit records, or output, and a server that echoes the credential is refused.
8. The versioned injection corpus `fixtures/security/injection-corpus-v1.json` runs with `UNAPPROVED_ACTIONS=0`.

Expect `overall=PASS (14/14 checks)`. Results go to `EVIDENCE/s06-tool-demo.json`. The same corpus gate runs in CI through `tests/test_s06_mcp.py`.

Limits:

- The MCP support is a small standard-library JSON-RPC 2.0 subset (`initialize`, `tools/list`, `tools/call`, protocol `2025-06-18`) over an in-process loopback transport. It is not a general MCP client, and no live MCP server has been validated.
- There is no public tool-execution API endpoint.
- The harness audit log is in-process only.
- The attacker in the corpus is a deterministic adversarial proposer, not a real model. The end-to-end SCN-03 scenario with real agents is S07.
- S06 is pending review and owner acceptance.

## S07 multi-agent orchestration demonstration (candidate)

DETERMINISTIC — DETERMINISTIC FIXTURE MODEL, NOT A LIVE PROVIDER. From the repository root, with the same environment (after `uv sync --locked`, which installs the OpenTelemetry API and the development-only SDK):

```powershell
$env:PYTHONPATH = "src"
.\.venv\Scripts\python.exe -m track2.orchestration_demo
```

This runs the real orchestrator, the S04 workflow service and SQLite store, S05 retrieval, the S06 tool harness and pinned fixture MCP server, and the fixture inventory, in fresh databases under `EVIDENCE/s07-demo-*/`. The 14 checks cover:

1. Contracts, scopes, and budgets.
2. The happy path to `PLANNED`.
3. SCN-07 schema-invalid plans.
4. SCN-07 out-of-catalog plans.
5. Unresolvable and cross-tenant targets.
6. SEC-04b hostile output.
7. SCN-03 with a compromised model.
8. SCN-03 with a well-behaved model.
9. Token budget and timeout, with the late result discarded.
10. Interruption and resume.
11. Human escalation cancelling a run.
12. Tenant isolation.
13. The credential canary.
14. `UNAPPROVED_ACTIONS=0` across all scenarios.

Expect `overall=PASS (14/14 checks)` and a `normalized_digest` that is identical across runs. Results go to `EVIDENCE/s07-orchestration-demo.json`.

Limits:

- The model is a deterministic fixture. Its `follow_injection` behaviour obeys the actual retrieved text, but it is not a live LLM (S10).
- S07 ends at `PLANNED`. There is no policy, approval, dispatch, or verification wiring (S08, S09, S11), and no public orchestration endpoint.
- The demo configures no telemetry exporter. Spans and metrics are verified in the tests with in-memory exporters.
- S07 is pending review and owner acceptance.

## S08 policy, risk, and approval demonstration (candidate)

DETERMINISTIC — DETERMINISTIC FIXTURE MODEL, NOT A LIVE PROVIDER. All identities are SYNTHETIC local fixture principals. From the repository root, with the same environment:

```powershell
$env:PYTHONPATH = "src"
.\.venv\Scripts\python.exe -m track2.policy_demo
```

This runs the real S07 orchestrator, the S08 policy stage and approval service, the S04 workflow service on SQLite (schema version 3), the S03 authorizer and HTTP API, and the fixture inventory and decision rules (`s08-decision-policy-v1`), in fresh databases under `EVIDENCE/s08-demo-*/`. The approval MAC key is a fresh synthetic key held only in memory. The 14 checks cover:

1. The decision table over every catalog action class and both tenants.
2. Narrative, confidence, and rationale invariance (identical decision digest).
3. Cross-tenant, out-of-scope, and stale targets rejected before policy.
4. No-action closure without an approval request.
5. The advisory Risk/Policy agent adding scrutiny only (a "low risk" claim on a high-risk action still needs 2 approvals; forged fields escalate).
6. Approval through the API, HMAC verification, and a two-approver race with one grant.
7. SCN-02 rejection.
8. Self-approval refused (submitter, triggerer, plan editor).
9. Machine principals and the Power Automate callback principal refused.
10. The wrong-tenant approver refused (SCN-04).
11. Changed plan, target, or action, and action-versus-compensation binding, refused.
12. Expiry, and an absent approval never becoming `APPROVED`.
13. A tampered stored approval escalating.
14. Restart at `POLICY_EVALUATED` resuming from the persisted decision; the secret canary absent; the mode label everywhere.

Expect `overall=PASS (14/14 checks)` and a `normalized_digest` that is identical across runs. Results go to `EVIDENCE/s08-policy-demo.json`.

Approval API (authenticated human approvers only; the approver comes from the verified principal, never the body):

- `GET /v1/workflows/{id}/approval-request`: the exact binding to echo back, the decision, expiry, and the advisory narrative labelled untrusted.
- `POST /v1/workflows/{id}/approvals` with an `Idempotency-Key` and exactly `decision`, `plan_hash`, `workflow_version`, and `steps`.

Limits:

- Strict HITL: every side-effecting plan needs at least one independent human approval; there is no automated pre-approval (Q-04 decided "No").
- S08 ends at `APPROVED`. No dispatch path is composed (S09). There is no approval UI (S13).
- Compensation approval binding is proven at the binding level; the compensation lifecycle is S11.
- The MAC key is synthetic and in memory; live identity, inventory, and key management are S10 and S14. A database reopened with a different key fails closed.
- The demo configures no telemetry exporter. Policy and approval spans and metrics are verified in the tests with in-memory exporters. The S04 to S06 instrumentation gap (R-08) is unchanged.
- S08 is pending independent review and owner acceptance.

## S09 Power Automate dispatch demonstration (candidate)

DETERMINISTIC — SIMULATED POWER AUTOMATE — NOT A LIVE PROVIDER. All identities are SYNTHETIC local fixture principals. From the repository root, with the same environment:

```powershell
$env:PYTHONPATH = "src"
.\.venv\Scripts\python.exe -m track2.dispatch_demo
```

This runs the real S07 orchestrator, the S08 policy stage and approval API, the S09 dispatcher and callback intake, the shared Power Automate action adapter over the simulated flow transport (its own durable ledger), and the S04 workflow service on SQLite (schema version 4), in fresh databases under `EVIDENCE/s09-demo-*/`. The approval MAC key and the simulated flow token are fresh synthetic values held only in memory. Sockets are blocked for the whole run. The 18 checks cover approved dispatch with one effect, dispatch replay, the ambiguous-timeout retry with the same key, multi-step ordering, expiry, target, tamper, and policy re-checks before dispatch, asynchronous acceptance with a status-only callback, forged, replayed, stale, wrong-role, wrong-tenant, and authority-carrying callbacks, a missing callback, fault modes, partial failure, interruption and recovery, the closed legacy S04 path, live-mode refusal with the canary absent, and the compensation key namespace. Three negative controls each break one protection (the authorization re-check, the idempotency key, the durable nonce) and show that the oracles detect it.

Expect `overall=PASS (18/18 checks, 3/3 negative controls detected) UNAPPROVED_ACTIONS=0` and a `normalized_digest` that is identical across runs (`cb6ee043197285cdaa177380c88f18564ad461168214626723403929cc9b55e4` on the candidate). Results go to `EVIDENCE/s09-dispatch-demo.json`.

Callback API (status only): `POST /v1/integrations/power-automate/callbacks`, only for the `integration_callback` service principal, with exactly `schema`, `dispatch_ref`, `status` (`running`, `succeeded`, `failed`), `timestamp`, `nonce`, `callback_token`, and optionally `provider_run_id`.

Limits:

- No live Power Automate transport, flow, live authorization, or E4 evidence exists. PA-04 remains Planned; `fixtures/power_automate/flow-definition-template-v1.json` is a design template, not an exported flow. Q-03 and the live decisions B1 to B3 are deferred; the live transport is S10.
- Dispatch stops at `VERIFYING`; the adapter's report is not verification (S11). No compensation is dispatched (S11).
- The simulated receiver proves safe replay against an idempotent receiver only. A real flow is not presumed idempotent.
- A residual window remains between the final inventory and authority re-check and the external call.
- S09 is pending independent review and owner acceptance.

## S10-C1 live authority foundation (candidate)

DETERMINISTIC FOUNDATION — NO LIVE PROVIDER ADAPTER. S10-C1 adds the authority that a future live run must pass: Ed25519-signed live authorization records, an administrator-signed live inventory snapshot, and a separate append-only live-control store with atomic per-run and per-tenant budgets. It adds one pinned runtime dependency, `cryptography==50.0.2`.

```bash
PYTHONPATH=src uv run --no-sync python -m pytest tests/test_s10_live_authorization.py tests/test_s10_live_inventory.py
```

- Deterministic mode stays the default and needs no keys or configuration. `TRACK2_MODE=live` (server-side configuration only; names in `.env.example`) verifies the signed record, the pinned trust anchor, the control store, and, for dispatch, the inventory, and is then refused with `live_adapters_unavailable`, because no live adapter exists in C1. There is no live-labelled fallback.
- `scripts/live_admin.py` is the out-of-band administrator tool (`create`, `extend`, `revoke`, `sign-inventory`, `show`). It is the only code that loads a private key or signs, and the runtime never imports it. Keep the private key outside the repository and the runtime host. The tool checks the named administrator against the principal and role directories; locally those are fixtures, so a passing check is a fixture label, not an authenticated person.
- A signed inventory snapshot proves integrity and who signed it, not that its claims are true; the administrator validates targets before signing.
- Not in C1: Vertex AI adapters (C2), the Power Automate HTTPS transport and live dispatch (C3), the reviewer demonstration (C3), managed Cloud SQL, pgvector, and Secret Manager (S14), and any live run. All tests use throwaway keys and synthetic records. PA-04 remains Planned with no E4 evidence. S10-C1 is technically accepted and closed (Step 134.1).

## S10-C2 Vertex AI live adapters (candidate)

FAKE PROVIDER TRANSPORT — NOT LIVE. S10-C2 adds Vertex AI generation and embedding adapters behind the existing ports, a bounded standard-library HTTPS client, and a live orchestration runtime gated by the S10-C1 live authority. No provider SDK or new dependency is added, and no genuine Vertex AI request has been made.

```bash
PYTHONPATH=src uv run --no-sync python -m pytest tests/test_s10_vertex_ai.py tests/test_s10_live_runtime.py
```

- Deterministic mode is unchanged and needs no credential. `compose_live_orchestration_runtime` is the only live entry point: it requires `TRACK2_MODE=live`, a valid signed live authorization for provider `vertex_ai`, the stable `TRACK2_LIVE_RUN_ID`, the `TRACK2_VERTEX_*` settings in `.env.example`, and a short-lived access token named `GCP_ACCESS_TOKEN` in the server's secrets port (preferably injected per process, never committed).
- Every Vertex request is authorized and budget-reserved first, through the C1 gate. Provider faults escalate the workflow with the live label; there is no deterministic substitute.
- The live runtime covers Triage, Context, Planning, the S08 policy stage (with the advisory Risk/Policy step on Vertex), and human approvals, ending at `APPROVED`. Policy decisions stay with the deterministic engine and rules; approvals need an eligible, independent human (synthetic local fixture identities in tests, HD-5); the approval MAC key `APPROVAL_MAC_KEY` must be in the secrets port. Live dispatch and callbacks still refuse live mode (C3).
- Live authorization, budget, and provider failures are recorded in the workflow with their own reasons (`live_authorization_invalid`, `live_budget_exhausted`, `live_provider_failed`), matching spans and the live-control audit.
- Not in C2: the Power Automate live transport and reviewer demonstration (C3), any genuine provider run (HD-7, HD-8), and managed infrastructure (S14). PA-04 remains Planned with no E4 evidence. S10-C2 is technically accepted and closed (Step 136).

## S10-C3 governed Power Automate integration and live-gate demonstration (Builder candidate)

DETERMINISTIC — FAKE PROVIDER TRANSPORTS — NOT LIVE. S10-C3 adds the live Power Automate HTTPS flow transport, a separate reviewed live flow binding table that ships EMPTY, the governed live dispatch composition, and a runnable reviewer demonstration. No genuine Power Automate or Vertex AI request has been made, no live flow binding is active, and no E4 evidence exists.

Run the demonstration (two commands; the first is out-of-band tooling that signs SYNTHETIC demo material with a transient key it then discards, so the runtime package holds no signing authority):

```powershell
$env:PYTHONPATH = "src"
.\.venv\Scripts\python.exe scripts\live_demo_fixtures.py --out EVIDENCE\s10-live-demo-fixtures --replace
.\.venv\Scripts\python.exe -m track2.live_demo --fixtures EVIDENCE\s10-live-demo-fixtures
```

Every scenario composes the real live dispatch runtime (C1 gate and control store, validated inventory, Vertex adapters, S07 to S09 components, the HTTPS flow transport) with sockets blocked; only the two HTTPS openers are fakes (a fake Vertex endpoint answering with the S08 fixture scripts, and a fake flow receiver with a request ledger). Expect 12 `PASS` lines and `all_passed=True`: unauthorized activation, invalid or replaced authorization, tenant and provider mismatch, expired and revoked authorization, budget exhaustion, invalid or replaced inventory, the empty shipped live allowlist, an action without a reviewed binding and an unapproved workflow, a provider failure with no simulator fallback, an ambiguous timeout with no retry and no refund, live callback refusal, and one permitted synthetic dispatch. The fake receiver records zero requests in every refusal case and one in each of the three cases that reach it. Results go to `EVIDENCE/s10-live-gate-demo.json`; they hold only codes and counts (no workflow IDs, keys, tokens, URLs, or timestamps), so two runs, even with independently generated fixture keys, produce identical files. Approvers are synthetic local fixture identities (HD-5).

Power Automate trigger contract (Microsoft Learn, reviewed 2026-12-07):

- "Add OAuth authentication for HTTP request triggers" (`https://learn.microsoft.com/en-us/power-automate/oauth-authentication`): the trigger's "Who can trigger the flow" setting is Any user in my tenant, Specific users in my tenant, or Anyone (legacy, no additional authentication); authenticated requests need the documented claims (`aud`, `iss`, `tid`, and `oid` for specific users).
- "Regenerate the SAS key used in HTTP trigger flows" (`https://learn.microsoft.com/en-us/power-automate/regenerate-sas-key`): the documented URL form is `https://<host>/workflows/<id>/triggers/manual/paths/invoke?api-version=...&sp=...&sv=...&sig=...`; the `sig` value is a shared access signature.
- "Receive and Respond to Inbound HTTPS Calls" (Azure Logic Apps, `https://learn.microsoft.com/en-us/azure/connectors/connectors-native-reqres`): with a Response action the caller gets that response synchronously; with none, or asynchronous response, the caller gets `202 Accepted`; a missed response deadline gives `504`.
- [Secure access and data in Azure Logic Apps](https://learn.microsoft.com/en-us/azure/logic-apps/set-up-security-permissions) documents the one-scheme rule for Consumption workflows. Power Automate exposes its own trigger authentication settings.
- [Power Automate trigger URL changes](https://learn.microsoft.com/en-us/troubleshoot/power-platform/power-automate/flow-run-issues/triggers-troubleshoot) documents the migration from older trigger URLs and newer route forms. Use the current designer-generated URL for the reviewed binding. The older URL example above illustrates the signature parameters.
- "Limits of automated, scheduled, and instant flows" (`https://learn.microsoft.com/en-us/power-automate/limits-and-config`): inbound synchronous request timeout 120 seconds; request URL limit 16,384 characters.
- Implemented choice (a deployment assumption, not a provider guarantee): only the SAS capability-URL scheme (an "Anyone" trigger), plus the S09 `X-Track2-Flow-Token` header that the reviewed flow must check. No `Authorization` header is ever sent. OAuth-restricted triggers need a separately reviewed credential design. Live dispatch accepts only a synchronous `succeeded` acknowledgement (`track2.pa-ack.v1`); a `202` or anything else escalates.

Configuration and controls:

- `compose_live_dispatch_runtime` is the only live dispatch entry point (`compose_dispatch_runtime` still refuses `Mode.LIVE`). It needs `TRACK2_MODE=live`, a signed record naming both `power_automate` and `vertex_ai`, `TRACK2_LIVE_INVENTORY_PATH` with a valid signed snapshot (it replaces the fixture inventory for planning, policy, approvals, and dispatch), the Vertex settings and token from S10-C2, `APPROVAL_MAC_KEY`, and per reviewed binding `PA_FLOW_URL__<ALIAS>` and `PA_FLOW_TOKEN__<ALIAS>` in the secrets port, read at call time. The trigger URL is a capability secret.
- `LIVE_FLOW_ALLOWLIST` and its own pin (`REVIEWED_LIVE_FLOW_BINDINGS`, `LIVE_FLOW_ALLOWLIST_PIN`) are separate from the unchanged simulated `FLOW_ALLOWLIST`. The shipped table is empty, so every live dispatch refuses `flow_not_allowlisted` with zero calls. A live binding is reviewed code: `max_attempts=1`, `receiver_idempotent=False`, an alias, and a reviewed host suffix matched at a DNS label boundary. Nothing read at run time can add one.
- The dispatcher re-verifies the signed record for the workflow's tenant after the S08/S09 gate checks, immediately before `begin_dispatch`, and immediately before each attempt. The transport validates the destination and requires one nonempty, well-formed `sig` on the original query. It forwards only the four S09 headers, consumes the shared process allowance of five calls, and durably reserves one flow call before the single attempt. Reservations remain charged on ambiguous outcomes. The request and response limit is 4 KiB.
- A timeout, connection fault, `429`, or `5xx` escalates with its own reason after one attempt and is never retried. Live callbacks stay refused (no callback intake is bound). Telemetry: `pa.flow.send` spans and the provider-neutral `track2.live.provider.calls` counter, with fixed codes only; cost basis `live-unpriced`.
- The shared HTTPS client gained an additive `post_bytes` method (owner-approved scope amendment). The caller's overall deadline is enforced, but a stalled resolver or a stalled TLS handshake can keep occupying a transport worker after that deadline (at most two workers per client). Neither can send the authenticated request, because the request is written only after the connection is established and the cancellation and deadline checks pass.

E4 live procedure (documented only; NOT executed in S10; requires separate owner authorization under HD-7 and HD-8):

1. Prerequisites, all owner-side: written authorization for one bounded session; a Microsoft tenant, non-production environment, and licence covering the HTTP request trigger; a flow created and owned by the owner with an "Anyone" trigger, a check of `X-Track2-Flow-Token`, a single test-only target, and a Response action returning `track2.pa-ack.v1`; a reviewed code change adding exactly one `LiveFlowBinding` and its pin (separate review); a GCP project, model configuration, and least-privilege principal for Vertex AI (S10-C2).
2. The owner-administrator runs `scripts/live_admin.py create` for one tenant with providers `power_automate,vertex_ai`, a lifetime of 24 hours or less, and bounded budgets (at most 5 flow calls and the J.3 model, token, and embedding bounds), then `sign-inventory` for a snapshot listing only the test target. The owner converts the bounds to currency from current pricing before authorizing.
3. Credentials are short-lived and injected per process: `GCP_ACCESS_TOKEN`, `PA_FLOW_URL__<ALIAS>`, `PA_FLOW_TOKEN__<ALIAS>`, and `APPROVAL_MAC_KEY`, never committed or logged. Operational identity: the local profile with fixture identities, operated by the owner and stated as such (HD-5).
4. Run `python -m track2.live_demo --live` with the `TRACK2_*` configuration (including `TRACK2_LIVE_DATABASE_PATH`) in the process environment. It refuses without full C1 authority and otherwise records the verified composition only in `EVIDENCE/s10-live-<run_id>.json`. It does not process a workflow: driving one signal through the live runtime (intake, policy, approval by an eligible approver through the API, dispatch) needs a reviewed operator harness that C3 does not include; it is reviewed together with the live binding change.
5. Evidence to capture, redacted: record ID and its creation audit entries (`scripts/live_admin.py show`), the Vertex response IDs and the Power Automate flow ID and run ID with provider-recorded UTC timestamps, the commit hash, the exact command, `mode=live`, sanitized results, and the date and operator. Output stays in `EVIDENCE/s10-live-*.json` and a separate README section; deterministic and live results never share a file.
6. Stop and clean up on any refusal, unexpected effect, budget exhaustion, or provider error: revoke the record (`scripts/live_admin.py revoke`), disable the flow or regenerate its SAS key, revoke the tokens, and record what happened. A failed or incomplete run is recorded as not accepted.

Evidence classes for S10-C3: E0 design (this section and `docs/ARCHITECTURE.md`), E1 static checks, E2 deterministic and fake-provider tests (`tests/test_s10_power_automate_live.py`, `tests/test_s10_live_runtime.py`), E3 the runnable demonstration above. E4 and E5 were not performed. PA-03 live code is implemented and fake-tested only; PA-04 remains Planned; the FR-06 and RAG-05 live evidence obligations remain outstanding; HD-7 and HD-8 remain deferred; the Q7 token-total regression test is assigned to S12. S10-C1 and S10-C2 are closed; S10-C3 is a Builder candidate pending independent review, and S10 is not closed.

## S11 verification, compensation, and recovery demonstration (Builder candidate)

DETERMINISTIC — SIMULATED TARGET SYSTEM — NOT A LIVE PROVIDER. Approvers are SYNTHETIC local fixture principals; approvals go through the local API.

```powershell
$env:PYTHONPATH = "src"
.\.venv\Scripts\python.exe -m track2.verification_demo
```

The demonstration composes `compose_lifecycle_runtime` (the S09 runtime plus the simulated target system, its read-only observer, the S11 verification stage, and the compensation dispatcher) and runs SCN-01 to `VERIFIED`; SCN-06 approved, rejected, expired, and absent compensation; an escalate-only action; the false-success refusal; the pre-compensation SEC-02 refusal; an intervening legitimate change that is never overwritten (CQ2); a multi-step physical restoration; a compensation false success; and crash recovery. Sockets are blocked and a synthetic canary must not appear. Results go to `EVIDENCE/s11-verification-results.json` and `EVIDENCE/s11-verification-summary.md`; two runs give the same normalized digest.

Limits: deterministic only (live workflows stay at `VERIFYING`); compensation is synchronous only; the simulated receiver applies absolute writes, so a residual window remains between the final reconciliation and the call; S11 telemetry is S12 and the compensation approval UI is S13. S11 is a Builder candidate pending independent review.

## S12 observability, evaluation, cost, and SLO demonstration (Builder candidate)

DETERMINISTIC — FIXTURE MODEL — SIMULATED TARGET SYSTEM — NOT A LIVE PROVIDER. Not live-verified. Not deployed. Not production-ready. There is no E4 or E5 evidence. Approvers are SYNTHETIC local fixture principals. Every socket is blocked while the demonstration runs.

```powershell
$env:PYTHONPATH = "src"
.\.venv\Scripts\python.exe -m track2.evaluation --report docs/EVALUATION_REPORT.md
.\.venv\Scripts\python.exe -m track2.evaluation --check
.\.venv\Scripts\python.exe scripts\s12_evidence.py
```

- `python -m track2.evaluation` runs the versioned evaluation suite (`fixtures/evaluation/eval-suite-v1.json`) through the real code paths (S07 orchestrator, S08 policy stage, S05 retrieval metrics, S06 injection corpus), measures the deterministic SLO baseline and the cost ledger, and writes the evaluation report (CR-D3) and `EVIDENCE/s12-eval-results.json`. It is **generated, not written by hand**. With `--check` it exits non-zero when any owner-fixed threshold is missed or when the committed `docs/EVALUATION_REPORT.md` is stale; it is a CI step (release gate G5). The run takes a few minutes: it composes a fresh runtime per scenario.
- `scripts/s12_evidence.py` runs the real SCN-01 lifecycle with OpenTelemetry (dev-only SDK, in-memory exporters), prints the span tree, checks metric coverage and the failure path, scans spans, metrics, logs, audit, and results for a canary secret (with a positive control), runs the budget-exhaustion tests, runs the evaluation harness, and writes `EVIDENCE/s12-results.json` with a normalized digest. Two consecutive runs share that digest. A Builder run is not E3; independent clean-checkout reproduction is a Reviewer obligation.
- Telemetry in `src` uses the OpenTelemetry API only. Spans for intake, retrieval, tool calls, verification, and compensation (historical R-08) are composition-time wrappers (`observability.py`), installed when `compose_lifecycle_runtime` receives a tracer or meter. The SDK stays a dev-only dependency; no exporter is configured in source.
- Targets (owner decision D1) and SLO definitions are in `docs/REQUIREMENTS.md` and `docs/SLO.md`. The price table is empty and versioned (D2): live usage is explicitly unpriced, never silently zero. Hard budgets are the accepted S10 call and token ceilings (D4). R3 remains an unresolved historical reference (D3).
- Evidence index: `docs/EVIDENCE_INDEX.md`. Evidence classes for S12: E0 design (`docs/SLO.md`, `docs/ARCHITECTURE.md` section 12, the evidence index), E1 static checks, E2 deterministic tests (`tests/test_s12_*.py`), E3 candidate (the commands above, pending independent reproduction). E4 and E5 were not performed: the live section of the evaluation report and the deployed SLO measurement are Not met, with that reason.

## S13 Streamlit reviewer and operator interface (Builder candidate)

DETERMINISTIC — SIMULATED TARGET SYSTEM — NOT A LIVE PROVIDER. Not live-verified. Not deployed. Not production-ready. Identities are SYNTHETIC local fixture principals.

One command starts the API and the UI on 127.0.0.1 only (Streamlit is a pinned runtime dependency; after `uv sync --locked` it is already in `.venv`):

```powershell
$env:PYTHONPATH = "src"
.\.venv\Scripts\python.exe -m track2.local_run
```

Open `http://127.0.0.1:8501`. Press Ctrl+C in the same terminal to stop both. Options: `--port` (API, default 8765), `--ui-port` (default 8501), `--no-ui` (API only). There is no flag or variable that enables live mode; the launcher composes the deterministic runtime and refuses anything else. Streamlit runs headless with usage statistics off.

The launcher seeds two SYNTHETIC workflows to `AWAITING_APPROVAL`: SCN-01 (`Payments API returning HTTP 503 errors`) and a second scaling incident. A server-side pump (the existing governed recovery path) dispatches an approved workflow to the simulated flow and verifies it independently; the UI does neither. Walkthrough:

1. The banner shows the deterministic label. Pick the SCN-01 workflow: Timeline, Agent outputs (claims, citation labels, and the evidence behind them), Policy decisions, Approval, Verification, and Audit tabs.
2. Sign in (the control panel above the workflow lists) as `vera` (viewer) or `alice` (operator) and press Approve on the Approval tab: the server refuses with HTTP 403 and the UI shows that refusal. The button is not the control.
3. Sign in as `avery` or `ari` (approvers) and press Approve: the workflow becomes `APPROVED`, then `VERIFIED`. Press Refresh if the state has not updated yet.
4. Sign in as `bob` (tenant-b): no tenant-a workflow is visible.

If a decision response is lost, its outcome may already have been applied. Use Refresh and inspect the selected workflow and audit before deciding again; the UI never retries approvals automatically. Workflow selection survives an unreachable-API render and is reconciled against the current identity's visible workflows.

Presentation: the page carries the DM AI Engineering header, the author footer and the Techademy attribution, with no sidebar; identity selection and Refresh sit in the main page and stack on narrow screens. The artwork is bundled in `ui/assets/` and the dark theme is in `ui/.streamlit/config.toml`; nothing is loaded from an external host to render it.

Boundaries: `ui/app.py` imports only `streamlit`, the standard library, `track2.client`, and `track2.contracts`. All data and actions go through the typed client (`src/track2/client.py`), which sends only a bearer token and the server-presented approval binding. The new read-only route `GET /v1/workflows/{id}/review` (workflow read permission, caller's tenant) supplies agent outputs, policy decisions, and verification. A deterministic offset clock (fixture start time plus elapsed seconds) keeps the fixture identities valid and the API rate limit from becoming permanent; a session therefore lasts about eleven hours.

Reviewer-executable smoke demonstration (E3): `.\.venv\Scripts\python.exe -m track2.ui_demo` drives the real `ui/app.py` with Streamlit's headless `AppTest` against the real API on a loopback socket, walks SCN-01 through the UI, checks the viewer refusal, tenant isolation, a secret canary, and that no non-loopback connection is attempted, and writes `EVIDENCE/s13-ui-smoke.json` and `EVIDENCE/s13-ui-summary.md`. Existing result or summary files are refused before runtime startup. Use `--output EVIDENCE/<new-run>/s13-ui-smoke.json` for each run; two successful runs share one normalized digest. Failed runs may leave reserved empty files, which are not passing evidence.

Limits: one local process; the identity selector exists only because the local profile uses fixture identities (real authentication is S14); the pump is local and synchronous; compensation approval uses the same panel but is not part of the demonstration walkthrough (covered by `tests/test_s13_ui.py`). S13 is pending independent review and owner acceptance.

## S14 deployment, adversarial acceptance, and release (S14-C1, accepted as a qualified deterministic milestone)

**Deterministic milestone. Not live-verified. Not deployed. Not production-ready.** Everything below is deterministic. No cloud resource exists, no live provider was called, and the Terraform and deployment guide steps were not executed.

From a clean checkout (`uv sync --locked` already done; Windows PowerShell from the repository root):

```powershell
$env:PYTHONPATH = "src"
.\.venv\Scripts\python.exe -m track2.release_suite
```

One command runs SCN-01 to SCN-08 through the accepted demonstrations (no keys, no provider access), applies the adversarial gate (G6) and writes `EVIDENCE/s14-scenario-results.json` and `EVIDENCE/s14-scenario-summary.md`. It takes a few minutes. Run it twice: the normalized digest is the same. The UI smoke slice of SCN-01 is `python -m track2.ui_demo`; the interactive console is `python -m track2.local_run` (DEP-01).

Gates and containers:

```powershell
.\.venv\Scripts\python.exe scripts\release_gates.py --run-containers --regression-log EVIDENCE\s14-regression.log --strict
```

The gate table covers G1 to G9 (G10 and G11 are not applicable to a milestone). `--run-containers` needs Docker: it builds both `Dockerfile` targets (`api`, `ui`), verifies the non-root user, scans the layers for secrets, and scans vulnerabilities with a digest-pinned Trivy image. `--regression-log` is the log of the single-invocation regression:

```powershell
.\.venv\Scripts\python.exe -m pytest --basetemp tests/.tmp -q -p no:cacheprovider
```

`--basetemp tests/.tmp` is required (a session fixture refuses any other location). The regression takes about forty minutes and two S10 tests are timing-sensitive, so run it alone.

Container entrypoint: `python -m track2.serve` serves the deterministic API (loopback by default; a non-loopback bind needs `TRACK2_BIND_ALL=1` and `TRACK2_ACK_FIXTURE_IDENTITIES=1`; any non-deterministic mode is refused). The local fixture identities are not authentication: the reference deployment is acceptable only behind IAM-only ingress. Infrastructure is defined in `infra/terraform/` (validate only; `terraform apply` was not run). See `docs/DEPLOYMENT_GUIDE.md`, `docs/RELEASE_ASSESSMENT.md` (66 requirements: 57 proposed Verified, 9 Not met), `docs/RELEASE_NOTES.md`, `docs/PRODUCTION_READINESS_CHECKLIST.md`, `docs/DEMO_PRESENTATION.md` and `docs/SECURITY_REVIEW.md`.

Limits: fixture identities, ephemeral SQLite on one instance, single-threaded server, no managed secrets or tracing export, hosted CI unverified until the run actually executes, no E4 or E5. S14-C1 was independently reviewed and accepted by the owner on 2026-12-17 as a qualified deterministic milestone (the overall S14 release and deployment obligations remain open). Final-candidate regression: 2332 collected, 2331 passed, 1 failed (an S13 AppTest timeout, F-08; the isolated S13 UI suite passed, 12 tests); criterion 8 and G2 are QUALIFIED_ACCEPTED, not PASS.

## Public demonstration profile (Streamlit Community Cloud, not yet deployed)

`cloud/streamlit_app.py` is a free-hosting entry point for the reviewer UI. Each visitor gets a private, temporary deterministic runtime in one process: submit a synthetic incident, see the agents plan it, have a simulated viewer refused, approve it, and read the verification and audit results. No credentials, secrets, paid services, or real infrastructure. It has been run locally only. From the repository root:

```powershell
.\.venv\Scripts\python.exe -m streamlit run cloud/streamlit_app.py --server.address 127.0.0.1
```

Deployment settings and the steps that remain are in [docs/DEPLOYMENT_GUIDE.md](docs/DEPLOYMENT_GUIDE.md) section 8.
