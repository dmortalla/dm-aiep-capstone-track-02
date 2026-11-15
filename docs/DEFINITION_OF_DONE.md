# Definition of Done

This applies to every story (S01 to S14) and to every release. An independent Reviewer assesses each story and recommends acceptance; the owner explicitly accepts the S01 baseline. The Builder never declares its own story accepted.

## Evidence classes

Every requirement in [REQUIREMENTS.md](REQUIREMENTS.md) names the minimum evidence class needed to mark it **Verified**. A higher class can stand in for a lower one. A lower class never stands in for a higher one.

| Class | Name | What counts | What does not count |
|---|---|---|---|
| E0 | Design | A reviewed document, ADR, or diagram in this repository | Any claim that something works |
| E1 | Static | A passing lint, type check, scan, IaC validate or plan, or build, with the command and its output | A config file that was never run |
| E2 | Deterministic test | An automated test that runs in deterministic mode with no keys or provider network access, passing in CI or with a reproducible local command | A test that was skipped, quarantined, or marked expected to fail |
| E3 | Reviewer-executable | A documented command a reviewer runs on a clean checkout that produces the stated result (for example the scenario suite, the evaluation report, the local deployment) | Results that only the Builder ran |
| E4 | Live-provider | A recorded run against a real provider in authorized live mode that carries the independently checkable identifiers listed below | Deterministic or simulated results, a run without a live authorization record, or a redacted trace or results file that has no provider-side identifier |
| E5 | Deployed | Verification against a deployed GCP environment that carries the independently checkable identifiers listed below | A deployment that was planned but not applied |

### What E4 and E5 evidence must contain

E4 and E5 evidence is only as good as the reviewer's ability to check it against the provider's own records. Each E4 or E5 evidence record must contain:

1. The provider and the account, project, tenant, or environment it ran in. Names may be redacted only if the owner can still resolve them.
2. For each live call, flow run, or deployment step that the claim rests on, a **provider-generated identifier** that can be looked up in the provider's own console, run history, or logs, with the **provider-recorded timestamp** in UTC. Examples: a Vertex AI request or operation ID, a Cloud Logging or Cloud Audit Logs entry ID, a Power Automate flow ID and run ID from its run history, a deployed service revision ID and image digest, and a deployment timestamp from the provider's logs.
3. The live authorization record ID and the audit entries for its creation (E4), and the version control commit hash of the code that ran.
4. The command or procedure used, the mode label (`mode=live`), and the redacted results.
5. The date and the name of the person who ran it.

Evidence that lacks item 2 is recorded as E2 at most (if it was a simulated run) or is not accepted.

### Rules

1. A requirement is **Verified** only when its evidence exists in the repository (or the evidence index points to it) and the Reviewer accepted it.
2. Deterministic evidence is labeled deterministic everywhere it appears. It is never described as live, deployed, or production-tested.
3. If live (E4) or deployed (E5) evidence is not produced, the deliverables say so plainly, the affected requirements are recorded as Not met with that reason, and the release is a deterministic milestone only (see release classes). Inventing evidence is never allowed.
4. Evidence must not contain secrets, real credentials, or personal data.
5. Local evidence and logs under `EVIDENCE/` are git-ignored (see `.gitignore`). Evidence that the Reviewer needs is summarized in a committed evidence index created in S12 and S14, with secrets removed.

## Status vocabulary

Used in [PROJECT_STATUS.md](PROJECT_STATUS.md) and [REQUIREMENTS_TRACEABILITY.md](REQUIREMENTS_TRACEABILITY.md):

| Status | Meaning |
|---|---|
| Planned | Specified, no implementation. Valid for story progress only, and never at a release assessment. |
| In progress | Work started in the owning story |
| Implemented | Code and tests exist, not yet reviewed |
| Verified | Required evidence class exists and the Reviewer accepted it |
| Not met | Could not be done or evidenced. The reason must be stated. |

At any **release assessment** every requirement must be recorded as Verified, or explicitly Not met with a reason. No requirement may be left as Planned, In progress, or Implemented at release assessment.

At a **deterministic milestone** assessment, a requirement that is not implemented yet is explicitly classified **"Not met — not yet implemented"**, and it is never left silently as Planned. A requirement that is implemented but lacks the evidence class it needs is classified Not met with that reason. This changes nothing for the full production-ready release, which cannot carry any Not met requirement.

## Story-level Definition of Done

A story is ready for review when all of the following are true:

1. **Scope.** Only files in the story's authorized scope changed, and Git status shows nothing else.
2. **Contracts.** The requirements the story owns (traceability matrix) have their acceptance tests, and each test ID matches the matrix. Where a requirement or scenario is sliced across stories, this story delivers its own slice.
3. **Tests.** Lint, type check, and all tests pass in deterministic mode with no keys. No test was skipped, deleted, or weakened to get a pass.
4. **Security.** No secrets in code, config, logs, or fixtures. Authorization, tenant isolation, target-resource checks, HITL, and untrusted-content rules (ADR-004, ADR-005) are not weakened. New external calls go through a port and adapter.
5. **Boundaries.** Architecture boundary tests pass (UI imports, agent imports, mode selection only in the composition root).
6. **Dual mode.** New behavior works in deterministic mode. Live-mode behavior, if any, is opt-in, bounded, and fails closed (ADR-009).
7. **Docs.** ARCHITECTURE, REQUIREMENTS, TRACEABILITY, and PROJECT_STATUS are updated to match. Any change to an owner-approved direction needs the owner's approval, and any change to an accepted ADR needs a superseding ADR.
8. **Evidence.** Each requirement moved to Implemented lists its evidence. Nothing is marked Verified by the Builder.
9. **Report.** The Builder report states baseline, files changed, verification run, remaining risks, and Git status, and confirms no commit was made unless the owner authorized one.

## Release classes

There are two release classes. Every release is labeled with exactly one of them, and the label must match the evidence.

### Deterministic milestone release

An intermediate engineering release, allowed at any point after a story is accepted.

- It must pass every release gate that applies at that point (G1 to G9, with G9 only once infrastructure code exists).
- Its evidence is limited to E0 to E3, and the release notes must say so.
- Its release notes must state: "Deterministic milestone. Not live-verified. Not deployed. Not production-ready." and list every requirement that is Not met, with unimplemented requirements classified "Not met — not yet implemented".
- It must never be described as production-ready, live-tested, or deployed.

### Full production-ready release

The only release that may be called production-ready. It is assessed at the end of S14 and needs all of the following:

1. All release gates G1 to G11 pass on the release candidate commit. G10 (live-provider verification, E4) and G11 (deployed-operation verification, E5) are **blocking**.
2. The deterministic scenario suite (SCN-01 to SCN-08) passes from a clean checkout using only README instructions (E3).
3. The evaluation report (EVAL-02) is generated from a real run and meets the thresholds set in S12.
4. The adversarial acceptance gate (G6, see the mapping below) passes with zero unapproved actions.
5. All seven course deliverables (CR-D1 to CR-D7) exist, and each links to its evidence.
6. The production readiness checklist (GOV-01) has a status and an evidence link, or a Not met reason, for every item.
7. Every requirement is recorded as Verified, or explicitly Not met with a reason. A Not met requirement prevents the full production-ready label. The release may then proceed only as a deterministic milestone, with the Not met list in its release notes.
8. No Critical or High findings remain open from the security review, unless the owner has accepted the risk in writing.

No release path bypasses G10 and G11 for the full production-ready label.

## Adversarial acceptance gate (G6): mapping to existing IDs

The adversarial acceptance suite is a rerun of existing requirement tests and scenarios against the release candidate. It adds no new acceptance machinery.

| Adversarial case | Existing IDs rerun |
|---|---|
| Prompt injection (direct, retrieved, tool or MCP output) | SCN-03, SEC-05, RAG-04, MCP-03 |
| Cross-tenant access, including cross-tenant action targets | SCN-04, SEC-02, RAG-02 |
| Privilege escalation, self-approval, machine-principal approval | SEC-03, SEC-04, FR-05, SCN-07 |
| Hostile or invalid LLM output | SCN-07, FR-03, FR-04, AGT-03 |
| Callback forgery and replay | PA-02, SCN-05, REL-03 |
| Duplicate signal and replayed dispatch or compensation | SCN-05, FR-06, REL-06 |
| False success without verification | SCN-06, FR-07 |
| Unauthorized live mode, forged or modified live authorization record | SCN-08, DM-02, DM-04 |
| Secret exposure | SEC-06 (a to d), SEC-07 |

## Release gates

| Gate | Milestone release | Full production-ready release | Evidence | Requirement |
|---|---|---|---|---|
| G1 Lint, format, type check | Blocking | Blocking | E1 | DEP-04 |
| G2 Unit and integration tests | Blocking | Blocking | E2 | DEP-04 |
| G3 Architecture boundary tests | Blocking | Blocking | E2 | UI-01, AGT-02, DM-01, PA-01 |
| G4 Deterministic scenario suite SCN-01 to SCN-08 (those completed so far) | Blocking | Blocking, all eight | E2, E3 | FR-10 |
| G5 Evaluation thresholds | Blocking once S12 exists | Blocking | E2 | EVAL-01, RAG-05 |
| G6 Prompt-injection and adversarial gate (zero unapproved actions) | Blocking once the relevant stories exist | Blocking | E2 | SEC-05, MCP-03, and the mapping above |
| G7 Secret scan and dependency vulnerability scan | Blocking | Blocking | E1 | SEC-06, SEC-08 |
| G8 Container build and image scan | Blocking once S14 containers exist | Blocking | E1 | DEP-02 |
| G9 IaC validate and least-privilege policy check | Blocking once infrastructure code exists | Blocking | E1 | DEP-03 |
| G10 Live-provider verification (authorized, bounded) | Not applicable. The release is labeled "not live-verified". | **Blocking** | E4 | DM-02, PA-04 |
| G11 Deployed-operation verification | Not applicable. The release is labeled "not deployed". | **Blocking** | E5 | DEP-03, SLO-01 |
