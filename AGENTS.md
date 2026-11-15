# AGENTS.md: working contract for coding agents and contributors

This file is the operating contract for any agent (Claude, Codex, Copilot, or a human) working in this repository. It is authoritative for **how** work is done. **What** is built is defined in `docs/`.

## 1. Project

Module 11, Track 2: Enterprise Agentic Operations Platform. Course scope: "AI Operations Automation Platform (Power Automate + agents)". Track 2 is standalone and must not depend on or change another Module 11 track.

## 2. Authoritative documents

Read these before changing anything. If they conflict, the higher level wins, and the conflict must be reported to the owner, not silently resolved.

1. **The original Module 11 course screenshot**, when it is in the repository. Until then, the owner-supplied transcription in `docs/REQUIREMENTS.md` section 1 (tier 1, `CR-`) stands in for it and is not independently source-verified (Q-01).
2. **Owner-approved architecture and security invariants**: the quoted direction, ADR topics, and review decisions in `docs/REQUIREMENTS.md` sections 2.1 and 2.2 (the `AD-` table in 2.3 is a restatement).
3. **S01 requirements and engineering SOP**: `docs/REQUIREMENTS.md` tier 3 and `docs/DEFINITION_OF_DONE.md`. These are Builder-authored and become authoritative after independent Reviewer assessment and recommendation and explicit owner acceptance of the S01 baseline.
4. **Accepted implementation detail**, subordinate to levels 1 to 3 (S01 baseline accepted by the owner on 2026-11-12): the decision text of `docs/adr/ADR-001.md` to `ADR-012.md`, `docs/ARCHITECTURE.md`, `docs/REQUIREMENTS_TRACEABILITY.md`, and `docs/IMPLEMENTATION_PLAN.md`. Items marked **proposed** are not owner-approved choices.
5. `docs/PROJECT_STATUS.md` (current state, not a source of requirements).

An ADR detail never overrides an approved direction, and a proposal is never silently promoted into an accepted decision. Never reconstruct course requirements from memory. If an authoritative input is missing, stop and ask the owner.

## 3. Roles

- **Owner** (the project owner) approves story briefs, scope changes, ADR changes, dependency additions, cloud resources, live provider use, and commits.
- **Builder** implements one story within its brief and ends with a Builder report. The Builder never declares acceptance.
- **Reviewer** independently assesses the candidate against the Definition of Done and recommends ACCEPT, ACCEPT WITH CONDITIONS, or REJECT. The owner makes the final acceptance decision. A Reviewer recommendation does not independently authorize acceptance, ADR promotion, privileged operations, or publication.

## 4. Story discipline

- Work on exactly one story (S01 to S14) at a time, in the approved order in `docs/IMPLEMENTATION_PLAN.md`.
- Start with a read-only preflight: repository root, branch, HEAD, clean working tree, and the inputs the brief names.
- Write only the files the story brief authorizes.
- Do not merge, split, reorder, or rename stories without owner approval.
- Do not weaken a requirement, acceptance criterion, test, or security control to make something pass. Tightening is allowed and must be recorded.
- A change to an owner-approved direction needs the owner's approval. A change to an accepted ADR needs a superseding ADR approved by the owner. A new or changed ADR is Proposed until the Reviewer independently accepts it and the owner explicitly authorizes promotion to Accepted. The twelve S01 ADRs were Accepted on 2026-11-12 under that rule.

## 5. Git

- No commit, push, branch creation, reset, rebase, or history rewrite unless the story brief authorizes it.
- Report `git status` at the end of every story.

## 6. Filesystem and secrets

- Read and write only inside the repository root.
- No temporary files outside the root. No following symlinks or junctions outside the root.
- Do not read credential stores, other tracks, other repositories, or private directories.
- Never read, print, or commit secrets. Local secrets go only in git-ignored files (`.env`, `.streamlit/secrets.toml`). Commit only `.env.example` with placeholder values.
- Local evidence and logs go under the git-ignored `EVIDENCE/` folder.
- The original Module 11 course image is authoritative source evidence. When the owner supplies it, preserve it unmodified in the repository (location set by the owner) and never edit, re-encode, or overwrite it.

## 7. Dependencies, cloud, and providers

- No dependency installation without owner approval. Dependencies are pinned in a lockfile.
- No cloud resources and no live provider calls (Vertex AI, Power Automate, GCP services, external MCP servers) without owner approval for that story and a live authorization record (ADR-009).
- Deterministic mode must keep working with no keys after every change.

## 8. Engineering rules (summary of the ADRs)

1. The application owns workflow state, authorization, tenant isolation, policy, and approvals (ADR-003, ADR-005).
2. LLM outputs, retrieved content, tool and MCP results, and Power Automate callbacks are untrusted data. They never grant authority (ADR-004, ADR-007, ADR-008, ADR-002).
3. Every action with an external side effect, including every compensation action, needs independent human approval bound to the exact plan or compensation plan, tenant, target, action, and expiry, and is dispatched with its own idempotency key. Action targets are checked for tenant ownership and allowed scope before policy and before dispatch (ADR-005, ADR-003).
4. Five bounded agents, least tool authority, no shell, arbitrary HTTP, or code execution tools (ADR-006).
5. Provider SDKs only in `adapters/live/`. Adapters chosen only in the composition root (ADR-001, ADR-009).
6. Streamlit is presentation only and talks to the API through the typed client (ADR-011).
7. OpenTelemetry for tracing, redaction everywhere, mode label everywhere (ADR-010, ADR-009).
8. Least-privilege, reproducible, release-gated deployment (ADR-012).

## 9. Evidence honesty

- Use the evidence classes E0 to E5 in `docs/DEFINITION_OF_DONE.md`.
- Never describe deterministic results as live, deployed, or production-tested.
- Never invent evidence. "Not done" or "Not met" with a reason is an allowed and honest status.
- E4 and E5 evidence needs independently checkable provider-side identifiers and timestamps.
- Only a release that passes G1 to G11, including live-provider (G10) and deployed-operation (G11) verification, may be called production-ready. Any other release is a deterministic milestone and says so.

## 10. Builder report (end of every story)

- A. Baseline and scope
- B. Files created or modified
- C. Architecture and ADR coverage
- D. Requirements and story traceability
- E. Security and dual-mode coverage
- F. Verification performed
- G. Remaining risks and questions
- H. Git status and explicit no-commit confirmation (unless a commit was authorized)

Then stop and wait for the Reviewer.
