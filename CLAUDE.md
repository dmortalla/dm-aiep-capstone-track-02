# CLAUDE.md

Instructions for Claude Code in this repository.

**`AGENTS.md` is the authoritative working contract.** Read it first and follow it. This file only adds Claude-specific notes and must not contradict it. If the two ever differ, `AGENTS.md` wins and the difference must be reported.

## Before any change

1. Read `AGENTS.md`, then the documents it lists in section 2.
2. Run the read-only preflight from `AGENTS.md` section 4.
3. Confirm which story you are on and which files its brief authorizes.

## Claude-specific notes

- Do not use subagents, background agents, or web research unless the owner's brief asks for them.
- Do not create `SKILL.md` or other agent configuration files unless a story brief authorizes it and an actual skill contract justifies it.
- Do not run commands that install packages, call cloud or model providers, or change Git history unless the brief authorizes them (`AGENTS.md` sections 5 and 7).
- Keep scratch work inside the repository root, in a git-ignored location, and remove it before the Builder report.
- When in doubt about scope, stop and ask the owner rather than guess.

## Useful commands

None yet. Build, test, lint, and run commands are added in S02, when the runtime exists.
