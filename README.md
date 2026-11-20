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
