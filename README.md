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
