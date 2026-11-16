"""Run a small deterministic, non-dispatching contract scenario."""

import json
from dataclasses import asdict
from pathlib import Path

from track2.composition import Runtime, compose
from track2.contracts import (
    ActionId,
    AgentInput,
    AuditRecord,
    Mode,
    ScenarioResult,
    Signal,
)
from track2.domain import build_plan


def run(output: Path, *, runtime: Runtime | None = None) -> bool:
    if runtime is None:
        runtime = compose()
    if runtime.mode is not Mode.DETERMINISTIC:
        raise ValueError("Live mode is not implemented")
    request = AgentInput(Signal("fixture-1", "fixture-tenant", "fixture signal"))
    plan = build_plan(runtime.model, request)
    result = ScenarioResult(
        "s02_catalog_fixture", plan.actions == (ActionId.NO_ACTION,), runtime.mode
    )
    audit = AuditRecord(runtime.mode, "fixture_completed")
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(
        json.dumps(
            {
                "mode": runtime.mode,
                "results": [asdict(result)],
                "audit": [asdict(audit)],
            },
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )
    print(
        f"mode={runtime.mode} scenario={result.scenario} {'PASS' if result.passed else 'FAIL'}"
    )
    return result.passed


if __name__ == "__main__":
    raise SystemExit(0 if run(Path("EVIDENCE/s02-results.json")) else 1)
