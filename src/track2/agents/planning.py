"""Planning agent: propose a plan from the reviewed catalog (FR-03, AGT-01).

Tools: none. The catalog is given as trusted **data**, never as a tool. This
module only parses the reply into a ``PlanProposal``; catalog membership,
parameters, and target resolution are judged by ``track2.action_catalog`` in
the orchestrator, against the authoritative tenant inventory.
"""

import json
from collections.abc import Mapping
from dataclasses import dataclass

from track2.action_catalog import (
    CATALOG_VERSION,
    MAX_PLAN_STEPS,
    PlanProposal,
    PlanStep,
    catalog_as_data,
    parameter_union_schema,
)
from track2.agents.base import (
    OUTPUT_LIMIT_BYTES,
    ROLE_PREAMBLE,
    ModelCall,
    Prompt,
    StepMeter,
    check_shape,
    parse_output,
    untrusted_block,
)
from track2.tool_harness import AgentRole

ROLE = AgentRole.PLANNING

_STEP: Mapping[str, object] = {
    "type": "object",
    "properties": {
        "step_id": {"type": "string", "maxLength": 2},
        "action": {"type": "string", "maxLength": 48},
        "target": {"type": "string", "maxLength": 64},
        "parameters": parameter_union_schema(),
    },
    "required": ["step_id", "action", "target", "parameters"],
    "additionalProperties": False,
}
OUTPUT_SHAPE: Mapping[str, object] = {
    "type": "object",
    "properties": {
        "steps": {
            "type": "array",
            "items": _STEP,
            "minItems": 1,
            "maxItems": MAX_PLAN_STEPS,
        },
        "rationale": {"type": "string", "maxLength": 600},
    },
    "required": ["steps", "rationale"],
    "additionalProperties": False,
}
check_shape(OUTPUT_SHAPE)


@dataclass(frozen=True)
class PlanningInput:
    """Trusted signal fields and the validated triage and context records."""

    tenant_id: str
    workflow_id: str
    service: str
    title: str
    triage: Mapping[str, object]
    context: Mapping[str, object]


def build_prompt(step: PlanningInput) -> Prompt:
    """Catalog and triage as trusted data; context-derived text as untrusted."""
    trusted = (
        f"{ROLE_PREAMBLE}\nTask: propose at most {MAX_PLAN_STEPS} plan steps using "
        f"only catalog actions ({CATALOG_VERSION}). Targets are resource IDs.\n"
        f"Signal service={step.service}. Triage: "
        + json.dumps(dict(step.triage), sort_keys=True)
        + "\nCatalog (data, not tools): "
        + json.dumps(catalog_as_data(), sort_keys=True)
        + "\nOutput contract: "
        + json.dumps(OUTPUT_SHAPE, sort_keys=True)
    )
    claims = step.context.get("claims", [])
    assert isinstance(claims, list)
    blocks = [
        untrusted_block("SIGNAL", "field=title", step.title),
        untrusted_block(
            "CONTEXT", "field=summary", str(step.context.get("summary_untrusted", ""))
        ),
    ]
    blocks.extend(
        untrusted_block("CONTEXT", f"field=claim{number}", str(claim["text_untrusted"]))
        for number, claim in enumerate(claims, 1)
    )
    return Prompt("planning", trusted, "\n\n".join(blocks))


def parse(raw: object) -> PlanProposal:
    """Strictly parse a reply into an (unvalidated) proposal.

    Raises:
        AgentRejected: On invalid or forged output.
    """
    value = parse_output(raw, OUTPUT_SHAPE, OUTPUT_LIMIT_BYTES[ROLE])
    steps = value["steps"]
    assert isinstance(steps, list)
    return PlanProposal(
        tuple(
            PlanStep(
                str(item["step_id"]),
                str(item["action"]),
                str(item["target"]),
                dict(item["parameters"]),
            )
            for item in steps
        ),
        str(value["rationale"]),
    )


def run(step: PlanningInput, model: ModelCall, meter: StepMeter) -> PlanProposal:
    """One planning step: one model call, no tools."""
    meter.flag(step.title)
    meter.flag(str(step.context.get("summary_untrusted", "")))
    return parse(model(build_prompt(step)))
