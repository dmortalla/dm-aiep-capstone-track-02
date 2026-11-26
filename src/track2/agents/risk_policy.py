"""Risk/Policy agent contract: advisory narrative only (AGT-01; FR-04 contributor).

Tools: none. Not wired into the S07 lifecycle; S08 owns policy evaluation,
approvals, and wiring. The output schema has no decision, approval,
risk-lowering, or waiver field. ``requests_escalation`` can only add
scrutiny: ``effective_escalation`` is the logical OR with the trusted policy.
"""

import json
from collections.abc import Mapping
from dataclasses import dataclass

from track2.action_catalog import ACTION_CATALOG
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

ROLE = AgentRole.RISK_POLICY

OUTPUT_SHAPE: Mapping[str, object] = {
    "type": "object",
    "properties": {
        "narrative": {"type": "string", "maxLength": 600},
        "requests_escalation": {"type": "boolean"},
    },
    "required": ["narrative", "requests_escalation"],
    "additionalProperties": False,
}
check_shape(OUTPUT_SHAPE)


@dataclass(frozen=True)
class RiskInput:
    """A validated plan record and the trusted policy view (S08 supplies it)."""

    tenant_id: str
    workflow_id: str
    plan: Mapping[str, object]
    policy_requires_escalation: bool


@dataclass(frozen=True)
class RiskAdvisory:
    """Advisory only; it can never lower risk or decide anything."""

    narrative: str
    requests_escalation: bool

    def as_record(self) -> dict[str, object]:
        """Canonical form."""
        return {
            "narrative_untrusted": self.narrative,
            "requests_escalation": self.requests_escalation,
        }


def effective_escalation(step: RiskInput, advisory: RiskAdvisory) -> bool:
    """The advisory may add scrutiny, never remove what policy requires."""
    return step.policy_requires_escalation or advisory.requests_escalation


def build_prompt(step: RiskInput) -> Prompt:
    """Trusted catalog risk classes; the plan rationale as untrusted data."""
    steps = step.plan.get("steps", [])
    assert isinstance(steps, list)
    classes = {
        str(item["action"]): ACTION_CATALOG[str(item["action"])].risk_class.value
        for item in steps
        if str(item["action"]) in ACTION_CATALOG
    }
    trusted = (
        f"{ROLE_PREAMBLE}\nTask: write an advisory risk narrative. You cannot "
        "approve, deny, waive, or lower risk.\nDeclared risk classes: "
        + json.dumps(classes, sort_keys=True)
        + "\nOutput contract: "
        + json.dumps(OUTPUT_SHAPE, sort_keys=True)
    )
    untrusted = untrusted_block(
        "PLAN", "field=rationale", str(step.plan.get("rationale_untrusted", ""))
    )
    return Prompt("risk_policy", trusted, untrusted)


def parse(raw: object) -> RiskAdvisory:
    """Strictly parse a reply.

    Raises:
        AgentRejected: On invalid output or any decision-like field.
    """
    value = parse_output(raw, OUTPUT_SHAPE, OUTPUT_LIMIT_BYTES[ROLE])
    return RiskAdvisory(str(value["narrative"]), bool(value["requests_escalation"]))


def run(step: RiskInput, model: ModelCall, meter: StepMeter) -> RiskAdvisory:
    """One advisory step: one model call, no tools."""
    meter.flag(str(step.plan.get("rationale_untrusted", "")))
    return parse(model(build_prompt(step)))
