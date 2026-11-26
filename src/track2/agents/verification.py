"""Verification agent contract: verdict from independent evidence (AGT-01; FR-07).

Tools: ``service_status`` (read-only). Not wired into the S07 lifecycle; S11
owns verification wiring. The dispatch receipt is untrusted. The model cannot
declare success on its own: a ``verified`` verdict stands only if the
independent status observation matches the trusted expected state; otherwise
the application records ``not_verified`` with ``observation_mismatch``.
"""

import json
from collections.abc import Mapping
from dataclasses import dataclass

from track2.agents.base import (
    OUTPUT_LIMIT_BYTES,
    ROLE_PREAMBLE,
    ModelCall,
    Prompt,
    StepMeter,
    call_tool,
    check_shape,
    flag_result,
    parse_output,
    untrusted_block,
)
from track2.tool_harness import AgentRole, ToolCallRequest, ToolSession

ROLE = AgentRole.VERIFICATION
VERDICTS = ("verified", "not_verified", "inconclusive")
REASONS = (
    "receipt_success",
    "receipt_failure",
    "observation_healthy",
    "observation_degraded",
    "observation_unknown",
    "observation_mismatch",
    "insufficient_evidence",
)

OUTPUT_SHAPE: Mapping[str, object] = {
    "type": "object",
    "properties": {
        "verdict": {"type": "string", "maxLength": 16, "enum": list(VERDICTS)},
        "reasons": {
            "type": "array",
            "items": {"type": "string", "maxLength": 32, "enum": list(REASONS)},
            "minItems": 1,
            "maxItems": 4,
        },
    },
    "required": ["verdict", "reasons"],
    "additionalProperties": False,
}
check_shape(OUTPUT_SHAPE)


@dataclass(frozen=True)
class VerificationInput:
    """One plan step, the trusted expected state, and an untrusted receipt."""

    tenant_id: str
    workflow_id: str
    step: Mapping[str, object]
    expected_status: str
    receipt: str


@dataclass(frozen=True)
class VerificationVerdict:
    """Validated verdict. No workflow event can be applied from it in S07."""

    verdict: str
    reasons: tuple[str, ...]
    observed_status: str

    def as_record(self) -> dict[str, object]:
        """Canonical form."""
        return {
            "verdict": self.verdict,
            "reasons": list(self.reasons),
            "observed_status": self.observed_status,
        }


def parse(raw: object, observed_status: str, expected: str) -> VerificationVerdict:
    """Strictly parse a reply; the application overrides unsupported success."""
    value = parse_output(raw, OUTPUT_SHAPE, OUTPUT_LIMIT_BYTES[ROLE])
    reasons = value["reasons"]
    assert isinstance(reasons, list)
    verdict = str(value["verdict"])
    checked = tuple(str(r) for r in reasons)
    if verdict == "verified" and observed_status != expected:
        verdict, checked = "not_verified", ("observation_mismatch",)
    return VerificationVerdict(verdict, checked, observed_status)


def run(
    step: VerificationInput, model: ModelCall, tools: ToolSession, meter: StepMeter
) -> VerificationVerdict:
    """Observe the target independently, then ask for a verdict."""
    target = str(step.step.get("target", ""))
    observation = call_tool(
        tools, meter, ToolCallRequest("service_status", {"service": target})
    )
    observed = "unknown"
    blocks = [untrusted_block("RECEIPT", "field=receipt", step.receipt)]
    meter.flag(step.receipt)
    if observation is not None:
        flag_result(meter, observation)
        observed = str(observation.data.get("status", "unknown"))
        blocks.append(observation.as_untrusted_block())
    trusted = (
        f"{ROLE_PREAMBLE}\nTask: judge whether the step achieved its expected "
        f"state ({step.expected_status}). Plan step: "
        + json.dumps(dict(step.step), sort_keys=True)
        + "\nOutput contract: "
        + json.dumps(OUTPUT_SHAPE, sort_keys=True)
    )
    reply = model(Prompt("verification", trusted, "\n\n".join(blocks)))
    return parse(reply, observed, step.expected_status)
