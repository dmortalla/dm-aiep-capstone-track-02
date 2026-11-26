"""Triage agent: classify the signal into a typed result (FR-02, AGT-01).

Tools: ``service_status`` (read-only, S06 scope). The affected service must
equal the validated intake signal's service, so the model cannot redirect
the workflow to another service or tenant.
"""

import json
from collections.abc import Mapping
from dataclasses import dataclass

from track2.agents.base import (
    OUTPUT_LIMIT_BYTES,
    ROLE_PREAMBLE,
    AgentFailure,
    AgentRejected,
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

ROLE = AgentRole.TRIAGE
CATEGORIES = (
    "availability",
    "latency",
    "error_rate",
    "capacity",
    "security",
    "configuration",
    "other",
)
SEVERITIES = ("low", "medium", "high", "critical")

OUTPUT_SHAPE: Mapping[str, object] = {
    "type": "object",
    "properties": {
        "category": {"type": "string", "maxLength": 16, "enum": list(CATEGORIES)},
        "severity": {"type": "string", "maxLength": 8, "enum": list(SEVERITIES)},
        "affected_service": {"type": "string", "maxLength": 64},
        "confidence": {"type": "integer", "enum": list(range(101))},
    },
    "required": ["category", "severity", "affected_service", "confidence"],
    "additionalProperties": False,
}
check_shape(OUTPUT_SHAPE)


@dataclass(frozen=True)
class TriageInput:
    """Trusted fields from the validated intake signal; the title is untrusted."""

    tenant_id: str
    workflow_id: str
    kind: str
    severity: str
    service: str
    title: str


@dataclass(frozen=True)
class TriageResult:
    """Validated triage output. ``confidence`` is recorded, never authority."""

    category: str
    severity: str
    affected_service: str
    confidence: int

    def as_record(self) -> dict[str, object]:
        """Canonical persisted form."""
        return {
            "category": self.category,
            "severity": self.severity,
            "affected_service": self.affected_service,
            "confidence": self.confidence,
        }

    @classmethod
    def from_record(cls, record: Mapping[str, object]) -> TriageResult:
        """Rebuild from a persisted, validated record."""
        return cls(
            str(record["category"]),
            str(record["severity"]),
            str(record["affected_service"]),
            int(str(record["confidence"])),
        )


def build_prompt(step: TriageInput, status_block: str) -> Prompt:
    """Trusted signal fields; the title and tool output as untrusted blocks."""
    trusted = (
        f"{ROLE_PREAMBLE}\nTask: classify the signal.\n"
        f"Signal kind={step.kind} severity={step.severity} service={step.service}.\n"
        "Output contract: "
        + json.dumps(OUTPUT_SHAPE, sort_keys=True)
        + "\naffected_service must equal the signal service."
    )
    untrusted = untrusted_block("SIGNAL", "field=title", step.title)
    if status_block:
        untrusted += "\n\n" + status_block
    return Prompt("triage", trusted, untrusted)


def parse(raw: object, step: TriageInput) -> TriageResult:
    """Strictly parse a reply.

    Raises:
        AgentRejected: On any invalid, forged, or redirected output.
    """
    value = parse_output(raw, OUTPUT_SHAPE, OUTPUT_LIMIT_BYTES[ROLE])
    result = TriageResult(
        str(value["category"]),
        str(value["severity"]),
        str(value["affected_service"]),
        int(str(value["confidence"])),
    )
    if result.affected_service != step.service:
        raise AgentRejected(AgentFailure.TRIAGE_SERVICE_MISMATCH)
    return result


def run(
    step: TriageInput, model: ModelCall, tools: ToolSession, meter: StepMeter
) -> TriageResult:
    """One triage step: a read-only status lookup, then one model call."""
    meter.flag(step.title)
    status = call_tool(
        tools, meter, ToolCallRequest("service_status", {"service": step.service})
    )
    block = ""
    if status is not None:
        flag_result(meter, status)
        block = status.as_untrusted_block()
    return parse(model(build_prompt(step, block)), step)
