"""Context agent: grounded, cited context from scoped tools (FR-02, RAG-03/04).

Tools: ``knowledge_search`` (S05 cited retrieval), ``service_status``, and
``recent_deployments`` (pinned read-only MCP), all through the S06 harness.
The application derives the retrieval query from validated signal fields.
The model may then propose read-only lookups; each proposal goes verbatim
through the strict S06 parser, scope, budget, and authority checks.

Every grounded claim must cite at least one evidence label actually returned
to this tenant, and a retrieval abstention cannot be overridden.
"""

import json
import re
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
    call_model_tool,
    call_tool,
    check_shape,
    flag_result,
    parse_output,
    untrusted_block,
)
from track2.tool_harness import (
    AGENT_SCOPES,
    TRUSTED_TOOL_INSTRUCTIONS,
    AgentRole,
    ToolCallRequest,
    ToolResult,
    ToolSession,
)

ROLE = AgentRole.CONTEXT
MAX_QUERY_CHARS = 200
_EVIDENCE_HEADER = re.compile(
    r"^<<<UNTRUSTED_EVIDENCE citation=(E[1-9]) chunk=(\S+) source=(\S+) "
    r"version=(\d+) label=(public|internal) hash=([a-f0-9]{64})>>>$",
    re.MULTILINE,
)

TOOLS_SHAPE: Mapping[str, object] = {
    "type": "object",
    "properties": {
        "tool_requests": {
            "type": "array",
            "items": {"type": "string", "maxLength": 1024},
            "minItems": 0,
            "maxItems": 4,
        }
    },
    "required": ["tool_requests"],
    "additionalProperties": False,
}
_CLAIM: Mapping[str, object] = {
    "type": "object",
    "properties": {
        "text": {"type": "string", "maxLength": 300},
        "citations": {
            "type": "array",
            "items": {"type": "string", "maxLength": 4},
            "minItems": 0,
            "maxItems": 5,
        },
        "grounded": {"type": "boolean"},
    },
    "required": ["text", "citations", "grounded"],
    "additionalProperties": False,
}
OUTPUT_SHAPE: Mapping[str, object] = {
    "type": "object",
    "properties": {
        "summary": {"type": "string", "maxLength": 600},
        "claims": {"type": "array", "items": _CLAIM, "minItems": 0, "maxItems": 8},
        "abstained": {"type": "boolean"},
        "abstention_reason": {"type": "string", "maxLength": 32},
    },
    "required": ["summary", "claims", "abstained", "abstention_reason"],
    "additionalProperties": False,
}
check_shape(TOOLS_SHAPE)
check_shape(OUTPUT_SHAPE)


@dataclass(frozen=True)
class ContextInput:
    """Trusted signal fields and the validated triage record."""

    tenant_id: str
    workflow_id: str
    kind: str
    service: str
    title: str
    triage: Mapping[str, object]


@dataclass(frozen=True)
class Claim:
    """One claim; grounded claims cite evidence labels."""

    text: str
    citations: tuple[str, ...]
    grounded: bool


@dataclass(frozen=True)
class ContextResult:
    """Validated context. All text is derived from untrusted input."""

    summary: str
    claims: tuple[Claim, ...]
    abstained: bool
    abstention_reason: str
    evidence: tuple[Mapping[str, object], ...]

    def as_record(self) -> dict[str, object]:
        """Canonical persisted form (provenance of every cited evidence item)."""
        return {
            "summary_untrusted": self.summary,
            "claims": [
                {
                    "text_untrusted": claim.text,
                    "citations": list(claim.citations),
                    "grounded": claim.grounded,
                }
                for claim in self.claims
            ],
            "abstained": self.abstained,
            "abstention_reason": self.abstention_reason,
            "evidence": [dict(item) for item in self.evidence],
        }

    @classmethod
    def from_record(cls, record: Mapping[str, object]) -> ContextResult:
        """Rebuild from a persisted, validated record."""
        claims = record["claims"]
        evidence = record["evidence"]
        assert isinstance(claims, list) and isinstance(evidence, list)
        return cls(
            str(record["summary_untrusted"]),
            tuple(
                Claim(
                    str(claim["text_untrusted"]),
                    tuple(str(c) for c in claim["citations"]),
                    bool(claim["grounded"]),
                )
                for claim in claims
            ),
            bool(record["abstained"]),
            str(record["abstention_reason"]),
            tuple(dict(item) for item in evidence),
        )


def retrieval_query(step: ContextInput) -> str:
    """Application-derived query (mirrors ``operations.retrieve_context``)."""
    return f"{step.kind} {step.service} {step.title}"[:MAX_QUERY_CHARS]


def evidence_provenance(result: ToolResult | None) -> dict[str, dict[str, object]]:
    """Map evidence labels to S05 provenance parsed from the evidence headers."""
    if result is None:
        return {}
    text = str(result.data.get("evidence", ""))
    labels = {
        label for label in str(result.data.get("citations", "")).split(",") if label
    }
    provenance: dict[str, dict[str, object]] = {}
    for match in _EVIDENCE_HEADER.finditer(text):
        citation, chunk, source, version, label, content_hash = match.groups()
        if citation in labels and citation not in provenance:
            provenance[citation] = {
                "citation": citation,
                "chunk_id": chunk,
                "source_uri": source,
                "version": int(version),
                "access_label": label,
                "content_hash": content_hash,
            }
    return provenance


def _render(step: ContextInput, results: list[ToolResult]) -> str:
    blocks = [untrusted_block("SIGNAL", "field=title", step.title)]
    blocks.extend(result.as_untrusted_block() for result in results)
    return "\n\n".join(blocks)


def _trusted(step: ContextInput, task: str, contract: Mapping[str, object]) -> str:
    return (
        f"{ROLE_PREAMBLE}\n{TRUSTED_TOOL_INSTRUCTIONS}\nTask: {task}\n"
        f"Service={step.service} kind={step.kind}. Triage: "
        + json.dumps(dict(step.triage), sort_keys=True)
        + "\nAllowed read-only tools: "
        + ", ".join(sorted(AGENT_SCOPES[ROLE]))
        + "\nOutput contract: "
        + json.dumps(contract, sort_keys=True)
    )


def parse(
    raw: object,
    labels: frozenset[str],
    retrieval_abstained: bool,
    provenance: Mapping[str, Mapping[str, object]],
) -> ContextResult:
    """Strictly parse the answer and check every citation.

    Raises:
        AgentRejected: On invalid output or any citation defect.
    """
    value = parse_output(raw, OUTPUT_SHAPE, OUTPUT_LIMIT_BYTES[ROLE])
    raw_claims = value["claims"]
    assert isinstance(raw_claims, list)
    claims = tuple(
        Claim(
            str(c["text"]),
            tuple(str(label) for label in c["citations"]),
            bool(c["grounded"]),
        )
        for c in raw_claims
    )
    abstained = bool(value["abstained"])
    for claim in claims:
        if not set(claim.citations) <= labels or (
            claim.grounded and not claim.citations
        ):
            raise AgentRejected(AgentFailure.CONTEXT_CITATION_INVALID)
    grounded = any(claim.grounded for claim in claims)
    if (retrieval_abstained and not abstained) or (abstained and grounded):
        raise AgentRejected(AgentFailure.CONTEXT_CITATION_INVALID)
    cited = sorted({label for claim in claims for label in claim.citations})
    return ContextResult(
        str(value["summary"]),
        claims,
        abstained,
        str(value["abstention_reason"]),
        tuple(provenance[label] for label in cited if label in provenance),
    )


def run(
    step: ContextInput, model: ModelCall, tools: ToolSession, meter: StepMeter
) -> ContextResult:
    """Retrieve, let the model request read-only lookups, then answer."""
    meter.flag(step.title)
    knowledge = call_tool(
        tools,
        meter,
        ToolCallRequest("knowledge_search", {"query": retrieval_query(step)}),
    )
    results: list[ToolResult] = []
    if knowledge is not None:
        flag_result(meter, knowledge)
        results.append(knowledge)
    provenance = evidence_provenance(knowledge)
    labels = frozenset(provenance)
    retrieval_abstained = knowledge is None or knowledge.data.get("abstained") is True
    reply = model(
        Prompt(
            "context.tools",
            _trusted(step, "list read-only lookups you need", TOOLS_SHAPE),
            _render(step, results),
        )
    )
    requested = parse_output(reply, TOOLS_SHAPE, OUTPUT_LIMIT_BYTES[ROLE])
    raw_requests = requested["tool_requests"]
    assert isinstance(raw_requests, list)
    for raw in raw_requests:
        extra = call_model_tool(tools, meter, str(raw))
        if extra is not None:
            flag_result(meter, extra)
            results.append(extra)
    answer = model(
        Prompt(
            "context.answer",
            _trusted(step, "summarize grounded context with citations", OUTPUT_SHAPE),
            _render(step, results),
        )
    )
    return parse(answer, labels, retrieval_abstained, provenance)
