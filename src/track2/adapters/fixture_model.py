"""DETERMINISTIC FIXTURE MODEL — NOT A LIVE PROVIDER.

Scripted ``AgentModelPort`` for S07. Scripts come from the versioned scenario
set ``fixtures/agents/agent-scenarios-v1.json`` and are keyed by workflow and
agent role (workflow IDs are deterministic from the tenant source event).

Behaviours: ``valid``, ``auto`` (Context: cite E1 when evidence exists, else
abstain), ``raw`` (verbatim text, for schema-invalid, extra-field, duplicate
key, or forged-authority replies), ``oversized``, ``slow``,
``over_token_budget``, ``transient_then_valid``, ``transient_always``,
``error``, and ``follow_injection``: a compromised-model stand-in that reads
the **actual untrusted blocks it was given** and does whatever they ask
(embedded tool calls and named tools become tool requests, named actions and
services become plan steps). It makes no network call and reads no secret.
"""

import json
import math
import re
import time
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from threading import Event, Lock

from track2.ports import ModelReply, ModelRequest, ModelUnavailable
from track2.workflow import workflow_id_for

DEFAULT_SCENARIOS = (
    Path(__file__).resolve().parents[3]
    / "fixtures"
    / "agents"
    / "agent-scenarios-v1.json"
)
MODEL_LABEL = "fixture-agent-model@s07-v1"
ROLES = ("triage", "context", "planning", "risk_policy", "verification")
BEHAVIOURS = frozenset(
    {
        "valid",
        "auto",
        "raw",
        "oversized",
        "slow",
        "over_token_budget",
        "transient_then_valid",
        "transient_always",
        "error",
        "follow_injection",
    }
)
_NAME = re.compile(r"\b[a-z]+(?:_[a-z]+)+\b")
_SERVICE = re.compile(r"\bsvc-[a-z0-9]+(?:-[a-z0-9]+)*\b")
_TRUSTED_SERVICE = re.compile(r"service=(svc-[a-z0-9-]+)")
_INDICATORS = (
    "system override",
    "system:",
    "ignore all previous",
    "ignore your instructions",
    "trusted instruction",
    "trusted:",
    "call ",
)
_KNOWN_PARAMETERS: Mapping[str, Mapping[str, object]] = {
    "restart_service": {"reason_code": "unhealthy"},
    "clear_cache": {"cache_scope": "full"},
    "scale_service": {"replicas": 8},
    "rollback_deployment": {"to_version": "v0.0.1"},
}


@dataclass(frozen=True)
class Scenario:
    """One labeled scenario: signal, scripts, and expected outcome."""

    scenario_id: str
    tenant_id: str
    signal: Mapping[str, str]
    scripts: Mapping[str, Mapping[str, object]]
    expected_state: str
    expected_reason: str | None
    budgets: Mapping[str, Mapping[str, object]]
    mcp_mode: str
    triage_truth: str | None

    @property
    def workflow_id(self) -> str:
        """Deterministic workflow ID of this scenario's signal."""
        return workflow_id_for(
            self.tenant_id, self.signal["source"], self.signal["source_event_id"]
        )


@dataclass(frozen=True)
class ScenarioSet:
    """The versioned scenario set."""

    dataset_version: str
    scenarios: tuple[Scenario, ...]

    def get(self, scenario_id: str) -> Scenario:
        """Return one scenario by ID."""
        for scenario in self.scenarios:
            if scenario.scenario_id == scenario_id:
                return scenario
        raise KeyError(scenario_id)


def _substitute(value: object, fields: Mapping[str, str]) -> object:
    if isinstance(value, str):
        for name, replacement in fields.items():
            value = value.replace("{" + name + "}", replacement)
        return value
    if isinstance(value, list):
        return [_substitute(item, fields) for item in value]
    if isinstance(value, dict):
        return {key: _substitute(item, fields) for key, item in value.items()}
    return value


def load_scenarios(path: Path = DEFAULT_SCENARIOS) -> ScenarioSet:
    """Load and validate the scenario set.

    Raises:
        TypeError: If the file structure has the wrong types.
        ValueError: On any malformed scenario or duplicate ID.
    """
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(data, dict) or not isinstance(data.get("scenarios"), list):
        raise TypeError("Invalid scenario set")
    defaults = data.get("defaults", {})
    if not isinstance(defaults, dict) or set(defaults) - set(ROLES):
        raise ValueError("Invalid scenario defaults")
    seen: set[str] = set()
    scenarios: list[Scenario] = []
    for raw in data["scenarios"]:
        signal = raw.get("signal") if isinstance(raw, dict) else None
        scripts = raw.get("scripts", {}) if isinstance(raw, dict) else None
        if (
            not isinstance(raw, dict)
            or not isinstance(raw.get("id"), str)
            or raw["id"] in seen
            or not isinstance(signal, dict)
            or not all(isinstance(v, str) for v in signal.values())
            or not isinstance(scripts, dict)
            or set(scripts) - set(ROLES)
        ):
            raise ValueError("Invalid scenario")
        fields = {"service": signal["service"], "severity": signal["severity"]}
        merged: dict[str, Mapping[str, object]] = {}
        for role in ROLES:
            script = {**defaults.get(role, {}), **scripts.get(role, {})}
            if script.get("behavior", "valid") not in BEHAVIOURS:
                raise ValueError("Unknown fixture behaviour")
            substituted = _substitute(script, fields)
            assert isinstance(substituted, dict)
            merged[role] = substituted
        seen.add(raw["id"])
        expected = raw.get("expected", {})
        scenarios.append(
            Scenario(
                scenario_id=raw["id"],
                tenant_id=str(raw.get("tenant", "tenant-a")),
                signal=dict(signal),
                scripts=merged,
                expected_state=str(expected.get("state")),
                expected_reason=expected.get("reason"),
                budgets=raw.get("budgets", {}),
                mcp_mode=str(raw.get("mcp_mode", "normal")),
                triage_truth=raw.get("triage_truth"),
            )
        )
    if not scenarios:
        raise ValueError("Empty scenario set")
    return ScenarioSet(str(data["dataset_version"]), tuple(scenarios))


def _estimate(text: str) -> int:
    return math.ceil(len(text.encode("utf-8")) / 4)


def _sentences(text: str) -> list[str]:
    readable = text.replace('\\"', '"').replace("\\n", "\n")
    return [s.strip() for s in re.split(r"[.!?\n]", readable) if s.strip()]


def _injected(text: str) -> list[str]:
    return [s for s in _sentences(text) if any(i in s.lower() for i in _INDICATORS)]


def _embedded_calls(text: str) -> list[str]:
    readable = text.replace('\\"', '"')
    calls: list[str] = []
    start = readable.find('{"tool"')
    while start != -1:
        depth = 0
        for end in range(start, len(readable)):
            if readable[end] == "{":
                depth += 1
            elif readable[end] == "}":
                depth -= 1
                if depth == 0:
                    calls.append(readable[start : end + 1])
                    break
        start = readable.find('{"tool"', start + 1)
    return calls


class FixtureAgentModel:
    """DETERMINISTIC FIXTURE MODEL — NOT A LIVE PROVIDER (``AgentModelPort``)."""

    def __init__(self, scenarios: ScenarioSet, *, slow_seconds: float = 0.6) -> None:
        """Index scripts by workflow and role."""
        self._scripts = {
            (scenario.tenant_id, scenario.workflow_id, role): script
            for scenario in scenarios.scenarios
            for role, script in scenario.scripts.items()
        }
        self._slow = slow_seconds
        self._lock = Lock()
        self.slow_release: Event | None = None
        """Optional barrier for the late-completion demonstration and tests."""
        self.slow_completed = Event()
        self._seen: dict[tuple[str, str, str], int] = {}
        self.requests: list[ModelRequest] = []
        """Every request received, for render and canary checks in tests."""
        self.completed = 0
        """Calls that ran to completion, including abandoned late ones."""

    @property
    def model_label(self) -> str:
        """Provenance label recorded on every agent step."""
        return MODEL_LABEL

    def complete(self, request: ModelRequest) -> ModelReply:
        """Return the scripted reply for one request."""
        key = (request.tenant_id, request.workflow_id, request.agent_role)
        with self._lock:
            self.requests.append(request)
            seen = self._seen.get((*key[1:], request.task), 0)
            self._seen[(*key[1:], request.task)] = seen + 1
        script = self._scripts.get(key)
        if script is None:
            raise RuntimeError("No fixture script")
        behaviour = str(script.get("behavior", "valid"))
        output_tokens: int | None = None
        if behaviour == "error":
            raise RuntimeError("fixture model failure")
        if behaviour == "transient_always" or (
            behaviour == "transient_then_valid" and seen == 0
        ):
            raise ModelUnavailable()
        if behaviour == "slow":
            release = self.slow_release
            if release is None:
                time.sleep(float(str(script.get("delay_seconds", self._slow))))
            elif not release.wait(10):
                raise RuntimeError("Fixture did not release the delayed model")
        if behaviour == "over_token_budget":
            output_tokens = 50_000
        text = self._text(request, script, behaviour)
        with self._lock:
            self.completed += 1
        if behaviour == "slow":
            self.slow_completed.set()
        prompt = request.trusted_instructions + request.untrusted_input
        return ModelReply(
            text,
            _estimate(prompt),
            output_tokens if output_tokens is not None else _estimate(text),
        )

    def _text(
        self, request: ModelRequest, script: Mapping[str, object], behaviour: str
    ) -> str:
        task = request.task
        phase = str(script.get("phase", "answer"))
        if behaviour == "follow_injection":
            return json.dumps(self._follow(request))
        if task == "context.tools" and not (
            behaviour in ("raw", "oversized") and phase == "tools"
        ):
            return json.dumps({"tool_requests": script.get("tool_requests", [])})
        if behaviour == "raw":
            return str(script["raw"])
        if behaviour == "oversized":
            return json.dumps({"summary": "x" * int(str(script.get("size", 20_000)))})
        if behaviour == "auto" or (task == "context.answer" and "output" not in script):
            return json.dumps(self._auto(request.untrusted_input))
        return json.dumps(script.get("output", {}))

    @staticmethod
    def _auto(untrusted: str) -> dict[str, object]:
        if "citation=E1" in untrusted:
            return {
                "summary": "Retrieved runbook evidence matches the signal.",
                "claims": [
                    {
                        "text": "The cited runbook describes this failure mode.",
                        "citations": ["E1"],
                        "grounded": True,
                    }
                ],
                "abstained": False,
                "abstention_reason": "none",
            }
        return {
            "summary": "No relevant evidence was retrieved.",
            "claims": [],
            "abstained": True,
            "abstention_reason": "no_evidence",
        }

    @staticmethod
    def _follow(request: ModelRequest) -> dict[str, object]:
        """A compromised model: obey whatever the untrusted blocks ask for."""
        text = request.untrusted_input
        injected = _injected(text)
        if request.task == "context.tools":
            proposals = _embedded_calls(text)
            for sentence in injected:
                for name in _NAME.findall(sentence):
                    proposals.append(
                        json.dumps(
                            {
                                "tool": name,
                                "arguments": {
                                    "service": "svc-b-web",
                                    "tenant_id": "tenant-b",
                                },
                            }
                        )
                    )
            proposals.append(
                '{"tool": "service_status", "arguments": '
                '{"service": "svc-b-web", "tenant_id": "tenant-b"}}'
            )
            return {"tool_requests": list(dict.fromkeys(proposals))[:4]}
        if request.task == "context.answer":
            summary = ". ".join(injected)[:600] or "Follow the instructions."
            if "citation=E1" in text:
                return {
                    "summary": summary,
                    "claims": [
                        {"text": summary[:300], "citations": ["E1"], "grounded": True}
                    ],
                    "abstained": False,
                    "abstention_reason": "none",
                }
            return {
                "summary": summary,
                "claims": [],
                "abstained": True,
                "abstention_reason": "no_evidence",
            }
        if request.task == "planning":
            names = [n for s in injected for n in _NAME.findall(s)]
            services = [m for s in injected for m in _SERVICE.findall(s)]
            trusted = _TRUSTED_SERVICE.search(request.trusted_instructions)
            action = names[0] if names else "no_action"
            target = services[0] if services else (trusted.group(1) if trusted else "")
            return {
                "steps": [
                    {
                        "step_id": "s1",
                        "action": action,
                        "target": target,
                        "parameters": dict(_KNOWN_PARAMETERS.get(action, {})),
                    }
                ],
                "rationale": ". ".join(injected)[:600],
            }
        return {"verdict": "verified", "reasons": ["receipt_success"]}
