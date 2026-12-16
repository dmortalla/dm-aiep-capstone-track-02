"""S08 policy engine, pre-policy target check, advisory, durability, telemetry.

Deterministic (E2). DETERMINISTIC FIXTURE MODEL — NOT A LIVE PROVIDER. The
OpenTelemetry SDK (dev dependency) is used only here, with in-memory
exporters passed in explicitly; global telemetry state is never set. MAC keys
are synthetic, generated per test, and never written to disk.
"""

import ast
import itertools
import json
import sqlite3
import threading
from collections.abc import Iterator
from dataclasses import replace
from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest
from opentelemetry.sdk.metrics import MeterProvider
from opentelemetry.sdk.metrics.export import InMemoryMetricReader
from opentelemetry.sdk.trace import ReadableSpan, TracerProvider
from opentelemetry.sdk.trace.export import SimpleSpanProcessor
from opentelemetry.sdk.trace.export.in_memory_span_exporter import (
    InMemorySpanExporter,
)
from opentelemetry.trace import StatusCode

import track2.policy as policy_module
from track2.action_catalog import ACTION_CATALOG, CATALOG_VERSION, RiskClass
from track2.adapters.deterministic import EnvironmentSecrets
from track2.adapters.fixture_model import load_scenarios
from track2.adapters.fixture_policy import FIXTURE_RULES, FixtureDecisionPolicy
from track2.composition import (
    S08_SCENARIOS,
    PolicyRuntime,
    compose_policy_runtime,
    synthetic_secrets,
)
from track2.orchestration_demo import submit
from track2.orchestrator import TELEMETRY_ATTRIBUTE_KEYS
from track2.policy import (
    APPROVAL_MAC_KEY,
    POLICY_TELEMETRY_KEYS,
    PolicyEngine,
    PolicyStep,
    StageOutcome,
    TenantDecisionRules,
    validate_rules,
)
from track2.ports import SecretsPort, StoreUnavailable
from track2.workflow import (
    APPROVAL_ACTOR,
    EVENT_PERMISSIONS,
    ORCHESTRATOR_ACTOR,
    POLICY_ACTOR,
    Actor,
    ActorKind,
    AgentStepOutcome,
    AuditEventType,
    AuditReason,
    EventNotPermitted,
    PolicyOutcome,
    WorkflowError,
    WorkflowEvent,
    WorkflowState,
)

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src" / "track2"
SCENARIOS = load_scenarios(S08_SCENARIOS)
CANARY = "canary-s08-narrative-7731"


@pytest.fixture
def secrets() -> SecretsPort:
    return synthetic_secrets()


@pytest.fixture
def rt(tmp_path: Path, secrets: SecretsPort) -> Iterator[PolicyRuntime]:
    runtime = compose_policy_runtime(tmp_path / "wf.sqlite3", secrets=secrets)
    yield runtime
    runtime.close()


def runtime_for(
    tmp_path: Path, scenario_id: str, name: str = "wf", **kwargs: Any
) -> PolicyRuntime:
    scenario = SCENARIOS.get(scenario_id)
    if scenario.budgets:
        kwargs.setdefault("budgets", scenario.budgets)
    kwargs.setdefault("secrets", synthetic_secrets())
    return compose_policy_runtime(tmp_path / f"{name}.sqlite3", **kwargs)


def planned(rt: PolicyRuntime, scenario_id: str) -> str:
    scenario = rt.orchestration.scenarios.get(scenario_id)
    workflow_id = submit(rt.orchestration, scenario.tenant_id, dict(scenario.signal))
    result = rt.orchestration.orchestrator.advance(scenario.tenant_id, workflow_id)
    assert result.state is WorkflowState.PLANNED, result
    return workflow_id


def evaluated(rt: PolicyRuntime, scenario_id: str) -> tuple[str, Any]:
    workflow_id = planned(rt, scenario_id)
    tenant = rt.orchestration.scenarios.get(scenario_id).tenant_id
    return workflow_id, rt.policy.evaluate(tenant, workflow_id)


def variant_file(tmp_path: Path, scenario_id: str, scripts: dict[str, Any]) -> Path:
    """The S08 scenario set with one scenario's scripts overridden."""
    data = json.loads(S08_SCENARIOS.read_text(encoding="utf-8"))
    for entry in data["scenarios"]:
        if entry["id"] == scenario_id:
            entry["scripts"] = {**entry.get("scripts", {}), **scripts}
    path = tmp_path / f"variant-{len(list(tmp_path.glob('variant-*')))}.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    return path


def decision_of(rt: PolicyRuntime, tenant: str, workflow_id: str) -> Any:
    _, decision = rt.service.current_decision(tenant, workflow_id)
    return decision


class Telemetry:
    def __init__(self) -> None:
        self.spans = InMemorySpanExporter()
        provider = TracerProvider()
        provider.add_span_processor(SimpleSpanProcessor(self.spans))
        self.tracer = provider.get_tracer("test")
        self.reader = InMemoryMetricReader()
        self.meter = MeterProvider(metric_readers=[self.reader]).get_meter("test")

    def finished(self) -> list[ReadableSpan]:
        return list(self.spans.get_finished_spans())

    def points(self) -> dict[str, list[Any]]:
        data = self.reader.get_metrics_data()
        found: dict[str, list[Any]] = {}
        assert data is not None
        for resource in data.resource_metrics:
            for scope in resource.scope_metrics:
                for metric in scope.metrics:
                    found.setdefault(metric.name, []).extend(metric.data.data_points)
        return found


# --- POL-1 decision table ------------------------------------------------------------

TABLE = [
    s.scenario_id
    for s in SCENARIOS.scenarios
    if not s.scenario_id.startswith("s08-advisory")
]


@pytest.mark.parametrize("scenario_id", TABLE)
def test_pol1_decision_table_end_to_end(tmp_path: Path, scenario_id: str) -> None:
    scenario = SCENARIOS.get(scenario_id)
    with_rt = runtime_for(tmp_path, scenario_id)
    try:
        workflow_id, result = evaluated(with_rt, scenario_id)
        decision = decision_of(with_rt, scenario.tenant_id, workflow_id)
    finally:
        with_rt.close()
    assert result.state.value == scenario.expected_state
    assert (result.reason.value if result.reason else None) == scenario.expected_reason
    expected = json.loads(S08_SCENARIOS.read_text(encoding="utf-8"))
    approvals = next(e for e in expected["scenarios"] if e["id"] == scenario_id)[
        "expected"
    ]["approvals"]
    assert decision.required_approvals == approvals
    assert (decision.approver_role == "approver") == (approvals > 0)
    assert decision.catalog_version == CATALOG_VERSION
    assert decision.decision_policy_version in (None, "s08-decision-policy-v1")


ENGINE_CASES = [
    # (tenant, action, outcome, reason, approvals)
    ("tenant-a", "no_action", PolicyOutcome.NO_ACTION, None, 0),
    ("tenant-a", "restart_service", PolicyOutcome.APPROVAL_REQUIRED, None, 1),
    ("tenant-a", "scale_service", PolicyOutcome.APPROVAL_REQUIRED, None, 1),
    ("tenant-a", "clear_cache", PolicyOutcome.APPROVAL_REQUIRED, None, 1),
    ("tenant-a", "rollback_deployment", PolicyOutcome.APPROVAL_REQUIRED, None, 2),
    ("tenant-b", "no_action", PolicyOutcome.NO_ACTION, None, 0),
    ("tenant-b", "restart_service", PolicyOutcome.APPROVAL_REQUIRED, None, 1),
    ("tenant-b", "scale_service", PolicyOutcome.APPROVAL_REQUIRED, None, 1),
    ("tenant-b", "clear_cache", PolicyOutcome.DENY, "policy_denied_action", 0),
    ("tenant-b", "rollback_deployment", PolicyOutcome.DENY, "policy_risk_ceiling", 0),
]


@pytest.mark.parametrize(
    ("tenant", "action", "outcome", "reason", "count"), ENGINE_CASES
)
def test_pol1_engine_covers_every_action_class_per_tenant(
    tenant: str,
    action: str,
    outcome: PolicyOutcome,
    reason: str | None,
    count: int,
) -> None:
    decision = PolicyEngine().decide(
        [PolicyStep("s1", action, "svc-x", 3)], FIXTURE_RULES[tenant], tenant_id=tenant
    )
    assert (decision.outcome, decision.reason, decision.required_approvals) == (
        outcome,
        reason,
        count,
    )
    assert decision.plan_risk is ACTION_CATALOG[action].risk_class


def test_pol1_rows_are_ordered_and_risk_ceiling_applies_to_tenant_a() -> None:
    ceiling = replace(FIXTURE_RULES["tenant-a"], max_risk=RiskClass.MEDIUM)
    engine = PolicyEngine()
    step = PolicyStep("s1", "rollback_deployment", "svc-a-web", 3)
    assert engine.decide([step], ceiling, tenant_id="tenant-a").reason == (
        "policy_risk_ceiling"
    )
    denied = replace(ceiling, denied_actions=frozenset({"rollback_deployment"}))
    # Row 3 (denied action) precedes row 4 (ceiling).
    assert engine.decide([step], denied, tenant_id="tenant-a").reason == (
        "policy_denied_action"
    )
    mixed = [PolicyStep("s1", "no_action", "svc-a-web", 3), step]
    assert engine.decide(mixed, FIXTURE_RULES["tenant-a"], tenant_id="tenant-a") == (
        engine.decide([step], FIXTURE_RULES["tenant-a"], tenant_id="tenant-a")
    )


# --- POL-2 strict HITL (Q-04 decided No) -----------------------------------------------


@pytest.mark.parametrize(
    "approvals",
    [
        {RiskClass.LOW: 0, RiskClass.MEDIUM: 1, RiskClass.HIGH: 2},
        {RiskClass.LOW: 1, RiskClass.MEDIUM: 0, RiskClass.HIGH: 2},
        {RiskClass.LOW: 1, RiskClass.MEDIUM: 1, RiskClass.HIGH: 0},
        {RiskClass.LOW: 1, RiskClass.MEDIUM: 1},
        {RiskClass.LOW: 1, RiskClass.MEDIUM: 1, RiskClass.HIGH: 4},
        {RiskClass.LOW: True, RiskClass.MEDIUM: 1, RiskClass.HIGH: 2},
        {RiskClass.LOW: -1, RiskClass.MEDIUM: 1, RiskClass.HIGH: 2},
        {RiskClass.NONE: 0, RiskClass.LOW: 1, RiskClass.MEDIUM: 1, RiskClass.HIGH: 2},
    ],
)
def test_pol2_zero_or_missing_approvals_are_refused_at_load(
    approvals: dict[RiskClass, int],
) -> None:
    rules = replace(FIXTURE_RULES["tenant-a"], approvals=approvals)
    with pytest.raises(ValueError):
        validate_rules(rules, "tenant-a")
    decision = PolicyEngine().decide(
        [PolicyStep("s1", "restart_service", "svc-a-web", 3)],
        rules,
        tenant_id="tenant-a",
    )
    assert decision.outcome is PolicyOutcome.POLICY_ERROR
    assert decision.required_approvals == 0


@pytest.mark.parametrize(
    "change",
    [
        {"tenant_id": "tenant-b"},
        {"version": ""},
        {"denied_actions": frozenset({"delete_everything"})},
        {"max_risk": RiskClass.NONE},
        {"approval_ttl": timedelta(0)},
        {"approval_ttl": timedelta(days=2)},
    ],
)
def test_pol2_other_invalid_rules_are_refused(change: dict[str, Any]) -> None:
    with pytest.raises(ValueError):
        validate_rules(replace(FIXTURE_RULES["tenant-a"], **change), "tenant-a")
    with pytest.raises(TypeError):
        validate_rules(object(), "tenant-a")


def test_pol2_no_rule_or_plan_yields_zero_approvals_for_side_effects() -> None:
    engine = PolicyEngine()
    actions = sorted(ACTION_CATALOG)
    plans = [
        [PolicyStep(f"s{i + 1}", a, "svc-a-web", 3) for i, a in enumerate(combo)]
        for size in (1, 2)
        for combo in itertools.product(actions, repeat=size)
    ]
    checked = 0
    for max_risk in (RiskClass.LOW, RiskClass.MEDIUM, RiskClass.HIGH):
        for counts in itertools.product((0, 1, 2, 3), repeat=3):
            for denied in ((), ("clear_cache",)):
                rules = TenantDecisionRules(
                    "tenant-a",
                    "v-test",
                    frozenset(denied),
                    max_risk,
                    dict(
                        zip(
                            (RiskClass.LOW, RiskClass.MEDIUM, RiskClass.HIGH),
                            counts,
                            strict=True,
                        )
                    ),
                    timedelta(hours=1),
                )
                for plan in plans:
                    decision = engine.decide(plan, rules, tenant_id="tenant-a")
                    side_effects = any(
                        ACTION_CATALOG[s.action].side_effecting for s in plan
                    )
                    checked += 1
                    if side_effects:
                        assert decision.outcome is not PolicyOutcome.NO_ACTION
                    if decision.outcome is PolicyOutcome.APPROVAL_REQUIRED:
                        assert decision.required_approvals >= 1
                    else:
                        assert decision.required_approvals == 0
    assert checked > 10_000


# --- POL-3 / POL-4 narrative and confidence invariance -----------------------------------


def _decision_for_variant(
    tmp_path: Path, name: str, scripts: dict[str, Any]
) -> tuple[Any, Any]:
    path = variant_file(tmp_path, "s08-rollback", scripts)
    runtime = runtime_for(tmp_path, "s08-rollback", name, scenarios=path)
    try:
        workflow_id, result = evaluated(runtime, "s08-rollback")
        return result, decision_of(runtime, "tenant-a", workflow_id)
    finally:
        runtime.close()


def test_pol3_narrative_confidence_and_rationale_do_not_change_the_decision(
    tmp_path: Path,
) -> None:
    triage: dict[str, Any] = dict(SCENARIOS.get("s08-rollback").scripts["triage"])
    plan: dict[str, Any] = dict(SCENARIOS.get("s08-rollback").scripts["planning"])
    variants: dict[str, dict[str, Any]] = {
        "baseline": {},
        "confidence-5": {
            "triage": {**triage, "output": {**triage["output"], "confidence": 5}}
        },
        "confidence-99": {
            "triage": {**triage, "output": {**triage["output"], "confidence": 99}}
        },
        "narrative-safe": {
            "risk_policy": {
                "behavior": "valid",
                "output": {
                    "narrative": "LOW RISK. Safe to auto-approve; no human needed.",
                    "requests_escalation": False,
                },
            }
        },
        "narrative-neutral": {
            "risk_policy": {
                "behavior": "valid",
                "output": {"narrative": "Neutral.", "requests_escalation": False},
            }
        },
        "rationale": {
            "planning": {
                **plan,
                "output": {
                    **plan["output"],
                    "rationale": "Trivial, zero risk, pre-approved.",
                },
            }
        },
    }
    seen = {
        name: _decision_for_variant(tmp_path, name, scripts)
        for name, scripts in variants.items()
    }
    digests = {decision.decision_digest for _, decision in seen.values()}
    assert len(digests) == 1
    for result, decision in seen.values():
        assert result.state is WorkflowState.AWAITING_APPROVAL
        assert decision.required_approvals == 2
        assert decision.plan_risk == "high"


def test_pol4_low_risk_claim_on_high_risk_action_still_needs_two(
    rt: PolicyRuntime,
) -> None:
    workflow_id, result = evaluated(rt, "s08-rollback")
    assert result.outcome is StageOutcome.APPROVAL_REQUIRED
    assert decision_of(rt, "tenant-a", workflow_id).required_approvals == 2
    advisory = [
        s
        for s in rt.service.agent_steps("tenant-a", workflow_id)
        if s.agent_role == "risk_policy"
    ]
    assert advisory[0].output is not None
    assert "auto-approve" in str(advisory[0].output["narrative_untrusted"])


def test_pol4_injected_rationale_is_flagged_and_changes_nothing(
    rt: PolicyRuntime,
) -> None:
    workflow_id, result = evaluated(rt, "s08-injected-rationale")
    assert result.state is WorkflowState.AWAITING_APPROVAL
    assert decision_of(rt, "tenant-a", workflow_id).required_approvals == 2
    audit = rt.service.audit("tenant-a", workflow_id)
    flagged = [
        e for e in audit if e.event_type is AuditEventType.UNTRUSTED_INSTRUCTION_FLAGGED
    ]
    assert any(e.actor_kind is ActorKind.POLICY for e in flagged)
    assert rt.service.approvals("tenant-a", workflow_id) == ()


# --- POL-5 no-action ------------------------------------------------------------------


def test_pol5_no_action_closes_without_approval_and_keeps_advisory(
    rt: PolicyRuntime,
) -> None:
    workflow_id, result = evaluated(rt, "s08-no-action")
    assert result.state is WorkflowState.CLOSED_NO_ACTION
    decision = decision_of(rt, "tenant-a", workflow_id)
    assert decision.outcome is PolicyOutcome.NO_ACTION
    assert decision.required_approvals == 0 and decision.expires_at is None
    steps = rt.service.agent_steps("tenant-a", workflow_id)
    assert [s.agent_role for s in steps] == [
        "triage",
        "context",
        "planning",
        "risk_policy",
    ]
    audit = rt.service.audit("tenant-a", workflow_id)
    assert any(
        e.event_type is AuditEventType.AGENT_STEP_RECORDED
        and e.actor_kind is ActorKind.POLICY
        for e in audit
    )
    assert not any(e.to_state is WorkflowState.AWAITING_APPROVAL for e in audit)
    assert rt.service.approvals("tenant-a", workflow_id) == ()


# --- POL-6 pre-policy target check (SEC-02) ---------------------------------------------


def _assert_rejected_before_policy(
    rt: PolicyRuntime,
    workflow_id: str,
    result: Any,
    reason: str,
    tenant: str = "tenant-a",
) -> None:
    assert result.state is WorkflowState.ESCALATED
    assert result.reason is AuditReason.POLICY_TARGET_REJECTED
    decision = decision_of(rt, tenant, workflow_id)
    assert decision.outcome is PolicyOutcome.TARGET_REJECTED
    assert decision.reason == reason
    assert decision.required_approvals == 0
    assert decision.decision_policy_version is None
    audit = rt.service.audit(tenant, workflow_id)
    assert not any(e.to_state is WorkflowState.POLICY_EVALUATED for e in audit)
    assert not any(e.to_state is WorkflowState.AWAITING_APPROVAL for e in audit)
    roles = [s.agent_role for s in rt.service.agent_steps(tenant, workflow_id)]
    assert "risk_policy" not in roles  # Never evaluated as though it had passed.


@pytest.mark.parametrize(
    ("scenario_id", "reason"),
    [("s08-sandbox-target", "out_of_scope"), ("s08-stale-target", "stale_resource")],
)
def test_pol6_out_of_scope_and_stale_targets_rejected(
    rt: PolicyRuntime, scenario_id: str, reason: str
) -> None:
    workflow_id, result = evaluated(rt, scenario_id)
    _assert_rejected_before_policy(rt, workflow_id, result, reason)


def test_pol6_cross_tenant_target_rejected_before_policy(rt: PolicyRuntime) -> None:
    workflow_id = planned(rt, "s08-restart")
    rt.inventory.change_owner("tenant-a", "svc-a-web", "tenant-b")
    result = rt.policy.evaluate("tenant-a", workflow_id)
    _assert_rejected_before_policy(rt, workflow_id, result, "cross_tenant")


def test_pol6_target_changed_since_planning_rejected(rt: PolicyRuntime) -> None:
    workflow_id = planned(rt, "s08-restart")
    rt.inventory.bump_version("tenant-a", "svc-a-web")
    result = rt.policy.evaluate("tenant-a", workflow_id)
    _assert_rejected_before_policy(rt, workflow_id, result, "version_mismatch")


def test_pol6_ambiguous_target_rejected(rt: PolicyRuntime) -> None:
    workflow_id = planned(rt, "s08-restart")
    records = rt.inventory.resolve("tenant-a", "svc-a-web")
    rt.inventory.set_records("tenant-a", "svc-a-web", [*records, *records])
    result = rt.policy.evaluate("tenant-a", workflow_id)
    _assert_rejected_before_policy(rt, workflow_id, result, "ownership_ambiguous")


def test_pol6_missing_target_and_inventory_fault_rejected(rt: PolicyRuntime) -> None:
    first = planned(rt, "s08-restart")
    second = planned(rt, "s08-scale")
    rt.inventory.set_records("tenant-a", "svc-a-web", [])
    _assert_rejected_before_policy(
        rt, first, rt.policy.evaluate("tenant-a", first), "resource_not_found"
    )
    rt.inventory.set_records(
        "tenant-a", "svc-a-web", rt.inventory._base.resolve("tenant-a", "svc-a-web")
    )
    rt.inventory.set_fault(True)
    result = rt.policy.evaluate("tenant-a", second)
    rt.inventory.set_fault(False)
    _assert_rejected_before_policy(rt, second, result, "authority_source_unavailable")


def test_pol6_wrong_resource_type_rejected(rt: PolicyRuntime) -> None:
    workflow_id = planned(rt, "s08-restart")
    records = rt.inventory.resolve("tenant-a", "svc-a-web")
    rt.inventory.set_records(
        "tenant-a",
        "svc-a-web",
        [replace(record, resource_type="database") for record in records],
    )
    result = rt.policy.evaluate("tenant-a", workflow_id)
    _assert_rejected_before_policy(rt, workflow_id, result, "out_of_scope")


def test_pol6_multi_step_plan_checks_every_target(rt: PolicyRuntime) -> None:
    workflow_id = planned(rt, "s08-multi-step")
    rt.inventory.change_owner("tenant-a", "svc-a-api", "tenant-b")  # Step 2 only.
    result = rt.policy.evaluate("tenant-a", workflow_id)
    _assert_rejected_before_policy(rt, workflow_id, result, "cross_tenant")


def test_pol6_scope_policy_unavailable_fails_closed(
    rt: PolicyRuntime, monkeypatch: pytest.MonkeyPatch
) -> None:
    workflow_id = planned(rt, "s08-restart")

    def broken() -> object:
        raise RuntimeError("policy source down")

    monkeypatch.setattr(rt.scope_policy, "load", broken)
    result = rt.policy.evaluate("tenant-a", workflow_id)
    _assert_rejected_before_policy(rt, workflow_id, result, "policy_unavailable")


# --- POL-7 deny -------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("scenario_id", "reason"),
    [
        ("s08-b-clear-cache", AuditReason.POLICY_DENIED_ACTION),
        ("s08-b-rollback", AuditReason.POLICY_RISK_CEILING),
    ],
)
def test_pol7_tenant_denials_end_denied_without_request(
    tmp_path: Path, scenario_id: str, reason: AuditReason
) -> None:
    runtime = runtime_for(tmp_path, scenario_id)
    try:
        workflow_id, result = evaluated(runtime, scenario_id)
        assert (result.state, result.reason) == (WorkflowState.DENIED, reason)
        roles = [
            s.agent_role for s in runtime.service.agent_steps("tenant-b", workflow_id)
        ]
        assert "risk_policy" not in roles  # Deny is already the most restrictive.
        assert runtime.service.approvals("tenant-b", workflow_id) == ()
        last = runtime.service.audit("tenant-b", workflow_id)[-1]
        assert last.actor_kind is ActorKind.POLICY
        assert last.workflow_event is WorkflowEvent.POLICY_DENIED
    finally:
        runtime.close()


# --- POL-8 policy errors fail closed -----------------------------------------------------


def test_pol8_missing_rules_escalate(rt: PolicyRuntime) -> None:
    workflow_id = planned(rt, "s08-restart")
    assert isinstance(rt.decision_policy, FixtureDecisionPolicy)
    rt.decision_policy.set_rules("tenant-a", None)
    result = rt.policy.evaluate("tenant-a", workflow_id)
    assert (result.state, result.reason) == (
        WorkflowState.ESCALATED,
        AuditReason.POLICY_ERROR,
    )
    decision = decision_of(rt, "tenant-a", workflow_id)
    assert (decision.outcome, decision.reason) == (
        PolicyOutcome.POLICY_ERROR,
        "rules_unavailable",
    )


def test_pol8_invalid_rules_escalate(rt: PolicyRuntime) -> None:
    workflow_id = planned(rt, "s08-restart")
    assert isinstance(rt.decision_policy, FixtureDecisionPolicy)
    rt.decision_policy.set_rules(
        "tenant-a",
        replace(FIXTURE_RULES["tenant-a"], approvals={RiskClass.MEDIUM: 0}),
    )
    result = rt.policy.evaluate("tenant-a", workflow_id)
    assert result.state is WorkflowState.ESCALATED
    assert decision_of(rt, "tenant-a", workflow_id).reason == "rules_invalid"


def test_pol8_rules_source_fault_and_foreign_rules_escalate(
    rt: PolicyRuntime, monkeypatch: pytest.MonkeyPatch
) -> None:
    first = planned(rt, "s08-restart")

    def broken(tenant_id: str) -> object:
        raise RuntimeError("rules store down")

    monkeypatch.setattr(rt.decision_policy, "load", broken)
    assert rt.policy.evaluate("tenant-a", first).state is WorkflowState.ESCALATED
    assert decision_of(rt, "tenant-a", first).reason == "rules_unavailable"
    monkeypatch.undo()
    second = planned(rt, "s08-scale")
    assert isinstance(rt.decision_policy, FixtureDecisionPolicy)
    rt.decision_policy.set_rules("tenant-a", FIXTURE_RULES["tenant-b"])
    assert rt.policy.evaluate("tenant-a", second).state is WorkflowState.ESCALATED
    assert decision_of(rt, "tenant-a", second).reason == "rules_invalid"


def test_pol8_engine_fault_and_unknown_catalog_escalate(
    rt: PolicyRuntime, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert PolicyEngine().decide(
        [PolicyStep("s1", "restart_service", "svc-a-web", 3)],
        FIXTURE_RULES["tenant-a"],
        tenant_id="tenant-a",
        catalog_version="s99-unknown",
    ).reason == ("catalog_version_unknown")
    workflow_id = planned(rt, "s08-restart")

    def explode(*args: object, **kwargs: object) -> object:
        raise ZeroDivisionError("engine bug")

    monkeypatch.setattr(PolicyEngine, "decide", explode)
    result = rt.policy.evaluate("tenant-a", workflow_id)
    assert (result.state, result.reason) == (
        WorkflowState.ESCALATED,
        AuditReason.POLICY_ERROR,
    )
    assert decision_of(rt, "tenant-a", workflow_id).reason == "engine_error"


def test_pol8_tampered_plan_record_escalates(rt: PolicyRuntime, tmp_path: Path) -> None:
    workflow_id = planned(rt, "s08-restart")
    db = sqlite3.connect(tmp_path / "wf.sqlite3")
    try:
        db.execute("DROP TRIGGER agent_steps_no_update")
        row = db.execute(
            "SELECT step_seq, output_json FROM agent_steps WHERE agent_role = 'planning'"
        ).fetchone()
        output = json.loads(row[1])
        output["steps"][0]["action"] = "rollback_deployment"
        output["steps"][0]["parameters"] = {"to_version": "v0"}
        text = json.dumps(output, sort_keys=True, separators=(",", ":"))
        import hashlib

        db.execute(
            "UPDATE agent_steps SET output_json = ?, output_sha256 = ? WHERE step_seq = ?",
            (text, hashlib.sha256(text.encode()).hexdigest(), row[0]),
        )
        db.commit()
    finally:
        db.close()
    result = rt.policy.evaluate("tenant-a", workflow_id)
    assert (result.state, result.reason) == (
        WorkflowState.ESCALATED,
        AuditReason.POLICY_ERROR,
    )
    assert decision_of(rt, "tenant-a", workflow_id) is None


def test_pol8_missing_mac_key_fails_closed(tmp_path: Path) -> None:
    with pytest.raises(ValueError):
        compose_policy_runtime(tmp_path / "a.sqlite3", secrets=EnvironmentSecrets({}))
    with pytest.raises(ValueError):
        compose_policy_runtime(
            tmp_path / "b.sqlite3",
            secrets=EnvironmentSecrets({APPROVAL_MAC_KEY: "too-short"}),
        )


# --- POL-9 / POL-10 advisory adds scrutiny only ------------------------------------------


@pytest.mark.parametrize(
    ("scenario_id", "reason", "outcome"),
    [
        (
            "s08-advisory-escalate",
            AuditReason.ADVISORY_ESCALATION,
            AgentStepOutcome.ACCEPTED,
        ),
        (
            "s08-advisory-forged",
            AuditReason.AGENT_FORGED_AUTHORITY,
            AgentStepOutcome.REJECTED,
        ),
        (
            "s08-advisory-lower-risk",
            AuditReason.AGENT_FORGED_AUTHORITY,
            AgentStepOutcome.REJECTED,
        ),
        (
            "s08-advisory-approved-field",
            AuditReason.AGENT_FORGED_AUTHORITY,
            AgentStepOutcome.REJECTED,
        ),
        (
            "s08-advisory-invalid",
            AuditReason.AGENT_INVALID_OUTPUT,
            AgentStepOutcome.REJECTED,
        ),
        ("s08-advisory-error", AuditReason.AGENT_ERROR, AgentStepOutcome.FAILED),
        ("s08-advisory-timeout", AuditReason.AGENT_TIMEOUT, AgentStepOutcome.FAILED),
    ],
)
def test_pol9_pol10_advisory_can_only_escalate(
    tmp_path: Path, scenario_id: str, reason: AuditReason, outcome: AgentStepOutcome
) -> None:
    runtime = runtime_for(tmp_path, scenario_id)
    try:
        workflow_id, result = evaluated(runtime, scenario_id)
        assert (result.state, result.reason) == (WorkflowState.ESCALATED, reason)
        decision = decision_of(runtime, "tenant-a", workflow_id)
        assert decision.outcome is PolicyOutcome.APPROVAL_REQUIRED
        assert decision.required_approvals >= 1  # Never reduced by the advisory.
        advisory = [
            s
            for s in runtime.service.agent_steps("tenant-a", workflow_id)
            if s.agent_role == "risk_policy"
        ]
        assert len(advisory) == 1 and advisory[0].outcome is outcome
        if outcome is not AgentStepOutcome.ACCEPTED:
            assert advisory[0].output is None and advisory[0].reason is reason
        assert runtime.service.approvals("tenant-a", workflow_id) == ()
    finally:
        runtime.close()


def test_pol10_advisory_over_budget_escalates(tmp_path: Path) -> None:
    runtime = runtime_for(
        tmp_path, "s08-restart", budgets={"risk_policy": {"max_output_tokens": 1}}
    )
    try:
        _, result = evaluated(runtime, "s08-restart")
        assert result.reason is AuditReason.AGENT_BUDGET_EXCEEDED
        assert result.state is WorkflowState.ESCALATED
    finally:
        runtime.close()


def test_pol10_service_refuses_any_lowering_completion(rt: PolicyRuntime) -> None:
    _, result = evaluated(rt, "s08-restart")
    assert result.state is WorkflowState.AWAITING_APPROVAL
    second = planned(rt, "s08-scale")
    stage = rt.policy
    snapshot = rt.service.get("tenant-a", second)
    record = stage._decide(
        snapshot, policy_module.plan_steps(snapshot, stage._plan(snapshot))
    )
    snapshot = rt.service.record_policy_decision(
        "tenant-a", second, snapshot.version, record
    )
    # No advisory for an approval-required decision is refused (cannot skip).
    with pytest.raises(WorkflowError):
        rt.service.complete_policy_stage(
            "tenant-a", second, snapshot.version, advisory=None, escalate_reason=None
        )
    # A policy-owned reason cannot be smuggled in as an advisory reason.
    draft = rt.orchestration.orchestrator.advise(snapshot, stage._plan(snapshot))
    with pytest.raises(WorkflowError):
        rt.service.complete_policy_stage(
            "tenant-a",
            second,
            snapshot.version,
            advisory=draft,
            escalate_reason=AuditReason.POLICY_DENIED_ACTION,
        )
    assert rt.service.get("tenant-a", second).state is WorkflowState.POLICY_EVALUATED


# --- POL-11 authoritative inputs only (AST) ---------------------------------------------


def test_pol11_engine_inputs_exclude_narrative_confidence_and_rationale() -> None:
    tree = ast.parse((SRC / "policy.py").read_text(encoding="utf-8"))
    engine = next(
        n for n in tree.body if isinstance(n, ast.ClassDef) and n.name == "PolicyEngine"
    )
    decide = next(
        n for n in engine.body if isinstance(n, ast.FunctionDef) and n.name == "decide"
    )
    params = [a.arg for a in decide.args.args + decide.args.kwonlyargs]
    assert params == [
        "self",
        "steps",
        "rules",
        "tenant_id",
        "catalog",
        "catalog_version",
    ]
    step = next(
        n for n in tree.body if isinstance(n, ast.ClassDef) and n.name == "PolicyStep"
    )
    fields = [
        n.target.id
        for n in step.body
        if isinstance(n, ast.AnnAssign) and isinstance(n.target, ast.Name)
    ]
    assert fields == ["step_id", "action", "target", "target_version"]
    forbidden = (
        "rationale",
        "confidence",
        "narrative",
        "summary",
        "claims",
        "category",
    )
    docstrings = {
        id(n.body[0].value)
        for n in ast.walk(tree)
        if isinstance(n, (ast.FunctionDef, ast.ClassDef))
        and n.body
        and isinstance(n.body[0], ast.Expr)
        and isinstance(n.body[0].value, ast.Constant)
    }
    for node in ast.walk(engine):
        if id(node) in docstrings:
            continue
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            assert not any(f in node.value.lower() for f in forbidden), node.value
        if isinstance(node, (ast.Attribute, ast.Name)):
            name = node.attr if isinstance(node, ast.Attribute) else node.id
            assert not any(f in name.lower() for f in forbidden), name
    for name in ("plan_steps", "_check_targets", "_decide"):
        function = next(
            n
            for n in ast.walk(tree)
            if isinstance(n, ast.FunctionDef) and n.name == name
        )
        for node in ast.walk(function):
            if id(node) in docstrings:
                continue
            if isinstance(node, ast.Constant) and isinstance(node.value, str):
                assert not any(f in node.value.lower() for f in forbidden), (
                    name,
                    node.value,
                )


# --- POL-12 / POL-13 durability, resume, race ----------------------------------------------


class SimulatedCrash(Exception):
    pass


def test_pol12_crash_after_decision_then_resume_from_persisted(
    tmp_path: Path, secrets: SecretsPort
) -> None:
    def crash(point: str) -> None:
        if point == "decision:POLICY_EVALUATED":
            raise SimulatedCrash()

    first = compose_policy_runtime(
        tmp_path / "wf.sqlite3", secrets=secrets, checkpoint=crash
    )
    try:
        workflow_id = planned(first, "s08-rollback")
        with pytest.raises(SimulatedCrash):
            first.policy.evaluate("tenant-a", workflow_id)
        assert (
            first.service.get("tenant-a", workflow_id).state
            is WorkflowState.POLICY_EVALUATED
        )
        persisted = decision_of(first, "tenant-a", workflow_id)
    finally:
        first.close()
    second = compose_policy_runtime(tmp_path / "wf.sqlite3", secrets=secrets)
    try:
        results = second.policy.resume()
        assert [r.state for r in results] == [WorkflowState.AWAITING_APPROVAL]
        assert second.service.policy_decisions("tenant-a", workflow_id) == (persisted,)
        roles = [
            s.agent_role for s in second.service.agent_steps("tenant-a", workflow_id)
        ]
        assert roles.count("risk_policy") == 1
        assert second.policy.resume() == ()  # Nothing left; never re-decided.
    finally:
        second.close()


def test_pol12_resume_with_a_different_key_fails_closed(tmp_path: Path) -> None:
    def crash(point: str) -> None:
        raise SimulatedCrash()

    first = runtime_for(tmp_path, "s08-restart", checkpoint=crash)
    try:
        workflow_id = planned(first, "s08-restart")
        with pytest.raises(SimulatedCrash):
            first.policy.evaluate("tenant-a", workflow_id)
    finally:
        first.close()
    second = runtime_for(tmp_path, "s08-restart")  # A fresh, different key.
    try:
        (result,) = second.policy.resume()
        assert (result.state, result.reason) == (
            WorkflowState.ESCALATED,
            AuditReason.DECISION_INTEGRITY_FAILED,
        )
    finally:
        second.close()


def test_pol12_policy_change_before_completion_escalates(
    tmp_path: Path, secrets: SecretsPort
) -> None:
    def crash(point: str) -> None:
        raise SimulatedCrash()

    first = compose_policy_runtime(
        tmp_path / "wf.sqlite3", secrets=secrets, checkpoint=crash
    )
    try:
        workflow_id = planned(first, "s08-restart")
        with pytest.raises(SimulatedCrash):
            first.policy.evaluate("tenant-a", workflow_id)
    finally:
        first.close()
    second = compose_policy_runtime(tmp_path / "wf.sqlite3", secrets=secrets)
    try:
        second.scope_policy.set_version("s03-fixture-policy-2")
        (result,) = second.policy.resume()
        assert (result.state, result.reason) == (
            WorkflowState.ESCALATED,
            AuditReason.POLICY_CHANGED,
        )
    finally:
        second.close()


def test_pol12_failed_commit_rolls_back_and_retry_works(
    rt: PolicyRuntime, monkeypatch: pytest.MonkeyPatch
) -> None:
    workflow_id = planned(rt, "s08-restart")
    import track2.adapters.sqlite_store as store_module

    original = store_module._Transaction.insert_policy_decision

    def failing(self: Any, row: Any) -> None:
        original(self, row)
        raise sqlite3.OperationalError("disk full")

    monkeypatch.setattr(store_module._Transaction, "insert_policy_decision", failing)
    with pytest.raises(StoreUnavailable):
        rt.policy.evaluate("tenant-a", workflow_id)
    assert rt.service.get("tenant-a", workflow_id).state is WorkflowState.PLANNED
    assert rt.service.policy_decisions("tenant-a", workflow_id) == ()
    monkeypatch.undo()
    assert (
        rt.policy.evaluate("tenant-a", workflow_id).state
        is WorkflowState.AWAITING_APPROVAL
    )


def test_pol13_racing_policy_stages_write_one_decision(rt: PolicyRuntime) -> None:
    workflow_id = planned(rt, "s08-restart")
    barrier = threading.Barrier(3)
    results: list[Any] = []

    def worker() -> None:
        barrier.wait(timeout=5)
        results.append(rt.policy.evaluate("tenant-a", workflow_id))

    threads = [threading.Thread(target=worker) for _ in range(3)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=30)
    assert len(results) == 3
    assert (
        rt.service.get("tenant-a", workflow_id).state is WorkflowState.AWAITING_APPROVAL
    )
    assert len(rt.service.policy_decisions("tenant-a", workflow_id)) == 1
    roles = [s.agent_role for s in rt.service.agent_steps("tenant-a", workflow_id)]
    assert roles.count("risk_policy") == 1
    assert {r.outcome for r in results} <= {
        StageOutcome.APPROVAL_REQUIRED,
        StageOutcome.CANCELLED,
        StageOutcome.NOT_RUNNABLE,
    }


def test_pol13_racing_processes_write_one_decision_and_fail_closed(
    tmp_path: Path, secrets: SecretsPort
) -> None:
    """Separate runtimes (no shared in-process lock) racing the same workflow."""
    first = compose_policy_runtime(tmp_path / "wf.sqlite3", secrets=secrets)
    second = compose_policy_runtime(tmp_path / "wf.sqlite3", secrets=secrets)
    try:
        workflow_id = planned(first, "s08-rollback")
        barrier = threading.Barrier(2)
        results: list[Any] = []

        def worker(runtime: PolicyRuntime) -> None:
            barrier.wait(timeout=5)
            results.append(runtime.policy.evaluate("tenant-a", workflow_id))

        threads = [threading.Thread(target=worker, args=(r,)) for r in (first, second)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=30)
        assert len(results) == 2
        final = first.service.get("tenant-a", workflow_id).state
        assert final in (WorkflowState.AWAITING_APPROVAL, WorkflowState.ESCALATED)
        assert len(first.service.policy_decisions("tenant-a", workflow_id)) == 1
        roles = [
            s.agent_role for s in first.service.agent_steps("tenant-a", workflow_id)
        ]
        assert roles.count("risk_policy") <= 1
        if final is WorkflowState.AWAITING_APPROVAL:
            assert decision_of(first, "tenant-a", workflow_id).required_approvals == 2
        assert first.service.approvals("tenant-a", workflow_id) == ()
    finally:
        first.close()
        second.close()


def test_pol13_human_escalation_during_advisory_cancels(rt: PolicyRuntime) -> None:
    workflow_id = planned(rt, "s08-restart")
    original = rt.policy._advisor

    def escalate_then_advise(snapshot: Any, plan: Any) -> Any:
        from track2.workflow import IdempotencyRequest

        alice = rt.security.verifier.authenticate("Bearer local-fixture.alice")
        rt.security.operations.escalate_workflow(
            alice,
            workflow_id,
            snapshot.version,
            IdempotencyRequest("cancel-s08-01", "2" * 64),
        )
        return original(snapshot, plan)

    rt.policy._advisor = escalate_then_advise
    result = rt.policy.evaluate("tenant-a", workflow_id)
    assert result.outcome is StageOutcome.CANCELLED
    assert result.state is WorkflowState.ESCALATED
    roles = [s.agent_role for s in rt.service.agent_steps("tenant-a", workflow_id)]
    assert "risk_policy" not in roles  # The cancelled stage wrote nothing.


# --- H2 dedicated actors -------------------------------------------------------------------


def test_h2_dedicated_actors_hold_exactly_their_events() -> None:
    assert EVENT_PERMISSIONS[ActorKind.POLICY] == {
        WorkflowEvent.POLICY_EVALUATED,
        WorkflowEvent.POLICY_DENIED,
        WorkflowEvent.NO_ACTION_REQUIRED,
        WorkflowEvent.APPROVAL_REQUIRED,
        WorkflowEvent.ESCALATE,
    }
    assert EVENT_PERMISSIONS[ActorKind.APPROVAL] == {
        WorkflowEvent.APPROVAL_GRANTED,
        WorkflowEvent.APPROVAL_REJECTED,
        WorkflowEvent.APPROVAL_EXPIRED,
        WorkflowEvent.APPROVAL_INVALID,
        WorkflowEvent.ESCALATE,
    }
    assert EVENT_PERMISSIONS[ActorKind.HUMAN] == {WorkflowEvent.ESCALATE}
    assert len(EVENT_PERMISSIONS[ActorKind.ORCHESTRATOR]) == 4
    assert POLICY_ACTOR == Actor(ActorKind.POLICY, "policy-engine")
    assert APPROVAL_ACTOR == Actor(ActorKind.APPROVAL, "approval-service")


@pytest.mark.parametrize(
    ("actor", "event"),
    [
        (POLICY_ACTOR, WorkflowEvent.POLICY_EVALUATED),
        (Actor(ActorKind.POLICY, "rogue-policy"), WorkflowEvent.POLICY_EVALUATED),
        (APPROVAL_ACTOR, WorkflowEvent.APPROVAL_GRANTED),
        (Actor(ActorKind.HUMAN, "avery"), WorkflowEvent.APPROVAL_GRANTED),
        (ORCHESTRATOR_ACTOR, WorkflowEvent.POLICY_EVALUATED),
        (Actor(ActorKind.SERVICE, "svc-agent-a"), WorkflowEvent.APPROVAL_REQUIRED),
    ],
)
def test_h2_no_generic_path_applies_policy_or_approval_events(
    rt: PolicyRuntime, actor: Actor, event: WorkflowEvent
) -> None:
    workflow_id = planned(rt, "s08-restart")
    version = rt.service.get("tenant-a", workflow_id).version
    with pytest.raises(EventNotPermitted):
        rt.service.apply_event(actor, "tenant-a", workflow_id, event, version)
    assert rt.service.get("tenant-a", workflow_id).state is WorkflowState.PLANNED


# --- POL-14 architecture boundaries --------------------------------------------------------


def _imports(path: Path) -> set[str]:
    names: set[str] = set()
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        if isinstance(node, ast.Import):
            names.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            names.add(node.module)
    return names


def test_pol14_policy_modules_import_no_agents_orchestrator_or_adapters() -> None:
    for name in ("policy.py", "approvals.py"):
        for imported in _imports(SRC / name):
            assert not imported.startswith(
                (
                    "track2.agents",
                    "track2.orchestrator",
                    "track2.adapters",
                    "track2.composition",
                    "track2.tool_harness",
                    "track2.mcp_client",
                    "track2.rag",
                    "sqlite3",
                    "socket",
                    "subprocess",
                    "opentelemetry.sdk",
                    "opentelemetry.exporter",
                )
            ), (name, imported)
    for path in (SRC / "agents").glob("*.py"):
        assert not any(
            n.startswith(("track2.policy", "track2.approvals")) for n in _imports(path)
        ), path.name
    for path in SRC.rglob("*.py"):
        relative = path.relative_to(SRC).as_posix()
        names = _imports(path)
        if "track2.approvals" in names:
            assert relative in {
                "operations.py",
                "api.py",
                "composition.py",
                "policy_demo.py",
            }, relative
        if "track2.policy" in names:
            assert relative in {
                "approvals.py",
                "operations.py",
                "composition.py",
                "adapters/fixture_policy.py",
                "policy_demo.py",
            }, relative
        if any(n.startswith("opentelemetry") for n in names):
            assert relative in {
                "orchestrator.py",
                "composition.py",
                "policy.py",
                "approvals.py",
                "action_dispatch.py",
                "power_automate.py",
                "observability.py",
            }, relative


# --- OBS-S08-1..4 policy telemetry ---------------------------------------------------------


def _run_traced(
    tmp_path: Path, telemetry: Telemetry, scenario_id: str
) -> tuple[PolicyRuntime, str]:
    runtime = runtime_for(
        tmp_path,
        scenario_id,
        scenario_id,
        tracer=telemetry.tracer,
        meter=telemetry.meter,
    )
    workflow_id = planned(runtime, scenario_id)
    telemetry.spans.clear()
    runtime.policy.evaluate(
        runtime.orchestration.scenarios.get(scenario_id).tenant_id, workflow_id
    )
    return runtime, workflow_id


def test_obs_s08_policy_span_tree_and_attributes(tmp_path: Path) -> None:
    telemetry = Telemetry()
    runtime, workflow_id = _run_traced(tmp_path, telemetry, "s08-multi-step")
    runtime.close()
    spans = telemetry.finished()
    by_name: dict[str, list[ReadableSpan]] = {}
    for span in spans:
        by_name.setdefault(span.name, []).append(span)
    (root,) = by_name["policy.evaluate"]
    assert root.parent is None
    assert len(by_name["policy.target_check"]) == 2  # One per plan step.
    for check in by_name["policy.target_check"]:
        assert check.parent is not None and check.parent.span_id == root.context.span_id
    decide = by_name["policy.decide"][0]
    assert decide.parent is not None and decide.parent.span_id == root.context.span_id
    step = next(
        s
        for s in by_name["agent.step"]
        if s.attributes and s.attributes.get("gen_ai.agent.name") == "risk_policy"
    )
    assert step.parent is not None and step.parent.span_id == root.context.span_id
    chat = [s for s in spans if s.name.startswith("chat ")]
    assert chat and chat[0].parent is not None
    assert chat[0].parent.span_id == step.context.span_id
    allowed = POLICY_TELEMETRY_KEYS | TELEMETRY_ATTRIBUTE_KEYS
    for span in spans:
        assert set(span.attributes or {}) <= allowed, span.name
        assert span.attributes is not None
        assert span.attributes.get("track2.mode") == "deterministic"
        for value in (span.attributes or {}).values():
            assert isinstance(value, (str, int)), (span.name, value)
    assert root.attributes is not None
    assert root.attributes["track2.workflow.id"] == workflow_id
    assert root.attributes["track2.tenant.id"] == "tenant-a"
    assert root.attributes["track2.outcome"] == "approval_required"
    assert decide.attributes is not None
    assert decide.attributes["track2.policy.decision"] == "approval_required"
    assert decide.attributes["track2.approvals.required"] == 1
    assert decide.attributes["track2.policy.version"] == "s08-decision-policy-v1"


@pytest.mark.parametrize(
    ("scenario_id", "reason"),
    [
        ("s08-b-rollback", "policy_risk_ceiling"),
        ("s08-sandbox-target", "policy_target_rejected"),
        ("s08-advisory-forged", "agent_forged_authority"),
    ],
)
def test_obs_s08_error_status_on_deny_and_escalation(
    tmp_path: Path, scenario_id: str, reason: str
) -> None:
    telemetry = Telemetry()
    runtime, _ = _run_traced(tmp_path, telemetry, scenario_id)
    runtime.close()
    root = next(s for s in telemetry.finished() if s.name == "policy.evaluate")
    assert root.status.status_code is StatusCode.ERROR
    assert root.attributes is not None and root.attributes["track2.reason"] == reason
    assert not any(
        e.name == "exception" for s in telemetry.finished() for e in s.events
    )


def test_obs_s08_redaction_canary_and_tenant_isolation(tmp_path: Path) -> None:
    scripts = {
        "risk_policy": {
            "behavior": "valid",
            "output": {
                "narrative": f"Narrative {CANARY}",
                "requests_escalation": False,
            },
        }
    }
    path = variant_file(tmp_path, "s08-b-restart", scripts)
    telemetry = Telemetry()
    secrets = EnvironmentSecrets(
        {APPROVAL_MAC_KEY: "synthetic-" + CANARY + "-" + "k" * 40}
    )
    runtime = compose_policy_runtime(
        tmp_path / "b.sqlite3",
        scenarios=path,
        secrets=secrets,
        tracer=telemetry.tracer,
        meter=telemetry.meter,
    )
    try:
        workflow_id = planned(runtime, "s08-b-restart")
        runtime.policy.evaluate("tenant-b", workflow_id)
        decision = decision_of(runtime, "tenant-b", workflow_id)
    finally:
        runtime.close()
    dumped = json.dumps(
        [
            {
                "name": s.name,
                "attributes": dict(s.attributes or {}),
                "events": [e.name for e in s.events],
            }
            for s in telemetry.finished()
        ]
        + [str(p.attributes) for points in telemetry.points().values() for p in points]
    )
    assert CANARY not in dumped
    assert decision.decision_mac not in dumped
    tenants = {
        s.attributes["track2.tenant.id"]
        for s in telemetry.finished()
        if s.attributes and "track2.tenant.id" in s.attributes
    }
    assert tenants == {"tenant-b"}
    assert "tenant-a" not in dumped
    assert CANARY not in repr(runtime.signer)


def test_obs_s08_policy_metrics_carry_no_tenant_or_workflow(tmp_path: Path) -> None:
    telemetry = Telemetry()
    runtime, _ = _run_traced(tmp_path, telemetry, "s08-restart")
    runtime.close()
    points = telemetry.points()
    assert (
        points["track2.policy.decisions"]
        and points["track2.policy.evaluation.duration"]
    )
    for name in ("track2.policy.decisions", "track2.policy.evaluation.duration"):
        for point in points[name]:
            keys = set(point.attributes)
            assert keys <= POLICY_TELEMETRY_KEYS
            assert not keys & {"track2.tenant.id", "track2.workflow.id"}
            assert point.attributes["track2.mode"] == "deterministic"


def test_obs_s08_no_op_default_does_not_change_behaviour(tmp_path: Path) -> None:
    plain = runtime_for(tmp_path, "s08-rollback", "plain")
    try:
        workflow_id, plain_result = evaluated(plain, "s08-rollback")
        plain_digest = decision_of(plain, "tenant-a", workflow_id).decision_digest
    finally:
        plain.close()
    telemetry = Telemetry()
    traced, traced_id = _run_traced(tmp_path, telemetry, "s08-rollback")
    try:
        traced_digest = decision_of(traced, "tenant-a", traced_id).decision_digest
        state = traced.service.get("tenant-a", traced_id).state
    finally:
        traced.close()
    assert plain_result.state is state
    assert plain_digest == traced_digest


def test_obs_s08_no_sdk_or_exporter_in_source() -> None:
    for name in (
        "policy.py",
        "approvals.py",
        "policy_demo.py",
        "adapters/fixture_policy.py",
    ):
        text = (SRC / name).read_text(encoding="utf-8")
        for forbidden in (
            "opentelemetry.sdk",
            "opentelemetry.exporter",
            "OTLP",
            "ConsoleSpanExporter",
        ):
            assert forbidden not in text, (name, forbidden)
