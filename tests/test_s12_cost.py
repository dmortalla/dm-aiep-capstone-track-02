"""S12 cost accounting and budget exhaustion (COST-01, DM-04) and the Q7 residual.

Deterministic (E2). The live provider is a FAKE: it is the S10 fake Vertex
endpoint that reports token use, with every socket blocked. No real provider,
no real price, no real cost. Synthetic prices exist only in this file and are
labeled ``synthetic-test`` by the ledger.
Acceptance IDs (Step 142 section 9): AC-18 to AC-21, AC-24.
"""

import socket
from decimal import Decimal
from pathlib import Path
from typing import Any

import pytest
from test_s10_live_runtime import TENANT, LiveEnv
from test_s10_live_runtime import submit as submit_live

from track2.adapters.live.vertex_ai import VertexProviderError, _generation_usage
from track2.composition import compose_orchestration_runtime
from track2.cost import (
    BASIS_FIXTURE,
    BASIS_SYNTHETIC,
    BASIS_UNPRICED,
    PRICE_TABLE_VERSION,
    PRODUCTION_PRICE_TABLE,
    CostLedger,
    PriceEntry,
    PriceTable,
    price_step,
)
from track2.orchestration_demo import submit
from track2.ports import BUDGET_FIELDS, BudgetUsage
from track2.workflow import AuditReason, WorkflowState

LIVE_MODEL = "vertex-ai:gemini-3.5-flash"
SYNTHETIC = PriceTable(
    "synthetic-test-v1",
    (PriceEntry(LIVE_MODEL, Decimal(2), Decimal(10)),),
    synthetic=True,
)


@pytest.fixture(autouse=True)
def no_network(monkeypatch: pytest.MonkeyPatch) -> None:
    def deny(*args: object, **kwargs: object) -> object:
        raise AssertionError("network access attempted")

    monkeypatch.setattr(socket, "socket", deny)
    monkeypatch.setattr(socket, "create_connection", deny)


def deterministic_steps(
    tmp_path: Path, scenario_id: str = "happy-payments"
) -> tuple[Any, ...]:
    runtime = compose_orchestration_runtime(tmp_path / f"{scenario_id}.sqlite3")
    try:
        scenario = runtime.scenarios.get(scenario_id)
        workflow_id = submit(runtime, scenario.tenant_id, dict(scenario.signal))
        runtime.orchestrator.advance(scenario.tenant_id, workflow_id)
        return tuple(runtime.service.agent_steps(scenario.tenant_id, workflow_id))
    finally:
        runtime.close()


# --- AC-18: per step, per workflow, with an honest basis ------------------------------


def test_cost01_production_price_table_is_empty_and_versioned() -> None:
    assert PRODUCTION_PRICE_TABLE.version == PRICE_TABLE_VERSION == "price-table-v1"
    assert PRODUCTION_PRICE_TABLE.entries == ()
    assert PRODUCTION_PRICE_TABLE.synthetic is False
    assert PRODUCTION_PRICE_TABLE.lookup(LIVE_MODEL) is None


def test_cost01_deterministic_steps_are_a_labeled_fixture_zero(tmp_path: Path) -> None:
    steps = deterministic_steps(tmp_path)
    assert steps
    ledger = CostLedger()
    lines = ledger.add_steps(steps)
    assert len(lines) == len(steps)
    for line, step in zip(lines, steps, strict=True):
        assert line.basis == BASIS_FIXTURE and line.cost == Decimal(0)
        assert (line.input_tokens, line.output_tokens) == (
            step.input_tokens,
            step.output_tokens,
        )
        assert line.mode == "deterministic"
    summary = ledger.summary()
    assert summary["bases"] == {BASIS_FIXTURE: len(steps)}
    assert summary["unpriced_steps"] == 0 and summary["cost_complete"] is True
    assert summary["input_tokens"] == sum(s.input_tokens for s in steps)


def test_cost01_ledger_is_idempotent_per_step(tmp_path: Path) -> None:
    steps = deterministic_steps(tmp_path)
    ledger = CostLedger()
    ledger.add_steps(steps)
    assert ledger.add_steps(steps) == ()
    assert len(ledger.lines) == len(steps)


def test_cost01_per_workflow_and_per_tenant_totals_do_not_cross(
    tmp_path: Path,
) -> None:
    a = deterministic_steps(tmp_path, "happy-payments")
    b = deterministic_steps(tmp_path, "tenant-b-happy")
    assert {s.tenant_id for s in a} == {"tenant-a"}
    assert {s.tenant_id for s in b} == {"tenant-b"}
    ledger = CostLedger()
    ledger.add_steps([*a, *b])
    by_tenant = ledger.by_tenant()
    assert set(by_tenant) == {"tenant-a", "tenant-b"}
    assert by_tenant["tenant-a"]["steps"] == len(a)
    assert by_tenant["tenant-b"]["steps"] == len(b)
    assert by_tenant["tenant-a"]["input_tokens"] == sum(s.input_tokens for s in a)
    assert by_tenant["tenant-b"]["input_tokens"] == sum(s.input_tokens for s in b)
    workflow_a = a[0].workflow_id
    assert ledger.summary(workflow_id=workflow_a)["steps"] == len(a)
    assert (
        ledger.summary(tenant_id="tenant-a", workflow_id=b[0].workflow_id)["steps"] == 0
    )


# --- live usage: unpriced is never zero; synthetic is never real ------------------------------


def live_steps(live: LiveEnv) -> tuple[Any, ...]:
    runtime = live.compose()
    try:
        workflow_id = submit_live(runtime, "happy-payments")
        runtime.orchestrator.advance(TENANT, workflow_id)
        return tuple(runtime.service.agent_steps(TENANT, workflow_id))
    finally:
        runtime.close()


def test_cost01_live_usage_with_the_empty_table_is_unpriced_not_zero(
    tmp_path: Path,
) -> None:
    steps = live_steps(LiveEnv(tmp_path))
    assert steps and {s.mode.value for s in steps} == {"live"}
    ledger = CostLedger()
    lines = ledger.add_steps(steps)
    assert {line.basis for line in lines} == {BASIS_UNPRICED}
    assert all(line.cost is None and line.currency is None for line in lines)
    assert all(line.input_tokens > 0 for line in lines)  # Tokens are still recorded.
    summary = ledger.summary()
    assert summary["unpriced_steps"] == len(steps)
    assert summary["cost_complete"] is False  # A partial sum is never the total.
    assert summary["cost_priced"] == "0" and summary["currency"] is None


def test_cost01_synthetic_prices_are_labeled_and_never_conflated(
    tmp_path: Path,
) -> None:
    steps = live_steps(LiveEnv(tmp_path))
    ledger = CostLedger(SYNTHETIC)
    lines = ledger.add_steps(steps)
    assert {line.basis for line in lines} == {BASIS_SYNTHETIC}
    expected = sum(
        (Decimal(s.input_tokens) * 2 + Decimal(s.output_tokens) * 10 for s in steps),
        Decimal(0),
    ) / Decimal(1_000_000)
    assert sum((line.cost or Decimal(0) for line in lines), Decimal(0)) == expected
    summary = ledger.summary()
    assert summary["price_table_synthetic"] is True
    assert summary["cost_complete"] is True and summary["currency"] == "USD"
    # A deterministic step stays a fixture zero even under a priced table.
    fixture = price_step(deterministic_steps(tmp_path)[0], SYNTHETIC)
    assert fixture.basis == BASIS_FIXTURE and fixture.cost == Decimal(0)
    # An unknown live model stays unpriced under a priced table.
    unknown = CostLedger(PriceTable("synthetic-test-v1", (), synthetic=True))
    assert {x.basis for x in unknown.add_steps(steps)} == {BASIS_UNPRICED}


# --- AC-20: budget exhaustion with a fake provider that reports token use ---------------------


def generate_requests(live: LiveEnv) -> list[str]:
    return [p for p, _ in live.vertex.requests if p.endswith(":generateContent")]


def first_reservation(tmp_path: Path) -> BudgetUsage:
    """The reservation held when the first generation request is sent."""
    probe = LiveEnv(tmp_path / "probe")
    runtime = probe.compose()
    try:
        runtime.orchestrator.advance(TENANT, submit_live(runtime, "happy-payments"))
    finally:
        runtime.close()
    return next(u for u in probe.vertex.usage_at_send if u.model_calls == 1)


def assert_stopped_and_escalated(
    live: LiveEnv, runtime: Any, workflow_id: str
) -> CostLedger:
    result = runtime.orchestrator.advance(TENANT, workflow_id)
    assert result.state is WorkflowState.ESCALATED
    assert result.reason is AuditReason.LIVE_BUDGET_EXHAUSTED, result
    assert len(generate_requests(live)) == 1  # No provider call after the ceiling.
    assert ("live_authorization_refused", "live_budget_exhausted") in live.events()
    ledger = CostLedger()
    ledger.add_steps(runtime.service.agent_steps(TENANT, workflow_id))
    summary = ledger.summary()
    steps = summary["steps"]
    assert isinstance(steps, int) and steps >= 1
    assert summary["input_tokens"] > 0  # type: ignore[operator]  # Usage recorded.
    assert summary["bases"] == {BASIS_UNPRICED: steps}
    return ledger


def test_cost01_tenant_token_ceiling_stops_provider_calls_and_escalates(
    tmp_path: Path,
) -> None:
    reserved = first_reservation(tmp_path)
    live = LiveEnv(
        tmp_path / "tenant-token",
        budget=BudgetUsage(
            model_calls=40,
            input_tokens=2_000_000,
            output_tokens=reserved.output_tokens + 1,  # Room for one call only.
            embedding_calls=200,
        ),
    )
    runtime = live.compose()
    try:
        workflow_id = submit_live(runtime, "happy-payments")
        assert_stopped_and_escalated(live, runtime, workflow_id)
        used = live.usage()
        assert used.model_calls == 1
        assert used.output_tokens >= reserved.output_tokens  # No refund.
    finally:
        runtime.close()


def test_cost01_tenant_call_ceiling_stops_provider_calls_and_escalates(
    tmp_path: Path,
) -> None:
    live = LiveEnv(
        tmp_path / "tenant-calls",
        budget=BudgetUsage(
            model_calls=1,
            input_tokens=2_000_000,
            output_tokens=200_000,
            embedding_calls=200,
        ),
    )
    runtime = live.compose()
    try:
        assert_stopped_and_escalated(
            live, runtime, submit_live(runtime, "happy-payments")
        )
        assert live.usage().model_calls == 1
    finally:
        runtime.close()


def test_cost01_run_ceiling_stops_provider_calls_while_the_tenant_has_room(
    tmp_path: Path,
) -> None:
    live = LiveEnv(tmp_path / "run")
    limits = {
        "model_calls": "1",
        "input_tokens": "2000000",
        "output_tokens": "200000",
        "embedding_calls": "200",
        "flow_calls": "0",
    }
    assert set(limits) == set(BUDGET_FIELDS)
    runtime = live.compose(
        **{f"TRACK2_LIVE_RUN_MAX_{k.upper()}": v for k, v in limits.items()}
    )
    try:
        assert_stopped_and_escalated(
            live, runtime, submit_live(runtime, "happy-payments")
        )
        assert live.usage().model_calls == 1
        assert live.usage().model_calls < 40  # The tenant ceiling was not reached.
    finally:
        runtime.close()


# --- AC-21: Q7, the token-total regression --------------------------------------------------------


def usage(**counts: int) -> dict[str, Any]:
    return {"usageMetadata": counts}


def test_q7_total_above_the_parts_is_accounted_as_the_total() -> None:
    prompt, output = _generation_usage(
        usage(promptTokenCount=10, candidatesTokenCount=5, totalTokenCount=40)
    )
    assert (prompt, output) == (10, 30)  # Output absorbs the unexplained 25 tokens.
    assert prompt + output == 40


def test_q7_total_equal_to_the_parts_changes_nothing() -> None:
    assert _generation_usage(
        usage(promptTokenCount=10, candidatesTokenCount=5, totalTokenCount=15)
    ) == (10, 5)
    assert _generation_usage(usage(promptTokenCount=10, candidatesTokenCount=5)) == (
        10,
        5,
    )


def test_q7_thought_tokens_count_as_output_and_a_larger_total_still_wins() -> None:
    assert _generation_usage(
        usage(promptTokenCount=10, candidatesTokenCount=5, thoughtsTokenCount=7)
    ) == (10, 12)
    assert _generation_usage(
        usage(
            promptTokenCount=10,
            candidatesTokenCount=5,
            thoughtsTokenCount=7,
            totalTokenCount=50,
        )
    ) == (10, 40)


def test_q7_total_below_the_parts_is_refused() -> None:
    with pytest.raises(VertexProviderError):
        _generation_usage(
            usage(promptTokenCount=10, candidatesTokenCount=5, totalTokenCount=14)
        )
