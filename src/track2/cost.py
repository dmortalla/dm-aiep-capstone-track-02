"""S12 cost accounting per agent step, workflow, and tenant (COST-01; ADR-010).

The ledger is a read-only view computed from the durable ``AgentStep`` records
(token counts, model label, mode). It enforces nothing: hard per-run and
per-tenant ceilings in calls and tokens are the accepted S10 live-budget
reservations (D4), unchanged.

Cost bases, never conflated:

* ``deterministic-fixture``: deterministic mode. The scripted fixture model has
  no price; the cost is a defined 0, labeled as such, not an estimate.
* ``live-unpriced``: live usage with no price entry. Tokens are recorded and the
  cost is ``None``. Unpriced usage is never silently treated as zero cost.
* ``live-estimated``: live usage priced from an owner-supplied table.
* ``synthetic-test``: usage priced from a synthetic table that exists only in
  tests. Never evidence of real cost.

The production price table is empty and versioned (owner decision D2): no
invented prices. DETERMINISTIC unless the step's mode says otherwise.
"""

from collections import Counter
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from decimal import Decimal

from track2.workflow import AgentStep

PRICE_TABLE_VERSION = "price-table-v1"
BASIS_FIXTURE = "deterministic-fixture"
BASIS_UNPRICED = "live-unpriced"
BASIS_LIVE = "live-estimated"
BASIS_SYNTHETIC = "synthetic-test"
_MILLION = Decimal(1_000_000)


@dataclass(frozen=True)
class PriceEntry:
    """Price of one model label, per million tokens."""

    model_label: str
    input_per_million: Decimal
    output_per_million: Decimal
    currency: str = "USD"


@dataclass(frozen=True)
class PriceTable:
    """A versioned price table. ``synthetic`` marks test-only prices."""

    version: str
    entries: tuple[PriceEntry, ...] = ()
    synthetic: bool = False

    def lookup(self, model_label: str) -> PriceEntry | None:
        """The entry for ``model_label``, or ``None`` (unpriced)."""
        for entry in self.entries:
            if entry.model_label == model_label:
                return entry
        return None


PRODUCTION_PRICE_TABLE = PriceTable(PRICE_TABLE_VERSION)
"""Empty by owner decision D2: live usage stays explicitly unpriced."""


@dataclass(frozen=True)
class CostLine:
    """The cost of one persisted agent step."""

    tenant_id: str
    workflow_id: str
    step_seq: int
    agent_role: str
    attempt: int
    mode: str
    model_label: str
    input_tokens: int
    output_tokens: int
    basis: str
    cost: Decimal | None
    currency: str | None

    def as_view(self) -> dict[str, object]:
        """JSON-safe view (cost as a string, ``None`` when unpriced)."""
        return {
            "workflow_id": self.workflow_id,
            "step_seq": self.step_seq,
            "agent_role": self.agent_role,
            "attempt": self.attempt,
            "mode": self.mode,
            "model_label": self.model_label,
            "input_tokens": self.input_tokens,
            "output_tokens": self.output_tokens,
            "basis": self.basis,
            "cost": None if self.cost is None else str(self.cost),
            "currency": self.currency,
        }


def price_step(step: AgentStep, table: PriceTable) -> CostLine:
    """Price one agent step; the basis says what the number is and is not."""
    mode = step.mode.value
    if mode == "deterministic":
        basis, cost, currency = BASIS_FIXTURE, Decimal(0), None
    else:
        entry = table.lookup(step.model_label)
        if entry is None:
            basis, cost, currency = BASIS_UNPRICED, None, None
        else:
            cost = (
                Decimal(step.input_tokens) * entry.input_per_million
                + Decimal(step.output_tokens) * entry.output_per_million
            ) / _MILLION
            basis = BASIS_SYNTHETIC if table.synthetic else BASIS_LIVE
            currency = entry.currency
    return CostLine(
        step.tenant_id,
        step.workflow_id,
        step.step_seq,
        step.agent_role,
        step.attempt,
        mode,
        step.model_label,
        step.input_tokens,
        step.output_tokens,
        basis,
        cost,
        currency,
    )


class CostLedger:
    """Per-step, per-workflow, and per-tenant cost view (COST-01)."""

    def __init__(self, table: PriceTable = PRODUCTION_PRICE_TABLE) -> None:
        self.table = table
        self._lines: list[CostLine] = []

    @property
    def lines(self) -> tuple[CostLine, ...]:
        """Every priced step, in the order added."""
        return tuple(self._lines)

    def add_steps(self, steps: Iterable[AgentStep]) -> tuple[CostLine, ...]:
        """Price and record steps (idempotent per tenant, workflow, step, attempt)."""
        added: list[CostLine] = []
        seen = {(c.tenant_id, c.workflow_id, c.step_seq) for c in self._lines}
        for step in steps:
            if (step.tenant_id, step.workflow_id, step.step_seq) in seen:
                continue
            line = price_step(step, self.table)
            self._lines.append(line)
            added.append(line)
        return tuple(added)

    def summary(
        self, *, tenant_id: str | None = None, workflow_id: str | None = None
    ) -> dict[str, object]:
        """Aggregate over a tenant, a workflow, or everything.

        ``cost_priced`` sums only priced lines; ``cost_complete`` is false when
        any line is unpriced, so a partial sum is never read as the total.
        """
        chosen = [
            line
            for line in self._lines
            if (tenant_id is None or line.tenant_id == tenant_id)
            and (workflow_id is None or line.workflow_id == workflow_id)
        ]
        priced = [line.cost for line in chosen if line.cost is not None]
        currencies = sorted({c for c in (x.currency for x in chosen) if c})
        bases = Counter(line.basis for line in chosen)
        return {
            "price_table_version": self.table.version,
            "price_table_synthetic": self.table.synthetic,
            "steps": len(chosen),
            "workflows": len({(x.tenant_id, x.workflow_id) for x in chosen}),
            "input_tokens": sum(x.input_tokens for x in chosen),
            "output_tokens": sum(x.output_tokens for x in chosen),
            "bases": dict(sorted(bases.items())),
            "cost_priced": str(sum(priced, Decimal(0))),
            "currency": currencies[0] if len(currencies) == 1 else None,
            "unpriced_steps": sum(1 for x in chosen if x.cost is None),
            "cost_complete": all(x.cost is not None for x in chosen),
        }

    def by_tenant(self) -> Mapping[str, dict[str, object]]:
        """Per-tenant summaries; one tenant's totals never include another's."""
        return {
            tenant: self.summary(tenant_id=tenant)
            for tenant in sorted({line.tenant_id for line in self._lines})
        }
