"""Shared data contracts; model and external data have no authority."""

from dataclasses import dataclass, field
from enum import StrEnum


class Mode(StrEnum):
    DETERMINISTIC = "deterministic"
    LIVE = "live"


class ActionId(StrEnum):
    NO_ACTION = "no_action"


@dataclass(frozen=True)
class Signal:
    signal_id: str
    tenant_id: str
    content: str = field(repr=False)


@dataclass(frozen=True)
class WorkflowRecord:
    workflow_id: str
    tenant_id: str
    status: str


@dataclass(frozen=True)
class AgentInput:
    signal: Signal


@dataclass(frozen=True)
class AgentOutput:
    proposal: str = field(repr=False)


@dataclass(frozen=True)
class CatalogAction:
    action_id: ActionId
    side_effecting: bool


@dataclass(frozen=True)
class Plan:
    actions: tuple[ActionId, ...]

    def __post_init__(self) -> None:
        if not isinstance(self.actions, tuple):
            raise TypeError("Plan actions must be an immutable tuple")
        if any(not isinstance(action, ActionId) for action in self.actions):
            raise ValueError("Plan actions must be catalog action identifiers")


@dataclass(frozen=True)
class PolicyDecision:
    decision: str


@dataclass(frozen=True)
class ApprovalRecord:
    plan_hash: str
    tenant_id: str
    target: str
    action: ActionId
    expires_at: str
    approver_id: str


@dataclass(frozen=True)
class AuditRecord:
    mode: Mode
    event: str


@dataclass(frozen=True)
class ScenarioResult:
    scenario: str
    passed: bool
    mode: Mode
