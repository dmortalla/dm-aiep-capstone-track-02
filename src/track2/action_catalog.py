"""Reviewed, server-side action catalog and plan validation (S07, FR-03).

The catalog is reviewed code. It grows only through reviewed code changes.
It is given to the Planning agent as **data**, never as a tool (ADR-006 §3).
A plan is valid only if every step uses a catalog action with parameters
that match that action's schema (S06 schema subset), and every target
resolves to exactly one record in the authoritative tenant inventory with
the right owner and resource type.

Scope and freshness of a target are **not** judged here. That is the S08
pre-policy SEC-02 check, and S07 must not pre-empt it.

Each entry also declares its side-effect class, risk class, and compensation
for the S08 policy engine (FR-04) and S11 compensation (REL-06). S07 does not
evaluate policy.
"""

import hashlib
import json
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from enum import StrEnum
from types import MappingProxyType

from track2.identity import is_identifier
from track2.ports import ResourceInventory
from track2.tool_harness import (
    FORBIDDEN_CAPABILITIES,
    SchemaViolation,
    check_schema,
    validate,
)

CATALOG_VERSION = "s07-action-catalog-v1"
ESCALATE_ONLY = "ESCALATE_ONLY"
MAX_PLAN_STEPS = 5
_ACTION_ID = re.compile(r"[a-z][a-z0-9_]{0,47}")
_STEP_ID = re.compile(r"s[1-5]")


class RiskClass(StrEnum):
    """Declared risk of an action, read by S08 policy."""

    NONE = "none"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


class PlanRejectionReason(StrEnum):
    """Sanitized plan rejection codes (equal to workflow audit reasons)."""

    OUT_OF_CATALOG = "plan_out_of_catalog"
    INVALID_PARAMETERS = "plan_invalid_parameters"
    TARGET_UNRESOLVED = "plan_target_unresolved"
    TARGET_TYPE_MISMATCH = "plan_target_type_mismatch"


class PlanRejected(Exception):
    """A plan failed catalog or inventory validation."""

    def __init__(self, reason: PlanRejectionReason) -> None:
        super().__init__(reason.value)
        self.reason = reason


@dataclass(frozen=True)
class CatalogAction:
    """One reviewed action."""

    action_id: str
    target_type: str
    parameters_schema: Mapping[str, object]
    side_effecting: bool
    risk_class: RiskClass
    compensation: str | None
    description: str


def _service_action(
    action_id: str,
    properties: Mapping[str, object],
    *,
    side_effecting: bool,
    risk: RiskClass,
    compensation: str | None,
    description: str,
) -> CatalogAction:
    return CatalogAction(
        action_id=action_id,
        target_type="service",
        parameters_schema={
            "type": "object",
            "properties": dict(properties),
            "required": sorted(properties),
            "additionalProperties": False,
        },
        side_effecting=side_effecting,
        risk_class=risk,
        compensation=compensation,
        description=description,
    )


_ACTIONS = (
    _service_action(
        "no_action",
        {},
        side_effecting=False,
        risk=RiskClass.NONE,
        compensation=None,
        description="Take no automated action; humans continue to monitor.",
    ),
    _service_action(
        "restart_service",
        {
            "reason_code": {
                "type": "string",
                "maxLength": 32,
                "enum": ["unhealthy", "memory_leak", "deadlock", "config_reload"],
            }
        },
        side_effecting=True,
        risk=RiskClass.MEDIUM,
        compensation=ESCALATE_ONLY,
        description="Restart one service instance group.",
    ),
    _service_action(
        "scale_service",
        {"replicas": {"type": "integer", "enum": [2, 3, 4, 6, 8]}},
        side_effecting=True,
        risk=RiskClass.MEDIUM,
        compensation="scale_service",
        description="Set the replica count of one service.",
    ),
    _service_action(
        "rollback_deployment",
        {"to_version": {"type": "string", "maxLength": 32}},
        side_effecting=True,
        risk=RiskClass.HIGH,
        compensation=ESCALATE_ONLY,
        description="Roll one service back to an earlier deployed version.",
    ),
    _service_action(
        "clear_cache",
        {
            "cache_scope": {
                "type": "string",
                "maxLength": 16,
                "enum": ["partial", "full"],
            }
        },
        side_effecting=True,
        risk=RiskClass.MEDIUM,
        compensation=ESCALATE_ONLY,
        description="Clear one service's cache.",
    ),
)


def _check_catalog(actions: Sequence[CatalogAction]) -> Mapping[str, CatalogAction]:
    """Reviewed-catalog invariants, enforced at import.

    Raises:
        ValueError: On a duplicate or unsafe name, an unsupported schema, or a
            side-effecting action without declared compensation.
    """
    catalog: dict[str, CatalogAction] = {}
    for action in actions:
        name = action.action_id
        if (
            _ACTION_ID.fullmatch(name) is None
            or name in catalog
            or any(fragment in name for fragment in FORBIDDEN_CAPABILITIES)
            or not is_identifier(action.target_type)
            or not isinstance(action.risk_class, RiskClass)
            or (action.side_effecting and action.compensation is None)
            or (not action.side_effecting and action.compensation is not None)
            or not 0 < len(action.description) <= 200
        ):
            raise ValueError(f"Invalid catalog action {name!r}")
        check_schema(action.parameters_schema)
        catalog[name] = action
    for action in catalog.values():
        if action.compensation not in (None, ESCALATE_ONLY, *catalog):
            raise ValueError("Compensation must be a catalog action or ESCALATE_ONLY")
    return MappingProxyType(catalog)


ACTION_CATALOG: Mapping[str, CatalogAction] = _check_catalog(_ACTIONS)


def catalog_as_data() -> list[dict[str, object]]:
    """Render the catalog for the Planning agent's trusted instructions."""
    return [
        {
            "action": action.action_id,
            "target_type": action.target_type,
            "parameters": action.parameters_schema["properties"],
            "description": action.description,
        }
        for action in ACTION_CATALOG.values()
    ]


def parameter_union_schema() -> dict[str, object]:
    """Every parameter any catalog action accepts (shape check before validation)."""
    properties: dict[str, object] = {}
    for action in ACTION_CATALOG.values():
        declared = action.parameters_schema["properties"]
        assert isinstance(declared, Mapping)
        properties.update(declared)
    return {"type": "object", "properties": properties, "additionalProperties": False}


@dataclass(frozen=True)
class PlanStep:
    """One proposed plan step (untrusted until validated)."""

    step_id: str
    action: str
    target: str
    parameters: Mapping[str, object]

    def as_record(self) -> dict[str, object]:
        """Canonical form."""
        return {
            "step_id": self.step_id,
            "action": self.action,
            "target": self.target,
            "parameters": dict(self.parameters),
        }


@dataclass(frozen=True)
class PlanProposal:
    """A proposed plan. ``rationale`` is advisory, untrusted, and not hashed."""

    steps: tuple[PlanStep, ...]
    rationale: str


@dataclass(frozen=True)
class ResolvedTarget:
    """The inventory record a step's target resolved to."""

    step_id: str
    resource_id: str
    resource_type: str
    source: str
    version: int

    def as_record(self) -> dict[str, object]:
        """Canonical form."""
        return {
            "step_id": self.step_id,
            "resource_id": self.resource_id,
            "resource_type": self.resource_type,
            "source": self.source,
            "version": self.version,
        }


@dataclass(frozen=True)
class ValidatedPlan:
    """A plan that passed catalog and inventory resolution."""

    proposal: PlanProposal
    catalog_version: str
    plan_hash: str
    targets: tuple[ResolvedTarget, ...]

    def as_record(self) -> dict[str, object]:
        """Canonical record persisted with the planning step."""
        return {
            "catalog_version": self.catalog_version,
            "plan_hash": self.plan_hash,
            "steps": [step.as_record() for step in self.proposal.steps],
            "targets": [target.as_record() for target in self.targets],
            "rationale_untrusted": self.proposal.rationale,
        }


def plan_hash(
    workflow_id: str,
    steps: Sequence[PlanStep],
    catalog_version: str = CATALOG_VERSION,
) -> str:
    """Plan identity: catalog version, workflow, and steps (never the rationale)."""
    canonical = json.dumps(
        {
            "catalog_version": catalog_version,
            "workflow_id": workflow_id,
            "steps": [step.as_record() for step in steps],
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def validate_plan(
    proposal: PlanProposal,
    tenant_id: str,
    workflow_id: str,
    inventory: ResourceInventory,
) -> ValidatedPlan:
    """Validate a proposal against the catalog and the tenant's inventory.

    Raises:
        PlanRejected: With a sanitized reason; nothing is resolved partially.
    """
    steps = proposal.steps
    if (
        not 1 <= len(steps) <= MAX_PLAN_STEPS
        or len({step.step_id for step in steps}) != len(steps)
        or any(_STEP_ID.fullmatch(step.step_id) is None for step in steps)
    ):
        raise PlanRejected(PlanRejectionReason.INVALID_PARAMETERS)
    for step in steps:
        if step.action not in ACTION_CATALOG:
            raise PlanRejected(PlanRejectionReason.OUT_OF_CATALOG)
    targets: list[ResolvedTarget] = []
    for step in steps:
        action = ACTION_CATALOG[step.action]
        try:
            validate(dict(step.parameters), action.parameters_schema)
        except SchemaViolation:
            raise PlanRejected(PlanRejectionReason.INVALID_PARAMETERS) from None
        if not is_identifier(step.target):
            raise PlanRejected(PlanRejectionReason.TARGET_UNRESOLVED)
        try:
            records = tuple(inventory.resolve(tenant_id, step.target))
        except Exception:  # noqa: BLE001 - inventory faults fail closed.
            raise PlanRejected(PlanRejectionReason.TARGET_UNRESOLVED) from None
        if len(records) != 1 or records[0].owner_tenant_id != tenant_id:
            raise PlanRejected(PlanRejectionReason.TARGET_UNRESOLVED)
        record = records[0]
        if record.resource_id != step.target:
            raise PlanRejected(PlanRejectionReason.TARGET_UNRESOLVED)
        if record.resource_type != action.target_type:
            raise PlanRejected(PlanRejectionReason.TARGET_TYPE_MISMATCH)
        targets.append(
            ResolvedTarget(
                step.step_id,
                record.resource_id,
                record.resource_type,
                record.source,
                record.version,
            )
        )
    return ValidatedPlan(
        proposal, CATALOG_VERSION, plan_hash(workflow_id, steps), tuple(targets)
    )
