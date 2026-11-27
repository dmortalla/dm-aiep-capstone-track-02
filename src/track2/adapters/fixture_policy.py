"""Deterministic S08 decision rules and authority-change overlays (local only).

``FixtureDecisionPolicy`` is the reviewed, versioned tenant decision rule set
``s08-decision-policy-v1`` (FR-04 decision table inputs). The overlays wrap
the S03 fixture sources so deterministic tests and the demo can simulate an
authoritative change between calls (an inventory owner or version change, a
scope policy version change, a recorded triggerer or plan editor), in the
same way ``FixtureRoleDirectory.revoke`` does for roles. They hold no
secrets, are composed only by the composition root, and are never reachable
from agents, tools, or the API.
"""

from collections.abc import Mapping, Sequence
from dataclasses import replace
from datetime import timedelta
from threading import Lock
from types import MappingProxyType

from track2.action_catalog import RiskClass
from track2.adapters.fixture_security import TENANT_A, TENANT_B
from track2.authorization import PolicySource, PolicyState
from track2.policy import DECISION_POLICY_VERSION, TenantDecisionRules
from track2.ports import (
    InventoryRecord,
    ResourceInventory,
    WorkflowParticipation,
    WorkflowParticipationSource,
)

APPROVAL_TTL = timedelta(hours=4)

FIXTURE_RULES: Mapping[str, TenantDecisionRules] = MappingProxyType(
    {
        TENANT_A: TenantDecisionRules(
            tenant_id=TENANT_A,
            version=DECISION_POLICY_VERSION,
            denied_actions=frozenset(),
            max_risk=RiskClass.HIGH,
            approvals=MappingProxyType(
                {RiskClass.LOW: 1, RiskClass.MEDIUM: 1, RiskClass.HIGH: 2}
            ),
            approval_ttl=APPROVAL_TTL,
        ),
        TENANT_B: TenantDecisionRules(
            tenant_id=TENANT_B,
            version=DECISION_POLICY_VERSION,
            denied_actions=frozenset({"clear_cache"}),
            max_risk=RiskClass.MEDIUM,
            approvals=MappingProxyType({RiskClass.LOW: 1, RiskClass.MEDIUM: 1}),
            approval_ttl=APPROVAL_TTL,
        ),
    }
)
"""Reviewed fixture rules. tenant-a: no denied actions, ceiling high, 1/1/2
approvals. tenant-b: ``clear_cache`` denied, ceiling medium (so the high-risk
``rollback_deployment`` is denied by the ceiling), 1/1 approvals."""


class FixtureDecisionPolicy:
    """Versioned fixture decision rules (``DecisionPolicySource``).

    ``set_rules`` simulates a reviewed policy change between calls.
    """

    def __init__(self, rules: Mapping[str, TenantDecisionRules] | None = None) -> None:
        self._lock = Lock()
        self._rules = dict(FIXTURE_RULES if rules is None else rules)

    def load(self, tenant_id: str) -> TenantDecisionRules | None:
        """Return the tenant's current rules, or ``None``."""
        with self._lock:
            return self._rules.get(tenant_id)

    def set_rules(self, tenant_id: str, rules: TenantDecisionRules | None) -> None:
        """Replace (or remove) a tenant's rules."""
        with self._lock:
            if rules is None:
                self._rules.pop(tenant_id, None)
            else:
                self._rules[tenant_id] = rules


class OverlayInventory:
    """The fixture inventory with per-resource authoritative overrides."""

    def __init__(self, base: ResourceInventory) -> None:
        self._base = base
        self._lock = Lock()
        self._overrides: dict[tuple[str, str], tuple[InventoryRecord, ...]] = {}
        self._fault = False

    def resolve(self, tenant_id: str, resource_id: str) -> Sequence[InventoryRecord]:
        """Return the override for the resource, else the base records."""
        with self._lock:
            if self._fault:
                raise RuntimeError("fixture inventory fault")
            override = self._overrides.get((tenant_id, resource_id))
        if override is not None:
            return override
        return self._base.resolve(tenant_id, resource_id)

    def set_records(
        self, tenant_id: str, resource_id: str, records: Sequence[InventoryRecord]
    ) -> None:
        """Simulate an authoritative change to one resource's records."""
        with self._lock:
            self._overrides[(tenant_id, resource_id)] = tuple(records)

    def change_owner(self, tenant_id: str, resource_id: str, owner: str) -> None:
        """Simulate the resource moving to another tenant."""
        records = self._base.resolve(tenant_id, resource_id)
        self.set_records(
            tenant_id,
            resource_id,
            [replace(r, owner_tenant_id=owner) for r in records],
        )

    def bump_version(self, tenant_id: str, resource_id: str) -> None:
        """Simulate the resource record changing after planning."""
        records = self.resolve(tenant_id, resource_id)
        self.set_records(
            tenant_id, resource_id, [replace(r, version=r.version + 1) for r in records]
        )

    def set_fault(self, fault: bool) -> None:
        """Simulate an unavailable inventory source."""
        with self._lock:
            self._fault = fault


class OverlayScopePolicy:
    """The S03 fixture scope policy with a replaceable version label."""

    def __init__(self, base: PolicySource) -> None:
        self._base = base
        self._version: str | None = None

    def load(self) -> PolicyState:
        """Return the base policy, relabelled if a change was simulated."""
        state = self._base.load()
        if self._version is None:
            return state
        return replace(state, version=self._version)

    def set_version(self, version: str | None) -> None:
        """Simulate a reviewed scope policy change."""
        self._version = version


class ParticipationOverlay:
    """Workflow participation with injected triggerers, editors, or submitter.

    S08 has no re-trigger or plan-edit producer yet (S08-R3), so these
    independence cases are proven with recorded participation added here.
    """

    def __init__(self, base: WorkflowParticipationSource | None = None) -> None:
        self._base = base
        self._lock = Lock()
        self._extra: dict[
            tuple[str, str], tuple[str | None, tuple[str, ...], tuple[str, ...]]
        ] = {}

    def bind(self, base: WorkflowParticipationSource) -> None:
        """Attach the authoritative base source (composition root, once)."""
        if self._base is not None:
            raise ValueError("Participation source already bound")
        self._base = base

    def participation(
        self, tenant_id: str, workflow_id: str
    ) -> Sequence[WorkflowParticipation]:
        """Return base participation with any recorded additions.

        Unbound, it returns nothing, which the authorizer treats as unknown
        participation (fail closed).
        """
        if self._base is None:
            return ()
        records = tuple(self._base.participation(tenant_id, workflow_id))
        with self._lock:
            extra = self._extra.get((tenant_id, workflow_id))
        if extra is None:
            return records
        submitter, triggers, editors = extra
        return tuple(
            replace(
                record,
                submitted_by=submitter or record.submitted_by,
                triggered_by=(*record.triggered_by, *triggers),
                plan_editors=(*record.plan_editors, *editors),
            )
            for record in records
        )

    def record(
        self,
        tenant_id: str,
        workflow_id: str,
        *,
        submitted_by: str | None = None,
        triggered_by: tuple[str, ...] = (),
        plan_editors: tuple[str, ...] = (),
    ) -> None:
        """Record who else touched the workflow."""
        with self._lock:
            self._extra[(tenant_id, workflow_id)] = (
                submitted_by,
                triggered_by,
                plan_editors,
            )
