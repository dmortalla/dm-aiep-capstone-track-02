"""S11 verification, compensation planning, and recovery (FR-07, REL-06).

Trusted application code. DETERMINISTIC ONLY: the stage refuses any other
mode, so live workflows stay at the accepted S10 boundary (``VERIFYING``).

**Verification** (``VERIFYING``). For every approved action step the stage:

1. rebuilds the step from authenticated application records only: the
   accepted planning record (re-hashed to the workflow's plan hash), the S08
   action decision binding, the persisted dispatch rows and keys, and the
   MAC-verified ``authorized`` record. Receipts, callbacks, and agent output
   are never inputs;
2. reads the target **independently** through the injected
   ``TargetStateReader`` and validates the observation (CQ1): exact schema
   and types, exact tenant and target, the expected provenance, and
   freshness on the trusted application clock;
3. evaluates a deterministic, action-specific postcondition against the
   expected state derived from the approved parameters and the signed
   pre-dispatch baseline;
4. runs the Verification agent (injected, read-only ``service_status``).

``VERIFIED`` needs every deterministic check to pass **and** every validated
agent verdict to be ``verified``. A failed check is ``VERIFICATION_FAILED``.
A passing check with any other agent result (disagreement, invalid or forged
output, error, timeout, over budget, workflow cap) escalates: the agent can
only prevent success, never cause it. An unusable observation escalates.

**Compensation planning** (``VERIFICATION_FAILED``). Escalate-only catalog
actions escalate. Otherwise the plan is derived solely from the catalog, the
authenticated action plan, and the MAC-verified baseline (validated against
the catalog schema). CQ2: before planning the current observed state must
reconcile with the baseline and the original action; an intervening change
escalates. The injected compensation policy (S08 engine, SEC-02 pre-policy
target checks) signs the decision; the decision and the signed plan record
commit together.

**Compensation verification** (``COMPENSATING`` after every compensation
step completed): the independently observed state must show the approved
restoration and the agent must agree; anything else escalates.

Every write goes through ``WorkflowService`` dedicated S11 methods as
``VERIFICATION_ACTOR``. This module makes no adapter call and imports no
approval, policy, orchestrator, adapter, or telemetry module.
"""

import hashlib
import json
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from types import MappingProxyType

from track2.action_catalog import (
    ACTION_CATALOG,
    CATALOG_VERSION,
    ESCALATE_ONLY,
    PlanStep,
    plan_hash,
)
from track2.action_dispatch import (
    AUTHORIZATION_RECORD_TYPE,
    StepStatus,
    compensation_dispatch_key,
    compensation_hash_steps,
    compensation_plan_hash,
)
from track2.contracts import Mode
from track2.dispatch import dispatch_key
from track2.identity import is_identifier
from track2.ports import (
    DispatchRecordRow,
    ObservationUnavailable,
    TargetObservation,
    TargetStateReader,
)
from track2.tool_harness import SchemaViolation, validate
from track2.workflow import (
    BASELINE_RECORD_TYPE,
    COMPENSATION_PLAN_RECORD_TYPE,
    VERIFICATION_RECORD_TYPE,
    AgentStepDraft,
    AgentStepOutcome,
    AuditReason,
    BindingStep,
    InvalidTransition,
    PlanKind,
    PolicyDecisionRecord,
    VersionConflict,
    WorkflowEvent,
    WorkflowNotFound,
    WorkflowService,
    WorkflowSnapshot,
    WorkflowState,
    canonical_json,
)

MAX_OBSERVATION_AGE = timedelta(seconds=60)
"""An observation older than this (trusted clock) is stale (CQ1)."""
_CLOCK_SKEW = timedelta(seconds=5)
_STATUSES = frozenset({"healthy", "degraded", "unknown"})
_STATE_FIELDS = (
    "status",
    "replicas",
    "deployed_version",
    "restart_generation",
    "cache_epoch",
)
_MAX_COUNTER = 2**31

VerifyAgent = Callable[[WorkflowSnapshot, Mapping[str, object]], AgentStepDraft]
"""Runs the Verification agent without committing (``Orchestrator.verify``)."""
CompensationPolicy = Callable[
    [WorkflowSnapshot, str, tuple[BindingStep, ...]], PolicyDecisionRecord
]
"""Decides a compensation plan (``PolicyStage.decide_compensation``)."""
Mac = Callable[[str, Mapping[str, object]], str]
VerifyMac = Callable[[str, Mapping[str, object], str], bool]


def _scale_parameters(baseline: Mapping[str, object]) -> dict[str, object]:
    return {"replicas": baseline["replicas"]}


COMPENSATION_PARAMETERS: Mapping[
    str, Callable[[Mapping[str, object]], dict[str, object]]
] = MappingProxyType({"scale_service": _scale_parameters})
"""Reviewed rules deriving compensation parameters from the signed baseline,
per compensable action. Only actions listed here can be compensated."""


class _Invalid(Exception):
    """An application record cannot be trusted; carries the audit reason."""

    def __init__(self, reason: AuditReason) -> None:
        super().__init__(reason.value)
        self.reason = reason


@dataclass(frozen=True)
class VerificationOutcome:
    """Sanitized result of one S11 stage call."""

    tenant_id: str
    workflow_id: str
    phase: str
    state: WorkflowState
    reason: str | None

    def as_view(self) -> dict[str, object]:
        """Evidence view."""
        return {
            "workflow_id": self.workflow_id,
            "phase": self.phase,
            "state": self.state.value,
            "reason": self.reason,
        }


@dataclass(frozen=True)
class ActionStep:
    """One authenticated, dispatched action step."""

    step_id: str
    index: int
    action: str
    target: str
    target_version: int
    parameters: Mapping[str, object]
    key: str
    status: str


@dataclass(frozen=True)
class CompensationStep:
    """One step of the signed compensation plan."""

    step_id: str
    action: str
    target: str
    target_version: int
    parameters: Mapping[str, object]
    compensates_step_id: str
    compensates_action: str
    compensates_key: str
    dispatch_key: str = ""
    """This step's own compensation key (not part of the signed record)."""

    def as_record(self) -> dict[str, object]:
        """Canonical form (``COMPENSATION_STEP_FIELDS``)."""
        return {
            "step_id": self.step_id,
            "action": self.action,
            "target": self.target,
            "target_version": self.target_version,
            "parameters": dict(self.parameters),
            "compensates_step_id": self.compensates_step_id,
            "compensates_action": self.compensates_action,
            "compensates_key": self.compensates_key,
        }


def expected_state(
    action: str, parameters: Mapping[str, object], baseline: Mapping[str, object]
) -> dict[str, object]:
    """The application-derived post-state of one action (deterministic).

    Derived only from the approved parameters and the signed baseline.

    Raises:
        _Invalid: For an action without a reviewed postcondition.
    """
    if action == "restart_service":
        restarts = baseline["restart_generation"]
        assert isinstance(restarts, int)
        return {"status": "healthy", "restart_generation": restarts + 1}
    if action == "scale_service":
        return {"replicas": parameters["replicas"]}
    if action == "rollback_deployment":
        return {"deployed_version": parameters["to_version"]}
    if action == "clear_cache":
        epoch = baseline["cache_epoch"]
        assert isinstance(epoch, int)
        return {"cache_epoch": epoch + 1}
    raise _Invalid(AuditReason.VERIFICATION_RECORD_INVALID)


def _same(observed: Mapping[str, object], reference: Mapping[str, object]) -> bool:
    return all(observed[name] == reference[name] for name in _STATE_FIELDS)


def reconcile(
    step: ActionStep,
    baseline: Mapping[str, object],
    observed: Mapping[str, object],
    compensation: CompensationStep | None,
) -> AuditReason | None:
    """Can the approved compensation safely run against the current state (CQ2)?

    Safe only when the observed state is exactly one of:

    * untouched since the signed baseline (same generation and state): an
      idempotent restoration of an already-baseline state;
    * changed only by the original action (one generation, its key, its
      exact expected post-state);
    * already restored by this compensation's own key (an idempotent retry).

    Anything else is an intervening change the approval did not cover.
    """
    generation = baseline["generation"]
    assert isinstance(generation, int)
    if observed["generation"] == generation and _same(observed, baseline):
        return None
    post = {**baseline, **expected_state(step.action, step.parameters, baseline)}
    if (
        observed["generation"] == generation + 1
        and observed["last_change_ref"] == step.key
        and _same(observed, post)
    ):
        return None
    if compensation is not None:
        key = compensation.dispatch_key
        restored = {**post, **compensated_fields(compensation)}
        if (
            observed["last_change_ref"] == key
            and observed["generation"] in (generation + 1, generation + 2)
            and _same(observed, restored)
        ):
            return None
    return AuditReason.COMPENSATION_STATE_CONFLICT


def compensated_fields(step: CompensationStep) -> dict[str, object]:
    """The state fields a compensation step sets (reviewed, per action)."""
    if step.action == "scale_service":
        return {"replicas": step.parameters["replicas"]}
    raise _Invalid(AuditReason.COMPENSATION_PLAN_INVALID)


class VerificationStage:
    """The S11 verification and compensation-planning stage (FR-07, REL-06)."""

    def __init__(
        self,
        workflows: WorkflowService,
        observer: TargetStateReader,
        *,
        verify_agent: VerifyAgent,
        compensation_policy: CompensationPolicy,
        mac: Mac,
        verify_mac: VerifyMac,
        expected_source: str,
        mode: Mode = Mode.DETERMINISTIC,
        max_observation_age: timedelta = MAX_OBSERVATION_AGE,
    ) -> None:
        """Create the stage (composition root only).

        Args:
            workflows: The workflow service (records and dedicated methods).
            observer: The independent, read-only, tenant-scoped read path.
            verify_agent: Runs the Verification agent without committing.
            compensation_policy: Signs a compensation decision (S08 engine).
            mac: Signer for S11 records (the S08 record signer).
            verify_mac: Verifier for signed records.
            expected_source: The only accepted observation provenance.
            mode: Execution mode; only deterministic is implemented.
            max_observation_age: Freshness bound on the trusted clock.

        Raises:
            ValueError: If a non-deterministic mode is requested.
        """
        if mode is not Mode.DETERMINISTIC:
            raise ValueError("S11 verification is deterministic only")
        if not isinstance(expected_source, str) or not expected_source:
            raise ValueError("An expected observation source is required")
        self._workflows = workflows
        self._observer = observer
        self._verify_agent = verify_agent
        self._compensation_policy = compensation_policy
        self._mac = mac
        self._verify_mac = verify_mac
        self._source = expected_source
        self._mode = mode
        self._max_age = max_observation_age

    def __repr__(self) -> str:
        return "VerificationStage(signer=<redacted>)"

    # --- independent observation (CQ1) -------------------------------------------

    def baseline(self, tenant_id: str, target: str) -> dict[str, object]:
        """A validated independent observation for the pre-dispatch baseline.

        Raises:
            ObservationUnavailable: The observation is missing or invalid.
        """
        try:
            return self._observe(tenant_id, target)
        except _Invalid as invalid:
            raise ObservationUnavailable(invalid.reason.value) from None

    def _observe(self, tenant_id: str, target: str) -> dict[str, object]:
        """Observe and validate one target now (raises ``_Invalid``)."""
        try:
            observation = self._observer.observe(tenant_id, target)
        except ObservationUnavailable:
            raise _Invalid(AuditReason.VERIFICATION_OBSERVATION_UNAVAILABLE) from None
        except Exception:  # noqa: BLE001 - any read-path fault fails closed.
            raise _Invalid(AuditReason.VERIFICATION_OBSERVATION_UNAVAILABLE) from None
        if not isinstance(observation, TargetObservation):
            raise _Invalid(AuditReason.VERIFICATION_OBSERVATION_INVALID)
        record = observation.as_record()
        self._check_shape(record, tenant_id, target)
        try:
            taken = datetime.fromisoformat(str(record["observed_at"]))
        except ValueError:
            raise _Invalid(AuditReason.VERIFICATION_OBSERVATION_INVALID) from None
        if taken.utcoffset() is None:
            raise _Invalid(AuditReason.VERIFICATION_OBSERVATION_INVALID)
        now = datetime.fromisoformat(self._workflows.now()).astimezone(UTC)
        age = now - taken.astimezone(UTC)
        if age > self._max_age or age < -_CLOCK_SKEW:
            raise _Invalid(AuditReason.VERIFICATION_OBSERVATION_INVALID)
        return record

    def _check_shape(
        self, record: Mapping[str, object], tenant_id: str, target: str
    ) -> None:
        """Exact schema, types, identity, and provenance (raises ``_Invalid``)."""

        def counter(name: str) -> bool:
            value = record.get(name)
            return type(value) is int and 0 <= value < _MAX_COUNTER

        last = record.get("last_change_ref")
        version = record.get("deployed_version")
        if (
            record.get("tenant_id") != tenant_id
            or record.get("target") != target
            or record.get("source") != self._source
            or not isinstance(record.get("observed_at"), str)
            or record.get("status") not in _STATUSES
            or not counter("replicas")
            or not isinstance(version, str)
            or not 0 < len(version) <= 32
            or not counter("restart_generation")
            or not counter("cache_epoch")
            or not counter("generation")
            or not (last is None or (isinstance(last, str) and 0 < len(last) <= 96))
        ):
            raise _Invalid(AuditReason.VERIFICATION_OBSERVATION_INVALID)

    # --- authenticated application records ---------------------------------------

    def _action_steps(self, snapshot: WorkflowSnapshot) -> list[ActionStep]:
        """Rebuild the dispatched action steps from authenticated records."""
        tenant, workflow = snapshot.tenant_id, snapshot.workflow_id
        if snapshot.plan_hash is None:
            raise _Invalid(AuditReason.VERIFICATION_RECORD_INVALID)
        plans = [
            s
            for s in self._workflows.agent_steps(tenant, workflow)
            if s.agent_role == "planning"
            and s.outcome is AgentStepOutcome.ACCEPTED
            and s.output is not None
            and s.plan_hash == snapshot.plan_hash
        ]
        if len(plans) != 1 or plans[0].output is None:
            raise _Invalid(AuditReason.VERIFICATION_RECORD_INVALID)
        output = plans[0].output
        steps, targets = output.get("steps"), output.get("targets")
        if (
            not isinstance(steps, list)
            or not isinstance(targets, list)
            or len(steps) != len(targets)
            or not steps
            or output.get("catalog_version") != CATALOG_VERSION
            or output.get("plan_hash") != snapshot.plan_hash
        ):
            raise _Invalid(AuditReason.VERIFICATION_RECORD_INVALID)
        _, decision = self._workflows.current_decision(tenant, workflow)
        if decision is None:
            raise _Invalid(AuditReason.VERIFICATION_RECORD_INVALID)
        rows = {
            r.dispatch_key: r
            for r in self._workflows.store.dispatch_steps(tenant, workflow)
            if r.plan_kind == PlanKind.ACTION.value
        }
        proposal: list[PlanStep] = []
        result: list[ActionStep] = []
        for index, (step, target) in enumerate(zip(steps, targets, strict=True), 1):
            if (
                not isinstance(step, dict)
                or not isinstance(target, dict)
                or set(step) != {"step_id", "action", "target", "parameters"}
                or step["action"] not in ACTION_CATALOG
                or not isinstance(step["parameters"], dict)
                or not isinstance(step["step_id"], str)
                or not is_identifier(step["target"])
                or target.get("step_id") != step["step_id"]
                or target.get("resource_id") != step["target"]
                or type(target.get("version")) is not int
            ):
                raise _Invalid(AuditReason.VERIFICATION_RECORD_INVALID)
            key = dispatch_key(workflow, step["step_id"], snapshot.plan_hash)
            row = rows.get(key)
            if (
                row is None
                or row.step_id != step["step_id"]
                or row.action != step["action"]
                or row.target != step["target"]
                or row.decision_id != decision.decision_id
                or row.parameters_sha256
                != hashlib.sha256(
                    canonical_json(step["parameters"]).encode("utf-8")
                ).hexdigest()
            ):
                raise _Invalid(AuditReason.VERIFICATION_RECORD_INVALID)
            proposal.append(
                PlanStep(
                    step["step_id"], step["action"], step["target"], step["parameters"]
                )
            )
            version = target["version"]
            assert isinstance(version, int)
            result.append(
                ActionStep(
                    step["step_id"],
                    index,
                    step["action"],
                    step["target"],
                    version,
                    MappingProxyType(dict(step["parameters"])),
                    key,
                    row.status,
                )
            )
        if (
            plan_hash(workflow, proposal) != snapshot.plan_hash
            or len(rows) != len(result)
            or tuple((s.step_id, s.action, s.target, s.target_version) for s in result)
            != tuple(
                (b.step_id, b.action, b.target, b.target_version)
                for b in decision.binding()
            )
        ):
            raise _Invalid(AuditReason.VERIFICATION_RECORD_INVALID)
        self._check_authorized(snapshot, result)
        return result

    def _check_authorized(
        self, snapshot: WorkflowSnapshot, steps: Sequence[ActionStep]
    ) -> None:
        """The signed S09 authorization record binds exactly these steps."""
        records = [
            r
            for r in self._workflows.store.dispatch_records(
                snapshot.tenant_id, snapshot.workflow_id
            )
            if r.kind == "authorized"
        ]
        if len(records) != 1:
            raise _Invalid(AuditReason.VERIFICATION_RECORD_INVALID)
        fields = self._signed_fields(records[0], AUTHORIZATION_RECORD_TYPE)
        bound = fields.get("steps")
        if (
            fields.get("tenant_id") != snapshot.tenant_id
            or fields.get("workflow_id") != snapshot.workflow_id
            or fields.get("plan_hash") != snapshot.plan_hash
            or not isinstance(bound, list)
            or [b.get("key") if isinstance(b, dict) else None for b in bound]
            != [s.key for s in steps]
        ):
            raise _Invalid(AuditReason.VERIFICATION_RECORD_INVALID)

    def _signed_fields(
        self, row: DispatchRecordRow, record_type: str
    ) -> dict[str, object]:
        """Parse and MAC-verify one signed record (raises ``_Invalid``)."""
        if row.binding_json is None or row.record_mac is None:
            raise _Invalid(AuditReason.VERIFICATION_RECORD_INVALID)
        try:
            fields = json.loads(row.binding_json)
        except ValueError:
            raise _Invalid(AuditReason.VERIFICATION_RECORD_INVALID) from None
        if (
            not isinstance(fields, dict)
            or canonical_json(fields) != row.binding_json
            or not self._authentic(record_type, fields, row.record_mac)
        ):
            raise _Invalid(AuditReason.VERIFICATION_RECORD_INVALID)
        return fields

    def _authentic(
        self, record_type: str, fields: Mapping[str, object], mac: str
    ) -> bool:
        try:
            return self._verify_mac(record_type, fields, mac)
        except Exception:  # noqa: BLE001 - verification faults fail closed.
            return False

    def _baselines(
        self, snapshot: WorkflowSnapshot, steps: Sequence[ActionStep]
    ) -> dict[str, dict[str, object]]:
        """The signed pre-dispatch baseline per step key (raises ``_Invalid``)."""
        rows = [
            r
            for r in self._workflows.store.dispatch_records(
                snapshot.tenant_id, snapshot.workflow_id
            )
            if r.kind == "baseline_observed"
        ]
        result: dict[str, dict[str, object]] = {}
        for step in steps:
            matching = [r for r in rows if r.dispatch_key == step.key]
            if not matching:
                raise _Invalid(AuditReason.BASELINE_UNAVAILABLE)
            if len(matching) != 1:
                raise _Invalid(AuditReason.BASELINE_INVALID)
            row = matching[0]
            if not self._baseline_authentic(row):
                raise _Invalid(AuditReason.BASELINE_INVALID)
            assert row.binding_json is not None
            fields = json.loads(row.binding_json)
            observed = fields.get("observation")
            if (
                fields.get("tenant_id") != snapshot.tenant_id
                or fields.get("workflow_id") != snapshot.workflow_id
                or fields.get("plan_hash") != snapshot.plan_hash
                or fields.get("dispatch_key") != step.key
                or fields.get("step_id") != step.step_id
                or fields.get("action") != step.action
                or fields.get("target") != step.target
                or fields.get("mode") != self._mode.value
                or not isinstance(observed, dict)
            ):
                raise _Invalid(AuditReason.BASELINE_INVALID)
            try:
                self._check_shape(observed, snapshot.tenant_id, step.target)
            except _Invalid:
                raise _Invalid(AuditReason.BASELINE_INVALID) from None
            result[step.key] = observed
        return result

    def _baseline_authentic(self, row: DispatchRecordRow) -> bool:
        """The baseline record parses canonically and its MAC verifies."""
        if row.binding_json is None or row.record_mac is None:
            return False
        try:
            fields = json.loads(row.binding_json)
        except ValueError:
            return False
        return (
            isinstance(fields, dict)
            and canonical_json(fields) == row.binding_json
            and self._authentic(BASELINE_RECORD_TYPE, fields, row.record_mac)
        )

    def _compensation_plan(
        self, snapshot: WorkflowSnapshot, decision: PolicyDecisionRecord
    ) -> list[CompensationStep]:
        """The signed compensation plan the decision binds (raises ``_Invalid``)."""
        records = [
            r
            for r in self._workflows.store.dispatch_records(
                snapshot.tenant_id, snapshot.workflow_id
            )
            if r.kind == "compensation_plan"
        ]
        if len(records) != 1:
            raise _Invalid(AuditReason.COMPENSATION_PLAN_INVALID)
        try:
            fields = self._signed_fields(records[0], COMPENSATION_PLAN_RECORD_TYPE)
        except _Invalid:
            raise _Invalid(AuditReason.COMPENSATION_PLAN_INVALID) from None
        raw = fields.get("steps")
        if (
            fields.get("plan_hash") != decision.plan_hash
            or fields.get("action_plan_hash") != snapshot.plan_hash
            or fields.get("tenant_id") != snapshot.tenant_id
            or fields.get("workflow_id") != snapshot.workflow_id
            or not isinstance(raw, list)
            or snapshot.plan_hash is None
            or compensation_plan_hash(
                snapshot.workflow_id,
                snapshot.plan_hash,
                compensation_hash_steps(raw),
            )
            != decision.plan_hash
        ):
            raise _Invalid(AuditReason.COMPENSATION_PLAN_INVALID)
        steps: list[CompensationStep] = []
        for item in raw:
            if not isinstance(item, dict):
                raise _Invalid(AuditReason.COMPENSATION_PLAN_INVALID)
            parameters = item.get("parameters")
            if not isinstance(parameters, dict):
                raise _Invalid(AuditReason.COMPENSATION_PLAN_INVALID)
            step = CompensationStep(
                str(item.get("step_id")),
                str(item.get("action")),
                str(item.get("target")),
                int(str(item.get("target_version"))),
                MappingProxyType(dict(parameters)),
                str(item.get("compensates_step_id")),
                str(item.get("compensates_action")),
                str(item.get("compensates_key")),
                compensation_dispatch_key(
                    snapshot.workflow_id, str(item.get("step_id")), decision.plan_hash
                ),
            )
            steps.append(step)
        return steps

    # --- verification ------------------------------------------------------------

    def verify(self, tenant_id: str, workflow_id: str) -> VerificationOutcome:
        """Verify one ``VERIFYING`` workflow's action outcome (FR-07).

        Raises:
            WorkflowNotFound: Unknown workflow for the tenant.
            InvalidTransition: Not ``VERIFYING`` (nothing is written).
        """
        snapshot = self._workflows.get(tenant_id, workflow_id)
        if snapshot.state is not WorkflowState.VERIFYING:
            raise InvalidTransition()
        try:
            steps = self._action_steps(snapshot)
            if any(s.status != StepStatus.COMPLETED.value for s in steps):
                raise _Invalid(AuditReason.VERIFICATION_RECORD_INVALID)
            baselines = self._baselines(snapshot, steps)
        except _Invalid as invalid:
            return self._escalate(snapshot, invalid.reason, "action")
        checks: list[dict[str, object]] = []
        drafts: list[AgentStepDraft] = []
        passed = True
        try:
            for step in steps:
                observed = self._observe(tenant_id, step.target)
                base = baselines[step.key]
                expected = expected_state(step.action, step.parameters, base)
                ok = self._check_step(step, base, expected, observed)
                passed = passed and ok
                checks.append(self._check_view(step, expected, observed, ok))
        except _Invalid as invalid:
            return self._escalate(snapshot, invalid.reason, "action")
        for step in steps:
            base = baselines[step.key]
            expected = expected_state(step.action, step.parameters, base)
            drafts.append(
                self._agent(
                    snapshot,
                    {
                        "step_id": step.step_id,
                        "action": step.action,
                        "target": step.target,
                        "parameters": dict(step.parameters),
                    },
                    str(expected.get("status", base["status"])),
                    step.status,
                )
            )
        event, reason = self._combine(passed, drafts, PlanKind.ACTION)
        outcome = self._complete(
            snapshot, PlanKind.ACTION, event, reason, drafts, checks
        )
        if outcome.state is WorkflowState.VERIFICATION_FAILED:
            return self.plan_compensation(tenant_id, workflow_id)
        return outcome

    def _check_step(
        self,
        step: ActionStep,
        baseline: Mapping[str, object],
        expected: Mapping[str, object],
        observed: Mapping[str, object],
    ) -> bool:
        """The deterministic, action-specific postcondition of one step."""
        generation = baseline["generation"]
        assert isinstance(generation, int)
        value = observed["generation"]
        assert isinstance(value, int)
        return value >= generation and all(
            observed[name] == wanted for name, wanted in expected.items()
        )

    @staticmethod
    def _check_view(
        step: ActionStep | CompensationStep,
        expected: Mapping[str, object],
        observed: Mapping[str, object],
        ok: bool,
    ) -> dict[str, object]:
        return {
            "step_id": step.step_id,
            "target": step.target,
            "passed": ok,
            "expected": dict(expected),
            "observed": {name: observed[name] for name in expected},
        }

    def _agent(
        self,
        snapshot: WorkflowSnapshot,
        step: Mapping[str, object],
        expected_status: str,
        step_status: str,
    ) -> AgentStepDraft:
        """Run the Verification agent; the receipt is untrusted context only."""
        return self._verify_agent(
            snapshot,
            {
                "step": step,
                "expected_status": expected_status,
                "receipt": f"adapter reported step status {step_status}",
            },
        )

    @staticmethod
    def _combine(
        passed: bool, drafts: Sequence[AgentStepDraft], phase: PlanKind
    ) -> tuple[WorkflowEvent, AuditReason | None]:
        """Deterministic checks decide; the agent can only refuse success."""
        if not passed:
            if phase is PlanKind.ACTION:
                return (
                    WorkflowEvent.VERIFICATION_FAILED,
                    AuditReason.VERIFICATION_CHECK_FAILED,
                )
            return WorkflowEvent.ESCALATE, AuditReason.COMPENSATION_VERIFICATION_FAILED
        for draft in drafts:
            if draft.outcome is not AgentStepOutcome.ACCEPTED:
                return WorkflowEvent.ESCALATE, (
                    draft.reason or AuditReason.AGENT_INVALID_OUTPUT
                )
            if draft.output is None or draft.output.get("verdict") != "verified":
                return WorkflowEvent.ESCALATE, AuditReason.VERIFICATION_AGENT_DISAGREED
        if not drafts:
            return WorkflowEvent.ESCALATE, AuditReason.VERIFICATION_RECORD_INVALID
        return (
            (WorkflowEvent.VERIFICATION_PASSED, None)
            if phase is PlanKind.ACTION
            else (WorkflowEvent.COMPENSATION_VERIFIED, None)
        )

    def _complete(
        self,
        snapshot: WorkflowSnapshot,
        phase: PlanKind,
        event: WorkflowEvent,
        reason: AuditReason | None,
        drafts: Sequence[AgentStepDraft],
        checks: Sequence[Mapping[str, object]],
    ) -> VerificationOutcome:
        fields: dict[str, object] = {
            "tenant_id": snapshot.tenant_id,
            "workflow_id": snapshot.workflow_id,
            "phase": phase.value,
            "plan_hash": snapshot.plan_hash,
            "checks": [dict(c) for c in checks],
            "agent": [
                {
                    "outcome": d.outcome.value,
                    "reason": d.reason.value if d.reason else None,
                    "verdict": (None if d.output is None else d.output.get("verdict")),
                }
                for d in drafts
            ],
            "event": event.value,
            "reason": reason.value if reason else None,
            "mode": self._mode.value,
        }
        try:
            mac = self._mac(VERIFICATION_RECORD_TYPE, fields)
        except Exception:  # noqa: BLE001 - without a key nothing can be bound.
            return self._escalate(
                snapshot, AuditReason.VERIFICATION_RECORD_INVALID, phase.value
            )
        record = DispatchRecordRow(
            record_seq=0,
            tenant_id=snapshot.tenant_id,
            workflow_id=snapshot.workflow_id,
            dispatch_key=None,
            kind="verification_result",
            outcome=event.value,
            reason=reason.value if reason else None,
            attempt=0,
            provider_ref=None,
            binding_json=canonical_json(fields),
            record_mac=mac,
            mode=self._mode.value,
            recorded_at=self._workflows.now(),
        )
        try:
            updated = self._workflows.complete_verification(
                snapshot.tenant_id,
                snapshot.workflow_id,
                snapshot.version,
                phase=phase,
                event=event,
                reason=reason,
                agent_steps=drafts,
                evidence=(record,),
            )
        except VersionConflict, InvalidTransition, WorkflowNotFound:
            return self._cancelled(snapshot, phase.value)
        return VerificationOutcome(
            updated.tenant_id,
            updated.workflow_id,
            phase.value,
            updated.state,
            reason.value if reason else None,
        )

    # --- compensation planning ---------------------------------------------------

    def plan_compensation(
        self, tenant_id: str, workflow_id: str
    ) -> VerificationOutcome:
        """Plan and decide the compensation of a ``VERIFICATION_FAILED`` workflow.

        Raises:
            WorkflowNotFound: Unknown workflow for the tenant.
            InvalidTransition: Not ``VERIFICATION_FAILED`` (nothing written).
        """
        snapshot = self._workflows.get(tenant_id, workflow_id)
        if snapshot.state is not WorkflowState.VERIFICATION_FAILED:
            raise InvalidTransition()
        try:
            steps = self._action_steps(snapshot)
            if any(
                ACTION_CATALOG[s.action].compensation == ESCALATE_ONLY for s in steps
            ):
                raise _Invalid(AuditReason.COMPENSATION_ESCALATE_ONLY)
            baselines = self._baselines(snapshot, steps)
            plan = self._derive(snapshot, steps, baselines)
            for comp, step in plan:
                observed = self._observe(tenant_id, step.target)
                conflict = reconcile(step, baselines[step.key], observed, None)
                if conflict is not None:
                    raise _Invalid(conflict)
        except _Invalid as invalid:
            return self._escalate(snapshot, invalid.reason, "compensation_planning")
        assert snapshot.plan_hash is not None
        records = [comp.as_record() for comp, _ in plan]
        digest = compensation_plan_hash(
            workflow_id, snapshot.plan_hash, compensation_hash_steps(records)
        )
        fields: dict[str, object] = {
            "tenant_id": tenant_id,
            "workflow_id": workflow_id,
            "action_plan_hash": snapshot.plan_hash,
            "plan_hash": digest,
            "catalog_version": CATALOG_VERSION,
            "steps": records,
            "mode": self._mode.value,
        }
        binding = tuple(
            BindingStep(c.step_id, c.action, c.target, c.target_version)
            for c, _ in plan
        )
        try:
            mac = self._mac(COMPENSATION_PLAN_RECORD_TYPE, fields)
            decision = self._compensation_policy(snapshot, digest, binding)
        except Exception:  # noqa: BLE001 - a policy or signing fault fails closed.
            return self._escalate(
                snapshot, AuditReason.POLICY_ERROR, "compensation_planning"
            )
        row = DispatchRecordRow(
            record_seq=0,
            tenant_id=tenant_id,
            workflow_id=workflow_id,
            dispatch_key=None,
            kind="compensation_plan",
            outcome="planned",
            reason=None,
            attempt=0,
            provider_ref=None,
            binding_json=canonical_json(fields),
            record_mac=mac,
            mode=self._mode.value,
            recorded_at=self._workflows.now(),
        )
        try:
            updated = self._workflows.record_compensation_decision(
                tenant_id, workflow_id, snapshot.version, decision, row
            )
        except VersionConflict, InvalidTransition, WorkflowNotFound:
            return self._cancelled(snapshot, "compensation_planning")
        reason = (
            self._last_reason(updated)
            if updated.state is WorkflowState.ESCALATED
            else None
        )
        return VerificationOutcome(
            tenant_id, workflow_id, "compensation_planning", updated.state, reason
        )

    def _derive(
        self,
        snapshot: WorkflowSnapshot,
        steps: Sequence[ActionStep],
        baselines: Mapping[str, Mapping[str, object]],
    ) -> list[tuple[CompensationStep, ActionStep]]:
        """Compensation steps in reverse order, from reviewed rules only."""
        plan: list[tuple[CompensationStep, ActionStep]] = []
        for position, step in enumerate(reversed(steps), 1):
            compensation = ACTION_CATALOG[step.action].compensation
            derive = COMPENSATION_PARAMETERS.get(step.action)
            if (
                compensation is None
                or compensation == ESCALATE_ONLY
                or compensation not in ACTION_CATALOG
                or derive is None
            ):
                raise _Invalid(AuditReason.COMPENSATION_PLAN_INVALID)
            parameters = derive(baselines[step.key])
            try:
                validate(parameters, ACTION_CATALOG[compensation].parameters_schema)
            except SchemaViolation:
                raise _Invalid(AuditReason.COMPENSATION_PLAN_INVALID) from None
            plan.append(
                (
                    CompensationStep(
                        f"s{position}",
                        compensation,
                        step.target,
                        step.target_version,
                        MappingProxyType(parameters),
                        step.step_id,
                        step.action,
                        step.key,
                    ),
                    step,
                )
            )
        return plan

    def reconcile_step(
        self, tenant_id: str, workflow_id: str, step_id: str
    ) -> AuditReason | None:
        """CQ2 check immediately before one compensation attempt (injected).

        Returns ``None`` only if the current observed state of the step's
        target reconciles with the signed baseline, the original action, and
        this compensation; otherwise the sanitized reason (nothing written).
        """
        try:
            snapshot, decision = self._workflows.compensation_decision(
                tenant_id, workflow_id
            )
            if decision is None:
                return AuditReason.COMPENSATION_PLAN_INVALID
            plan = self._compensation_plan(snapshot, decision)
            steps = {s.key: s for s in self._action_steps(snapshot)}
            baselines = self._baselines(snapshot, list(steps.values()))
            matching = [c for c in plan if c.step_id == step_id]
            if len(matching) != 1 or matching[0].compensates_key not in steps:
                return AuditReason.COMPENSATION_PLAN_INVALID
            comp = matching[0]
            action = steps[comp.compensates_key]
            observed = self._observe(tenant_id, comp.target)
            return reconcile(action, baselines[action.key], observed, comp)
        except _Invalid as invalid:
            return invalid.reason

    # --- compensation verification -----------------------------------------------

    def verify_compensation(
        self, tenant_id: str, workflow_id: str
    ) -> VerificationOutcome:
        """Verify a fully dispatched compensation independently (REL-06).

        Raises:
            WorkflowNotFound: Unknown workflow for the tenant.
            InvalidTransition: Not ``COMPENSATING`` (nothing is written).
        """
        snapshot = self._workflows.get(tenant_id, workflow_id)
        if snapshot.state is not WorkflowState.COMPENSATING:
            raise InvalidTransition()
        rows = [
            r
            for r in self._workflows.store.dispatch_steps(tenant_id, workflow_id)
            if r.plan_kind == PlanKind.COMPENSATION.value
        ]
        if not rows or any(r.status != StepStatus.COMPLETED.value for r in rows):
            return VerificationOutcome(
                tenant_id,
                workflow_id,
                "compensation",
                snapshot.state,
                "compensation_not_dispatched",
            )
        try:
            _, decision = self._workflows.compensation_decision(tenant_id, workflow_id)
            if decision is None:
                raise _Invalid(AuditReason.COMPENSATION_PLAN_INVALID)
            plan = self._compensation_plan(snapshot, decision)
            steps = {s.key: s for s in self._action_steps(snapshot)}
            baselines = self._baselines(snapshot, list(steps.values()))
            checks: list[dict[str, object]] = []
            passed = True
            for comp in plan:
                action = steps.get(comp.compensates_key)
                if action is None:
                    raise _Invalid(AuditReason.COMPENSATION_PLAN_INVALID)
                observed = self._observe(tenant_id, comp.target)
                expected = compensated_fields(comp)
                base = baselines[action.key]
                allowed_refs = {
                    base["last_change_ref"],
                    action.key,
                    comp.dispatch_key,
                }
                ok = (
                    all(observed[name] == value for name, value in expected.items())
                    and observed["last_change_ref"] in allowed_refs
                )
                passed = passed and ok
                checks.append(self._check_view(comp, expected, observed, ok))
        except _Invalid as invalid:
            return self._escalate(snapshot, invalid.reason, "compensation")
        drafts = []
        for comp in plan:
            base = baselines[steps[comp.compensates_key].key]
            drafts.append(
                self._agent(
                    snapshot,
                    {
                        "step_id": comp.step_id,
                        "action": comp.action,
                        "target": comp.target,
                        "parameters": dict(comp.parameters),
                    },
                    str(base["status"]),
                    StepStatus.COMPLETED.value,
                )
            )
        event, reason = self._combine(passed, drafts, PlanKind.COMPENSATION)
        return self._complete(
            snapshot, PlanKind.COMPENSATION, event, reason, drafts, checks
        )

    # --- recovery ----------------------------------------------------------------

    def recover(self) -> tuple[VerificationOutcome, ...]:
        """Finish governed S11 work after a restart (REL-01 applied).

        ``VERIFYING`` is verified, ``VERIFICATION_FAILED`` is planned (one
        decision per plan hash: never duplicated), and a fully dispatched
        ``COMPENSATING`` workflow is verified. Nothing is re-executed.
        """
        outcomes: list[VerificationOutcome] = []
        rows = self._workflows.store.workflows_in_states(
            [
                WorkflowState.VERIFYING.value,
                WorkflowState.VERIFICATION_FAILED.value,
                WorkflowState.COMPENSATING.value,
            ]
        )
        for row in rows:
            tenant, workflow = row.tenant_id, row.workflow_id
            if not self._workflows.store.policy_decisions(tenant, workflow):
                continue  # S04 fixture workflows are not governed here.
            try:
                if row.state == WorkflowState.VERIFYING.value:
                    outcomes.append(self.verify(tenant, workflow))
                elif row.state == WorkflowState.VERIFICATION_FAILED.value:
                    outcomes.append(self.plan_compensation(tenant, workflow))
                else:
                    outcome = self.verify_compensation(tenant, workflow)
                    if outcome.state is not WorkflowState.COMPENSATING:
                        outcomes.append(outcome)
            except InvalidTransition, VersionConflict:
                continue
        return tuple(outcomes)

    # --- helpers -----------------------------------------------------------------

    def _escalate(
        self, snapshot: WorkflowSnapshot, reason: AuditReason, phase: str
    ) -> VerificationOutcome:
        try:
            updated = self._workflows.escalate_verification(
                snapshot.tenant_id, snapshot.workflow_id, snapshot.version, reason
            )
        except VersionConflict, InvalidTransition, WorkflowNotFound:
            return self._cancelled(snapshot, phase)
        return VerificationOutcome(
            updated.tenant_id, updated.workflow_id, phase, updated.state, reason.value
        )

    def _cancelled(self, snapshot: WorkflowSnapshot, phase: str) -> VerificationOutcome:
        current = self._workflows.get(snapshot.tenant_id, snapshot.workflow_id)
        return VerificationOutcome(
            current.tenant_id,
            current.workflow_id,
            phase,
            current.state,
            AuditReason.VERSION_CONFLICT.value,
        )

    def _last_reason(self, snapshot: WorkflowSnapshot) -> str | None:
        events = [
            e
            for e in self._workflows.audit(snapshot.tenant_id, snapshot.workflow_id)
            if e.to_state is snapshot.state
        ]
        if not events or events[-1].reason is None:
            return None
        return events[-1].reason.value


__all__ = [
    "COMPENSATION_PARAMETERS",
    "MAX_OBSERVATION_AGE",
    "ActionStep",
    "CompensationStep",
    "VerificationOutcome",
    "VerificationStage",
    "expected_state",
    "reconcile",
]
