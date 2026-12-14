"""S08 deterministic policy engine and policy stage (FR-04, SEC-02, SEC-04c).

Application code, not a model, decides (ADR-005 §4, ADR-004 §1-4):

1. **Pre-policy target check.** Every plan step's target is re-checked by the
   S03 authorizer against the authoritative inventory and current scope
   policy: tenant ownership, single ownership, approved resource type and
   environment, freshness, the version recorded when the plan was validated,
   and action-to-target compatibility. Any failure rejects the plan before
   policy and escalates (fail closed). S07's earlier resolution is not
   trusted indefinitely.
2. **Decision table.** ``PolicyEngine.decide`` is a pure function of the
   validated plan steps, the reviewed action catalog, and the tenant's
   versioned decision rules. Its inputs are typed so that agent narrative,
   confidence, self-assessed risk, retrieved text, and plan rationale cannot
   reach it. Outcomes: deny, no-action closure, or approval required (count
   and role). Strict HITL (Q-04 decided "No", H1): no rule, risk class, or
   tenant setting can yield zero approvals for a side-effecting plan.
3. **Advisory Risk/Policy step.** For no-action and approval-required
   outcomes the S07 Risk/Policy agent runs through the injected advisor
   (the orchestrator's budgets, executor, token caps, and telemetry). Its
   output can only add scrutiny (escalate); it can never lower risk, reduce
   approvals, override a denial, or create an approval. Invalid, forged,
   timed-out, or over-budget output escalates.
4. **Durable, resumable outcome.** The decision record (HMAC-SHA256 signed
   with a key from the secrets port) commits with PLANNED → POLICY_EVALUATED;
   the outcome commits with the advisory step. ``resume`` completes from the
   persisted decision, never re-deciding, after re-verifying its integrity,
   the current policy versions, and the targets.

Telemetry uses only the OpenTelemetry **API** (no-op by default; the
composition root may inject a tracer and meter). Attribute values are enums,
identifiers, or integers only; never keys, MACs, narratives, or prompts.
"""

import hmac
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta
from enum import StrEnum
from hashlib import sha256
from threading import Lock
from types import MappingProxyType
from typing import Protocol

from opentelemetry import metrics, trace
from opentelemetry.trace import Status, StatusCode

from track2.action_catalog import (
    ACTION_CATALOG,
    CATALOG_VERSION,
    MAX_PLAN_STEPS,
    CatalogAction,
    PlanStep,
    RiskClass,
    plan_hash,
)
from track2.authorization import Authorizer, Reason
from track2.contracts import Mode
from track2.identity import is_identifier
from track2.ports import SecretsPort, StoreCorrupted
from track2.workflow import (
    AGENT_FAILURE_REASONS,
    APPROVAL_RECORD_TYPE,
    APPROVER_ROLE,
    DECIDED_OUTCOMES,
    DECISION_RECORD_TYPE,
    MAX_REQUIRED_APPROVALS,
    AgentStepDraft,
    AgentStepOutcome,
    ApprovalRecord,
    AuditReason,
    BindingStep,
    DecisionStep,
    InvalidTransition,
    LiveRuntimeAuthority,
    PlanKind,
    PolicyDecisionRecord,
    PolicyOutcome,
    VersionConflict,
    WorkflowNotFound,
    WorkflowService,
    WorkflowSnapshot,
    WorkflowState,
    decision_digest_of,
    decision_id_for,
    record_canonical,
    require_runtime_mode,
)

DECISION_POLICY_VERSION = "s08-decision-policy-v1"
APPROVAL_MAC_KEY = "APPROVAL_MAC_KEY"
"""Secrets-port name of the approval and decision record MAC key."""
MIN_MAC_KEY_BYTES = 32
MIN_APPROVAL_TTL = timedelta(minutes=5)
MAX_APPROVAL_TTL = timedelta(hours=24)
MAX_NARRATIVE_CHARS = 600

POLICY_TELEMETRY_KEYS = frozenset(
    {
        "track2.workflow.id",
        "track2.tenant.id",
        "track2.mode",
        "track2.policy.decision",
        "track2.policy.version",
        "track2.reason",
        "track2.outcome",
        "track2.approvals.required",
        "track2.approvals.recorded",
        "track2.plan.steps",
    }
)
"""The only attribute keys S08 policy and approval telemetry may carry."""

_RISK_ORDER: Mapping[RiskClass, int] = MappingProxyType(
    {RiskClass.NONE: 0, RiskClass.LOW: 1, RiskClass.MEDIUM: 2, RiskClass.HIGH: 3}
)
_APPROVAL_CLASSES = (RiskClass.LOW, RiskClass.MEDIUM, RiskClass.HIGH)


def telemetry_attributes(values: Mapping[str, str | int]) -> dict[str, str | int]:
    """Return ``values`` only if every key is allowlisted (ADR-010 redaction)."""
    if set(values) - POLICY_TELEMETRY_KEYS:
        raise ValueError("Telemetry attribute not allowlisted")
    return dict(values)


# --- reviewed, versioned tenant decision rules ---------------------------------


@dataclass(frozen=True)
class TenantDecisionRules:
    """One tenant's reviewed decision rules (versioned, validated at load).

    Attributes:
        tenant_id: The tenant these rules govern.
        version: Rules version recorded in every decision.
        denied_actions: Catalog actions this tenant never allows.
        max_risk: Highest plan risk the tenant allows; above it is denied.
        approvals: Required approvals per risk class (strict HITL: >= 1).
        approval_ttl: Approval request lifetime, assigned by the server.
    """

    tenant_id: str
    version: str
    denied_actions: frozenset[str]
    max_risk: RiskClass
    approvals: Mapping[RiskClass, int]
    approval_ttl: timedelta


class DecisionPolicySource(Protocol):
    """Supplies the current reviewed decision rules for a tenant."""

    def load(self, tenant_id: str) -> TenantDecisionRules | None:
        """Return the tenant's rules, or ``None`` if it has none."""
        ...


def validate_rules(
    rules: object,
    tenant_id: str,
    catalog: Mapping[str, CatalogAction] = ACTION_CATALOG,
) -> TenantDecisionRules:
    """Validate rules, including the strict-HITL invariant (Q-04, H1).

    Raises:
        TypeError: If ``rules`` is not a ``TenantDecisionRules``.
        ValueError: On any malformed field, unknown action, approval count
            outside 1..3 for an allowed risk class, or invalid expiry.
    """
    if not isinstance(rules, TenantDecisionRules):
        raise TypeError("Rules must be TenantDecisionRules")
    if (
        not is_identifier(rules.tenant_id)
        or rules.tenant_id != tenant_id
        or not isinstance(rules.version, str)
        or not rules.version
        or len(rules.version) > 64
        or not rules.version.isascii()
    ):
        raise ValueError("Invalid rules identity")
    if not isinstance(rules.denied_actions, frozenset) or not all(
        isinstance(action, str) and action in catalog for action in rules.denied_actions
    ):
        raise ValueError("Denied actions must be catalog actions")
    if not isinstance(rules.max_risk, RiskClass) or rules.max_risk is RiskClass.NONE:
        raise ValueError("Invalid risk ceiling")
    if not isinstance(rules.approvals, Mapping) or set(rules.approvals) - set(
        _APPROVAL_CLASSES
    ):
        raise ValueError("Invalid approval table")
    for risk in _APPROVAL_CLASSES:
        if _RISK_ORDER[risk] > _RISK_ORDER[rules.max_risk]:
            continue
        count = rules.approvals.get(risk)
        if type(count) is not int or not 1 <= count <= MAX_REQUIRED_APPROVALS:
            # Strict HITL: every allowed side-effecting risk class needs a
            # human; zero, missing, or non-integer counts are refused.
            raise ValueError("Every allowed risk class needs 1 to 3 approvals")
    if (
        not isinstance(rules.approval_ttl, timedelta)
        or not MIN_APPROVAL_TTL <= rules.approval_ttl <= MAX_APPROVAL_TTL
    ):
        raise ValueError("Invalid approval expiry")
    return rules


# --- the pure decision table -----------------------------------------------------


@dataclass(frozen=True)
class PolicyStep:
    """One validated, target-checked plan step: the engine's only plan input."""

    step_id: str
    action: str
    target: str
    target_version: int


@dataclass(frozen=True)
class EngineDecision:
    """The decision table's result."""

    outcome: PolicyOutcome
    reason: str | None
    plan_risk: RiskClass
    required_approvals: int
    approver_role: str | None
    approval_ttl: timedelta | None

    def __post_init__(self) -> None:
        if (self.outcome is PolicyOutcome.APPROVAL_REQUIRED) != (
            self.required_approvals >= 1
        ):
            raise ValueError("Approval count must match the outcome")


def _error(reason: str, risk: RiskClass = RiskClass.NONE) -> EngineDecision:
    return EngineDecision(PolicyOutcome.POLICY_ERROR, reason, risk, 0, None, None)


class PolicyEngine:
    """Deterministic decision table (ADR-005 §4). Rows in order; first wins.

    1. (Stage) any target check fails → rejected before policy.
    2. Rules missing or invalid, or catalog version unknown → policy error.
    3. Any step action in the tenant's denied actions → DENY.
    4. Plan risk above the tenant's ceiling → DENY.
    5. No side-effecting step → NO_ACTION.
    6-8. Otherwise APPROVAL_REQUIRED with the tenant's count for the plan
       risk (side-effecting plans are never below ``low``), role approver.
    """

    def decide(
        self,
        steps: Sequence[PolicyStep],
        rules: object,
        *,
        tenant_id: str,
        catalog: Mapping[str, CatalogAction] = ACTION_CATALOG,
        catalog_version: str = CATALOG_VERSION,
    ) -> EngineDecision:
        """Decide from authoritative, typed inputs only."""
        if catalog_version != CATALOG_VERSION:
            return _error("catalog_version_unknown")
        if (
            not steps
            or len(steps) > MAX_PLAN_STEPS
            or not all(isinstance(s, PolicyStep) and s.action in catalog for s in steps)
        ):
            return _error("engine_error")
        actions = [catalog[step.action] for step in steps]
        risk = max((a.risk_class for a in actions), key=_RISK_ORDER.__getitem__)
        if rules is None:
            return _error("rules_unavailable", risk)
        try:
            checked = validate_rules(rules, tenant_id, catalog)
        except ValueError, TypeError:
            return _error("rules_invalid", risk)
        if any(step.action in checked.denied_actions for step in steps):
            return EngineDecision(
                PolicyOutcome.DENY,
                AuditReason.POLICY_DENIED_ACTION.value,
                risk,
                0,
                None,
                None,
            )
        if _RISK_ORDER[risk] > _RISK_ORDER[checked.max_risk]:
            return EngineDecision(
                PolicyOutcome.DENY,
                AuditReason.POLICY_RISK_CEILING.value,
                risk,
                0,
                None,
                None,
            )
        if not any(action.side_effecting for action in actions):
            return EngineDecision(PolicyOutcome.NO_ACTION, None, risk, 0, None, None)
        approval_risk = risk if _RISK_ORDER[risk] >= 1 else RiskClass.LOW
        required = checked.approvals.get(approval_risk)
        if type(required) is not int or required < 1:
            return _error("engine_error", risk)  # Unreachable: strict HITL.
        return EngineDecision(
            PolicyOutcome.APPROVAL_REQUIRED,
            None,
            risk,
            required,
            APPROVER_ROLE,
            checked.approval_ttl,
        )


# --- record integrity (HMAC-SHA256 through the secrets port) ---------------------


class IntegrityUnavailable(Exception):
    """The MAC key is missing or too short; callers fail closed."""


class RecordSigner:
    """HMAC-SHA256 over the canonical record encoding (``record_canonical``).

    The key is read from the application-owned secrets port at every use. It
    is never logged, rendered, returned, or put in telemetry. Integrity
    protects stored records against tampering by anyone without the key; it
    is never a substitute for authentication, eligibility, or authorization.
    """

    def __init__(self, secrets: SecretsPort, *, key_name: str = APPROVAL_MAC_KEY):
        """Create the signer over the secrets port."""
        self._secrets = secrets
        self._key_name = key_name

    def __repr__(self) -> str:
        return "RecordSigner(key=<redacted>)"

    def _key(self) -> bytes:
        try:
            value = self._secrets.get(self._key_name)
        except Exception:  # noqa: BLE001 - fail closed on secrets faults.
            raise IntegrityUnavailable() from None
        if not isinstance(value, str) or len(value.encode("utf-8")) < (
            MIN_MAC_KEY_BYTES
        ):
            raise IntegrityUnavailable()
        return value.encode("utf-8")

    def available(self) -> bool:
        """Whether a usable key is configured."""
        try:
            self._key()
        except IntegrityUnavailable:
            return False
        return True

    def mac(self, record_type: str, fields: Mapping[str, object]) -> str:
        """Return the hex HMAC-SHA256 of the canonical record.

        Raises:
            IntegrityUnavailable: If no usable key is configured.
        """
        return hmac.new(
            self._key(), record_canonical(record_type, fields), sha256
        ).hexdigest()

    def verify(self, record_type: str, fields: Mapping[str, object], mac: str) -> bool:
        """Constant-time verification; any fault is a failed verification."""
        try:
            expected = self.mac(record_type, fields)
        except IntegrityUnavailable, ValueError, TypeError:
            return False
        return isinstance(mac, str) and hmac.compare_digest(
            expected.encode("ascii"), mac.encode("utf-8")
        )

    def verify_decision(self, record: PolicyDecisionRecord) -> bool:
        """Verify a decision's digest and MAC."""
        fields = record.signed_fields()
        return record.decision_digest == decision_digest_of(fields) and self.verify(
            DECISION_RECORD_TYPE, fields, record.decision_mac
        )

    def verify_approval(self, record: ApprovalRecord) -> bool:
        """Verify an approval record's MAC."""
        return self.verify(
            APPROVAL_RECORD_TYPE, record.signed_fields(), record.approval_mac
        )


# --- the policy stage --------------------------------------------------------------


class StageOutcome(StrEnum):
    """How one policy stage run ended."""

    APPROVAL_REQUIRED = "approval_required"
    NO_ACTION = "no_action"
    DENIED = "denied"
    ESCALATED = "escalated"
    CANCELLED = "cancelled"
    NOT_RUNNABLE = "not_runnable"


_STATE_OUTCOME: Mapping[WorkflowState, StageOutcome] = MappingProxyType(
    {
        WorkflowState.AWAITING_APPROVAL: StageOutcome.APPROVAL_REQUIRED,
        WorkflowState.CLOSED_NO_ACTION: StageOutcome.NO_ACTION,
        WorkflowState.DENIED: StageOutcome.DENIED,
        WorkflowState.ESCALATED: StageOutcome.ESCALATED,
    }
)


@dataclass(frozen=True)
class PolicyResult:
    """Sanitized result of one policy stage run."""

    tenant_id: str
    workflow_id: str
    outcome: StageOutcome
    state: WorkflowState
    reason: AuditReason | None
    decision_id: str | None

    def as_view(self) -> dict[str, object]:
        """Evidence view."""
        return {
            "tenant_id": self.tenant_id,
            "workflow_id": self.workflow_id,
            "outcome": self.outcome.value,
            "state": self.state.value,
            "reason": self.reason.value if self.reason else None,
            "decision_id": self.decision_id,
        }


Advisor = Callable[[WorkflowSnapshot, Mapping[str, object]], AgentStepDraft]
"""Runs the advisory Risk/Policy agent; it never commits (composition-wired)."""


class _PlanInvalid(Exception):
    """The persisted plan record cannot be trusted as policy input."""


def plan_steps(
    snapshot: WorkflowSnapshot, plan: Mapping[str, object]
) -> list[PolicyStep]:
    """Rebuild the policy input from the persisted, validated plan record.

    Only structured, application-validated fields are read: steps, the
    resolved targets with their inventory versions, the plan hash, and the
    catalog version. The plan hash is recomputed and must equal both the
    record and the workflow. The untrusted rationale is never read.

    Raises:
        _PlanInvalid: On any defect.
    """
    steps, targets = plan.get("steps"), plan.get("targets")
    if (
        not isinstance(steps, list)
        or not isinstance(targets, list)
        or not 1 <= len(steps) <= MAX_PLAN_STEPS
        or len(targets) != len(steps)
        or plan.get("catalog_version") != CATALOG_VERSION
        or snapshot.plan_hash is None
        or plan.get("plan_hash") != snapshot.plan_hash
    ):
        raise _PlanInvalid()
    proposal: list[PlanStep] = []
    result: list[PolicyStep] = []
    for step, target in zip(steps, targets, strict=True):
        if (
            not isinstance(step, dict)
            or not isinstance(target, dict)
            or set(step) != {"step_id", "action", "target", "parameters"}
            or not isinstance(step["parameters"], dict)
            or not isinstance(step["step_id"], str)
            or not isinstance(step["action"], str)
            or step["action"] not in ACTION_CATALOG
            or not is_identifier(step["target"])
            or target.get("step_id") != step["step_id"]
            or target.get("resource_id") != step["target"]
            or type(target.get("version")) is not int
        ):
            raise _PlanInvalid()
        proposal.append(
            PlanStep(
                step["step_id"], step["action"], step["target"], step["parameters"]
            )
        )
        version = target["version"]
        assert isinstance(version, int)
        result.append(
            PolicyStep(step["step_id"], step["action"], step["target"], version)
        )
    if plan_hash(snapshot.workflow_id, proposal) != snapshot.plan_hash:
        raise _PlanInvalid()
    return result


class PolicyStage:
    """Runs the S08 policy stage for one workflow (the only policy producer)."""

    def __init__(
        self,
        workflows: WorkflowService,
        authorizer: Authorizer,
        rules: DecisionPolicySource,
        signer: RecordSigner,
        advisor: Advisor,
        *,
        engine: PolicyEngine | None = None,
        tracer: trace.Tracer | None = None,
        meter: metrics.Meter | None = None,
        mode: Mode = Mode.DETERMINISTIC,
        checkpoint: Callable[[str], None] | None = None,
        monotonic: Callable[[], float] = time.monotonic,
        live_authority: LiveRuntimeAuthority | None = None,
    ) -> None:
        """Create the stage (composition root only).

        Live mode needs ``live_authority``: the verified S10 live authority
        the live composition root passes (S10-C2). It only labels the stage
        live; it grants no action authority. Decisions stay application
        owned (the deterministic engine, rules, catalog, and inventory are
        unchanged) and the live model reaches this stage only through the
        advisor, which can add scrutiny but never lower or approve.

        Raises:
            ValueError: If a non-deterministic mode is requested without the
                live authority.
        """
        require_runtime_mode(mode, live_authority)
        self._workflows = workflows
        self._authorizer = authorizer
        self._rules = rules
        self._signer = signer
        self._advisor = advisor
        self._engine = engine if engine is not None else PolicyEngine()
        self._mode = mode
        self._checkpoint = checkpoint
        self._monotonic = monotonic
        self._registry = Lock()
        self._locks: dict[tuple[str, str], Lock] = {}
        self._tracer = (
            tracer
            if tracer is not None
            else trace.NoOpTracerProvider().get_tracer("track2.policy")
        )
        telemetry = (
            meter
            if meter is not None
            else metrics.NoOpMeterProvider().get_meter("track2.policy")
        )
        self._duration = telemetry.create_histogram(
            "track2.policy.evaluation.duration",
            unit="s",
            description="Policy stage latency by decision",
        )
        self._decisions = telemetry.create_counter(
            "track2.policy.decisions", description="Policy decisions by reason"
        )

    # --- entry points ------------------------------------------------------------

    def evaluate(self, tenant_id: str, workflow_id: str) -> PolicyResult:
        """Run (or finish) the policy stage for the tenant's workflow.

        Runs of the same workflow are serialized in this process, so a
        concurrent run re-reads the committed state instead of racing the
        advisory (a lost race across processes still fails closed: the
        version check refuses it, or it escalates).

        Raises:
            WorkflowNotFound: If the workflow is not the tenant's; nothing runs.
        """
        with self._registry:
            lock = self._locks.setdefault((tenant_id, workflow_id), Lock())
        with lock:
            return self._evaluate(tenant_id, workflow_id)

    def _evaluate(self, tenant_id: str, workflow_id: str) -> PolicyResult:
        snapshot = self._workflows.get(tenant_id, workflow_id)
        start = self._monotonic()
        with self._tracer.start_as_current_span(
            "policy.evaluate",
            attributes=telemetry_attributes(self._base(snapshot)),
            record_exception=False,
            set_status_on_exception=False,
        ) as span:
            try:
                result = self._run(snapshot)
            except Exception:
                span.set_status(
                    Status(StatusCode.ERROR, AuditReason.POLICY_ERROR.value)
                )
                raise
            span.set_attribute("track2.outcome", result.outcome.value)
            if result.reason is not None:
                span.set_attribute("track2.reason", result.reason.value)
            if result.outcome in (StageOutcome.DENIED, StageOutcome.ESCALATED):
                span.set_status(Status(StatusCode.ERROR, str(result.reason)))
        self._duration.record(
            max(0.0, self._monotonic() - start),
            telemetry_attributes(
                {
                    "track2.policy.decision": result.outcome.value,
                    "track2.mode": self._mode.value,
                }
            ),
        )
        return result

    def resume(self) -> tuple[PolicyResult, ...]:
        """Finish every workflow left in PLANNED or POLICY_EVALUATED.

        A POLICY_EVALUATED workflow completes from its persisted decision; it
        is never re-decided.
        """
        rows = self._workflows.store.workflows_in_states(
            [WorkflowState.PLANNED.value, WorkflowState.POLICY_EVALUATED.value]
        )
        return tuple(self.evaluate(row.tenant_id, row.workflow_id) for row in rows)

    # --- internals ---------------------------------------------------------------

    def _base(self, snapshot: WorkflowSnapshot) -> dict[str, str | int]:
        return {
            "track2.workflow.id": snapshot.workflow_id,
            "track2.tenant.id": snapshot.tenant_id,
            "track2.mode": self._mode.value,
        }

    def _result(
        self,
        snapshot: WorkflowSnapshot,
        reason: AuditReason | None,
        decision_id: str | None,
        outcome: StageOutcome | None = None,
    ) -> PolicyResult:
        return PolicyResult(
            snapshot.tenant_id,
            snapshot.workflow_id,
            outcome or _STATE_OUTCOME.get(snapshot.state, StageOutcome.NOT_RUNNABLE),
            snapshot.state,
            reason,
            decision_id,
        )

    def _cancelled(self, snapshot: WorkflowSnapshot) -> PolicyResult:
        current = self._workflows.get(snapshot.tenant_id, snapshot.workflow_id)
        return self._result(
            current, AuditReason.ORCHESTRATION_CANCELLED, None, StageOutcome.CANCELLED
        )

    def _run(self, snapshot: WorkflowSnapshot) -> PolicyResult:
        if snapshot.state is WorkflowState.PLANNED:
            try:
                plan = self._plan(snapshot)
                steps = plan_steps(snapshot, plan)
            except _PlanInvalid:
                return self._escalate(snapshot, AuditReason.POLICY_ERROR, None)
            record = self._decide(snapshot, steps)
            try:
                snapshot = self._workflows.record_policy_decision(
                    snapshot.tenant_id, snapshot.workflow_id, snapshot.version, record
                )
            except VersionConflict, InvalidTransition, WorkflowNotFound:
                return self._cancelled(snapshot)
            self._count(record.outcome.value, record.reason)
            if self._checkpoint is not None:
                self._checkpoint(f"decision:{snapshot.state.value}")
            if snapshot.state is not WorkflowState.POLICY_EVALUATED:
                reason = (
                    AuditReason.POLICY_TARGET_REJECTED
                    if record.outcome is PolicyOutcome.TARGET_REJECTED
                    else AuditReason.POLICY_ERROR
                )
                return self._result(snapshot, reason, record.decision_id)
        if snapshot.state is WorkflowState.POLICY_EVALUATED:
            return self._complete(snapshot)
        return self._result(snapshot, None, None, StageOutcome.NOT_RUNNABLE)

    def _plan(self, snapshot: WorkflowSnapshot) -> Mapping[str, object]:
        """The persisted, accepted planning record matching the workflow."""
        plans = [
            step
            for step in self._workflows.agent_steps(
                snapshot.tenant_id, snapshot.workflow_id
            )
            if step.agent_role == "planning"
            and step.outcome is AgentStepOutcome.ACCEPTED
            and step.output is not None
            and step.plan_hash == snapshot.plan_hash
        ]
        if len(plans) != 1 or plans[0].output is None:
            raise _PlanInvalid()
        return plans[0].output

    def _check_targets(
        self, snapshot: WorkflowSnapshot, steps: Sequence[PolicyStep]
    ) -> tuple[str | None, str | None]:
        """Pre-policy SEC-02 check. Returns (first failure, scope version)."""
        version: str | None = None
        for step in steps:
            with self._tracer.start_as_current_span(
                "policy.target_check",
                attributes=telemetry_attributes(self._base(snapshot)),
                record_exception=False,
                set_status_on_exception=False,
            ) as span:
                check = self._authorizer.check_policy_target(
                    snapshot.tenant_id,
                    step.target,
                    expected_version=step.target_version,
                )
                version = check.policy_version
                reason: str | None = None
                if not check.allowed or check.record is None:
                    reason = check.reason.value
                elif (
                    check.record.resource_type
                    != ACTION_CATALOG[step.action].target_type
                ):
                    reason = "target_action_mismatch"
                span.set_attribute("track2.outcome", "rejected" if reason else "passed")
                if reason is not None:
                    span.set_attribute("track2.reason", reason)
                    span.set_status(Status(StatusCode.ERROR, reason))
                    return reason, version
        return None, version

    def decide_compensation(
        self,
        snapshot: WorkflowSnapshot,
        plan_hash: str,
        steps: Sequence[BindingStep],
    ) -> PolicyDecisionRecord:
        """Decide a compensation plan exactly as an action plan (S11, REL-06).

        Composition-injected into the S11 verification stage. The SEC-02
        pre-policy target check runs for every compensation step first
        (ownership, scope, freshness, version, type); then the same
        deterministic engine applies the tenant's rules: risk class, required
        approvals, server-assigned expiry, strict HITL. There is no policy
        exception for compensation. The decision binds ``plan_kind``
        ``compensation`` and the compensation plan hash under the same MAC.
        Agent output and provider data are never inputs. Nothing is written.

        Raises:
            ValueError: If the steps are not a valid compensation binding.
        """
        if (
            snapshot.state is not WorkflowState.VERIFICATION_FAILED
            or not steps
            or len(steps) > MAX_PLAN_STEPS
            or not all(
                isinstance(s, BindingStep) and s.action in ACTION_CATALOG for s in steps
            )
        ):
            raise ValueError("Invalid compensation plan")
        policy_steps = [
            PolicyStep(s.step_id, s.action, s.target, s.target_version) for s in steps
        ]
        return self._decide(
            snapshot,
            policy_steps,
            plan_kind=PlanKind.COMPENSATION,
            bound_hash=plan_hash,
        )

    def _decide(
        self,
        snapshot: WorkflowSnapshot,
        steps: Sequence[PolicyStep],
        *,
        plan_kind: PlanKind = PlanKind.ACTION,
        bound_hash: str | None = None,
    ) -> PolicyDecisionRecord:
        digest = bound_hash if bound_hash is not None else str(snapshot.plan_hash)
        failure, scope_version = self._check_targets(snapshot, steps)
        risk = max(
            (ACTION_CATALOG[s.action].risk_class for s in steps),
            key=_RISK_ORDER.__getitem__,
        )
        rules: TenantDecisionRules | None = None
        if failure is not None:
            decided = EngineDecision(
                PolicyOutcome.TARGET_REJECTED, failure, risk, 0, None, None
            )
        else:
            with self._tracer.start_as_current_span(
                "policy.decide",
                attributes=telemetry_attributes(
                    {**self._base(snapshot), "track2.plan.steps": len(steps)}
                ),
                record_exception=False,
                set_status_on_exception=False,
            ) as span:
                try:
                    loaded = self._rules.load(snapshot.tenant_id)
                except Exception:  # noqa: BLE001 - unavailable rules fail closed.
                    loaded = None
                rules = loaded if isinstance(loaded, TenantDecisionRules) else None
                try:
                    decided = self._engine.decide(
                        steps, loaded, tenant_id=snapshot.tenant_id
                    )
                    if not isinstance(decided, EngineDecision):
                        raise TypeError("Engine returned no decision")
                except Exception:  # noqa: BLE001 - an engine fault fails closed.
                    decided = _error("engine_error", risk)
                span.set_attribute("track2.policy.decision", decided.outcome.value)
                span.set_attribute(
                    "track2.approvals.required", decided.required_approvals
                )
                if rules is not None:
                    span.set_attribute("track2.policy.version", rules.version)
                if decided.reason is not None:
                    span.set_attribute("track2.reason", decided.reason)
                if decided.outcome not in (
                    PolicyOutcome.APPROVAL_REQUIRED,
                    PolicyOutcome.NO_ACTION,
                ):
                    span.set_status(Status(StatusCode.ERROR, str(decided.reason)))
        now = self._workflows.now()
        expires = (
            None
            if decided.approval_ttl is None
            else (datetime.fromisoformat(now) + decided.approval_ttl).isoformat()
        )
        decided_ok = decided.outcome in DECIDED_OUTCOMES
        fields: dict[str, object] = {
            "decision_id": decision_id_for(
                snapshot.tenant_id,
                snapshot.workflow_id,
                plan_kind,
                digest,
            ),
            "tenant_id": snapshot.tenant_id,
            "workflow_id": snapshot.workflow_id,
            "plan_kind": plan_kind.value,
            "plan_hash": digest,
            "plan_version": snapshot.version,
            "outcome": decided.outcome.value,
            "reason": decided.reason,
            "scope_policy_version": scope_version,
            "decision_policy_version": (
                rules.version if rules is not None and decided_ok else None
            ),
            "catalog_version": CATALOG_VERSION,
            "plan_risk": decided.plan_risk.value,
            "required_approvals": decided.required_approvals,
            "approver_role": decided.approver_role,
            "steps": [
                DecisionStep(
                    s.step_id,
                    s.action,
                    s.target,
                    s.target_version,
                    ACTION_CATALOG[s.action].risk_class.value,
                ).as_record()
                for s in steps
            ],
            "decided_at": now,
            "expires_at": expires,
            "mode": self._mode.value,
        }
        try:
            mac = self._signer.mac(DECISION_RECORD_TYPE, fields)
        except IntegrityUnavailable:
            # Without a key nothing can be bound; record a policy error with
            # an unusable MAC so the outcome is visible and fails closed.
            fields.update(
                outcome=PolicyOutcome.POLICY_ERROR.value,
                reason="engine_error",
                decision_policy_version=None,
                required_approvals=0,
                approver_role=None,
                expires_at=None,
            )
            mac = "0" * 64
        return PolicyDecisionRecord(
            decision_id=str(fields["decision_id"]),
            tenant_id=snapshot.tenant_id,
            workflow_id=snapshot.workflow_id,
            plan_kind=plan_kind,
            plan_hash=digest,
            plan_version=snapshot.version,
            outcome=PolicyOutcome(str(fields["outcome"])),
            reason=None if fields["reason"] is None else str(fields["reason"]),
            scope_policy_version=scope_version,
            decision_policy_version=(
                None
                if fields["decision_policy_version"] is None
                else str(fields["decision_policy_version"])
            ),
            catalog_version=CATALOG_VERSION,
            plan_risk=decided.plan_risk.value,
            required_approvals=int(str(fields["required_approvals"])),
            approver_role=(
                None
                if fields["approver_role"] is None
                else str(fields["approver_role"])
            ),
            steps=tuple(
                DecisionStep(
                    s.step_id,
                    s.action,
                    s.target,
                    s.target_version,
                    ACTION_CATALOG[s.action].risk_class.value,
                )
                for s in steps
            ),
            decided_at=now,
            expires_at=None
            if fields["expires_at"] is None
            else str(fields["expires_at"]),
            decision_digest=decision_digest_of(fields),
            decision_mac=mac,
            mode=self._mode,
        )

    def _complete(self, snapshot: WorkflowSnapshot) -> PolicyResult:
        try:
            snapshot, decision = self._workflows.current_decision(
                snapshot.tenant_id, snapshot.workflow_id
            )
        except StoreCorrupted:
            return self._escalate(snapshot, AuditReason.DECISION_INTEGRITY_FAILED, None)
        if decision is None or decision.outcome not in DECIDED_OUTCOMES:
            return self._escalate(snapshot, AuditReason.POLICY_ERROR, None)
        if not self._signer.verify_decision(decision):
            return self._escalate(
                snapshot, AuditReason.DECISION_INTEGRITY_FAILED, decision.decision_id
            )
        drift = self._policy_drift(snapshot, decision)
        if drift is not None:
            return self._escalate(snapshot, drift, decision.decision_id)
        advisory: AgentStepDraft | None = None
        escalate: AuditReason | None = None
        if decision.outcome is not PolicyOutcome.DENY:
            try:
                plan = self._plan(snapshot)
            except _PlanInvalid:
                return self._escalate(snapshot, AuditReason.POLICY_ERROR, None)
            advisory, escalate = _classify(self._advisor(snapshot, plan))
        try:
            snapshot = self._workflows.complete_policy_stage(
                snapshot.tenant_id,
                snapshot.workflow_id,
                snapshot.version,
                advisory=advisory,
                escalate_reason=escalate,
            )
        except VersionConflict, InvalidTransition, WorkflowNotFound:
            return self._cancelled(snapshot)
        reason = escalate
        if decision.outcome is PolicyOutcome.DENY:
            reason = AuditReason(str(decision.reason))
        return self._result(snapshot, reason, decision.decision_id)

    def _policy_drift(
        self, snapshot: WorkflowSnapshot, decision: PolicyDecisionRecord
    ) -> AuditReason | None:
        """Revalidate current policy versions and targets at completion."""
        try:
            rules = self._rules.load(snapshot.tenant_id)
        except Exception:  # noqa: BLE001 - unavailable rules are drift.
            rules = None
        if (
            not isinstance(rules, TenantDecisionRules)
            or rules.version != decision.decision_policy_version
            or self._authorizer.scope_policy_version() != decision.scope_policy_version
        ):
            return AuditReason.POLICY_CHANGED
        for step in decision.steps:
            check = self._authorizer.check_policy_target(
                snapshot.tenant_id, step.target, expected_version=step.target_version
            )
            if not check.allowed:
                return AuditReason.POLICY_CHANGED
        return None

    def _escalate(
        self,
        snapshot: WorkflowSnapshot,
        reason: AuditReason,
        decision_id: str | None,
    ) -> PolicyResult:
        try:
            snapshot = self._workflows.escalate_policy(
                snapshot.tenant_id, snapshot.workflow_id, snapshot.version, reason
            )
        except VersionConflict, InvalidTransition, WorkflowNotFound:
            return self._cancelled(snapshot)
        self._count(PolicyOutcome.POLICY_ERROR.value, reason.value)
        return self._result(snapshot, reason, decision_id)

    def _count(self, decision: str, reason: str | None) -> None:
        self._decisions.add(
            1,
            telemetry_attributes(
                {
                    "track2.policy.decision": decision,
                    "track2.reason": reason or "none",
                    "track2.mode": self._mode.value,
                }
            ),
        )


_ADVISORY_KEYS = frozenset({"narrative_untrusted", "requests_escalation"})


def _classify(draft: object) -> tuple[AgentStepDraft, AuditReason | None]:
    """Validate the advisory draft; it may only add scrutiny (escalate).

    Returns the draft to record and the escalation reason (``None`` lets the
    deterministic outcome stand). A malformed accepted draft is recorded as
    rejected invalid output and escalates.
    """
    if not isinstance(draft, AgentStepDraft) or draft.agent_role != "risk_policy":
        raise ValueError("Advisor returned an invalid draft")
    if draft.outcome is not AgentStepOutcome.ACCEPTED:
        reason = draft.reason
        if reason is None or reason not in AGENT_FAILURE_REASONS:
            reason = AuditReason.AGENT_ERROR
        return _rejected(draft, reason), reason
    output = draft.output
    narrative = None if output is None else output.get("narrative_untrusted")
    flag = None if output is None else output.get("requests_escalation")
    if (
        output is None
        or set(output) != _ADVISORY_KEYS
        or not isinstance(narrative, str)
        or len(narrative) > MAX_NARRATIVE_CHARS
        or type(flag) is not bool
        or draft.plan_hash is not None
    ):
        reason = AuditReason.AGENT_INVALID_OUTPUT
        return _rejected(draft, reason), reason
    policy_requires_escalation = False  # Decided outcomes never require it here.
    if policy_requires_escalation or flag:
        return draft, AuditReason.ADVISORY_ESCALATION
    return draft, None


def _rejected(draft: AgentStepDraft, reason: AuditReason) -> AgentStepDraft:
    failed = reason in {
        AuditReason.AGENT_TIMEOUT,
        AuditReason.AGENT_BUDGET_EXCEEDED,
        AuditReason.AGENT_ERROR,
        AuditReason.WORKFLOW_BUDGET_EXCEEDED,
        AuditReason.LIVE_AUTHORIZATION_INVALID,
        AuditReason.LIVE_BUDGET_EXHAUSTED,
        AuditReason.LIVE_PROVIDER_FAILED,
    }
    return AgentStepDraft(
        agent_role=draft.agent_role,
        attempt=draft.attempt,
        outcome=AgentStepOutcome.FAILED if failed else AgentStepOutcome.REJECTED,
        reason=reason,
        output=None,
        plan_hash=None,
        catalog_version=draft.catalog_version,
        input_tokens=draft.input_tokens,
        output_tokens=draft.output_tokens,
        tool_calls=draft.tool_calls,
        latency_ms=draft.latency_ms,
        injection_flags=draft.injection_flags,
        model_label=draft.model_label,
    )


def reason_from_authorizer(reason: Reason) -> AuditReason:
    """Durable audit reason for an approval attempt the authorizer refused."""
    if reason is Reason.APPROVER_NOT_INDEPENDENT:
        return AuditReason.APPROVER_NOT_INDEPENDENT
    if reason is Reason.HUMAN_ONLY_OPERATION:
        return AuditReason.HUMAN_ONLY_OPERATION
    if reason in (
        Reason.NO_ROLE_IN_TENANT,
        Reason.PERMISSION_NOT_GRANTED,
        Reason.SOD_CONFLICT,
        Reason.ROLE_KIND_MISMATCH,
        Reason.UNKNOWN_ROLE,
    ):
        return AuditReason.APPROVER_INELIGIBLE
    return AuditReason.APPROVAL_UNAUTHORIZED
