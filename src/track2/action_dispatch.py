"""S09 approved dispatch, pre-dispatch gate, recovery, and status-only callbacks.

Trusted application code. It is the only S09 path that calls the action
adapter, and it runs only for workflows that S08 left ``APPROVED``.

Dispatch gate (before the first call and again before **every** attempt,
retry, and recovery resume):

1. The workflow's current action-plan decision exists, is
   ``approval_required``, and is not a compensation plan (S11).
2. The approval has not expired on the trusted clock (``verify_stored``
   does not check expiry). Checked first because it can only refuse.
3. ``verify_stored`` (S08, injected): decision and approval MACs, exact
   bindings, the approvers' **current** authority, the approval count in
   ``APPROVED``, unchanged policy versions, and every target re-checked.
4. The catalog version is unchanged, and the distinct ``approve`` records
   bound to the decision still reach the required count.
5. The persisted, accepted S07 planning record re-hashes to the workflow's
   plan hash, its steps equal the decision binding, and every parameter set
   validates against the catalog schema.
6. Every target passes ownership, scope, freshness, version, and the catalog
   target type (SEC-02 pre-dispatch slice).
7. Every action has a pinned flow binding.
8. While ``EXECUTING``: the signed ``authorized`` record verifies and binds
   exactly the persisted step rows.

Starting dispatch re-checks every store-held fact inside the transaction that
consumes the approval (``APPROVED -> EXECUTING`` with version
compare-and-set), so a concurrent change makes the start fail and write
nothing. Facts outside the store (inventory, directories) are re-checked
before each call; the remaining window between that check and the external
call is a documented residual risk.

Attempts are claimed with a durable compare-and-set (attempt ownership),
counted before the call, and bounded across restarts. Ambiguous or transient
outcomes are retried with the same key only when the flow binding declares
an idempotent receiver. A started attempt left by a crashed worker is
reclaimed only after its lease expires.

Callbacks report status only: the authenticated ``integration_callback``
principal, the tenant from that principal, a per-attempt one-time token
(only its SHA-256 stored), a freshness window, and a durable nonce. A
terminal status consumes the token. A callback never approves, changes a
plan or policy, marks a workflow verified, or triggers another dispatch.

The adapter's report is not verification: dispatch ends in ``VERIFYING``.

S11: when composed with a baseline reader, the dispatcher records one signed
``baseline_observed`` record per step (the independent pre-dispatch
observation, read before and written inside the start transaction); without
one (every S09 and S10 composition) its behaviour is unchanged. The S11
``CompensationDispatcher`` below is a separate class: ``ApprovedDispatcher``
keeps refusing compensation decisions.

Live mode (S10-C3) is accepted only with a verified C1 ``LiveRuntimeAuthority``
for ``power_automate`` (exact types, signed record re-verified at
construction). The signed record is verified again, for the workflow's own
tenant, at three points: after the S08/S09 gate checks pass (before the gate
returns its verdict, so also on every per-attempt re-gate), immediately before
``begin_dispatch`` consumes the approval, and immediately before each external
attempt. Every S08/S09 check is unchanged and runs first. The live transport
then verifies once more and reserves one durable flow call per physical
attempt. A live receiver is non-idempotent (one attempt; ambiguous outcomes
escalate with their own reason). Live dispatch requires a synchronous
``succeeded`` acknowledgement: a ``202 Accepted`` is treated as an invalid
live response and escalates, because live callbacks stay refused.
"""

import hashlib
import hmac
import json
import secrets as token_source
import time
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from enum import StrEnum

from opentelemetry import metrics, trace
from opentelemetry.metrics import CallbackOptions, Observation
from opentelemetry.trace import Status, StatusCode

from track2.action_catalog import ACTION_CATALOG, CATALOG_VERSION, PlanStep, plan_hash
from track2.contracts import Mode
from track2.dispatch import RetryPolicy, dispatch_key
from track2.ports import (
    ActionPort,
    ActionTimeout,
    CallbackNonceRow,
    DispatchReceipt,
    DispatchRecordRow,
    DispatchRequest,
    DispatchStepRow,
    LiveAuthorizationInvalid,
    PermanentActionError,
    TransientActionError,
    WorkflowTransaction,
)
from track2.power_automate import (
    CallbackInvalid,
    CallbackReport,
    FlowAllowlist,
    FlowBinding,
    FlowNotAllowlisted,
    parse_callback,
)
from track2.tool_harness import SchemaViolation, validate
from track2.workflow import (
    BASELINE_RECORD_TYPE,
    COMPENSATION_PLAN_RECORD_TYPE,
    DISPATCH_ACTOR,
    Actor,
    ActorKind,
    AgentStepOutcome,
    ApprovalDecision,
    AuditEventType,
    AuditReason,
    InvalidTransition,
    LiveRuntimeAuthority,
    PlanKind,
    PolicyDecisionRecord,
    PolicyOutcome,
    VersionConflict,
    WorkflowError,
    WorkflowEvent,
    WorkflowNotFound,
    WorkflowService,
    WorkflowSnapshot,
    WorkflowState,
    approval_from_row,
    canonical_json,
    correlation_id_for,
    policy_decision_from_row,
    require_runtime_mode,
    snapshot_from_row,
)

AUTHORIZATION_RECORD_TYPE = "track2.dispatch-authorization.v1"
DEFAULT_LEASE = timedelta(seconds=30)
DEFAULT_CALLBACK_WINDOW = timedelta(minutes=15)
CALLBACK_SKEW = timedelta(seconds=300)

VerifyStored = Callable[[str, str], AuditReason | None]
TargetCheck = Callable[[str, str, int, str], str | None]
"""(tenant, target, expected version, required type) -> None or a reason."""
Mac = Callable[[str, Mapping[str, object]], str]
VerifyMac = Callable[[str, Mapping[str, object], str], bool]
Checkpoint = Callable[[str], None]
BaselineReader = Callable[[str, str], Mapping[str, object]]
"""(tenant, target) -> validated independent observation (S11); raises if none."""
CompensationReconcile = Callable[[str, str, str], AuditReason | None]
"""(tenant, workflow, compensation step id) -> None or a reason (S11, CQ2)."""
COMPENSATION_AUTHORIZATION_RECORD_TYPE = "track2.compensation-authorization.v1"

DISPATCH_TELEMETRY_KEYS = frozenset(
    {
        "track2.mode",
        "track2.tenant",
        "track2.workflow",
        "track2.outcome",
        "track2.reason",
        "track2.step_id",
        "track2.action",
        "track2.attempt",
        "track2.flow_id",
        "track2.result_class",
    }
)
"""The only span attribute keys S09 emits; values are identifiers or codes."""


def _attrs(values: Mapping[str, str | int | None]) -> dict[str, str | int]:
    return {
        key: value
        for key, value in values.items()
        if key in DISPATCH_TELEMETRY_KEYS
        and value is not None
        and isinstance(value, (str, int))
        and not isinstance(value, bool)
    }


def compensation_dispatch_key(
    workflow_id: str, compensation_step_id: str, compensation_plan_hash: str
) -> str:
    """Compensation idempotency key in its own namespace (FR-06; used in S11).

    The domain tag and the prefix differ from ``dispatch_key``, so a
    compensation key can never equal an action key.
    """
    digest = hashlib.sha256(
        f"compensation\x1f{workflow_id}\x1f{compensation_step_id}\x1f"
        f"{compensation_plan_hash}".encode()
    ).hexdigest()
    return "compensation-" + digest


def compensation_plan_hash(
    workflow_id: str, action_plan_hash: str, steps: Sequence[Mapping[str, object]]
) -> str:
    """Compensation plan identity, domain-separated from action plans (S11).

    Binds the catalog version, the workflow, the action plan it compensates,
    and every step with its parameters and the action step it compensates.
    """
    canonical = json.dumps(
        {
            "domain": COMPENSATION_PLAN_RECORD_TYPE,
            "catalog_version": CATALOG_VERSION,
            "workflow_id": workflow_id,
            "action_plan_hash": action_plan_hash,
            "steps": [dict(step) for step in steps],
        },
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    )
    return hashlib.sha256(canonical.encode("ascii")).hexdigest()


COMPENSATION_STEP_FIELDS = frozenset(
    {
        "step_id",
        "action",
        "target",
        "target_version",
        "parameters",
        "compensates_step_id",
        "compensates_action",
        "compensates_key",
    }
)
"""The exact fields of one step of the signed compensation plan record."""


def compensation_hash_steps(
    steps: Sequence[Mapping[str, object]],
) -> list[dict[str, object]]:
    """The hashed projection of compensation plan steps."""
    return [
        {
            "step_id": step["step_id"],
            "action": step["action"],
            "target": step["target"],
            "parameters": step["parameters"],
            "compensates_step_id": step["compensates_step_id"],
        }
        for step in steps
    ]


class StepStatus(StrEnum):
    """Durable dispatch step lifecycle."""

    PENDING = "pending"
    IN_FLIGHT = "in_flight"
    AWAITING_CALLBACK = "awaiting_callback"
    COMPLETED = "completed"
    FAILED = "failed"


class RecordKind(StrEnum):
    """Append-only dispatch record kinds."""

    AUTHORIZED = "authorized"
    ATTEMPT_STARTED = "attempt_started"
    ATTEMPT_RESULT = "attempt_result"
    CALLBACK_ACCEPTED = "callback_accepted"
    CALLBACK_REFUSED = "callback_refused"
    REFUSED = "refused"
    RECOVERED = "recovered"
    LATE_RESULT = "late_result"
    # S11 (records outside the S09 attempt vocabulary).
    BASELINE_OBSERVED = "baseline_observed"
    COMPENSATION_AUTHORIZED = "compensation_authorized"


class _Consequence(StrEnum):
    EXPIRE = "expire"
    INVALIDATE = "invalidate"
    ESCALATE = "escalate"


@dataclass(frozen=True)
class _Refusal:
    consequence: _Consequence
    reason: AuditReason


@dataclass(frozen=True)
class DispatchPlanStep:
    """One approved, re-validated step ready for dispatch."""

    step_id: str
    index: int
    action: str
    target: str
    target_version: int
    parameters: Mapping[str, object]
    parameters_sha256: str
    key: str
    binding: FlowBinding


@dataclass(frozen=True)
class _Verdict:
    snapshot: WorkflowSnapshot
    decision: PolicyDecisionRecord
    approval_ids: tuple[str, ...]
    steps: tuple[DispatchPlanStep, ...]


@dataclass(frozen=True)
class DispatchOutcome:
    """What one dispatch call did to one workflow."""

    workflow_id: str
    tenant_id: str
    state: WorkflowState
    reason: str | None
    steps_completed: int
    steps_total: int

    def as_view(self) -> dict[str, object]:
        """Sanitized view."""
        return {
            "workflow_id": self.workflow_id,
            "state": self.state.value,
            "reason": self.reason,
            "steps_completed": self.steps_completed,
            "steps_total": self.steps_total,
        }


class CallbackRefused(WorkflowError):
    """A callback was refused (audited when it names a known dispatch)."""

    def __init__(self, reason: AuditReason, status: int) -> None:
        super().__init__(reason.value)
        self.reason = reason
        self.status = status


def _sha256(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _provider_ref(value: str | None) -> str | None:
    """Keep a correlation digest without persisting arbitrary provider text."""
    return _sha256(value) if value else None


def _parse_time(value: str) -> datetime:
    return datetime.fromisoformat(value).astimezone(UTC)


class ApprovedDispatcher:
    """Gated, durable dispatch of S08-approved action plans (FR-06, PA-01)."""

    def __init__(
        self,
        service: WorkflowService,
        action: ActionPort,
        *,
        verify_stored: VerifyStored,
        check_target: TargetCheck,
        mac: Mac,
        verify_mac: VerifyMac,
        allowlist: FlowAllowlist,
        mode: Mode = Mode.DETERMINISTIC,
        policy: RetryPolicy | None = None,
        sleep: Callable[[float], None] = time.sleep,
        checkpoint: Checkpoint | None = None,
        token_factory: Callable[[], str] | None = None,
        lease: timedelta = DEFAULT_LEASE,
        callback_window: timedelta = DEFAULT_CALLBACK_WINDOW,
        tracer: trace.Tracer | None = None,
        meter: metrics.Meter | None = None,
        monotonic: Callable[[], float] = time.monotonic,
        live_authority: LiveRuntimeAuthority | None = None,
        baseline: BaselineReader | None = None,
    ) -> None:
        """Create the dispatcher (composition root only).

        Args:
            service: Workflow service (state, audit, transactions).
            action: Action adapter port.
            verify_stored: S08 ``ApprovalService.verify_stored``.
            check_target: Trusted SEC-02 target check with type.
            mac: Signer for the dispatch-authorization record.
            verify_mac: Verifier for that record.
            allowlist: Pinned flow allowlist.
            mode: Mode label for records.
            policy: Backoff configuration (attempt bounds come from bindings).
            sleep: Backoff sleeper.
            checkpoint: Interruption hook (``after_claim``, ``after_effect``).
            token_factory: Callback token source (32 random bytes default).
            lease: How long a started attempt stays owned by its worker.
            callback_window: Deadline for an accepted step's callback.
            tracer: OpenTelemetry tracer (no-op by default).
            meter: OpenTelemetry meter (no-op by default).
            monotonic: Duration clock.
            live_authority: Verified C1 authority for ``power_automate``;
                required for, and only accepted with, ``Mode.LIVE``.
            baseline: S11 independent pre-dispatch observation reader
                (deterministic S11 lifecycle only; absent elsewhere).

        Raises:
            ValueError: Live mode without verified C1 ``power_automate``
                authority, or authority supplied in deterministic mode.
        """
        if mode is Mode.DETERMINISTIC:
            if live_authority is not None:
                raise ValueError("Live authority is not accepted in deterministic mode")
        else:
            require_runtime_mode(mode, live_authority)
            assert live_authority is not None
            if live_authority.provider != "power_automate":
                raise ValueError(
                    "Live mode is not implemented without verified authority"
                )
        if baseline is not None and mode is not Mode.DETERMINISTIC:
            raise ValueError("Baseline capture is deterministic only (S11)")
        self._baseline = baseline
        self._live = live_authority
        self._service = service
        self._action = action
        self._verify_stored = verify_stored
        self._check_target = check_target
        self._mac = mac
        self._verify_mac = verify_mac
        self._allowlist = allowlist
        self._mode = mode
        self.policy = policy if policy is not None else RetryPolicy()
        self._sleep = sleep
        self._checkpoint = checkpoint
        self._tokens = (
            token_factory
            if token_factory is not None
            else (lambda: token_source.token_urlsafe(32))
        )
        self._lease = lease
        self._callback_window = callback_window
        self._monotonic = monotonic
        self._tracer = (
            tracer
            if tracer is not None
            else trace.NoOpTracerProvider().get_tracer("track2.action_dispatch")
        )
        telemetry = (
            meter
            if meter is not None
            else metrics.NoOpMeterProvider().get_meter("track2.action_dispatch")
        )
        self._attempts = telemetry.create_counter(
            "track2.dispatch.attempts",
            description="Dispatch attempts by outcome and reason",
        )
        self._duration = telemetry.create_histogram(
            "track2.dispatch.duration",
            unit="s",
            description="Dispatch attempt latency by outcome",
        )
        telemetry.create_observable_gauge(
            "track2.dispatch.in_flight",
            callbacks=[self._observe_in_flight],
            description="Workflows executing a dispatch (no tenant label)",
        )

    def __repr__(self) -> str:
        return "ApprovedDispatcher(signer=<redacted>)"

    # --- public entry points ------------------------------------------------------

    def dispatch(self, tenant_id: str, workflow_id: str) -> DispatchOutcome:
        """Gate, start, and run the dispatch of one ``APPROVED`` workflow.

        Raises:
            WorkflowNotFound: Unknown workflow for the tenant.
            InvalidTransition: The workflow is not ``APPROVED`` (replay).
        """
        base = {
            "track2.mode": self._mode.value,
            "track2.tenant": tenant_id,
            "track2.workflow": workflow_id,
        }
        with self._tracer.start_as_current_span(
            "dispatch.authorize",
            attributes=_attrs(base),
            record_exception=False,
            set_status_on_exception=False,
        ) as span:
            snapshot = self._service.get(tenant_id, workflow_id)
            if snapshot.state is not WorkflowState.APPROVED:
                span.set_attribute("track2.outcome", "not_approved")
                raise InvalidTransition()
            verdict = self._gate(snapshot)
            if isinstance(verdict, _Refusal):
                span.set_attribute("track2.outcome", "refused")
                span.set_attribute("track2.reason", verdict.reason.value)
                span.set_status(Status(StatusCode.ERROR, verdict.reason.value))
                return self._refuse(snapshot, verdict)
            # S10-C3 live point 2: immediately before ``begin_dispatch``.
            live = self._live_refusal(tenant_id)
            if live is not None:
                span.set_attribute("track2.outcome", "refused")
                span.set_attribute("track2.reason", live.value)
                span.set_status(Status(StatusCode.ERROR, live.value))
                return self._refuse(snapshot, _Refusal(_Consequence.ESCALATE, live))
            baselines = self._baselines(verdict)
            if isinstance(baselines, _Refusal):
                span.set_attribute("track2.outcome", "refused")
                span.set_attribute("track2.reason", baselines.reason.value)
                span.set_status(Status(StatusCode.ERROR, baselines.reason.value))
                return self._refuse(snapshot, baselines)
            started = self._begin(verdict, baselines)
            span.set_attribute("track2.outcome", "authorized" if started else "lost")
            if not started:
                return self._outcome(tenant_id, workflow_id, None)
        return self._run(tenant_id, workflow_id)

    def resume(self, tenant_id: str, workflow_id: str) -> DispatchOutcome:
        """Continue an ``EXECUTING`` dispatch (after a callback or a fault)."""
        return self._run(tenant_id, workflow_id)

    def recover(self) -> list[DispatchOutcome]:
        """Resume governed ``APPROVED`` and ``EXECUTING`` workflows after a restart.

        S04 fixture workflows (no policy decision) are left to the S04
        coordinator. Started attempts are reclaimed only after their lease.
        """
        outcomes: list[DispatchOutcome] = []
        with self._tracer.start_as_current_span(
            "dispatch.recover",
            attributes=_attrs({"track2.mode": self._mode.value}),
            record_exception=False,
            set_status_on_exception=False,
        ) as span:
            rows = self._service.store.workflows_in_states(
                [WorkflowState.APPROVED.value, WorkflowState.EXECUTING.value]
            )
            for row in rows:
                snapshot = snapshot_from_row(row)
                store = self._service.store
                if not store.policy_decisions(snapshot.tenant_id, snapshot.workflow_id):
                    continue
                try:
                    if snapshot.state is WorkflowState.APPROVED:
                        outcomes.append(
                            self.dispatch(snapshot.tenant_id, snapshot.workflow_id)
                        )
                    else:
                        outcomes.append(
                            self._run(snapshot.tenant_id, snapshot.workflow_id)
                        )
                except InvalidTransition, VersionConflict:
                    continue
            span.set_attribute("track2.outcome", f"resumed_{len(outcomes)}")
        return outcomes

    def expire_callbacks(self) -> list[DispatchOutcome]:
        """Escalate accepted steps whose callback deadline passed (trusted clock)."""
        outcomes: list[DispatchOutcome] = []
        now = self._service.now()
        rows = self._service.store.workflows_in_states([WorkflowState.EXECUTING.value])
        for row in rows:
            tenant, workflow = row.tenant_id, row.workflow_id
            for step in self._service.store.dispatch_steps(tenant, workflow):
                if (
                    step.status == StepStatus.AWAITING_CALLBACK.value
                    and step.callback_deadline is not None
                    and _parse_time(now) > _parse_time(step.callback_deadline)
                ):
                    self._fail_step(
                        tenant,
                        workflow,
                        step,
                        AuditReason.CALLBACK_TIMEOUT,
                        expected_status=StepStatus.AWAITING_CALLBACK,
                    )
                    outcomes.append(self._outcome(tenant, workflow, "callback_timeout"))
                    break
        return outcomes

    # --- gate ---------------------------------------------------------------------

    def _gate(self, snapshot: WorkflowSnapshot) -> _Verdict | _Refusal:
        """The full pre-dispatch gate (module docstring, checks 1 to 7)."""
        tenant, workflow = snapshot.tenant_id, snapshot.workflow_id
        try:
            current, decision = self._service.current_decision(tenant, workflow)
        except Exception:  # noqa: BLE001 - corrupted or unreadable records fail closed.
            return _Refusal(
                _Consequence.INVALIDATE, AuditReason.DECISION_INTEGRITY_FAILED
            )
        if decision is None or decision.outcome is not PolicyOutcome.APPROVAL_REQUIRED:
            return _Refusal(_Consequence.ESCALATE, AuditReason.DISPATCH_UNGOVERNED)
        if decision.plan_kind is not PlanKind.ACTION:
            return _Refusal(
                _Consequence.ESCALATE, AuditReason.DISPATCH_COMPENSATION_NOT_SUPPORTED
            )
        # Expiry first: it can only refuse, and a lapsed approval is terminal
        # whatever else changed since (the bound expiry is MAC-verified next).
        if decision.expires_at is None or _parse_time(
            self._service.now()
        ) >= _parse_time(decision.expires_at):
            return _Refusal(_Consequence.EXPIRE, AuditReason.APPROVAL_EXPIRED)
        try:
            problem = self._verify_stored(tenant, workflow)
        except Exception:  # noqa: BLE001 - verification faults fail closed.
            problem = AuditReason.APPROVAL_INTEGRITY_FAILED
        if problem is not None:
            return _Refusal(_Consequence.INVALIDATE, problem)
        if decision.catalog_version != CATALOG_VERSION:
            return _Refusal(_Consequence.ESCALATE, AuditReason.DISPATCH_CATALOG_CHANGED)
        approvals = self._service.approvals(tenant, workflow)
        approvers = sorted(
            {
                a.approver_id
                for a in approvals
                if a.decision is ApprovalDecision.APPROVE
                and a.decision_id == decision.decision_id
            }
        )
        if len(approvers) < max(1, decision.required_approvals):
            return _Refusal(
                _Consequence.INVALIDATE, AuditReason.APPROVAL_INTEGRITY_FAILED
            )
        steps = self._plan(current, decision)
        if steps is None:
            return _Refusal(_Consequence.ESCALATE, AuditReason.DISPATCH_PLAN_INVALID)
        if isinstance(steps, _Refusal):
            return steps
        for step in steps:
            reason = self._check_target(
                tenant,
                step.target,
                step.target_version,
                ACTION_CATALOG[step.action].target_type,
            )
            if reason is not None:
                return _Refusal(
                    _Consequence.INVALIDATE, AuditReason.APPROVAL_TARGET_CHANGED
                )
        approval_ids = tuple(
            sorted(
                a.approval_id
                for a in approvals
                if a.decision is ApprovalDecision.APPROVE
                and a.decision_id == decision.decision_id
            )
        )
        # S10-C3 live point 1: after every S08/S09 check, before the verdict.
        live = self._live_refusal(tenant)
        if live is not None:
            return _Refusal(_Consequence.ESCALATE, live)
        return _Verdict(current, decision, approval_ids, tuple(steps))

    def _live_refusal(self, tenant: str) -> AuditReason | None:
        """Re-verify the signed live authority for ``tenant`` (live mode only)."""
        if self._live is None:
            return None
        gate = self._live.gate
        if gate.tenant_id != tenant:
            return AuditReason.LIVE_AUTHORIZATION_INVALID
        try:
            gate.check(self._live.provider)
        except LiveAuthorizationInvalid:
            return AuditReason.LIVE_AUTHORIZATION_INVALID
        except Exception:  # noqa: BLE001 - verification faults fail closed.
            return AuditReason.LIVE_AUTHORIZATION_INVALID
        return None

    def _plan(
        self, snapshot: WorkflowSnapshot, decision: PolicyDecisionRecord
    ) -> list[DispatchPlanStep] | _Refusal | None:
        """Rebuild and re-validate the persisted, accepted S07 plan."""
        try:
            recorded = self._service.agent_steps(
                snapshot.tenant_id, snapshot.workflow_id
            )
        except Exception:  # noqa: BLE001 - a corrupted plan record is invalid.
            return None
        plans = [
            step
            for step in recorded
            if step.agent_role == "planning"
            and step.outcome is AgentStepOutcome.ACCEPTED
            and step.output is not None
            and step.plan_hash == snapshot.plan_hash
        ]
        if len(plans) != 1 or plans[0].output is None or snapshot.plan_hash is None:
            return None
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
            return None
        proposal: list[PlanStep] = []
        result: list[DispatchPlanStep] = []
        for index, (step, target) in enumerate(zip(steps, targets, strict=True), 1):
            if (
                not isinstance(step, dict)
                or not isinstance(target, dict)
                or set(step) != {"step_id", "action", "target", "parameters"}
                or not isinstance(step["step_id"], str)
                or not isinstance(step["action"], str)
                or not isinstance(step["target"], str)
                or not isinstance(step["parameters"], dict)
                or step["action"] not in ACTION_CATALOG
                or target.get("step_id") != step["step_id"]
                or target.get("resource_id") != step["target"]
                or type(target.get("version")) is not int
            ):
                return None
            catalog = ACTION_CATALOG[step["action"]]
            if not catalog.side_effecting:
                return None
            try:
                validate(step["parameters"], catalog.parameters_schema)
            except SchemaViolation:
                return None
            try:
                binding = self._allowlist.binding_for(step["action"])
            except FlowNotAllowlisted:
                return _Refusal(_Consequence.ESCALATE, AuditReason.FLOW_NOT_ALLOWLISTED)
            version = target["version"]
            assert isinstance(version, int)
            proposal.append(
                PlanStep(
                    step["step_id"], step["action"], step["target"], step["parameters"]
                )
            )
            result.append(
                DispatchPlanStep(
                    step_id=step["step_id"],
                    index=index,
                    action=step["action"],
                    target=step["target"],
                    target_version=version,
                    parameters=dict(step["parameters"]),
                    parameters_sha256=_sha256(canonical_json(step["parameters"])),
                    key=dispatch_key(
                        snapshot.workflow_id, step["step_id"], snapshot.plan_hash
                    ),
                    binding=binding,
                )
            )
        if (
            plan_hash(snapshot.workflow_id, proposal) != snapshot.plan_hash
            or decision.plan_hash != snapshot.plan_hash
            or tuple((s.step_id, s.action, s.target, s.target_version) for s in result)
            != tuple(
                (b.step_id, b.action, b.target, b.target_version)
                for b in decision.binding()
            )
        ):
            return None
        return result

    def _binding_fields(self, verdict: _Verdict) -> dict[str, object]:
        return {
            "tenant_id": verdict.snapshot.tenant_id,
            "workflow_id": verdict.snapshot.workflow_id,
            "decision_id": verdict.decision.decision_id,
            "plan_kind": verdict.decision.plan_kind.value,
            "plan_hash": verdict.decision.plan_hash,
            "approval_ids": list(verdict.approval_ids),
            "allowlist": self._allowlist.fingerprint,
            "steps": [
                {
                    "step_id": s.step_id,
                    "index": s.index,
                    "key": s.key,
                    "action": s.action,
                    "target": s.target,
                    "target_version": s.target_version,
                    "parameters_sha256": s.parameters_sha256,
                    "flow_id": s.binding.flow_id,
                    "flow_version": s.binding.flow_version,
                }
                for s in verdict.steps
            ],
            "mode": self._mode.value,
        }

    def _regate(
        self, tenant: str, workflow: str, step: DispatchStepRow
    ) -> tuple[DispatchPlanStep | None, AuditReason | None]:
        """Re-run the full gate while ``EXECUTING`` for one step's next attempt."""
        snapshot = self._service.get(tenant, workflow)
        verdict = self._gate(snapshot)
        if isinstance(verdict, _Refusal):
            reason = verdict.reason
            if reason is AuditReason.APPROVAL_TARGET_CHANGED:
                reason = AuditReason.DISPATCH_TARGET_REJECTED
            return None, reason
        records = [
            r
            for r in self._service.store.dispatch_records(tenant, workflow)
            if r.kind == RecordKind.AUTHORIZED.value
        ]
        if len(records) != 1 or records[0].record_mac is None:
            return None, AuditReason.DISPATCH_AUTHORIZATION_INVALID
        fields = self._binding_fields(verdict)
        stored = records[0].binding_json
        if stored != canonical_json(fields) or not self._verify_mac(
            AUTHORIZATION_RECORD_TYPE, fields, records[0].record_mac
        ):
            return None, AuditReason.DISPATCH_AUTHORIZATION_INVALID
        rows = {
            r.dispatch_key: r
            for r in self._service.store.dispatch_steps(tenant, workflow)
        }
        planned = [s for s in verdict.steps if s.key == step.dispatch_key]
        if (
            len(planned) != 1
            or set(rows) != {s.key for s in verdict.steps}
            or any(
                (
                    rows[s.key].step_id,
                    rows[s.key].step_index,
                    rows[s.key].action,
                    rows[s.key].target,
                    rows[s.key].target_version,
                    rows[s.key].parameters_sha256,
                    rows[s.key].flow_id,
                    rows[s.key].flow_version,
                    rows[s.key].plan_hash,
                    rows[s.key].decision_id,
                    rows[s.key].plan_kind,
                    rows[s.key].mode,
                )
                != (
                    s.step_id,
                    s.index,
                    s.action,
                    s.target,
                    s.target_version,
                    s.parameters_sha256,
                    s.binding.flow_id,
                    s.binding.flow_version,
                    verdict.decision.plan_hash,
                    verdict.decision.decision_id,
                    PlanKind.ACTION.value,
                    self._mode.value,
                )
                for s in verdict.steps
            )
        ):
            return None, AuditReason.DISPATCH_AUTHORIZATION_INVALID
        return planned[0], None

    def _baselines(
        self, verdict: _Verdict
    ) -> list[tuple[str, dict[str, object], str]] | _Refusal:
        """Read and sign each step's independent pre-dispatch observation (S11)."""
        if self._baseline is None:
            return []
        tenant, workflow = verdict.snapshot.tenant_id, verdict.snapshot.workflow_id
        signed: list[tuple[str, dict[str, object], str]] = []
        for step in verdict.steps:
            try:
                observed = dict(self._baseline(tenant, step.target))
            except Exception:  # noqa: BLE001 - no trustworthy baseline: fail closed.
                return _Refusal(_Consequence.ESCALATE, AuditReason.BASELINE_UNAVAILABLE)
            fields: dict[str, object] = {
                "tenant_id": tenant,
                "workflow_id": workflow,
                "plan_hash": verdict.decision.plan_hash,
                "dispatch_key": step.key,
                "step_id": step.step_id,
                "action": step.action,
                "target": step.target,
                "observation": observed,
                "mode": self._mode.value,
            }
            try:
                mac = self._mac(BASELINE_RECORD_TYPE, fields)
            except Exception:  # noqa: BLE001 - a missing key fails closed.
                return _Refusal(
                    _Consequence.ESCALATE, AuditReason.DISPATCH_INTEGRITY_UNAVAILABLE
                )
            signed.append((step.key, fields, mac))
        return signed

    # --- start --------------------------------------------------------------------

    def _begin(
        self,
        verdict: _Verdict,
        baselines: Sequence[tuple[str, dict[str, object], str]] = (),
    ) -> bool:
        """Consume the approval: steps, signed record, and ``EXECUTING`` atomically.

        Returns:
            False if a concurrent change won (nothing written).
        """
        fields = self._binding_fields(verdict)
        try:
            mac = self._mac(AUTHORIZATION_RECORD_TYPE, fields)
        except Exception:  # noqa: BLE001 - a missing key fails closed.
            self._refuse(
                verdict.snapshot,
                _Refusal(
                    _Consequence.ESCALATE, AuditReason.DISPATCH_INTEGRITY_UNAVAILABLE
                ),
            )
            return False
        tenant, workflow = verdict.snapshot.tenant_id, verdict.snapshot.workflow_id
        try:
            with self._service.store.transaction() as tx:
                now = self._service.now()
                current = self._load(tx, tenant, workflow)
                if (
                    current.state is not WorkflowState.APPROVED
                    or current.version != verdict.snapshot.version
                    or current.plan_hash != verdict.decision.plan_hash
                    or not self._store_facts_hold(tx, current, verdict, now)
                    or tx.dispatch_steps_for(tenant, workflow)
                ):
                    raise _Lost()
                for step in verdict.steps:
                    tx.insert_dispatch_step(
                        DispatchStepRow(
                            dispatch_key=step.key,
                            tenant_id=tenant,
                            workflow_id=workflow,
                            plan_kind=PlanKind.ACTION.value,
                            plan_hash=verdict.decision.plan_hash,
                            decision_id=verdict.decision.decision_id,
                            step_id=step.step_id,
                            step_index=step.index,
                            action=step.action,
                            target=step.target,
                            target_version=step.target_version,
                            parameters_sha256=step.parameters_sha256,
                            flow_id=step.binding.flow_id,
                            flow_version=step.binding.flow_version,
                            status=StepStatus.PENDING.value,
                            attempts=0,
                            last_error=None,
                            provider_ref=None,
                            callback_token_sha256=None,
                            callback_deadline=None,
                            mode=self._mode.value,
                            created_at=now,
                            updated_at=now,
                        )
                    )
                for key, observed, baseline_mac in baselines:
                    self._record(
                        tx,
                        tenant,
                        workflow,
                        RecordKind.BASELINE_OBSERVED,
                        "observed",
                        key=key,
                        binding_json=canonical_json(observed),
                        record_mac=baseline_mac,
                        now=now,
                    )
                self._record(
                    tx,
                    tenant,
                    workflow,
                    RecordKind.AUTHORIZED,
                    "authorized",
                    binding_json=canonical_json(fields),
                    record_mac=mac,
                    now=now,
                )
                executing = self._service.dispatch_transition(
                    tx, current, WorkflowEvent.DISPATCH_STARTED, now=now
                )
                self._service.record_audit(
                    tx,
                    executing,
                    AuditEventType.DISPATCH_AUTHORIZED,
                    _DISPATCHER,
                    reason=None,
                    now=now,
                )
                self._service.record_audit(
                    tx,
                    executing,
                    AuditEventType.DISPATCH_INTENT_RECORDED,
                    _DISPATCHER,
                    reason=None,
                    now=now,
                )
        except _Lost:
            return False
        return True

    def _store_facts_hold(
        self,
        tx: WorkflowTransaction,
        current: WorkflowSnapshot,
        verdict: _Verdict,
        now: str,
    ) -> bool:
        """Re-check every store-held authorization fact inside the start transaction."""
        decisions = [
            policy_decision_from_row(row)
            for row in tx.policy_decisions_for(current.tenant_id, current.workflow_id)
        ]
        matching = [
            d
            for d in decisions
            if d.plan_kind is PlanKind.ACTION and d.plan_hash == current.plan_hash
        ]
        if len(matching) != 1 or matching[0] != verdict.decision:
            return False
        decision = matching[0]
        if decision.expires_at is None or _parse_time(now) >= _parse_time(
            decision.expires_at
        ):
            return False
        approvals = [
            approval_from_row(row)
            for row in tx.approvals_for(current.tenant_id, current.workflow_id)
        ]
        ids = tuple(
            sorted(
                a.approval_id
                for a in approvals
                if a.decision is ApprovalDecision.APPROVE
                and a.decision_id == decision.decision_id
            )
        )
        rejected = any(a.decision is ApprovalDecision.REJECT for a in approvals)
        return (
            ids == verdict.approval_ids
            and not rejected
            and len(ids) >= max(1, decision.required_approvals)
        )

    # --- step loop ----------------------------------------------------------------

    def _run(self, tenant: str, workflow: str) -> DispatchOutcome:
        while True:
            snapshot = self._service.get(tenant, workflow)
            if snapshot.state is not WorkflowState.EXECUTING:
                return self._outcome(tenant, workflow, None)
            steps = [
                s
                for s in self._service.store.dispatch_steps(tenant, workflow)
                if s.plan_kind == PlanKind.ACTION.value
            ]
            if not steps:
                return self._escalate(
                    tenant, workflow, AuditReason.RECOVERY_INTENT_MISSING
                )
            pending = [s for s in steps if s.status != StepStatus.COMPLETED.value]
            if not pending:
                return self._complete(tenant, workflow)
            step = pending[0]
            if step.status == StepStatus.AWAITING_CALLBACK.value:
                if step.callback_deadline is None or _parse_time(
                    self._service.now()
                ) > _parse_time(step.callback_deadline):
                    return self._fail_step(
                        tenant,
                        workflow,
                        step,
                        AuditReason.CALLBACK_TIMEOUT,
                        expected_status=StepStatus.AWAITING_CALLBACK,
                    )
                return self._outcome(tenant, workflow, "awaiting_callback")
            if step.status == StepStatus.FAILED.value:
                return self._escalate(
                    tenant, workflow, AuditReason.RECOVERY_INTENT_CONFLICT
                )
            if step.status == StepStatus.IN_FLIGHT.value and not self._lease_expired(
                step
            ):
                return self._outcome(tenant, workflow, "in_flight_elsewhere")
            planned, problem = self._regate(tenant, workflow, step)
            if problem is not None or planned is None:
                return self._fail_step(
                    tenant,
                    workflow,
                    step,
                    problem or AuditReason.DISPATCH_AUTHORIZATION_INVALID,
                    expected_status=StepStatus(step.status),
                )
            claim = self._claim(tenant, workflow, step, planned)
            if claim is None:
                return self._outcome(tenant, workflow, None)
            if isinstance(claim, AuditReason):
                return self._outcome(tenant, workflow, claim.value)
            request, attempt = claim
            self._mark("after_claim")
            if not self._prepare_call(tenant, workflow, step, attempt):
                return self._outcome(tenant, workflow, None)
            # S10-C3 live point 3: immediately before the external attempt.
            live = self._live_refusal(tenant)
            if live is not None:
                return self._fail_step(
                    tenant,
                    workflow,
                    step,
                    live,
                    expected_status=StepStatus.IN_FLIGHT,
                    attempts=attempt,
                )
            with self._tracer.start_as_current_span(
                "dispatch.step",
                attributes=_attrs(
                    {
                        "track2.mode": self._mode.value,
                        "track2.tenant": tenant,
                        "track2.workflow": workflow,
                        "track2.step_id": planned.step_id,
                        "track2.action": planned.action,
                        "track2.attempt": attempt,
                    }
                ),
                record_exception=False,
                set_status_on_exception=False,
            ):
                result = self._call(tenant, workflow, planned, request, attempt)
            self._mark("after_effect")
            outcome = self._apply_result(tenant, workflow, planned, attempt, result)
            if outcome is not None:
                return outcome

    def _lease_expired(self, step: DispatchStepRow) -> bool:
        return _parse_time(self._service.now()) >= _parse_time(step.updated_at) + (
            self._lease
        )

    def _prepare_call(
        self, tenant: str, workflow: str, step: DispatchStepRow, attempt: int
    ) -> bool:
        """Recheck authority and ownership after a potentially interrupted claim."""
        _, problem = self._regate(tenant, workflow, step)
        with self._service.store.transaction() as tx:
            current = self._load(tx, tenant, workflow)
            stored = tx.dispatch_step(tenant, step.dispatch_key)
            if (
                current.state is not WorkflowState.EXECUTING
                or stored is None
                or stored.status != StepStatus.IN_FLIGHT.value
                or stored.attempts != attempt
                or self._lease_expired(stored)
            ):
                return False
            now = self._service.now()
            decision = next(
                (
                    row
                    for row in tx.policy_decisions_for(tenant, workflow)
                    if row.decision_id == stored.decision_id
                ),
                None,
            )
            if decision is None:
                problem = AuditReason.DISPATCH_AUTHORIZATION_INVALID
            elif decision.expires_at is None or _parse_time(now) >= _parse_time(
                decision.expires_at
            ):
                problem = AuditReason.APPROVAL_EXPIRED
            if problem is not None:
                self._fail_in_tx(tx, current, stored, problem, now)
                return False
        return True

    def _claim(
        self,
        tenant: str,
        workflow: str,
        observed: DispatchStepRow,
        planned: DispatchPlanStep,
    ) -> tuple[DispatchRequest, int] | AuditReason | None:
        """Claim the next attempt with a durable compare-and-set (ownership).

        Returns:
            The request and attempt number; the failure reason if the step
            was failed instead; ``None`` if another worker or a cancellation
            won (nothing written).
        """
        reclaim = observed.status == StepStatus.IN_FLIGHT.value
        binding = planned.binding
        exhausted: AuditReason | None = None
        token = self._tokens()
        with self._service.store.transaction() as tx:
            now = self._service.now()
            current = self._load(tx, tenant, workflow)
            stored = tx.dispatch_step(tenant, observed.dispatch_key)
            if (
                current.state is not WorkflowState.EXECUTING
                or stored is None
                or stored.status != observed.status
                or stored.attempts != observed.attempts
            ):
                return None
            if stored.attempts >= binding.max_attempts:
                exhausted = AuditReason.RETRIES_EXHAUSTED
            elif reclaim and not binding.receiver_idempotent:
                exhausted = AuditReason.TIMEOUT
            if exhausted is not None:
                self._fail_in_tx(tx, current, stored, exhausted, now)
                return exhausted
            attempt = stored.attempts + 1
            deadline = (_parse_time(now) + self._callback_window).isoformat()
            if not tx.update_dispatch_step(
                tenant,
                stored.dispatch_key,
                expected_status=stored.status,
                expected_attempts=stored.attempts,
                status=StepStatus.IN_FLIGHT.value,
                attempts=attempt,
                last_error=stored.last_error,
                provider_ref=None,
                callback_token_sha256=_sha256(token),
                callback_deadline=deadline,
                updated_at=now,
            ):
                return None
            if reclaim:
                self._record(
                    tx,
                    tenant,
                    workflow,
                    RecordKind.RECOVERED,
                    "reclaimed",
                    key=stored.dispatch_key,
                    attempt=stored.attempts,
                    reason=AuditReason.RECOVERY_RESUMED,
                    now=now,
                )
                self._service.record_audit(
                    tx,
                    current,
                    AuditEventType.DISPATCH_RECOVERED,
                    _DISPATCHER,
                    reason=AuditReason.RECOVERY_RESUMED,
                    now=now,
                )
            self._record(
                tx,
                tenant,
                workflow,
                RecordKind.ATTEMPT_STARTED,
                "started",
                key=stored.dispatch_key,
                attempt=attempt,
                now=now,
            )
        request = DispatchRequest(
            idempotency_key=planned.key,
            tenant_id=tenant,
            workflow_id=workflow,
            step_id=planned.step_id,
            action=planned.action,
            target=planned.target,
            parameters_json=canonical_json(planned.parameters),
            plan_hash=stored.plan_hash,
            plan_kind=PlanKind.ACTION.value,
            flow_id=binding.flow_id,
            correlation_id=correlation_id_for(tenant, workflow),
            callback_token=token,
            callback_not_after=deadline,
        )
        return request, attempt

    def _call(
        self,
        tenant: str,
        workflow: str,
        planned: DispatchPlanStep,
        request: DispatchRequest,
        attempt: int,
    ) -> tuple[str, AuditReason | None, DispatchReceipt | None]:
        """One external call. Returns (class, reason, receipt)."""
        base: dict[str, str | int | None] = {
            "track2.mode": self._mode.value,
            "track2.tenant": tenant,
            "track2.workflow": workflow,
            "track2.step_id": planned.step_id,
            "track2.action": planned.action,
            "track2.attempt": attempt,
            "track2.flow_id": planned.binding.flow_id,
        }
        start = self._monotonic()
        result: tuple[str, AuditReason | None, DispatchReceipt | None]
        with self._tracer.start_as_current_span(
            "dispatch.attempt",
            kind=trace.SpanKind.CLIENT,
            attributes=_attrs(base),
            record_exception=False,
            set_status_on_exception=False,
        ) as span:
            try:
                receipt = self._action.execute(
                    request, timeout_seconds=planned.binding.timeout_seconds
                )
            except ActionTimeout:
                result = ("retryable", AuditReason.TIMEOUT, None)
            except TransientActionError as error:
                result = (
                    "retryable",
                    _reason(error, AuditReason.TRANSIENT_FAILURE),
                    None,
                )
            except PermanentActionError as error:
                result = (
                    "permanent",
                    _reason(error, AuditReason.PERMANENT_FAILURE),
                    None,
                )
            except Exception:  # noqa: BLE001 - unknown adapter faults escalate.
                result = ("permanent", AuditReason.ADAPTER_ERROR, None)
            else:
                if (
                    not isinstance(receipt, DispatchReceipt)
                    or receipt.idempotency_key != planned.key
                    or receipt.status not in ("completed", "accepted")
                    or (self._live is not None and receipt.status != "completed")
                ):
                    result = ("permanent", AuditReason.PROVIDER_RESPONSE_INVALID, None)
                else:
                    result = (receipt.status, None, receipt)
            span.set_attribute("track2.result_class", result[0])
            if result[1] is not None:
                span.set_attribute("track2.reason", result[1].value)
                span.set_status(Status(StatusCode.ERROR, result[1].value))
        labels = {"outcome": result[0], "mode": self._mode.value}
        if result[1] is not None:
            labels["reason"] = result[1].value
        self._attempts.add(1, labels)
        self._duration.record(
            max(0.0, self._monotonic() - start), {"outcome": result[0]}
        )
        return result

    def _apply_result(
        self,
        tenant: str,
        workflow: str,
        planned: DispatchPlanStep,
        attempt: int,
        result: tuple[str, AuditReason | None, DispatchReceipt | None],
    ) -> DispatchOutcome | None:
        """Record one attempt's result; ``None`` means continue the loop."""
        kind, reason, receipt = result
        now = self._service.now()
        retry_delay: float | None = None
        final: AuditReason | None = None
        with self._service.store.transaction() as tx:
            current = self._load(tx, tenant, workflow)
            stored = tx.dispatch_step(tenant, planned.key)
            if (
                current.state is not WorkflowState.EXECUTING
                or stored is None
                or stored.status != StepStatus.IN_FLIGHT.value
                or stored.attempts != attempt
            ):
                self._record(
                    tx,
                    tenant,
                    workflow,
                    RecordKind.LATE_RESULT,
                    kind,
                    key=planned.key,
                    attempt=attempt,
                    reason=AuditReason.DISPATCH_CANCELLED,
                    now=now,
                )
                self._service.record_audit(
                    tx,
                    current,
                    AuditEventType.DISPATCH_LATE_RESULT,
                    _DISPATCHER,
                    reason=AuditReason.DISPATCH_CANCELLED,
                    now=now,
                )
                late = True
            else:
                late = False
                ref = _provider_ref(receipt.external_ref) if receipt else None
                if kind == "completed":
                    self._update(
                        tx,
                        stored,
                        StepStatus.COMPLETED,
                        now,
                        provider_ref=ref,
                        token=None,
                        deadline=None,
                    )
                    self._record(
                        tx,
                        tenant,
                        workflow,
                        RecordKind.ATTEMPT_RESULT,
                        "completed",
                        key=planned.key,
                        attempt=attempt,
                        provider_ref=ref,
                        now=now,
                    )
                    self._service.record_audit(
                        tx,
                        current,
                        AuditEventType.DISPATCH_STEP_COMPLETED,
                        _DISPATCHER,
                        reason=None,
                        now=now,
                    )
                elif kind == "accepted":
                    self._update(
                        tx,
                        stored,
                        StepStatus.AWAITING_CALLBACK,
                        now,
                        provider_ref=ref,
                        token=stored.callback_token_sha256,
                        deadline=stored.callback_deadline,
                    )
                    self._record(
                        tx,
                        tenant,
                        workflow,
                        RecordKind.ATTEMPT_RESULT,
                        "accepted",
                        key=planned.key,
                        attempt=attempt,
                        provider_ref=ref,
                        now=now,
                    )
                elif (
                    kind == "retryable"
                    and planned.binding.receiver_idempotent
                    and attempt < planned.binding.max_attempts
                ):
                    assert reason is not None
                    self._update(
                        tx,
                        stored,
                        StepStatus.PENDING,
                        now,
                        provider_ref=None,
                        token=None,
                        deadline=None,
                        last_error=reason.value,
                    )
                    self._record(
                        tx,
                        tenant,
                        workflow,
                        RecordKind.ATTEMPT_RESULT,
                        "retry",
                        key=planned.key,
                        attempt=attempt,
                        reason=reason,
                        now=now,
                    )
                    self._service.record_audit(
                        tx,
                        current,
                        AuditEventType.DISPATCH_ATTEMPT_FAILED,
                        _DISPATCHER,
                        reason=reason,
                        now=now,
                    )
                    retry_delay = self.policy.delay(attempt)
                else:
                    final = reason or AuditReason.ADAPTER_ERROR
                    if (
                        kind == "retryable"
                        and planned.binding.receiver_idempotent
                        and attempt >= planned.binding.max_attempts
                    ):
                        # Only a retry-capable binding can exhaust retries; a
                        # non-idempotent (live) binding keeps the real reason.
                        final = AuditReason.RETRIES_EXHAUSTED
                    self._fail_in_tx(tx, current, stored, final, now)
        if late:
            return self._outcome(tenant, workflow, "late_result")
        if kind == "accepted":
            return self._outcome(tenant, workflow, "awaiting_callback")
        if retry_delay is not None:
            self._sleep(retry_delay)
            return None
        if kind == "completed":
            return None
        return self._outcome(tenant, workflow, final.value if final else None)

    def _complete(self, tenant: str, workflow: str) -> DispatchOutcome:
        now = self._service.now()
        with self._service.store.transaction() as tx:
            current = self._load(tx, tenant, workflow)
            steps = tx.dispatch_steps_for(tenant, workflow)
            if (
                current.state is WorkflowState.EXECUTING
                and steps
                and all(s.status == StepStatus.COMPLETED.value for s in steps)
            ):
                self._service.dispatch_transition(
                    tx, current, WorkflowEvent.DISPATCH_COMPLETED, now=now
                )
        return self._outcome(tenant, workflow, None)

    # --- failure helpers ------------------------------------------------------------

    def _refuse(self, snapshot: WorkflowSnapshot, refusal: _Refusal) -> DispatchOutcome:
        """Apply a gate refusal before dispatch started (no external call)."""
        tenant, workflow = snapshot.tenant_id, snapshot.workflow_id
        if refusal.consequence is _Consequence.EXPIRE:
            _, decision = self._service.current_decision(tenant, workflow)
            if decision is not None:
                self._service.expire_approval(tenant, workflow, decision.decision_id)
        elif refusal.consequence is _Consequence.INVALIDATE:
            self._service.invalidate_approval(tenant, workflow, refusal.reason)
        else:
            self._escalate(tenant, workflow, refusal.reason)
        return self._outcome(tenant, workflow, refusal.reason.value)

    def _escalate(
        self, tenant: str, workflow: str, reason: AuditReason
    ) -> DispatchOutcome:
        now = self._service.now()
        with self._service.store.transaction() as tx:
            current = self._load(tx, tenant, workflow)
            if current.state in (WorkflowState.APPROVED, WorkflowState.EXECUTING):
                event = (
                    WorkflowEvent.DISPATCH_FAILED
                    if current.state is WorkflowState.EXECUTING
                    else WorkflowEvent.ESCALATE
                )
                self._record(
                    tx,
                    tenant,
                    workflow,
                    RecordKind.REFUSED,
                    "refused",
                    reason=reason,
                    now=now,
                )
                self._service.record_audit(
                    tx,
                    current,
                    AuditEventType.DISPATCH_REFUSED,
                    _DISPATCHER,
                    reason=reason,
                    now=now,
                )
                self._service.dispatch_transition(
                    tx, current, event, now=now, reason=reason
                )
        return self._outcome(tenant, workflow, reason.value)

    def _fail_step(
        self,
        tenant: str,
        workflow: str,
        step: DispatchStepRow,
        reason: AuditReason,
        *,
        expected_status: StepStatus,
        attempts: int | None = None,
    ) -> DispatchOutcome:
        now = self._service.now()
        expected_attempts = step.attempts if attempts is None else attempts
        with self._service.store.transaction() as tx:
            current = self._load(tx, tenant, workflow)
            stored = tx.dispatch_step(tenant, step.dispatch_key)
            if (
                current.state is WorkflowState.EXECUTING
                and stored is not None
                and stored.status == expected_status.value
                and stored.attempts == expected_attempts
            ):
                self._fail_in_tx(tx, current, stored, reason, now)
        return self._outcome(tenant, workflow, reason.value)

    def _fail_in_tx(
        self,
        tx: WorkflowTransaction,
        current: WorkflowSnapshot,
        stored: DispatchStepRow,
        reason: AuditReason,
        now: str,
    ) -> None:
        self._update(
            tx,
            stored,
            StepStatus.FAILED,
            now,
            provider_ref=stored.provider_ref,
            token=None,
            deadline=None,
            last_error=reason.value,
        )
        self._record(
            tx,
            current.tenant_id,
            current.workflow_id,
            RecordKind.ATTEMPT_RESULT,
            "failed",
            key=stored.dispatch_key,
            attempt=stored.attempts,
            reason=reason,
            now=now,
        )
        self._service.dispatch_transition(
            tx, current, WorkflowEvent.DISPATCH_FAILED, now=now, reason=reason
        )

    # --- small helpers ----------------------------------------------------------------

    def _update(
        self,
        tx: WorkflowTransaction,
        stored: DispatchStepRow,
        status: StepStatus,
        now: str,
        *,
        provider_ref: str | None,
        token: str | None,
        deadline: str | None,
        last_error: str | None = None,
    ) -> None:
        if not tx.update_dispatch_step(
            stored.tenant_id,
            stored.dispatch_key,
            expected_status=stored.status,
            expected_attempts=stored.attempts,
            status=status.value,
            attempts=stored.attempts,
            last_error=last_error if last_error is not None else stored.last_error,
            provider_ref=provider_ref,
            callback_token_sha256=token,
            callback_deadline=deadline,
            updated_at=now,
        ):
            raise VersionConflict()

    def _record(
        self,
        tx: WorkflowTransaction,
        tenant: str,
        workflow: str,
        kind: RecordKind,
        outcome: str,
        *,
        now: str,
        key: str | None = None,
        attempt: int = 0,
        reason: AuditReason | None = None,
        provider_ref: str | None = None,
        binding_json: str | None = None,
        record_mac: str | None = None,
    ) -> None:
        tx.append_dispatch_record(
            DispatchRecordRow(
                record_seq=0,
                tenant_id=tenant,
                workflow_id=workflow,
                dispatch_key=key,
                kind=kind.value,
                outcome=outcome,
                reason=reason.value if reason else None,
                attempt=attempt,
                provider_ref=provider_ref,
                binding_json=binding_json,
                record_mac=record_mac,
                mode=self._mode.value,
                recorded_at=now,
            )
        )

    @staticmethod
    def _load(tx: WorkflowTransaction, tenant: str, workflow: str) -> WorkflowSnapshot:
        row = tx.workflow(tenant, workflow)
        if row is None:
            raise WorkflowNotFound()
        return snapshot_from_row(row)

    def _outcome(
        self, tenant: str, workflow: str, reason: str | None
    ) -> DispatchOutcome:
        snapshot = self._service.get(tenant, workflow)
        steps = self._service.store.dispatch_steps(tenant, workflow)
        return DispatchOutcome(
            workflow,
            tenant,
            snapshot.state,
            reason,
            sum(1 for s in steps if s.status == StepStatus.COMPLETED.value),
            len(steps),
        )

    def _mark(self, point: str) -> None:
        if self._checkpoint is not None:
            self._checkpoint(point)

    def _observe_in_flight(self, options: CallbackOptions) -> Iterable[Observation]:
        try:
            rows = self._service.store.workflows_in_states(
                [WorkflowState.EXECUTING.value]
            )
        except Exception:  # noqa: BLE001 - telemetry never fails the caller.
            return []
        return [Observation(len(rows))]


class _Lost(Exception):
    """A concurrent change won; nothing was written."""


_DISPATCHER = DISPATCH_ACTOR
"""Audit identity of dispatcher-written audit events."""

_REASONS = {reason.value: reason for reason in AuditReason}


def _reason(error: Exception, default: AuditReason) -> AuditReason:
    code = getattr(error, "reason", None)
    return _REASONS.get(code, default) if isinstance(code, str) else default


class CallbackIntake:
    """Status-only Power Automate callbacks (PA-02, SEC-04 d)."""

    def __init__(
        self,
        service: WorkflowService,
        *,
        mode: Mode = Mode.DETERMINISTIC,
        skew: timedelta = CALLBACK_SKEW,
        tracer: trace.Tracer | None = None,
        meter: metrics.Meter | None = None,
    ) -> None:
        """Create the intake (composition root only).

        Raises:
            ValueError: If a non-deterministic mode is requested.
        """
        if mode is not Mode.DETERMINISTIC:
            raise ValueError("Live mode is not implemented")
        self._service = service
        self._mode = mode
        self._skew = skew
        self._tracer = (
            tracer
            if tracer is not None
            else trace.NoOpTracerProvider().get_tracer("track2.action_dispatch")
        )
        telemetry = (
            meter
            if meter is not None
            else metrics.NoOpMeterProvider().get_meter("track2.action_dispatch")
        )
        self._count = telemetry.create_counter(
            "track2.dispatch.callbacks",
            description="Callbacks by outcome and reason",
        )

    def report(
        self, tenant_id: str, principal_id: str, body: Mapping[str, object]
    ) -> dict[str, object]:
        """Validate one callback and apply its status atomically.

        Args:
            tenant_id: The authenticated callback principal's tenant.
            principal_id: The authenticated callback principal.
            body: The strict callback body (already size- and authority-checked).

        Returns:
            A sanitized acknowledgement.

        Raises:
            CallbackRefused: 400 schema, 404 unknown or token, 409 otherwise.
        """
        with self._tracer.start_as_current_span(
            "dispatch.callback",
            kind=trace.SpanKind.SERVER,
            attributes=_attrs(
                {"track2.mode": self._mode.value, "track2.tenant": tenant_id}
            ),
            record_exception=False,
            set_status_on_exception=False,
        ) as span:
            try:
                result = self._report(tenant_id, principal_id, body)
            except CallbackRefused as refused:
                span.set_attribute("track2.outcome", "refused")
                span.set_attribute("track2.reason", refused.reason.value)
                span.set_status(Status(StatusCode.ERROR, refused.reason.value))
                self._count.add(
                    1,
                    {
                        "outcome": "refused",
                        "reason": refused.reason.value,
                        "mode": self._mode.value,
                    },
                )
                raise
            span.set_attribute("track2.outcome", "accepted")
            self._count.add(1, {"outcome": "accepted", "mode": self._mode.value})
            return result

    def _report(
        self, tenant_id: str, principal_id: str, body: Mapping[str, object]
    ) -> dict[str, object]:
        try:
            report = parse_callback(body)
        except CallbackInvalid:
            raise CallbackRefused(AuditReason.CALLBACK_SCHEMA_INVALID, 400) from None
        caller = Actor(ActorKind.SERVICE, principal_id)
        refusal: tuple[AuditReason, int] | None = None
        with self._service.store.transaction() as tx:
            now = self._service.now()
            step = tx.dispatch_step(tenant_id, report.dispatch_ref)
            if step is None:
                raise CallbackRefused(AuditReason.CALLBACK_TOKEN_INVALID, 404)
            current = DispatchHelpers.load(tx, tenant_id, step.workflow_id)
            refusal = self._refusal(tx, step, current, report, now)
            if refusal is not None:
                self._refuse(tx, current, step, caller, refusal[0], now)
            else:
                self._apply(tx, current, step, caller, report, now)
        if refusal is not None:
            raise CallbackRefused(*refusal)
        return {
            "dispatch_ref": report.dispatch_ref,
            "status": report.status,
            "outcome": "accepted",
        }

    def _refusal(
        self,
        tx: WorkflowTransaction,
        step: DispatchStepRow,
        current: WorkflowSnapshot,
        report: CallbackReport,
        now: str,
    ) -> tuple[AuditReason, int] | None:
        moment = _parse_time(now)
        if abs(moment - report.timestamp) > self._skew:
            return AuditReason.CALLBACK_STALE, 409
        stored = step.callback_token_sha256
        if stored is None or not hmac.compare_digest(
            _sha256(report.callback_token).encode("ascii"), stored.encode("ascii")
        ):
            return AuditReason.CALLBACK_TOKEN_INVALID, 404
        if not tx.insert_callback_nonce(
            CallbackNonceRow(step.tenant_id, report.nonce, step.dispatch_key, now)
        ):
            return AuditReason.CALLBACK_REPLAYED, 409
        if (
            step.status != StepStatus.AWAITING_CALLBACK.value
            or current.state is not WorkflowState.EXECUTING
            or step.callback_deadline is None
            or moment > _parse_time(step.callback_deadline)
        ):
            return AuditReason.CALLBACK_NOT_AWAITING, 409
        return None

    def _refuse(
        self,
        tx: WorkflowTransaction,
        current: WorkflowSnapshot,
        step: DispatchStepRow,
        caller: Actor,
        reason: AuditReason,
        now: str,
    ) -> None:
        DispatchHelpers.record(
            tx,
            step,
            RecordKind.CALLBACK_REFUSED,
            "refused",
            self._mode,
            reason=reason,
            now=now,
        )
        self._service.record_audit(
            tx, current, AuditEventType.CALLBACK_REFUSED, caller, reason=reason, now=now
        )

    def _apply(
        self,
        tx: WorkflowTransaction,
        current: WorkflowSnapshot,
        step: DispatchStepRow,
        caller: Actor,
        report: CallbackReport,
        now: str,
    ) -> None:
        DispatchHelpers.record(
            tx,
            step,
            RecordKind.CALLBACK_ACCEPTED,
            report.status,
            self._mode,
            provider_ref=_provider_ref(report.provider_run_id),
            now=now,
        )
        self._service.record_audit(
            tx, current, AuditEventType.CALLBACK_ACCEPTED, caller, reason=None, now=now
        )
        if report.status == "running":
            return
        terminal = (
            StepStatus.COMPLETED if report.status == "succeeded" else StepStatus.FAILED
        )
        if not tx.update_dispatch_step(
            step.tenant_id,
            step.dispatch_key,
            expected_status=step.status,
            expected_attempts=step.attempts,
            status=terminal.value,
            attempts=step.attempts,
            last_error=(
                None
                if terminal is StepStatus.COMPLETED
                else AuditReason.PROVIDER_REPORTED_FAILURE.value
            ),
            provider_ref=_provider_ref(report.provider_run_id) or step.provider_ref,
            callback_token_sha256=None,
            callback_deadline=None,
            updated_at=now,
        ):
            raise VersionConflict()
        if terminal is StepStatus.FAILED:
            self._service.dispatch_transition(
                tx,
                current,
                WorkflowEvent.DISPATCH_FAILED,
                now=now,
                reason=AuditReason.PROVIDER_REPORTED_FAILURE,
            )
            return
        steps = tx.dispatch_steps_for(step.tenant_id, step.workflow_id)
        if all(s.status == StepStatus.COMPLETED.value for s in steps):
            self._service.dispatch_transition(
                tx, current, WorkflowEvent.DISPATCH_COMPLETED, now=now
            )


class DispatchHelpers:
    """Shared transaction helpers for the dispatcher and the callback intake."""

    @staticmethod
    def load(tx: WorkflowTransaction, tenant: str, workflow: str) -> WorkflowSnapshot:
        """Load a workflow inside ``tx``."""
        row = tx.workflow(tenant, workflow)
        if row is None:
            raise WorkflowNotFound()
        return snapshot_from_row(row)

    @staticmethod
    def record(
        tx: WorkflowTransaction,
        step: DispatchStepRow,
        kind: RecordKind,
        outcome: str,
        mode: Mode,
        *,
        now: str,
        reason: AuditReason | None = None,
        provider_ref: str | None = None,
    ) -> None:
        """Append one step-level dispatch record."""
        tx.append_dispatch_record(
            DispatchRecordRow(
                record_seq=0,
                tenant_id=step.tenant_id,
                workflow_id=step.workflow_id,
                dispatch_key=step.dispatch_key,
                kind=kind.value,
                outcome=outcome,
                reason=reason.value if reason else None,
                attempt=step.attempts,
                provider_ref=provider_ref,
                binding_json=None,
                record_mac=None,
                mode=mode.value,
                recorded_at=now,
            )
        )


@dataclass(frozen=True)
class _CompensationVerdict:
    snapshot: WorkflowSnapshot
    decision: PolicyDecisionRecord
    approval_ids: tuple[str, ...]
    steps: tuple[DispatchPlanStep, ...]


class CompensationDispatcher:
    """Gated, durable dispatch of approved compensation plans (S11, REL-06).

    DETERMINISTIC ONLY. Runs only for a workflow in ``COMPENSATING`` (a human
    approved the exact compensation plan). The gate runs before the start and
    again before **every** attempt and recovery resume:

    1. The workflow's compensation decision exists, is ``approval_required``,
       and binds plan kind ``compensation``.
    2. It has not expired on the trusted clock.
    3. ``verify_compensation`` (S11 approvals, injected): decision and
       approval MACs, exact bindings, approvers' current authority, the
       approval count, unchanged policy versions. Action approvals never
       count: only approvals bound to the compensation decision.
    4. The catalog version is unchanged and the distinct ``approve`` records
       of the compensation decision reach the required count; no rejection.
    5. The signed compensation plan record verifies, re-hashes to the
       decision's plan hash, equals its binding, declares only catalog
       compensations, and its parameters validate against the catalog.
    6. Every target passes ownership, scope, freshness, version, and type
       (SEC-02 pre-compensation-dispatch slice).
    7. Every action has a pinned flow binding.
    8. CQ2: the current observed target state reconciles with the baseline,
       the original action, and this compensation (no intervening change).
    9. While started: the signed ``compensation_authorized`` record verifies
       and binds exactly the persisted compensation step rows.

    The intent (steps and the signed record) is persisted before any effect.
    Keys come from ``compensation_dispatch_key`` (own namespace). Bounded
    retries with the same key only against an idempotent receiver. A
    synchronous terminal acknowledgement is required (``202 Accepted``
    escalates: compensation callbacks are refused). Any failure escalates.
    A completed dispatch leaves ``COMPENSATING``: only independent
    verification (S11 stage) can reach ``COMPENSATED``.
    """

    def __init__(
        self,
        service: WorkflowService,
        action: ActionPort,
        *,
        verify_compensation: VerifyStored,
        check_target: TargetCheck,
        reconcile: CompensationReconcile,
        mac: Mac,
        verify_mac: VerifyMac,
        allowlist: FlowAllowlist,
        mode: Mode = Mode.DETERMINISTIC,
        policy: RetryPolicy | None = None,
        sleep: Callable[[float], None] = time.sleep,
        checkpoint: Checkpoint | None = None,
        token_factory: Callable[[], str] | None = None,
        lease: timedelta = DEFAULT_LEASE,
    ) -> None:
        """Create the dispatcher (composition root only).

        Raises:
            ValueError: If a non-deterministic mode is requested.
        """
        if mode is not Mode.DETERMINISTIC:
            raise ValueError("Compensation dispatch is deterministic only (S11)")
        self._service = service
        self._action = action
        self._verify_compensation = verify_compensation
        self._check_target = check_target
        self._reconcile = reconcile
        self._mac = mac
        self._verify_mac = verify_mac
        self._allowlist = allowlist
        self._mode = mode
        self.policy = policy if policy is not None else RetryPolicy()
        self._sleep = sleep
        self._checkpoint = checkpoint
        self._tokens = (
            token_factory
            if token_factory is not None
            else (lambda: token_source.token_urlsafe(32))
        )
        self._lease = lease

    def __repr__(self) -> str:
        return "CompensationDispatcher(signer=<redacted>)"

    # --- public entry points ------------------------------------------------------

    def dispatch(self, tenant_id: str, workflow_id: str) -> DispatchOutcome:
        """Gate, start, and run (or resume) one approved compensation.

        Without a granted compensation approval nothing is written and no
        effect happens (``compensation_not_approved``).

        Raises:
            WorkflowNotFound: Unknown workflow for the tenant.
            InvalidTransition: Not ``COMPENSATING`` (and not awaiting approval).
        """
        snapshot = self._service.get(tenant_id, workflow_id)
        if snapshot.state is WorkflowState.AWAITING_COMPENSATION_APPROVAL:
            return self._outcome(
                tenant_id, workflow_id, AuditReason.COMPENSATION_NOT_APPROVED.value
            )
        if snapshot.state is not WorkflowState.COMPENSATING:
            raise InvalidTransition()
        if self._steps(tenant_id, workflow_id):
            return self._run(tenant_id, workflow_id)
        verdict = self._gate(snapshot, None)
        if isinstance(verdict, _Refusal):
            return self._refuse(snapshot, verdict)
        if not self._begin(verdict):
            return self._outcome(tenant_id, workflow_id, None)
        return self._run(tenant_id, workflow_id)

    def recover(self) -> list[DispatchOutcome]:
        """Resume every governed compensation not yet fully dispatched."""
        outcomes: list[DispatchOutcome] = []
        rows = self._service.store.workflows_in_states(
            [WorkflowState.COMPENSATING.value]
        )
        for row in rows:
            snapshot = snapshot_from_row(row)
            tenant, workflow = snapshot.tenant_id, snapshot.workflow_id
            if not self._service.store.policy_decisions(tenant, workflow):
                continue
            steps = self._steps(tenant, workflow)
            if steps and all(s.status == StepStatus.COMPLETED.value for s in steps):
                continue  # Dispatched: independent verification is next.
            try:
                outcomes.append(self.dispatch(tenant, workflow))
            except InvalidTransition, VersionConflict:
                continue
        return outcomes

    # --- gate ---------------------------------------------------------------------

    def _gate(
        self, snapshot: WorkflowSnapshot, only_step: str | None
    ) -> _CompensationVerdict | _Refusal:
        """The full pre-compensation-dispatch gate (class docstring, 1 to 8)."""
        tenant, workflow = snapshot.tenant_id, snapshot.workflow_id
        try:
            current, decision = self._service.compensation_decision(tenant, workflow)
        except Exception:  # noqa: BLE001 - corrupted or unreadable records fail closed.
            return _Refusal(
                _Consequence.INVALIDATE, AuditReason.DECISION_INTEGRITY_FAILED
            )
        if (
            decision is None
            or decision.outcome is not PolicyOutcome.APPROVAL_REQUIRED
            or decision.plan_kind is not PlanKind.COMPENSATION
        ):
            return _Refusal(
                _Consequence.ESCALATE, AuditReason.COMPENSATION_PLAN_INVALID
            )
        if self._expired(decision, self._service.now()):
            return _Refusal(
                _Consequence.EXPIRE, AuditReason.COMPENSATION_APPROVAL_EXPIRED
            )
        try:
            problem = self._verify_compensation(tenant, workflow)
        except Exception:  # noqa: BLE001 - verification faults fail closed.
            problem = AuditReason.APPROVAL_INTEGRITY_FAILED
        if problem is not None:
            return _Refusal(_Consequence.INVALIDATE, problem)
        if decision.catalog_version != CATALOG_VERSION:
            return _Refusal(_Consequence.ESCALATE, AuditReason.DISPATCH_CATALOG_CHANGED)
        approvals = [
            a
            for a in self._service.approvals(tenant, workflow)
            if a.decision_id == decision.decision_id
        ]
        approvers = {
            a.approver_id for a in approvals if a.decision is ApprovalDecision.APPROVE
        }
        if any(a.decision is ApprovalDecision.REJECT for a in approvals) or len(
            approvers
        ) < max(1, decision.required_approvals):
            return _Refusal(
                _Consequence.INVALIDATE, AuditReason.APPROVAL_INTEGRITY_FAILED
            )
        steps = self._plan(current, decision)
        if isinstance(steps, _Refusal):
            return steps
        if steps is None:
            return _Refusal(
                _Consequence.ESCALATE, AuditReason.COMPENSATION_PLAN_INVALID
            )
        for step in steps:
            reason = self._check_target(
                tenant,
                step.target,
                step.target_version,
                ACTION_CATALOG[step.action].target_type,
            )
            if reason is not None:
                return _Refusal(
                    _Consequence.ESCALATE, AuditReason.DISPATCH_TARGET_REJECTED
                )
        for step in steps:
            if only_step is not None and step.step_id != only_step:
                continue
            try:
                conflict = self._reconcile(tenant, workflow, step.step_id)
            except Exception:  # noqa: BLE001 - an unreadable state is unsafe.
                conflict = AuditReason.COMPENSATION_STATE_CONFLICT
            if conflict is not None:
                return _Refusal(_Consequence.ESCALATE, conflict)
        approval_ids = tuple(
            sorted(
                a.approval_id
                for a in approvals
                if a.decision is ApprovalDecision.APPROVE
            )
        )
        return _CompensationVerdict(current, decision, approval_ids, tuple(steps))

    @staticmethod
    def _expired(decision: PolicyDecisionRecord, now: str) -> bool:
        """Trusted-clock expiry (an approval exactly at expiry is expired)."""
        return decision.expires_at is None or _parse_time(now) >= _parse_time(
            decision.expires_at
        )

    def _plan(
        self, current: WorkflowSnapshot, decision: PolicyDecisionRecord
    ) -> list[DispatchPlanStep] | _Refusal | None:
        """Rebuild and re-validate the signed compensation plan record."""
        tenant, workflow = current.tenant_id, current.workflow_id
        records = [
            r
            for r in self._service.store.dispatch_records(tenant, workflow)
            if r.kind == "compensation_plan"
        ]
        if (
            len(records) != 1
            or records[0].binding_json is None
            or records[0].record_mac is None
        ):
            return None
        try:
            fields = json.loads(records[0].binding_json)
        except ValueError:
            return None
        if (
            not isinstance(fields, dict)
            or canonical_json(fields) != records[0].binding_json
            or not self._verify_mac(
                COMPENSATION_PLAN_RECORD_TYPE, fields, records[0].record_mac
            )
            or fields.get("tenant_id") != tenant
            or fields.get("workflow_id") != workflow
            or fields.get("plan_hash") != decision.plan_hash
            or fields.get("action_plan_hash") != current.plan_hash
            or fields.get("catalog_version") != CATALOG_VERSION
            or fields.get("mode") != self._mode.value
            or not isinstance(fields.get("steps"), list)
            or current.plan_hash is None
        ):
            return None
        raw_steps = fields["steps"]
        result: list[DispatchPlanStep] = []
        for index, step in enumerate(raw_steps, 1):
            if (
                not isinstance(step, dict)
                or set(step) != COMPENSATION_STEP_FIELDS
                or step["action"] not in ACTION_CATALOG
                or step["compensates_action"] not in ACTION_CATALOG
                or ACTION_CATALOG[step["compensates_action"]].compensation
                != step["action"]
                or not ACTION_CATALOG[step["action"]].side_effecting
                or not isinstance(step["parameters"], dict)
                or not isinstance(step["step_id"], str)
                or not isinstance(step["target"], str)
                or type(step["target_version"]) is not int
            ):
                return None
            try:
                validate(
                    step["parameters"], ACTION_CATALOG[step["action"]].parameters_schema
                )
            except SchemaViolation:
                return None
            try:
                binding = self._allowlist.binding_for(step["action"])
            except FlowNotAllowlisted:
                return _Refusal(_Consequence.ESCALATE, AuditReason.FLOW_NOT_ALLOWLISTED)
            result.append(
                DispatchPlanStep(
                    step_id=step["step_id"],
                    index=index,
                    action=step["action"],
                    target=step["target"],
                    target_version=step["target_version"],
                    parameters=dict(step["parameters"]),
                    parameters_sha256=_sha256(canonical_json(step["parameters"])),
                    key=compensation_dispatch_key(
                        workflow, step["step_id"], decision.plan_hash
                    ),
                    binding=binding,
                )
            )
        if (
            not result
            or compensation_plan_hash(
                workflow, current.plan_hash, compensation_hash_steps(raw_steps)
            )
            != decision.plan_hash
            or tuple((s.step_id, s.action, s.target, s.target_version) for s in result)
            != tuple(
                (b.step_id, b.action, b.target, b.target_version)
                for b in decision.binding()
            )
        ):
            return None
        return result

    def _binding_fields(self, verdict: _CompensationVerdict) -> dict[str, object]:
        return {
            "tenant_id": verdict.snapshot.tenant_id,
            "workflow_id": verdict.snapshot.workflow_id,
            "decision_id": verdict.decision.decision_id,
            "plan_kind": PlanKind.COMPENSATION.value,
            "plan_hash": verdict.decision.plan_hash,
            "approval_ids": list(verdict.approval_ids),
            "allowlist": self._allowlist.fingerprint,
            "steps": [
                {
                    "step_id": s.step_id,
                    "index": s.index,
                    "key": s.key,
                    "action": s.action,
                    "target": s.target,
                    "target_version": s.target_version,
                    "parameters_sha256": s.parameters_sha256,
                    "flow_id": s.binding.flow_id,
                    "flow_version": s.binding.flow_version,
                }
                for s in verdict.steps
            ],
            "mode": self._mode.value,
        }

    def _regate(
        self, tenant: str, workflow: str, step: DispatchStepRow
    ) -> tuple[DispatchPlanStep | None, AuditReason | None]:
        """Re-run the full gate while ``COMPENSATING`` for one step's next attempt."""
        snapshot = self._service.get(tenant, workflow)
        verdict = self._gate(snapshot, step.step_id)
        if isinstance(verdict, _Refusal):
            return None, verdict.reason
        records = [
            r
            for r in self._service.store.dispatch_records(tenant, workflow)
            if r.kind == RecordKind.COMPENSATION_AUTHORIZED.value
        ]
        if len(records) != 1 or records[0].record_mac is None:
            return None, AuditReason.DISPATCH_AUTHORIZATION_INVALID
        fields = self._binding_fields(verdict)
        if records[0].binding_json != canonical_json(fields) or not self._verify_mac(
            COMPENSATION_AUTHORIZATION_RECORD_TYPE, fields, records[0].record_mac
        ):
            return None, AuditReason.DISPATCH_AUTHORIZATION_INVALID
        rows = {r.dispatch_key: r for r in self._steps(tenant, workflow)}
        planned = [s for s in verdict.steps if s.key == step.dispatch_key]
        if (
            len(planned) != 1
            or set(rows) != {s.key for s in verdict.steps}
            or any(
                (
                    rows[s.key].step_id,
                    rows[s.key].step_index,
                    rows[s.key].action,
                    rows[s.key].target,
                    rows[s.key].target_version,
                    rows[s.key].parameters_sha256,
                    rows[s.key].flow_id,
                    rows[s.key].flow_version,
                    rows[s.key].plan_hash,
                    rows[s.key].decision_id,
                    rows[s.key].mode,
                )
                != (
                    s.step_id,
                    s.index,
                    s.action,
                    s.target,
                    s.target_version,
                    s.parameters_sha256,
                    s.binding.flow_id,
                    s.binding.flow_version,
                    verdict.decision.plan_hash,
                    verdict.decision.decision_id,
                    self._mode.value,
                )
                for s in verdict.steps
            )
        ):
            return None, AuditReason.DISPATCH_AUTHORIZATION_INVALID
        return planned[0], None

    # --- start --------------------------------------------------------------------

    def _begin(self, verdict: _CompensationVerdict) -> bool:
        """Persist the compensation intent atomically before any effect.

        Returns:
            False if a concurrent change won (nothing written).
        """
        fields = self._binding_fields(verdict)
        tenant, workflow = verdict.snapshot.tenant_id, verdict.snapshot.workflow_id
        try:
            mac = self._mac(COMPENSATION_AUTHORIZATION_RECORD_TYPE, fields)
        except Exception:  # noqa: BLE001 - a missing key fails closed.
            self._escalate(tenant, workflow, AuditReason.DISPATCH_INTEGRITY_UNAVAILABLE)
            return False
        try:
            with self._service.store.transaction() as tx:
                now = self._service.now()
                current = DispatchHelpers.load(tx, tenant, workflow)
                if (
                    current.state is not WorkflowState.COMPENSATING
                    or current.version != verdict.snapshot.version
                    or any(
                        s.plan_kind == PlanKind.COMPENSATION.value
                        for s in tx.dispatch_steps_for(tenant, workflow)
                    )
                    or not self._store_facts_hold(tx, current, verdict, now)
                ):
                    raise _Lost()
                for step in verdict.steps:
                    tx.insert_dispatch_step(
                        DispatchStepRow(
                            dispatch_key=step.key,
                            tenant_id=tenant,
                            workflow_id=workflow,
                            plan_kind=PlanKind.COMPENSATION.value,
                            plan_hash=verdict.decision.plan_hash,
                            decision_id=verdict.decision.decision_id,
                            step_id=step.step_id,
                            step_index=step.index,
                            action=step.action,
                            target=step.target,
                            target_version=step.target_version,
                            parameters_sha256=step.parameters_sha256,
                            flow_id=step.binding.flow_id,
                            flow_version=step.binding.flow_version,
                            status=StepStatus.PENDING.value,
                            attempts=0,
                            last_error=None,
                            provider_ref=None,
                            callback_token_sha256=None,
                            callback_deadline=None,
                            mode=self._mode.value,
                            created_at=now,
                            updated_at=now,
                        )
                    )
                self._record(
                    tx,
                    tenant,
                    workflow,
                    RecordKind.COMPENSATION_AUTHORIZED,
                    "authorized",
                    binding_json=canonical_json(fields),
                    record_mac=mac,
                    now=now,
                )
                for event_type in (
                    AuditEventType.DISPATCH_AUTHORIZED,
                    AuditEventType.DISPATCH_INTENT_RECORDED,
                ):
                    self._service.record_audit(
                        tx, current, event_type, _DISPATCHER, reason=None, now=now
                    )
        except _Lost:
            return False
        return True

    def _store_facts_hold(
        self,
        tx: WorkflowTransaction,
        current: WorkflowSnapshot,
        verdict: _CompensationVerdict,
        now: str,
    ) -> bool:
        """Re-check every store-held fact inside the start transaction."""
        decisions = [
            policy_decision_from_row(row)
            for row in tx.policy_decisions_for(current.tenant_id, current.workflow_id)
        ]
        matching = [d for d in decisions if d.plan_kind is PlanKind.COMPENSATION]
        if len(matching) != 1 or matching[0] != verdict.decision:
            return False
        if self._expired(matching[0], now):
            return False
        approvals = [
            approval_from_row(row)
            for row in tx.approvals_for(current.tenant_id, current.workflow_id)
            if row.decision_id == verdict.decision.decision_id
        ]
        ids = tuple(
            sorted(
                a.approval_id
                for a in approvals
                if a.decision is ApprovalDecision.APPROVE
            )
        )
        return (
            ids == verdict.approval_ids
            and not any(a.decision is ApprovalDecision.REJECT for a in approvals)
            and len(ids) >= max(1, verdict.decision.required_approvals)
        )

    # --- step loop ----------------------------------------------------------------

    def _run(self, tenant: str, workflow: str) -> DispatchOutcome:
        while True:
            snapshot = self._service.get(tenant, workflow)
            if snapshot.state is not WorkflowState.COMPENSATING:
                return self._outcome(tenant, workflow, None)
            steps = self._steps(tenant, workflow)
            if not steps:
                return self._escalate(
                    tenant, workflow, AuditReason.RECOVERY_INTENT_MISSING
                )
            pending = [s for s in steps if s.status != StepStatus.COMPLETED.value]
            if not pending:
                return self._outcome(tenant, workflow, None)
            step = pending[0]
            if step.status in (
                StepStatus.FAILED.value,
                StepStatus.AWAITING_CALLBACK.value,
            ):
                return self._escalate(
                    tenant, workflow, AuditReason.RECOVERY_INTENT_CONFLICT
                )
            if step.status == StepStatus.IN_FLIGHT.value and not self._lease_expired(
                step
            ):
                return self._outcome(tenant, workflow, "in_flight_elsewhere")
            planned, problem = self._regate(tenant, workflow, step)
            if problem is not None or planned is None:
                return self._fail_step(
                    tenant,
                    workflow,
                    step,
                    problem or AuditReason.DISPATCH_AUTHORIZATION_INVALID,
                    expected_status=StepStatus(step.status),
                )
            claim = self._claim(tenant, workflow, step, planned)
            if claim is None:
                return self._outcome(tenant, workflow, None)
            if isinstance(claim, AuditReason):
                return self._outcome(tenant, workflow, claim.value)
            request, attempt = claim
            self._mark("after_claim")
            if not self._prepare_call(tenant, workflow, step, attempt):
                return self._outcome(tenant, workflow, None)
            result = self._call(planned, request)
            self._mark("after_effect")
            outcome = self._apply_result(tenant, workflow, planned, attempt, result)
            if outcome is not None:
                return outcome

    def _lease_expired(self, step: DispatchStepRow) -> bool:
        return _parse_time(self._service.now()) >= _parse_time(step.updated_at) + (
            self._lease
        )

    def _prepare_call(
        self, tenant: str, workflow: str, step: DispatchStepRow, attempt: int
    ) -> bool:
        """Re-gate after a possibly interrupted claim; still owned and unexpired."""
        _, problem = self._regate(tenant, workflow, step)
        with self._service.store.transaction() as tx:
            current = DispatchHelpers.load(tx, tenant, workflow)
            stored = tx.dispatch_step(tenant, step.dispatch_key)
            if (
                current.state is not WorkflowState.COMPENSATING
                or stored is None
                or stored.status != StepStatus.IN_FLIGHT.value
                or stored.attempts != attempt
                or self._lease_expired(stored)
            ):
                return False
            if problem is not None:
                self._fail_in_tx(tx, current, stored, problem, self._service.now())
                return False
        return True

    def _claim(
        self,
        tenant: str,
        workflow: str,
        observed: DispatchStepRow,
        planned: DispatchPlanStep,
    ) -> tuple[DispatchRequest, int] | AuditReason | None:
        """Claim the next attempt with a durable compare-and-set (ownership)."""
        reclaim = observed.status == StepStatus.IN_FLIGHT.value
        binding = planned.binding
        token = self._tokens()
        with self._service.store.transaction() as tx:
            now = self._service.now()
            current = DispatchHelpers.load(tx, tenant, workflow)
            stored = tx.dispatch_step(tenant, observed.dispatch_key)
            if (
                current.state is not WorkflowState.COMPENSATING
                or stored is None
                or stored.status != observed.status
                or stored.attempts != observed.attempts
            ):
                return None
            exhausted: AuditReason | None = None
            if stored.attempts >= binding.max_attempts:
                exhausted = AuditReason.RETRIES_EXHAUSTED
            elif reclaim and not binding.receiver_idempotent:
                exhausted = AuditReason.TIMEOUT
            if exhausted is not None:
                self._fail_in_tx(tx, current, stored, exhausted, now)
                return exhausted
            attempt = stored.attempts + 1
            deadline = (_parse_time(now) + DEFAULT_CALLBACK_WINDOW).isoformat()
            if not tx.update_dispatch_step(
                tenant,
                stored.dispatch_key,
                expected_status=stored.status,
                expected_attempts=stored.attempts,
                status=StepStatus.IN_FLIGHT.value,
                attempts=attempt,
                last_error=stored.last_error,
                provider_ref=None,
                callback_token_sha256=None,
                callback_deadline=None,
                updated_at=now,
            ):
                return None
            if reclaim:
                self._record(
                    tx,
                    tenant,
                    workflow,
                    RecordKind.RECOVERED,
                    "reclaimed",
                    key=stored.dispatch_key,
                    attempt=stored.attempts,
                    reason=AuditReason.RECOVERY_RESUMED,
                    now=now,
                )
                self._service.record_audit(
                    tx,
                    current,
                    AuditEventType.DISPATCH_RECOVERED,
                    _DISPATCHER,
                    reason=AuditReason.RECOVERY_RESUMED,
                    now=now,
                )
            self._record(
                tx,
                tenant,
                workflow,
                RecordKind.ATTEMPT_STARTED,
                "started",
                key=stored.dispatch_key,
                attempt=attempt,
                now=now,
            )
        # The token is never stored: compensation has no callback path.
        request = DispatchRequest(
            idempotency_key=planned.key,
            tenant_id=tenant,
            workflow_id=workflow,
            step_id=planned.step_id,
            action=planned.action,
            target=planned.target,
            parameters_json=canonical_json(planned.parameters),
            plan_hash=stored.plan_hash,
            plan_kind=PlanKind.COMPENSATION.value,
            flow_id=binding.flow_id,
            correlation_id=correlation_id_for(tenant, workflow),
            callback_token=token,
            callback_not_after=deadline,
        )
        return request, attempt

    def _call(
        self, planned: DispatchPlanStep, request: DispatchRequest
    ) -> tuple[str, AuditReason | None, DispatchReceipt | None]:
        """One external call. Only a synchronous ``completed`` is success."""
        try:
            receipt = self._action.execute(
                request, timeout_seconds=planned.binding.timeout_seconds
            )
        except ActionTimeout:
            return "retryable", AuditReason.TIMEOUT, None
        except TransientActionError as error:
            return "retryable", _reason(error, AuditReason.TRANSIENT_FAILURE), None
        except PermanentActionError as error:
            return "permanent", _reason(error, AuditReason.PERMANENT_FAILURE), None
        except Exception:  # noqa: BLE001 - unknown adapter faults escalate.
            return "permanent", AuditReason.ADAPTER_ERROR, None
        if not isinstance(receipt, DispatchReceipt) or (
            receipt.idempotency_key != planned.key
        ):
            return "permanent", AuditReason.PROVIDER_RESPONSE_INVALID, None
        if receipt.status != "completed":
            return "permanent", AuditReason.COMPENSATION_SYNC_REQUIRED, None
        return "completed", None, receipt

    def _apply_result(
        self,
        tenant: str,
        workflow: str,
        planned: DispatchPlanStep,
        attempt: int,
        result: tuple[str, AuditReason | None, DispatchReceipt | None],
    ) -> DispatchOutcome | None:
        """Record one attempt's result; ``None`` means continue the loop."""
        kind, reason, receipt = result
        now = self._service.now()
        retry_delay: float | None = None
        final: AuditReason | None = None
        late = False
        with self._service.store.transaction() as tx:
            current = DispatchHelpers.load(tx, tenant, workflow)
            stored = tx.dispatch_step(tenant, planned.key)
            if (
                current.state is not WorkflowState.COMPENSATING
                or stored is None
                or stored.status != StepStatus.IN_FLIGHT.value
                or stored.attempts != attempt
            ):
                late = True
                self._record(
                    tx,
                    tenant,
                    workflow,
                    RecordKind.LATE_RESULT,
                    kind,
                    key=planned.key,
                    attempt=attempt,
                    reason=AuditReason.DISPATCH_CANCELLED,
                    now=now,
                )
                self._service.record_audit(
                    tx,
                    current,
                    AuditEventType.DISPATCH_LATE_RESULT,
                    _DISPATCHER,
                    reason=AuditReason.DISPATCH_CANCELLED,
                    now=now,
                )
            elif kind == "completed":
                ref = _provider_ref(receipt.external_ref) if receipt else None
                self._update(tx, stored, StepStatus.COMPLETED, now, provider_ref=ref)
                self._record(
                    tx,
                    tenant,
                    workflow,
                    RecordKind.ATTEMPT_RESULT,
                    "completed",
                    key=planned.key,
                    attempt=attempt,
                    provider_ref=ref,
                    now=now,
                )
                self._service.record_audit(
                    tx,
                    current,
                    AuditEventType.DISPATCH_STEP_COMPLETED,
                    _DISPATCHER,
                    reason=None,
                    now=now,
                )
            elif (
                kind == "retryable"
                and planned.binding.receiver_idempotent
                and attempt < planned.binding.max_attempts
            ):
                assert reason is not None
                self._update(
                    tx,
                    stored,
                    StepStatus.PENDING,
                    now,
                    provider_ref=None,
                    last_error=reason.value,
                )
                self._record(
                    tx,
                    tenant,
                    workflow,
                    RecordKind.ATTEMPT_RESULT,
                    "retry",
                    key=planned.key,
                    attempt=attempt,
                    reason=reason,
                    now=now,
                )
                self._service.record_audit(
                    tx,
                    current,
                    AuditEventType.DISPATCH_ATTEMPT_FAILED,
                    _DISPATCHER,
                    reason=reason,
                    now=now,
                )
                retry_delay = self.policy.delay(attempt)
            else:
                final = reason or AuditReason.ADAPTER_ERROR
                if kind == "retryable" and planned.binding.receiver_idempotent:
                    final = AuditReason.RETRIES_EXHAUSTED
                self._fail_in_tx(tx, current, stored, final, now)
        if late:
            return self._outcome(tenant, workflow, "late_result")
        if retry_delay is not None:
            self._sleep(retry_delay)
            return None
        if kind == "completed":
            return None
        return self._outcome(tenant, workflow, final.value if final else None)

    # --- failure helpers ------------------------------------------------------------

    def _refuse(self, snapshot: WorkflowSnapshot, refusal: _Refusal) -> DispatchOutcome:
        """Apply a gate refusal before the compensation started (no effect)."""
        tenant, workflow = snapshot.tenant_id, snapshot.workflow_id
        if refusal.consequence is _Consequence.EXPIRE:
            _, decision = self._service.compensation_decision(tenant, workflow)
            if decision is not None:
                self._service.expire_compensation_approval(
                    tenant, workflow, decision.decision_id
                )
        elif refusal.consequence is _Consequence.INVALIDATE:
            self._service.invalidate_compensation_approval(
                tenant, workflow, refusal.reason
            )
        else:
            return self._escalate(tenant, workflow, refusal.reason)
        return self._outcome(tenant, workflow, refusal.reason.value)

    def _escalate(
        self, tenant: str, workflow: str, reason: AuditReason
    ) -> DispatchOutcome:
        now = self._service.now()
        with self._service.store.transaction() as tx:
            current = DispatchHelpers.load(tx, tenant, workflow)
            if current.state is WorkflowState.COMPENSATING:
                self._record(
                    tx,
                    tenant,
                    workflow,
                    RecordKind.REFUSED,
                    "refused",
                    reason=reason,
                    now=now,
                )
                self._service.record_audit(
                    tx,
                    current,
                    AuditEventType.DISPATCH_REFUSED,
                    _DISPATCHER,
                    reason=reason,
                    now=now,
                )
                self._service.dispatch_transition(
                    tx, current, WorkflowEvent.ESCALATE, now=now, reason=reason
                )
        return self._outcome(tenant, workflow, reason.value)

    def _fail_step(
        self,
        tenant: str,
        workflow: str,
        step: DispatchStepRow,
        reason: AuditReason,
        *,
        expected_status: StepStatus,
    ) -> DispatchOutcome:
        now = self._service.now()
        with self._service.store.transaction() as tx:
            current = DispatchHelpers.load(tx, tenant, workflow)
            stored = tx.dispatch_step(tenant, step.dispatch_key)
            if (
                current.state is WorkflowState.COMPENSATING
                and stored is not None
                and stored.status == expected_status.value
                and stored.attempts == step.attempts
            ):
                self._fail_in_tx(tx, current, stored, reason, now)
        return self._outcome(tenant, workflow, reason.value)

    def _fail_in_tx(
        self,
        tx: WorkflowTransaction,
        current: WorkflowSnapshot,
        stored: DispatchStepRow,
        reason: AuditReason,
        now: str,
    ) -> None:
        self._update(
            tx,
            stored,
            StepStatus.FAILED,
            now,
            provider_ref=stored.provider_ref,
            last_error=reason.value,
        )
        self._record(
            tx,
            current.tenant_id,
            current.workflow_id,
            RecordKind.ATTEMPT_RESULT,
            "failed",
            key=stored.dispatch_key,
            attempt=stored.attempts,
            reason=reason,
            now=now,
        )
        self._service.record_audit(
            tx,
            current,
            AuditEventType.DISPATCH_REFUSED,
            _DISPATCHER,
            reason=reason,
            now=now,
        )
        self._service.dispatch_transition(
            tx, current, WorkflowEvent.ESCALATE, now=now, reason=reason
        )

    # --- small helpers ----------------------------------------------------------------

    def _steps(self, tenant: str, workflow: str) -> list[DispatchStepRow]:
        return sorted(
            (
                s
                for s in self._service.store.dispatch_steps(tenant, workflow)
                if s.plan_kind == PlanKind.COMPENSATION.value
            ),
            key=lambda s: s.step_index,
        )

    def _update(
        self,
        tx: WorkflowTransaction,
        stored: DispatchStepRow,
        status: StepStatus,
        now: str,
        *,
        provider_ref: str | None,
        last_error: str | None = None,
    ) -> None:
        if not tx.update_dispatch_step(
            stored.tenant_id,
            stored.dispatch_key,
            expected_status=stored.status,
            expected_attempts=stored.attempts,
            status=status.value,
            attempts=stored.attempts,
            last_error=last_error if last_error is not None else stored.last_error,
            provider_ref=provider_ref,
            callback_token_sha256=None,
            callback_deadline=None,
            updated_at=now,
        ):
            raise VersionConflict()

    def _record(
        self,
        tx: WorkflowTransaction,
        tenant: str,
        workflow: str,
        kind: RecordKind,
        outcome: str,
        *,
        now: str,
        key: str | None = None,
        attempt: int = 0,
        reason: AuditReason | None = None,
        provider_ref: str | None = None,
        binding_json: str | None = None,
        record_mac: str | None = None,
    ) -> None:
        tx.append_dispatch_record(
            DispatchRecordRow(
                record_seq=0,
                tenant_id=tenant,
                workflow_id=workflow,
                dispatch_key=key,
                kind=kind.value,
                outcome=outcome,
                reason=reason.value if reason else None,
                attempt=attempt,
                provider_ref=provider_ref,
                binding_json=binding_json,
                record_mac=record_mac,
                mode=self._mode.value,
                recorded_at=now,
            )
        )

    def _outcome(
        self, tenant: str, workflow: str, reason: str | None
    ) -> DispatchOutcome:
        snapshot = self._service.get(tenant, workflow)
        steps = self._steps(tenant, workflow)
        return DispatchOutcome(
            workflow,
            tenant,
            snapshot.state,
            reason,
            sum(1 for s in steps if s.status == StepStatus.COMPLETED.value),
            len(steps),
        )

    def _mark(self, point: str) -> None:
        if self._checkpoint is not None:
            self._checkpoint(point)


def dispatch_records_view(
    rows: Sequence[DispatchRecordRow],
) -> list[dict[str, object]]:
    """Sanitized evidence view of dispatch records (no MAC, no binding JSON)."""
    return [
        {
            "seq": r.record_seq,
            "kind": r.kind,
            "outcome": r.outcome,
            "reason": r.reason,
            "attempt": r.attempt,
            "mode": r.mode,
        }
        for r in rows
    ]


__all__ = [
    "AUTHORIZATION_RECORD_TYPE",
    "COMPENSATION_AUTHORIZATION_RECORD_TYPE",
    "ApprovedDispatcher",
    "CallbackIntake",
    "CallbackRefused",
    "CompensationDispatcher",
    "DispatchOutcome",
    "StepStatus",
    "compensation_dispatch_key",
    "compensation_hash_steps",
    "compensation_plan_hash",
    "dispatch_records_view",
]
