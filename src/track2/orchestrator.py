"""Deterministic S07 orchestrator: RECEIVED → TRIAGED → CONTEXTUALIZED → PLANNED.

Application code, not a model, chooses every step (ADR-003 §2, AGT-02):

1. Read the tenant's workflow through the S04 service.
2. Pick the next agent from a fixed table keyed by workflow state.
3. Build the agent's input from trusted fields and from **persisted,
   validated** prior step records (so a resumed run sees what was committed).
4. Run the agent under its budget. Model calls go through a bounded executor
   with a per-step deadline; tool calls go through the S06 harness with a
   trusted ``ToolInvocationContext``.
5. Validate the output, and for plans the catalog and inventory.
6. Commit the step record, its audit, and the version-checked transition (or
   ``ESCALATE``) in one store transaction, as ``ORCHESTRATOR_ACTOR``.

Any agent error, timeout, budget overrun, or invalid output escalates to a
human (AGT-03). A lost race or a human escalation cancels the run and writes
nothing. Python threads cannot be killed: a timed-out model call is
abandoned and its late result is discarded. Calls are refused while all
workers are reserved, including workers held by abandoned calls.

Telemetry uses only the OpenTelemetry **API**. The default providers are
no-op; the composition root may inject a tracer and meter. No exporter is
configured here, and attribute values are enums, identifiers, or integers
only: no prompt, evidence, model output, title, or credential.
"""

import math
import time
from collections.abc import Callable, Mapping, Sequence
from concurrent.futures import Future, ThreadPoolExecutor, wait
from dataclasses import dataclass
from enum import StrEnum
from threading import Lock
from types import MappingProxyType

from opentelemetry import metrics, trace
from opentelemetry.trace import Status, StatusCode

from track2.action_catalog import CATALOG_VERSION, PlanRejected, validate_plan
from track2.agents import context as context_agent
from track2.agents import planning as planning_agent
from track2.agents import risk_policy as risk_policy_agent
from track2.agents import triage as triage_agent
from track2.agents import verification as verification_agent
from track2.agents.base import (
    DEFAULT_BUDGETS,
    AgentBudget,
    AgentFailure,
    AgentRejected,
    Prompt,
    StepMeter,
)
from track2.contracts import Mode
from track2.ports import (
    AgentModelPort,
    LiveAuthorizationInvalid,
    LiveBudgetExhausted,
    ModelReply,
    ModelRequest,
    ModelTimeout,
    ModelUnavailable,
    ResourceInventory,
)
from track2.tool_harness import AgentRole, ToolHarness, ToolInvocationContext
from track2.workflow import (
    MAX_AGENT_OUTPUT_BYTES,
    ORCHESTRATOR_ACTOR,
    STEP_ROLE_FOR_STATE,
    AgentStep,
    AgentStepDraft,
    AgentStepOutcome,
    AuditReason,
    InvalidTransition,
    LiveRuntimeAuthority,
    VersionConflict,
    WorkflowNotFound,
    WorkflowService,
    WorkflowSnapshot,
    WorkflowState,
    canonical_json,
    require_runtime_mode,
)

MAX_AGENT_STEPS_PER_RUN = 12
MAX_TOKENS_PER_WORKFLOW = 24_000
MODEL_WORKERS = 2
COST_BASIS = "deterministic-fixture"
LIVE_COST_BASIS = "live-unpriced"
"""S10-C2: live usage is metered in tokens; currency pricing is S12."""
LIVE_RETRY_BACKOFF_SECONDS = 0.25

TELEMETRY_ATTRIBUTE_KEYS = frozenset(
    {
        "track2.workflow.id",
        "track2.tenant.id",
        "track2.mode",
        "track2.outcome",
        "track2.reason",
        "track2.tool_calls",
        "track2.injection_flags",
        "track2.agent.attempt",
        "track2.cost_basis",
        "track2.plan.steps",
        "track2.catalog.version",
        "gen_ai.operation.name",
        "gen_ai.agent.name",
        "gen_ai.request.model",
        "gen_ai.usage.input_tokens",
        "gen_ai.usage.output_tokens",
        "gen_ai.token.type",
    }
)
"""The only attribute keys S07 telemetry may carry (ADR-010 redaction)."""

_FAILED_REASONS = frozenset(
    {
        AuditReason.AGENT_TIMEOUT,
        AuditReason.AGENT_BUDGET_EXCEEDED,
        AuditReason.AGENT_ERROR,
        AuditReason.WORKFLOW_BUDGET_EXCEEDED,
        AuditReason.LIVE_AUTHORIZATION_INVALID,
        AuditReason.LIVE_BUDGET_EXHAUSTED,
        AuditReason.LIVE_PROVIDER_FAILED,
    }
)
"""S10-C2: typed live failures (fixed C1 reason codes) are durable agent-step
and escalation reasons, span and metric reasons, and live-control audit
reasons alike; the live-control audit adds the sanitized sub-reason."""


class RunOutcome(StrEnum):
    """How one ``advance`` call ended."""

    PLANNED = "planned"
    ESCALATED = "escalated"
    CANCELLED = "cancelled"
    NOT_RUNNABLE = "not_runnable"


@dataclass(frozen=True)
class RunResult:
    """Sanitized result of one orchestration run."""

    tenant_id: str
    workflow_id: str
    outcome: RunOutcome
    state: WorkflowState
    reason: AuditReason | None
    steps_committed: int

    def as_view(self) -> dict[str, object]:
        """Evidence view."""
        return {
            "tenant_id": self.tenant_id,
            "workflow_id": self.workflow_id,
            "outcome": self.outcome.value,
            "state": self.state.value,
            "reason": self.reason.value if self.reason else None,
            "steps_committed": self.steps_committed,
        }


def estimate_tokens(text: str) -> int:
    """Application-side token bound: ``ceil(utf8_bytes / 4)``."""
    return math.ceil(len(text.encode("utf-8")) / 4)


def _attrs(values: Mapping[str, str | int]) -> dict[str, str | int]:
    unknown = set(values) - TELEMETRY_ATTRIBUTE_KEYS
    if unknown:
        raise ValueError("Telemetry attribute not allowlisted")
    return dict(values)


class _StepRejected(Exception):
    def __init__(self, reason: AuditReason) -> None:
        super().__init__(reason.value)
        self.reason = reason


class _ModelMeter:
    """The ``ModelCall`` given to one agent step: meters steps, tokens, time."""

    def __init__(
        self,
        orchestrator: Orchestrator,
        snapshot: WorkflowSnapshot,
        role: AgentRole,
        budget: AgentBudget,
        meter: StepMeter,
        deadline: float,
        remaining_tokens: int,
    ) -> None:
        self._orch = orchestrator
        self._snapshot = snapshot
        self._role = role
        self._budget = budget
        self._meter = meter
        self._deadline = deadline
        self._remaining_tokens = remaining_tokens
        self.input_tokens = 0
        self.output_tokens = 0
        self.attempt = 1
        self.model_calls = 0

    def __call__(self, prompt: Prompt) -> str:
        self._meter.take()
        estimate_in = estimate_tokens(
            prompt.trusted_instructions + prompt.untrusted_input
        )
        label = self._orch.model_label
        attributes = _attrs(
            {
                **self._orch.base_attributes(self._snapshot),
                "gen_ai.operation.name": "chat",
                "gen_ai.agent.name": self._role.value,
                "gen_ai.request.model": label,
            }
        )
        retried = False
        while True:
            next_input = self.input_tokens + estimate_in
            role_output = self._budget.max_output_tokens - self.output_tokens
            workflow_output = self._remaining_tokens - next_input - self.output_tokens
            if next_input > self._budget.max_input_tokens or role_output <= 0:
                raise AgentRejected(AgentFailure.BUDGET_EXCEEDED)
            if workflow_output <= 0:
                raise _StepRejected(AuditReason.WORKFLOW_BUDGET_EXCEEDED)
            remaining = self._deadline - self._orch.monotonic()
            if remaining <= 0:
                raise AgentRejected(AgentFailure.TIMEOUT)
            self.input_tokens = next_input
            self.model_calls += 1
            request = ModelRequest(
                agent_role=self._role.value,
                task=prompt.task,
                tenant_id=self._snapshot.tenant_id,
                workflow_id=self._snapshot.workflow_id,
                attempt=self.attempt,
                trusted_instructions=prompt.trusted_instructions,
                untrusted_input=prompt.untrusted_input,
                max_output_tokens=min(role_output, workflow_output),
            )
            with self._orch.tracer.start_as_current_span(
                f"chat {label}",
                attributes=attributes,
                record_exception=False,
                set_status_on_exception=False,
            ) as span:
                span.set_attribute("gen_ai.usage.input_tokens", estimate_in)
                span.set_attribute("gen_ai.usage.output_tokens", 0)
                try:
                    reply = self._orch.call_model(request, remaining)
                except ModelUnavailable:
                    reason = (
                        AuditReason.LIVE_PROVIDER_FAILED
                        if self._orch.mode is Mode.LIVE
                        else AuditReason.AGENT_ERROR
                    )
                    span.set_status(Status(StatusCode.ERROR, reason.value))
                    if retried:
                        raise _StepRejected(reason) from None
                    if self._orch.mode is Mode.LIVE:
                        if (
                            self._deadline - self._orch.monotonic()
                            <= LIVE_RETRY_BACKOFF_SECONDS
                        ):
                            raise _StepRejected(reason) from None
                        time.sleep(LIVE_RETRY_BACKOFF_SECONDS)
                    retried = True
                    self.attempt += 1
                    self._meter.take()  # A retry consumes the step budget too.
                    continue
                except AgentRejected as rejected:
                    span.set_status(Status(StatusCode.ERROR, rejected.reason.value))
                    raise

                in_tokens = max(reply.input_tokens, estimate_in)
                out_tokens = max(reply.output_tokens, estimate_tokens(reply.text))
                span.set_attribute("gen_ai.usage.input_tokens", in_tokens)
                span.set_attribute("gen_ai.usage.output_tokens", out_tokens)
                self.input_tokens += in_tokens - estimate_in
                self.output_tokens += out_tokens
                if (
                    self.input_tokens > self._budget.max_input_tokens
                    or self.output_tokens > self._budget.max_output_tokens
                ):
                    span.set_status(
                        Status(
                            StatusCode.ERROR, AuditReason.AGENT_BUDGET_EXCEEDED.value
                        )
                    )
                    raise AgentRejected(AgentFailure.BUDGET_EXCEEDED)
                if self.input_tokens + self.output_tokens > self._remaining_tokens:
                    reason = AuditReason.WORKFLOW_BUDGET_EXCEEDED
                    span.set_status(Status(StatusCode.ERROR, reason.value))
                    raise _StepRejected(reason)
                return reply.text


class Orchestrator:
    """The only S07 component that advances workflow state (AGT-02)."""

    def __init__(
        self,
        workflows: WorkflowService,
        harness: ToolHarness,
        model: AgentModelPort,
        inventory: ResourceInventory,
        *,
        budgets: Mapping[AgentRole, AgentBudget] = DEFAULT_BUDGETS,
        tracer: trace.Tracer | None = None,
        meter: metrics.Meter | None = None,
        monotonic: Callable[[], float] = time.monotonic,
        checkpoint: Callable[[str], None] | None = None,
        mode: Mode = Mode.DETERMINISTIC,
        max_agent_steps: int = MAX_AGENT_STEPS_PER_RUN,
        max_workflow_tokens: int = MAX_TOKENS_PER_WORKFLOW,
        model_workers: int = MODEL_WORKERS,
        live_authority: LiveRuntimeAuthority | None = None,
    ) -> None:
        """Create the orchestrator (composition root only).

        Live mode needs ``live_authority``: the verified S10 live authority
        that only the composition root's live path can pass. Without it a
        live label is refused, so no caller can label a run live by itself.

        Raises:
            ValueError: On invalid budgets, caps, or a non-deterministic mode.
        """
        require_runtime_mode(mode, live_authority)
        # S10-C2: live mode is accepted only from the composition root, which
        # composes a live model solely after the C1 live authority verifies.
        if set(budgets) != set(AgentRole) or not all(
            isinstance(b, AgentBudget) for b in budgets.values()
        ):
            raise ValueError("Every role needs an AgentBudget")
        for cap, high in ((max_agent_steps, 100), (max_workflow_tokens, 1_000_000)):
            if type(cap) is not int or not 1 <= cap <= high:
                raise ValueError("Invalid per-run cap")
        if type(model_workers) is not int or not 1 <= model_workers <= 8:
            raise ValueError("Invalid worker bound")
        self._workflows = workflows
        self._harness = harness
        self._model = model
        self._inventory = inventory
        self._budgets = MappingProxyType(dict(budgets))
        self.tracer = (
            tracer
            if tracer is not None
            else trace.NoOpTracerProvider().get_tracer("track2.orchestrator")
        )
        telemetry = (
            meter
            if meter is not None
            else metrics.NoOpMeterProvider().get_meter("track2.orchestrator")
        )
        self._step_duration = telemetry.create_histogram(
            "track2.agent.step.duration", unit="s", description="Agent step latency"
        )
        self._step_counter = telemetry.create_counter(
            "track2.agent.steps", description="Agent steps by role and outcome"
        )
        self._token_usage = telemetry.create_histogram(
            "gen_ai.client.token.usage", unit="{token}", description="Token usage"
        )
        self._cost = telemetry.create_counter(
            "track2.agent.cost.estimate",
            unit="USD",
            description="Estimated model cost (zero in deterministic mode)",
        )
        self.monotonic = monotonic
        self._checkpoint = checkpoint
        self._mode = mode
        self._max_steps = max_agent_steps
        self._max_tokens = max_workflow_tokens
        self._workers = model_workers
        self._pool = ThreadPoolExecutor(
            max_workers=model_workers, thread_name_prefix="agent-model"
        )
        self._abandoned: set[Future[ModelReply]] = set()
        self._active: set[Future[ModelReply]] = set()
        self._lock = Lock()

    @property
    def mode(self) -> Mode:
        """Server-selected execution mode."""
        return self._mode

    @property
    def model_label(self) -> str:
        """Provenance label of the composed model."""
        return self._model.model_label

    def close(self) -> None:
        """Stop accepting model work; abandoned calls finish on their own."""
        self._pool.shutdown(wait=False, cancel_futures=True)

    def abandoned_calls(self) -> int:
        """Timed-out model calls still holding a worker."""
        with self._lock:
            self._abandoned = {f for f in self._abandoned if not f.done()}
            return len(self._abandoned)

    def base_attributes(self, snapshot: WorkflowSnapshot) -> dict[str, str | int]:
        """Workflow, tenant, and mode on every span (ADR-010 Decision 1)."""
        return {
            "track2.workflow.id": snapshot.workflow_id,
            "track2.tenant.id": snapshot.tenant_id,
            "track2.mode": self._mode.value,
        }

    # --- public entry points --------------------------------------------------

    def advance(self, tenant_id: str, workflow_id: str) -> RunResult:
        """Run the tenant's workflow until PLANNED, ESCALATED, or cancelled.

        Raises:
            WorkflowNotFound: If the workflow is not the tenant's; nothing runs.
        """
        snapshot = self._workflows.get(tenant_id, workflow_id)
        with self.tracer.start_as_current_span(
            "orchestration.run",
            attributes=_attrs(self.base_attributes(snapshot)),
            record_exception=False,
            set_status_on_exception=False,
        ) as span:
            try:
                result = self._run(snapshot)
            except Exception:
                span.set_status(Status(StatusCode.ERROR, AuditReason.AGENT_ERROR.value))
                raise
            span.set_attribute("track2.outcome", result.outcome.value)
            if result.reason is not None:
                span.set_attribute("track2.reason", result.reason.value)
            if result.outcome is RunOutcome.ESCALATED:
                span.set_status(Status(StatusCode.ERROR, str(result.reason)))
        return result

    def advise(
        self, snapshot: WorkflowSnapshot, plan: Mapping[str, object]
    ) -> AgentStepDraft:
        """Run the advisory Risk/Policy agent for S08, without committing.

        The agent runs under its own budget, the bounded model executor, the
        per-workflow step and token caps, and the S07 telemetry. It has no
        tools (ADR-006). Its validated output (``narrative_untrusted``,
        ``requests_escalation``) is advisory data only; the S08 policy stage
        records the draft and may only add scrutiny from it. The
        orchestrator's event authority is unchanged: this method applies no
        event and writes nothing.

        Raises:
            InvalidTransition: Unless the workflow is ``POLICY_EVALUATED``.
        """
        if snapshot.state is not WorkflowState.POLICY_EVALUATED:
            raise InvalidTransition()
        role = AgentRole.RISK_POLICY
        history = self._workflows.agent_steps(snapshot.tenant_id, snapshot.workflow_id)
        remaining = self._max_tokens - sum(
            s.input_tokens + s.output_tokens for s in history
        )
        if len(history) >= self._max_steps or remaining <= 0:
            return self._capped(role, history)

        def run(
            model: _ModelMeter, step_meter: StepMeter
        ) -> tuple[Mapping[str, object], str | None]:
            advisory = risk_policy_agent.run(
                risk_policy_agent.RiskInput(
                    snapshot.tenant_id,
                    snapshot.workflow_id,
                    plan,
                    policy_requires_escalation=False,
                ),
                model,
                step_meter,
            )
            return advisory.as_record(), None

        draft, _ = self._execute(snapshot, role, history, remaining, runner=run)
        return draft

    def verify(
        self, snapshot: WorkflowSnapshot, step_input: Mapping[str, object]
    ) -> AgentStepDraft:
        """Run the Verification agent for S11, without committing.

        The same pattern as ``advise``: the agent runs under its own budget,
        the bounded model executor, the per-workflow step and token caps, the
        S07 telemetry, and a tool session limited to its fixed scope
        (``service_status``, read-only). ``step_input`` carries the plan step,
        the trusted expected status (application-derived), and the untrusted
        receipt. The validated verdict is evidence only: the S11 verification
        stage records the draft and may only refuse success from it. This
        method applies no event and writes nothing.

        Raises:
            InvalidTransition: Unless the workflow is ``VERIFYING`` or
                ``COMPENSATING``.
        """
        if snapshot.state not in (WorkflowState.VERIFYING, WorkflowState.COMPENSATING):
            raise InvalidTransition()
        role = AgentRole.VERIFICATION
        history = self._workflows.agent_steps(snapshot.tenant_id, snapshot.workflow_id)
        remaining = self._max_tokens - sum(
            s.input_tokens + s.output_tokens for s in history
        )
        if len(history) >= self._max_steps or remaining <= 0:
            return self._capped(role, history)
        step = step_input.get("step")
        expected = step_input.get("expected_status")
        receipt = step_input.get("receipt")
        budget = self._budgets[role]

        def run(
            model: _ModelMeter, step_meter: StepMeter
        ) -> tuple[Mapping[str, object], str | None]:
            if (
                not isinstance(step, Mapping)
                or not isinstance(expected, str)
                or not isinstance(receipt, str)
            ):
                raise _StepRejected(AuditReason.AGENT_INVALID_OUTPUT)
            context = ToolInvocationContext(
                snapshot.tenant_id, snapshot.workflow_id, role
            )
            with self._harness.session(context, budget=budget.max_tool_calls) as tools:
                verdict = verification_agent.run(
                    verification_agent.VerificationInput(
                        snapshot.tenant_id,
                        snapshot.workflow_id,
                        step,
                        expected,
                        receipt,
                    ),
                    model,
                    tools,
                    step_meter,
                )
            return verdict.as_record(), None

        draft, _ = self._execute(snapshot, role, history, remaining, runner=run)
        return draft

    def resume(self) -> tuple[RunResult, ...]:
        """Continue every workflow left in an agent stage (crash recovery)."""
        rows = self._workflows.store.workflows_in_states(
            [state.value for state in STEP_ROLE_FOR_STATE]
        )
        return tuple(self.advance(row.tenant_id, row.workflow_id) for row in rows)

    # --- internals --------------------------------------------------------------

    def call_model(self, request: ModelRequest, timeout: float) -> ModelReply:
        """Bounded, abandon-on-timeout model call. Late results are discarded."""
        with self._lock:
            self._active = {f for f in self._active if not f.done()}
            self._abandoned.intersection_update(self._active)
            if len(self._active) >= self._workers:
                raise AgentRejected(AgentFailure.TIMEOUT)
            future = self._pool.submit(self._model.complete, request)
            self._active.add(future)
        if not wait((future,), timeout=timeout).done:
            if not future.cancel():
                with self._lock:
                    if not future.done():
                        self._abandoned.add(future)
            raise AgentRejected(AgentFailure.TIMEOUT)
        try:
            reply = future.result()
        except ModelUnavailable:
            raise
        except ModelTimeout:
            raise AgentRejected(AgentFailure.TIMEOUT) from None
        except LiveBudgetExhausted:
            raise _StepRejected(AuditReason.LIVE_BUDGET_EXHAUSTED) from None
        except LiveAuthorizationInvalid:
            raise _StepRejected(AuditReason.LIVE_AUTHORIZATION_INVALID) from None
        except Exception:  # noqa: BLE001 - model faults are sanitized and escalate.
            if self._mode is Mode.LIVE:
                raise _StepRejected(AuditReason.LIVE_PROVIDER_FAILED) from None
            raise AgentRejected(AgentFailure.ERROR) from None
        if (
            not isinstance(reply, ModelReply)
            or not isinstance(reply.text, str)
            or type(reply.input_tokens) is not int
            or type(reply.output_tokens) is not int
            or not 0 <= reply.input_tokens < 2**62
            or not 0 <= reply.output_tokens < 2**62
        ):
            raise AgentRejected(AgentFailure.INVALID_OUTPUT)
        return reply

    def _run(self, snapshot: WorkflowSnapshot) -> RunResult:
        committed = 0
        last_reason: AuditReason | None = None
        while snapshot.state in STEP_ROLE_FOR_STATE:
            role = AgentRole(STEP_ROLE_FOR_STATE[snapshot.state])
            history = self._workflows.agent_steps(
                snapshot.tenant_id, snapshot.workflow_id
            )
            remaining_tokens = self._max_tokens - sum(
                s.input_tokens + s.output_tokens for s in history
            )
            if len(history) >= self._max_steps or remaining_tokens <= 0:
                draft, plan_hash = self._capped(role, history), None
            else:
                draft, plan_hash = self._execute(
                    snapshot, role, history, remaining_tokens
                )
            try:
                snapshot = self._workflows.complete_agent_step(
                    ORCHESTRATOR_ACTOR,
                    snapshot.tenant_id,
                    snapshot.workflow_id,
                    snapshot.version,
                    draft,
                    plan_hash=plan_hash,
                )
            except VersionConflict, InvalidTransition, WorkflowNotFound:
                current = self._workflows.get(snapshot.tenant_id, snapshot.workflow_id)
                return RunResult(
                    current.tenant_id,
                    current.workflow_id,
                    RunOutcome.CANCELLED,
                    current.state,
                    AuditReason.ORCHESTRATION_CANCELLED,
                    committed,
                )
            committed += 1
            last_reason = draft.reason
            if self._checkpoint is not None:
                self._checkpoint(f"committed:{snapshot.state.value}")
        if snapshot.state is WorkflowState.PLANNED:
            outcome = RunOutcome.PLANNED
        elif snapshot.state is WorkflowState.ESCALATED and committed:
            outcome = RunOutcome.ESCALATED
        else:
            outcome, last_reason = RunOutcome.NOT_RUNNABLE, None
        return RunResult(
            snapshot.tenant_id,
            snapshot.workflow_id,
            outcome,
            snapshot.state,
            last_reason,
            committed,
        )

    def _capped(self, role: AgentRole, history: Sequence[AgentStep]) -> AgentStepDraft:
        self._record_metrics(
            role, AgentStepOutcome.FAILED, AuditReason.WORKFLOW_BUDGET_EXCEEDED, 0, 0, 0
        )
        return AgentStepDraft(
            agent_role=role.value,
            attempt=1,
            outcome=AgentStepOutcome.FAILED,
            reason=AuditReason.WORKFLOW_BUDGET_EXCEEDED,
            output=None,
            plan_hash=None,
            catalog_version=CATALOG_VERSION,
            input_tokens=0,
            output_tokens=0,
            tool_calls=0,
            latency_ms=0,
            injection_flags=0,
            model_label=self.model_label,
        )

    @staticmethod
    def _accepted(history: Sequence[AgentStep], role: str) -> Mapping[str, object]:
        for step in reversed(history):
            if (
                step.agent_role == role
                and step.outcome is AgentStepOutcome.ACCEPTED
                and step.output is not None
            ):
                return step.output
        raise _StepRejected(AuditReason.AGENT_ERROR)

    def _execute(
        self,
        snapshot: WorkflowSnapshot,
        role: AgentRole,
        history: Sequence[AgentStep],
        remaining_tokens: int,
        *,
        runner: Callable[
            [_ModelMeter, StepMeter], tuple[Mapping[str, object], str | None]
        ]
        | None = None,
    ) -> tuple[AgentStepDraft, str | None]:
        budget = self._budgets[role]
        step_meter = StepMeter(budget.max_steps)
        start = self.monotonic()
        deadline = start + budget.timeout_seconds
        model = _ModelMeter(
            self,
            snapshot,
            role,
            budget,
            step_meter,
            deadline,
            remaining_tokens,
        )
        outcome, reason = AgentStepOutcome.ACCEPTED, None
        output: Mapping[str, object] | None = None
        plan_hash: str | None = None
        with self.tracer.start_as_current_span(
            "agent.step",
            attributes=_attrs(
                {
                    **self.base_attributes(snapshot),
                    "gen_ai.operation.name": "invoke_agent",
                    "gen_ai.agent.name": role.value,
                }
            ),
            record_exception=False,
            set_status_on_exception=False,
        ) as span:
            try:
                output, plan_hash = (
                    runner(model, step_meter)
                    if runner is not None
                    else self._agent(snapshot, role, history, model, step_meter, budget)
                )
                if self.monotonic() >= deadline:
                    raise AgentRejected(AgentFailure.TIMEOUT)
                if len(canonical_json(output).encode("utf-8")) > MAX_AGENT_OUTPUT_BYTES:
                    raise _StepRejected(AuditReason.AGENT_INVALID_OUTPUT)
            except AgentRejected as rejected:
                reason = AuditReason(rejected.reason.value)
            except _StepRejected as rejected:
                reason = rejected.reason
            except Exception:  # noqa: BLE001 - any agent fault escalates, sanitized.
                reason = AuditReason.AGENT_ERROR
            if reason is not None:
                outcome = (
                    AgentStepOutcome.FAILED
                    if reason in _FAILED_REASONS
                    else AgentStepOutcome.REJECTED
                )
                output, plan_hash = None, None
            latency_ms = max(0, int((self.monotonic() - start) * 1000))
            span.set_attributes(
                _attrs(
                    {
                        "gen_ai.usage.input_tokens": model.input_tokens,
                        "gen_ai.usage.output_tokens": model.output_tokens,
                        "track2.outcome": outcome.value,
                        "track2.tool_calls": step_meter.tool_calls,
                        "track2.injection_flags": step_meter.injection_flags,
                        "track2.agent.attempt": model.attempt,
                    }
                )
            )
            if reason is not None:
                span.set_attribute("track2.reason", reason.value)
                span.set_status(Status(StatusCode.ERROR, reason.value))
        self._record_metrics(
            role,
            outcome,
            reason,
            latency_ms,
            model.input_tokens,
            model.output_tokens,
        )
        draft = AgentStepDraft(
            agent_role=role.value,
            attempt=model.attempt,
            outcome=outcome,
            reason=reason,
            output=output,
            plan_hash=plan_hash,
            catalog_version=CATALOG_VERSION,
            input_tokens=model.input_tokens,
            output_tokens=model.output_tokens,
            tool_calls=step_meter.tool_calls,
            latency_ms=latency_ms,
            injection_flags=step_meter.injection_flags,
            model_label=self.model_label,
        )
        return draft, plan_hash

    def _agent(
        self,
        snapshot: WorkflowSnapshot,
        role: AgentRole,
        history: Sequence[AgentStep],
        model: _ModelMeter,
        step_meter: StepMeter,
        budget: AgentBudget,
    ) -> tuple[Mapping[str, object], str | None]:
        context = ToolInvocationContext(snapshot.tenant_id, snapshot.workflow_id, role)
        if role is AgentRole.TRIAGE:
            with self._harness.session(context, budget=budget.max_tool_calls) as tools:
                triage = triage_agent.run(
                    triage_agent.TriageInput(
                        snapshot.tenant_id,
                        snapshot.workflow_id,
                        snapshot.kind.value,
                        snapshot.severity.value,
                        snapshot.service,
                        snapshot.title,
                    ),
                    model,
                    tools,
                    step_meter,
                )
            return triage.as_record(), None
        if role is AgentRole.CONTEXT:
            with self._harness.session(context, budget=budget.max_tool_calls) as tools:
                result = context_agent.run(
                    context_agent.ContextInput(
                        snapshot.tenant_id,
                        snapshot.workflow_id,
                        snapshot.kind.value,
                        snapshot.service,
                        snapshot.title,
                        self._accepted(history, "triage"),
                    ),
                    model,
                    tools,
                    step_meter,
                )
            return result.as_record(), None
        # Planning: no tool session exists for this role (ADR-006 §3).
        proposal = planning_agent.run(
            planning_agent.PlanningInput(
                snapshot.tenant_id,
                snapshot.workflow_id,
                snapshot.service,
                snapshot.title,
                self._accepted(history, "triage"),
                self._accepted(history, "context"),
            ),
            model,
            step_meter,
        )
        with self.tracer.start_as_current_span(
            "plan.validate",
            record_exception=False,
            set_status_on_exception=False,
            attributes=_attrs(
                {
                    **self.base_attributes(snapshot),
                    "track2.catalog.version": CATALOG_VERSION,
                    "track2.plan.steps": len(proposal.steps),
                }
            ),
        ) as span:
            try:
                plan = validate_plan(
                    proposal, snapshot.tenant_id, snapshot.workflow_id, self._inventory
                )
            except PlanRejected as rejected:
                span.set_attribute("track2.outcome", "rejected")
                span.set_attribute("track2.reason", rejected.reason.value)
                span.set_status(Status(StatusCode.ERROR, rejected.reason.value))
                raise _StepRejected(AuditReason(rejected.reason.value)) from None
            span.set_attribute("track2.outcome", "accepted")
        return plan.as_record(), plan.plan_hash

    def _record_metrics(
        self,
        role: AgentRole,
        outcome: AgentStepOutcome,
        reason: AuditReason | None,
        latency_ms: int,
        input_tokens: int,
        output_tokens: int,
    ) -> None:
        labels = {
            "gen_ai.agent.name": role.value,
            "track2.outcome": outcome.value,
            "track2.mode": self._mode.value,
        }
        self._step_duration.record(latency_ms / 1000, _attrs(labels))
        self._step_counter.add(
            1, _attrs({**labels, "track2.reason": reason.value if reason else "none"})
        )
        for kind, count in (("input", input_tokens), ("output", output_tokens)):
            self._token_usage.record(
                count,
                _attrs(
                    {
                        "gen_ai.agent.name": role.value,
                        "gen_ai.token.type": kind,
                        "track2.mode": self._mode.value,
                    }
                ),
            )
        self._cost.add(
            0.0,
            _attrs(
                {
                    "gen_ai.agent.name": role.value,
                    "track2.cost_basis": (
                        LIVE_COST_BASIS if self._mode is Mode.LIVE else COST_BASIS
                    ),
                    "track2.mode": self._mode.value,
                }
            ),
        )
