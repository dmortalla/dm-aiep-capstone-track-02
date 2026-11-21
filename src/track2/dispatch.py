"""Dispatch intent, bounded retries, and restart recovery (REL-01, REL-05).

The coordinator is trusted application code acting as ``SYSTEM_ACTOR``.

1. ``APPROVED -> EXECUTING`` and the dispatch intent are committed in one
   transaction **before** any external call.
2. Each attempt is counted durably before the call, so retries stay bounded
   even across restarts.
3. Timeouts and transient failures are retried, because every call carries the
   same dispatch idempotency key (ADR-003: hash of workflow ID, step ID, and
   plan hash). Permanent failures, unknown adapter errors, and exhausted
   retries escalate.
4. ``recover()`` resumes any workflow left in ``APPROVED`` or ``EXECUTING`` by
   an interrupted process, using only durable state. Missing or inconsistent
   recovery information escalates rather than guessing.

Real external dispatch and Power Automate belong to S09. The adapter's report
is not proof of the outcome; independent verification is S11.
"""

import hashlib
import time
from collections.abc import Callable
from dataclasses import dataclass
from enum import StrEnum

from track2.ports import (
    ActionPort,
    ActionTimeout,
    DispatchIntentRow,
    DispatchReceipt,
    DispatchRequest,
    PermanentActionError,
    TransientActionError,
    WorkflowTransaction,
)
from track2.workflow import (
    SYSTEM_ACTOR,
    AuditEventType,
    AuditReason,
    InvalidTransition,
    WorkflowEvent,
    WorkflowNotFound,
    WorkflowService,
    WorkflowSnapshot,
    WorkflowState,
    snapshot_from_row,
)

STEP_ID = "step-1"
STEP_ACTION = "fixture_remediation"
"""S04 has one deterministic plan step; real catalog actions arrive in S07/S08."""

Checkpoint = Callable[[str], None]


class IntentStatus(StrEnum):
    """Dispatch intent lifecycle."""

    PENDING = "pending"
    COMPLETED = "completed"
    FAILED = "failed"


@dataclass(frozen=True)
class RetryPolicy:
    """Bounded, deterministic timeout and retry configuration (REL-05).

    Attributes:
        max_attempts: Total attempts, counted durably across restarts.
        timeout_seconds: Per-attempt timeout passed to the adapter.
        backoff_seconds: First retry delay; doubles per retry.
        max_backoff_seconds: Upper bound on any single delay.
    """

    max_attempts: int = 3
    timeout_seconds: float = 2.0
    backoff_seconds: float = 0.05
    max_backoff_seconds: float = 0.5

    def __post_init__(self) -> None:
        if (
            isinstance(self.max_attempts, bool)
            or not isinstance(self.max_attempts, int)
            or not 1 <= self.max_attempts <= 10
            or not 0 < self.timeout_seconds <= 60
            or not 0 <= self.backoff_seconds <= self.max_backoff_seconds <= 30
        ):
            raise ValueError("Invalid retry policy")

    def delay(self, attempt: int) -> float:
        """Return the deterministic backoff after attempt number ``attempt``."""
        return float(
            min(self.max_backoff_seconds, self.backoff_seconds * 2 ** (attempt - 1))
        )


def dispatch_key(workflow_id: str, step_id: str, plan_hash: str) -> str:
    """Derive the dispatch idempotency key (ADR-003, FR-06 contract for S09)."""
    digest = hashlib.sha256(
        f"dispatch\x1f{workflow_id}\x1f{step_id}\x1f{plan_hash}".encode()
    ).hexdigest()
    return "dispatch-" + digest


@dataclass(frozen=True)
class DispatchOutcome:
    """What happened to one workflow's dispatch."""

    workflow_id: str
    tenant_id: str
    state: WorkflowState
    dispatch_key: str | None
    attempts: int
    reason: str | None


class DispatchCoordinator:
    """Trusted dispatch and recovery logic for approved workflows."""

    def __init__(
        self,
        service: WorkflowService,
        action: ActionPort,
        *,
        policy: RetryPolicy | None = None,
        sleep: Callable[[float], None] = time.sleep,
        checkpoint: Checkpoint | None = None,
    ) -> None:
        """Create the coordinator.

        Args:
            service: Workflow service (state, audit, transactions).
            action: Action adapter port.
            policy: Retry policy; defaults to ``RetryPolicy()``.
            sleep: Backoff sleeper (injectable for deterministic tests).
            checkpoint: Optional hook called at ``after_intent`` and
                ``after_effect`` (used to simulate process interruption).
        """
        self._service = service
        self._action = action
        self.policy = policy if policy is not None else RetryPolicy()
        self._sleep = sleep
        self._checkpoint = checkpoint

    def dispatch(self, tenant_id: str, workflow_id: str) -> DispatchOutcome:
        """Persist intent for an approved workflow, then dispatch it."""
        now = self._service.now()
        with self._service.store.transaction() as tx:
            current = self._load(tx, tenant_id, workflow_id)
            if current.state is not WorkflowState.APPROVED:
                raise InvalidTransition()
            if current.plan_hash is None:
                return self._escalate(tx, current, AuditReason.PLAN_MISSING, now)
            if tx.intent_for(tenant_id, workflow_id) is not None:
                return self._escalate(
                    tx, current, AuditReason.RECOVERY_INTENT_CONFLICT, now
                )
            key = dispatch_key(workflow_id, STEP_ID, current.plan_hash)
            intent = DispatchIntentRow(
                dispatch_key=key,
                tenant_id=tenant_id,
                workflow_id=workflow_id,
                step_id=STEP_ID,
                plan_hash=current.plan_hash,
                status=IntentStatus.PENDING.value,
                attempts=0,
                last_error=None,
                created_at=now,
                updated_at=now,
            )
            tx.put_intent(intent)
            executing = self._service.transition_in(
                tx, current, SYSTEM_ACTOR, WorkflowEvent.DISPATCH_STARTED, now=now
            )
            self._service.record_audit(
                tx,
                executing,
                AuditEventType.DISPATCH_INTENT_RECORDED,
                SYSTEM_ACTOR,
                reason=None,
                now=now,
            )
        self._mark("after_intent")
        return self._run(intent)

    def recover(self) -> list[DispatchOutcome]:
        """Resume every workflow an interrupted process left mid-dispatch."""
        outcomes: list[DispatchOutcome] = []
        pending = self._service.store.workflows_in_states(
            [WorkflowState.APPROVED.value, WorkflowState.EXECUTING.value]
        )
        for row in pending:
            snapshot = snapshot_from_row(row)
            if snapshot.state is WorkflowState.APPROVED:
                try:
                    outcomes.append(
                        self.dispatch(snapshot.tenant_id, snapshot.workflow_id)
                    )
                except InvalidTransition:
                    # Another operation moved the workflow after the recovery scan.
                    continue
                continue
            now = self._service.now()
            with self._service.store.transaction() as tx:
                current = self._load(tx, snapshot.tenant_id, snapshot.workflow_id)
                if current.state is not WorkflowState.EXECUTING:
                    continue
                intent = tx.intent_for(current.tenant_id, current.workflow_id)
                problem = self._intent_problem(current, intent)
                if problem is not None:
                    outcomes.append(self._escalate(tx, current, problem, now))
                    continue
                self._service.record_audit(
                    tx,
                    current,
                    AuditEventType.DISPATCH_RECOVERED,
                    SYSTEM_ACTOR,
                    reason=AuditReason.RECOVERY_RESUMED,
                    now=now,
                )
            assert intent is not None
            outcomes.append(self._run(intent))
        return outcomes

    # --- attempt loop ---------------------------------------------------------

    def _run(self, intent: DispatchIntentRow) -> DispatchOutcome:
        request = DispatchRequest(
            idempotency_key=intent.dispatch_key,
            tenant_id=intent.tenant_id,
            workflow_id=intent.workflow_id,
            step_id=intent.step_id,
            action=STEP_ACTION,
        )
        while True:
            now = self._service.now()
            with self._service.store.transaction() as tx:
                current = self._load(tx, intent.tenant_id, intent.workflow_id)
                stored = tx.intent_for(intent.tenant_id, intent.workflow_id)
                if current.state is not WorkflowState.EXECUTING:
                    active = stored if stored is not None else intent
                    return self._outcome(current, active, active.last_error)
                problem = self._intent_problem(
                    current, stored, expected_key=intent.dispatch_key
                )
                if problem is not None:
                    return self._escalate(tx, current, problem, now)
                assert stored is not None
                if stored.attempts >= self.policy.max_attempts:
                    return self._fail(
                        tx, current, stored, AuditReason.RETRIES_EXHAUSTED, now
                    )
                attempt = stored.attempts + 1
                tx.update_intent(
                    stored.dispatch_key,
                    status=IntentStatus.PENDING.value,
                    attempts=attempt,
                    last_error=stored.last_error,
                    updated_at=now,
                )
            try:
                receipt = self._action.execute(
                    request, timeout_seconds=self.policy.timeout_seconds
                )
            except (ActionTimeout, TransientActionError) as error:
                reason = (
                    AuditReason.TIMEOUT
                    if isinstance(error, ActionTimeout)
                    else AuditReason.TRANSIENT_FAILURE
                )
                self._record_attempt_failure(intent, reason)
                if attempt < self.policy.max_attempts:
                    self._sleep(self.policy.delay(attempt))
                continue
            except PermanentActionError:
                return self._finish_failure(intent, AuditReason.PERMANENT_FAILURE)
            except Exception:  # noqa: BLE001 - unknown adapter faults escalate.
                return self._finish_failure(intent, AuditReason.ADAPTER_ERROR)
            self._mark("after_effect")
            return self._complete(intent, receipt)

    def _record_attempt_failure(
        self, intent: DispatchIntentRow, reason: AuditReason
    ) -> None:
        now = self._service.now()
        with self._service.store.transaction() as tx:
            current = self._load(tx, intent.tenant_id, intent.workflow_id)
            stored = tx.intent_for(intent.tenant_id, intent.workflow_id)
            if (
                current.state is not WorkflowState.EXECUTING
                or stored is None
                or stored.dispatch_key != intent.dispatch_key
                or stored.status != IntentStatus.PENDING.value
            ):
                return
            tx.update_intent(
                stored.dispatch_key,
                status=stored.status,
                attempts=stored.attempts,
                last_error=reason.value,
                updated_at=now,
            )
            self._service.record_audit(
                tx,
                current,
                AuditEventType.DISPATCH_ATTEMPT_FAILED,
                SYSTEM_ACTOR,
                reason=reason,
                now=now,
            )

    def _complete(
        self, intent: DispatchIntentRow, receipt: DispatchReceipt
    ) -> DispatchOutcome:
        if (
            not isinstance(receipt, DispatchReceipt)
            or receipt.idempotency_key != intent.dispatch_key
        ):
            return self._finish_failure(intent, AuditReason.ADAPTER_ERROR)
        now = self._service.now()
        with self._service.store.transaction() as tx:
            current = self._load(tx, intent.tenant_id, intent.workflow_id)
            stored = tx.intent_for(intent.tenant_id, intent.workflow_id)
            if current.state is not WorkflowState.EXECUTING:
                active = stored if stored is not None else intent
                return self._outcome(current, active, active.last_error)
            problem = self._intent_problem(
                current, stored, expected_key=intent.dispatch_key
            )
            if problem is not None:
                return self._escalate(tx, current, problem, now)
            assert stored is not None
            tx.update_intent(
                stored.dispatch_key,
                status=IntentStatus.COMPLETED.value,
                attempts=stored.attempts,
                last_error=None,
                updated_at=now,
            )
            current = self._service.transition_in(
                tx, current, SYSTEM_ACTOR, WorkflowEvent.DISPATCH_COMPLETED, now=now
            )
            return DispatchOutcome(
                current.workflow_id,
                current.tenant_id,
                current.state,
                stored.dispatch_key,
                stored.attempts,
                None,
            )

    def _finish_failure(
        self, intent: DispatchIntentRow, reason: AuditReason
    ) -> DispatchOutcome:
        now = self._service.now()
        with self._service.store.transaction() as tx:
            current = self._load(tx, intent.tenant_id, intent.workflow_id)
            stored = tx.intent_for(intent.tenant_id, intent.workflow_id)
            if current.state is not WorkflowState.EXECUTING:
                active = stored if stored is not None else intent
                return self._outcome(current, active, active.last_error)
            problem = self._intent_problem(
                current, stored, expected_key=intent.dispatch_key
            )
            if problem is not None:
                return self._escalate(tx, current, problem, now)
            return self._fail(tx, current, stored, reason, now)

    def _fail(
        self,
        tx: WorkflowTransaction,
        current: WorkflowSnapshot,
        stored: DispatchIntentRow | None,
        reason: AuditReason,
        now: str,
    ) -> DispatchOutcome:
        if stored is not None:
            tx.update_intent(
                stored.dispatch_key,
                status=IntentStatus.FAILED.value,
                attempts=stored.attempts,
                last_error=reason.value,
                updated_at=now,
            )
        if current.state is WorkflowState.EXECUTING:
            current = self._service.transition_in(
                tx,
                current,
                SYSTEM_ACTOR,
                WorkflowEvent.DISPATCH_FAILED,
                now=now,
                reason=reason,
            )
        return DispatchOutcome(
            current.workflow_id,
            current.tenant_id,
            current.state,
            stored.dispatch_key if stored else None,
            stored.attempts if stored else 0,
            reason.value,
        )

    def _escalate(
        self,
        tx: WorkflowTransaction,
        current: WorkflowSnapshot,
        reason: AuditReason,
        now: str,
    ) -> DispatchOutcome:
        event = (
            WorkflowEvent.DISPATCH_FAILED
            if current.state is WorkflowState.EXECUTING
            else WorkflowEvent.ESCALATE
        )
        escalated = self._service.transition_in(
            tx, current, SYSTEM_ACTOR, event, now=now, reason=reason
        )
        return DispatchOutcome(
            escalated.workflow_id,
            escalated.tenant_id,
            escalated.state,
            None,
            0,
            reason.value,
        )

    # --- helpers --------------------------------------------------------------

    @staticmethod
    def _load(
        tx: WorkflowTransaction, tenant_id: str, workflow_id: str
    ) -> WorkflowSnapshot:
        row = tx.workflow(tenant_id, workflow_id)
        if row is None:
            raise WorkflowNotFound()
        return snapshot_from_row(row)

    def _intent_problem(
        self,
        current: WorkflowSnapshot,
        intent: DispatchIntentRow | None,
        *,
        expected_key: str | None = None,
    ) -> AuditReason | None:
        if intent is None:
            return AuditReason.RECOVERY_INTENT_MISSING
        if (
            current.plan_hash is None
            or intent.plan_hash != current.plan_hash
            or intent.tenant_id != current.tenant_id
            or intent.workflow_id != current.workflow_id
            or intent.step_id != STEP_ID
            or intent.dispatch_key
            != dispatch_key(current.workflow_id, intent.step_id, current.plan_hash)
            or intent.status != IntentStatus.PENDING.value
            or (expected_key is not None and intent.dispatch_key != expected_key)
            or isinstance(intent.attempts, bool)
            or not isinstance(intent.attempts, int)
            or intent.attempts < 0
        ):
            return AuditReason.RECOVERY_INTENT_CONFLICT
        return None

    @staticmethod
    def _outcome(
        current: WorkflowSnapshot, stored: DispatchIntentRow, reason: str | None
    ) -> DispatchOutcome:
        return DispatchOutcome(
            current.workflow_id,
            current.tenant_id,
            current.state,
            stored.dispatch_key,
            stored.attempts,
            reason,
        )

    def _mark(self, point: str) -> None:
        if self._checkpoint is not None:
            self._checkpoint(point)
