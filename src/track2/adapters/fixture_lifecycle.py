"""TRUSTED DETERMINISTIC FIXTURE for future-story lifecycle events.

S04 owns state, audit, idempotency, and recovery, but not the producers of
most lifecycle events: the orchestrator and agents (S07), recorded human
approvals (S08), and verification (S11). This fixture stands in for them so
the durable engine can be exercised end to end.

It is **not** an approval mechanism. Every event it applies is audited with
``actor_kind=fixture`` and ``actor_id=deterministic-fixture``. The workflow
service accepts fixture events only when composed for local deterministic
mode, and the fixture can never apply dispatch events. It is wired only by
the composition root and has no API route.
"""

import hashlib

from track2.workflow import (
    Actor,
    ActorKind,
    WorkflowEvent,
    WorkflowService,
    WorkflowSnapshot,
)

FIXTURE_ACTOR = Actor(ActorKind.FIXTURE, "deterministic-fixture")

TO_APPROVED = (
    WorkflowEvent.TRIAGE_COMPLETED,
    WorkflowEvent.CONTEXT_COMPLETED,
    WorkflowEvent.PLAN_PROPOSED,
    WorkflowEvent.POLICY_EVALUATED,
    WorkflowEvent.APPROVAL_REQUIRED,
    WorkflowEvent.APPROVAL_GRANTED,
)
TO_NO_ACTION = (
    WorkflowEvent.TRIAGE_COMPLETED,
    WorkflowEvent.CONTEXT_COMPLETED,
    WorkflowEvent.PLAN_PROPOSED,
    WorkflowEvent.POLICY_EVALUATED,
    WorkflowEvent.NO_ACTION_REQUIRED,
)


def fixture_plan_hash(workflow_id: str) -> str:
    """Return the deterministic fixture plan hash for a workflow."""
    return hashlib.sha256(f"fixture-plan\x1f{workflow_id}".encode()).hexdigest()


class DeterministicLifecycleFixture:
    """Applies scripted lifecycle events through the real workflow service."""

    def __init__(self, service: WorkflowService) -> None:
        """Bind the fixture to the service it drives."""
        self._service = service

    def advance(
        self,
        tenant_id: str,
        workflow_id: str,
        events: tuple[WorkflowEvent, ...],
    ) -> list[WorkflowSnapshot]:
        """Apply ``events`` in order, each version-checked; return every state."""
        snapshot = self._service.get(tenant_id, workflow_id)
        history: list[WorkflowSnapshot] = []
        for event in events:
            snapshot = self._service.apply_event(
                FIXTURE_ACTOR,
                tenant_id,
                workflow_id,
                event,
                snapshot.version,
                plan_hash=(
                    fixture_plan_hash(workflow_id)
                    if event is WorkflowEvent.PLAN_PROPOSED
                    else None
                ),
            )
            history.append(snapshot)
        return history
