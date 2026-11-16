"""Validate fixture proposals without granting them authority."""

from track2.contracts import ActionId, AgentInput, Plan
from track2.ports import ModelPort


def build_plan(model: ModelPort, request: AgentInput) -> Plan:
    """Convert an untrusted proposal to a bounded catalog plan."""
    proposal = model.propose(request).proposal
    if proposal not in {item.value for item in ActionId}:
        raise ValueError("Unrecognized catalog action")
    action = ActionId(proposal)
    return Plan(actions=(action,))
