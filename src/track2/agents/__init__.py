"""The five bounded S07 agents (ADR-006).

Each agent is a pure, stateless module: it builds prompts from trusted input
plus delimited untrusted data and strictly parses the model's reply into a
typed result. Agents never import the workflow store, the workflow service,
adapters, the composition root, the orchestrator, or another agent. Only the
deterministic orchestrator decides the next step and changes workflow state.
"""
