"""Provider-independent interfaces."""

from typing import Protocol

from track2.contracts import AgentInput, AgentOutput


class ModelPort(Protocol):
    def propose(self, request: AgentInput) -> AgentOutput: ...


class SecretsPort(Protocol):
    def get(self, name: str) -> str | None: ...
