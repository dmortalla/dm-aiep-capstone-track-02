"""Deterministic fixture adapters; no external dispatch."""

from collections.abc import Mapping
from pathlib import Path

from track2.contracts import ActionId, AgentInput, AgentOutput


class FixtureModel:
    def propose(self, request: AgentInput) -> AgentOutput:
        return AgentOutput(proposal=ActionId.NO_ACTION.value)


class EnvironmentSecrets:
    """Read an explicitly provided mapping; never load .env implicitly."""

    def __init__(self, values: Mapping[str, str]) -> None:
        self._values = values

    def get(self, name: str) -> str | None:
        return self._values.get(name)


def read_dotenv(path: Path) -> dict[str, str]:
    """Read a simple local KEY=VALUE file without expansion or execution."""
    values: dict[str, str] = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        key, sep, value = line.partition("=")
        if not sep or not key.isidentifier() or not key.isascii():
            raise ValueError("Invalid configuration line")
        if key in values:
            raise ValueError("Duplicate configuration key")
        values[key] = value
    return values
