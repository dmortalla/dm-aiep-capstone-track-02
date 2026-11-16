"""The sole runtime adapter selection boundary."""

from dataclasses import dataclass

from track2.adapters.deterministic import EnvironmentSecrets, FixtureModel
from track2.contracts import Mode
from track2.ports import ModelPort, SecretsPort


@dataclass(frozen=True)
class Runtime:
    mode: Mode
    model: ModelPort
    secrets: SecretsPort


def compose(
    mode: Mode = Mode.DETERMINISTIC, *, secrets: SecretsPort | None = None
) -> Runtime:
    if mode is not Mode.DETERMINISTIC:
        raise ValueError("Live mode is not implemented")
    return Runtime(
        mode=mode,
        model=FixtureModel(),
        secrets=secrets if secrets is not None else EnvironmentSecrets({}),
    )
