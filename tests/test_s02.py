"""S02 acceptance slices; these do not establish release acceptance."""

import ast
import json
import socket
from dataclasses import asdict, replace
from pathlib import Path

import pytest

from track2.adapters.deterministic import EnvironmentSecrets, FixtureModel, read_dotenv
from track2.composition import compose
from track2.contracts import (
    ActionId,
    AgentInput,
    AgentOutput,
    AuditRecord,
    Mode,
    Plan,
    Signal,
)
from track2.domain import build_plan
from track2.scenario import run

ROOT = Path(__file__).resolve().parents[1]


def test_at_dm_01_no_network_no_keys(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    def deny(*args: object, **kwargs: object) -> None:
        raise AssertionError("network access attempted")

    monkeypatch.setattr(socket, "socket", deny)
    monkeypatch.setattr(socket, "create_connection", deny)
    assert compose().secrets.get("API_KEY") is None
    assert run(tmp_path / "result.json")
    with pytest.raises(ValueError, match="not implemented"):
        compose(Mode.LIVE)


def test_at_dm_03_results_and_audit_mode(tmp_path: Path) -> None:
    path = tmp_path / "result.json"
    assert run(path)
    data = json.loads(path.read_text(encoding="utf-8"))
    assert (
        data["mode"]
        == data["results"][0]["mode"]
        == data["audit"][0]["mode"]
        == "deterministic"
    )
    assert AuditRecord(Mode.LIVE, "fixture").mode == "live"


def test_at_fr_10_reproducible_result(tmp_path: Path) -> None:
    a, b = tmp_path / "a.json", tmp_path / "b.json"
    assert run(a) and run(b)
    assert a.read_bytes() == b.read_bytes()
    assert json.loads(a.read_text(encoding="utf-8"))["results"] == [
        {"scenario": "s02_catalog_fixture", "passed": True, "mode": "deterministic"}
    ]


def test_at_sec_06a_canary(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    canary = "canary-" + "do-not-disclose-9321"
    secrets = EnvironmentSecrets({"SECRET": canary})
    runtime = compose(secrets=secrets)
    assert runtime.secrets is secrets
    assert runtime.secrets.get("SECRET") == canary
    result = tmp_path / "result.json"
    assert run(result, runtime=runtime)
    raw = result.read_text(encoding="utf-8")
    parsed = json.loads(raw)
    assert canary not in raw
    assert canary not in json.dumps(parsed["results"])
    assert canary not in json.dumps(parsed["audit"])
    captured = capsys.readouterr()
    assert canary not in captured.out + captured.err
    assert canary not in repr(Signal("s", "t", canary))
    assert canary not in repr(AgentOutput(canary))
    assert canary not in json.dumps(
        asdict(AuditRecord(runtime.mode, "fixture_completed"))
    )


def test_at_sec_06a_canary_negative_path(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    canary = "canary-" + "negative-secret-9321"

    class InvalidModel:
        def propose(self, request: AgentInput) -> AgentOutput:
            return AgentOutput(canary)

    secrets = EnvironmentSecrets({"SECRET": canary})
    runtime = replace(compose(secrets=secrets), model=InvalidModel())
    assert runtime.secrets.get("SECRET") == canary
    output = tmp_path / "failure.json"
    with pytest.raises(ValueError, match="Unrecognized catalog action") as exc:
        run(output, runtime=runtime)
    assert canary not in str(exc.value)
    assert canary not in repr(exc.value)
    assert not output.exists()
    captured = capsys.readouterr()
    assert canary not in captured.out + captured.err


def test_dotenv_validation_without_persisting_canary(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / ".env"
    path.write_text("NAME=placeholder\n", encoding="utf-8")
    assert read_dotenv(path) == {"NAME": "placeholder"}
    canary = "canary-" + "invalid-line-9321"
    monkeypatch.setattr(Path, "read_text", lambda *args, **kwargs: "invalid " + canary)
    with pytest.raises(ValueError) as exc:
        read_dotenv(path)
    assert canary not in str(exc.value)


def test_plan_requires_immutable_catalog_tuple() -> None:
    assert Plan(actions=(ActionId.NO_ACTION,)).actions == (ActionId.NO_ACTION,)
    assert Plan(actions=()).actions == ()
    with pytest.raises(TypeError, match="immutable tuple"):
        Plan(actions=[ActionId.NO_ACTION])  # type: ignore[arg-type]
    with pytest.raises(TypeError, match="immutable tuple"):
        Plan(actions={ActionId.NO_ACTION})  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="catalog action identifiers"):
        Plan(actions=("no_action",))  # type: ignore[arg-type]


def test_contracts_reject_unknown_model_actions() -> None:
    class Hostile:
        def propose(self, request: AgentInput) -> AgentOutput:
            return AgentOutput("run shell")

    request = AgentInput(Signal("s", "t", "untrusted"))
    assert build_plan(FixtureModel(), request).actions == (ActionId.NO_ACTION,)
    with pytest.raises(ValueError, match="Unrecognized"):
        build_plan(Hostile(), request)
    with pytest.raises(ValueError):
        Plan(actions=("run shell",))  # type: ignore[arg-type]


def test_at_sec_08_ci_and_lock() -> None:
    import tomllib

    lock = tomllib.loads((ROOT / "uv.lock").read_text(encoding="utf-8"))
    assert all("version" in item for item in lock["package"])
    ci = (ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
    for command in (
        "ruff check",
        "ruff format --check",
        "mypy",
        "pytest",
        "pip_audit",
        "check_secrets.py",
    ):
        assert command in ci


def test_architecture_import_boundaries() -> None:
    source = ROOT / "src/track2"
    for path in source.rglob("*.py"):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom):
                module = node.module or ""
                relative = path.relative_to(source).parts
                if (
                    module.startswith("track2.adapters")
                    and path.name != "composition.py"
                ):
                    # ADR-001: adapter modules (including the nested S10
                    # ``adapters/live`` package) may import adapters; nothing
                    # else outside the composition root may.
                    assert relative[0] == "adapters", path
                if module.startswith("track2.adapters.live"):
                    assert relative in {("composition.py",)} or relative[:2] == (
                        "adapters",
                        "live",
                    ), path
                assert not module.startswith(
                    ("google.cloud", "vertexai", "azure", "openai")
                )
            if isinstance(node, ast.Import):
                assert all(
                    not alias.name.startswith(
                        ("google.cloud", "vertexai", "azure", "openai")
                    )
                    for alias in node.names
                )
