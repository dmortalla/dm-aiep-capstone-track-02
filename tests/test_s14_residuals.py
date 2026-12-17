"""S14 residual closures: telemetry redaction, R3, R5, symlink, interrupted replace.

Deterministic (E2). DETERMINISTIC. NOT LIVE. Each test has a positive control
or a mutant-style counterpart so it discriminates the property it names.
"""

import ast
import json
import os
import stat
import sys
from collections.abc import Callable
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import SimpleSpanProcessor
from opentelemetry.sdk.trace.export.in_memory_span_exporter import (
    InMemorySpanExporter,
)

from track2 import live_demo
from track2 import orchestrator as orchestrator_module
from track2.adapters.live.power_automate_http import (
    PROCESS_FLOW_CALLS,
    HttpsFlowTransport,
    ProcessCallCap,
)
from track2.composition import LiveModeRefused, compose_orchestration_runtime
from track2.contracts import Mode
from track2.live_authorization import LiveGate
from track2.orchestration_demo import submit
from track2.power_automate import LiveFlowAllowlist

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src" / "track2"
sys.path.insert(0, str(ROOT / "scripts"))
import live_admin
import live_demo_fixtures

CANARY = "canary-s14-residual-7f3a91c2"
FLAGS = ("record_exception", "set_status_on_exception")

# No production span may rely on SDK exception-recording defaults.
PROTOCOL_SPAN_ALLOWLIST: dict[str, int] = {}


# --- orchestrator and span exception telemetry -------------------------------


def _span_calls() -> list[tuple[str, int, bool]]:
    found: list[tuple[str, int, bool]] = []
    for path in sorted(SRC.rglob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Attribute)
                and node.func.attr in {"start_as_current_span", "start_span"}
            ):
                given = {
                    kw.arg: isinstance(kw.value, ast.Constant)
                    and kw.value.value is False
                    for kw in node.keywords
                }
                ok = all(given.get(flag) is True for flag in FLAGS)
                found.append((path.relative_to(SRC).as_posix(), node.lineno, ok))
    return found


def test_ts01_every_span_disables_exception_recording_or_is_allowlisted() -> None:
    calls = _span_calls()
    assert calls, "scanner found no spans"
    missing: dict[str, int] = {}
    for name, _line, ok in calls:
        if not ok:
            missing[name] = missing.get(name, 0) + 1
    assert missing == PROTOCOL_SPAN_ALLOWLIST
    orchestrator = [ok for name, _l, ok in calls if name == "orchestrator.py"]
    assert len(orchestrator) == 4 and all(orchestrator)


class _Boom(RuntimeError):
    """An ordinary exception raised outside the agent step's guarded block."""


def _provider() -> tuple[TracerProvider, InMemorySpanExporter]:
    exporter = InMemorySpanExporter()
    provider = TracerProvider()
    provider.add_span_processor(SimpleSpanProcessor(exporter))
    return provider, exporter


def _leaks(exporter: InMemorySpanExporter) -> bool:
    for span in exporter.get_finished_spans():
        blob = json.dumps(
            [dict(e.attributes or {}) for e in span.events], default=str
        ) + str(span.status.description or "")
        if CANARY in blob:
            return True
    return False


def test_ts02_agent_step_exception_message_never_enters_the_span(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    provider, exporter = _provider()
    runtime = compose_orchestration_runtime(
        tmp_path / "wf.sqlite3", tracer=provider.get_tracer("s14")
    )
    try:
        scenario = runtime.scenarios.get("happy-payments")
        workflow_id = submit(runtime, "tenant-a", dict(scenario.signal))

        monkeypatch.setattr(
            runtime.orchestrator, "_agent", lambda *a, **k: ({"ok": 1}, None)
        )
        real_attrs = orchestrator_module._attrs

        def poisoned(values: Any) -> Any:
            # The span-tail call (after the guarded block) carries the attempt.
            if "track2.agent.attempt" in values:
                raise _Boom(CANARY)
            return real_attrs(values)

        monkeypatch.setattr(orchestrator_module, "_attrs", poisoned)
        with pytest.raises(_Boom):
            runtime.orchestrator.advance("tenant-a", workflow_id)
    finally:
        runtime.close()
    names = {s.name for s in exporter.get_finished_spans()}
    assert "agent.step" in names
    assert not _leaks(exporter)


def test_ts03_positive_control_default_flags_do_leak_the_message() -> None:
    provider, exporter = _provider()
    tracer = provider.get_tracer("control")
    with pytest.raises(_Boom), tracer.start_as_current_span("control"):
        raise _Boom(CANARY)
    assert _leaks(exporter)


# --- R3: transport call cap pairing ------------------------------------------


def _bare_transport(**kwargs: Any) -> HttpsFlowTransport:
    allowlist = LiveFlowAllowlist.__new__(LiveFlowAllowlist)
    gate = LiveGate.__new__(LiveGate)
    return HttpsFlowTransport(allowlist, object(), gate, **kwargs)  # type: ignore[arg-type]


def test_r3_real_transport_refuses_a_substitute_call_cap() -> None:
    with pytest.raises(ValueError, match="requires the process call cap"):
        _bare_transport(call_cap=ProcessCallCap(1))


def test_r3_real_transport_accepts_only_the_process_cap_and_fake_pairing() -> None:
    assert _bare_transport() is not None
    assert _bare_transport(call_cap=PROCESS_FLOW_CALLS) is not None
    # A substitute cap is allowed only with an injected (synthetic) opener.
    assert _bare_transport(call_cap=ProcessCallCap(2), opener=lambda *a: None)


def test_r3_cap_subclass_is_refused() -> None:
    class Loose(ProcessCallCap):
        pass

    with pytest.raises(ValueError, match="invalid flow call cap"):
        _bare_transport(call_cap=Loose(5), opener=lambda *a: None)


# --- R5: exclusive create race -----------------------------------------------


def _stub_runtime() -> Any:
    settings = SimpleNamespace(providers=("power_automate", "vertex_ai"))
    return SimpleNamespace(
        mode=Mode.LIVE,
        orchestration=SimpleNamespace(authority=SimpleNamespace(settings=settings)),
        close=lambda: None,
    )


def _live_config() -> dict[str, str]:
    return {
        "TRACK2_MODE": "live",
        "TRACK2_LIVE_RUN_ID": "r5run",
        "TRACK2_LIVE_DATABASE_PATH": "unused.db",
    }


def test_r5_target_appearing_after_the_precheck_is_never_overwritten(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / "s10-live-r5run.json"

    def racing_compose(*_a: Any, **_k: Any) -> Any:
        target.write_text("ORIGINAL-OWNER-CONTENT", encoding="utf-8")
        return _stub_runtime()

    monkeypatch.setattr(live_demo, "compose_live_dispatch_runtime", racing_compose)
    with pytest.raises(LiveModeRefused, match="live_evidence_exists"):
        live_demo.run_live(_live_config(), object(), evidence_dir=tmp_path)  # type: ignore[arg-type]
    assert target.read_text(encoding="utf-8") == "ORIGINAL-OWNER-CONTENT"


def test_r5_control_without_a_race_writes_the_record(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(
        live_demo, "compose_live_dispatch_runtime", lambda *a, **k: _stub_runtime()
    )
    written = live_demo.run_live(_live_config(), object(), evidence_dir=tmp_path)  # type: ignore[arg-type]
    assert json.loads(written.read_text(encoding="utf-8"))["composed"] is True


def test_r5_existing_target_is_refused_before_composition(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (tmp_path / "s10-live-r5run.json").write_text("KEEP", encoding="utf-8")

    def forbidden(*_a: Any, **_k: Any) -> Any:
        raise AssertionError("composed despite an existing target")

    monkeypatch.setattr(live_demo, "compose_live_dispatch_runtime", forbidden)
    with pytest.raises(LiveModeRefused, match="live_evidence_exists"):
        live_demo.run_live(_live_config(), object(), evidence_dir=tmp_path)  # type: ignore[arg-type]


# --- symlink and reparse refusal ---------------------------------------------


def _fixture_dir(base: Path) -> Path:
    out = base / "fixtures"
    out.mkdir()
    for name in live_demo_fixtures.FIXTURE_FILES:
        (out / name).write_bytes(b"{}")
    (out / "manifest.json").write_text(
        json.dumps({"notice": live_demo_fixtures.NOTICE}), encoding="utf-8"
    )
    return out


def test_sy01_control_ordinary_synthetic_set_is_cleared(tmp_path: Path) -> None:
    out = _fixture_dir(tmp_path)
    live_demo_fixtures._clear_existing_fixtures(out)
    assert list(out.iterdir()) == []


def test_sy02_symlinked_directory_is_refused_and_nothing_deleted(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    out = _fixture_dir(tmp_path)
    monkeypatch.setattr(Path, "is_symlink", lambda self: self == out)
    with pytest.raises(ValueError, match="synthetic fixture directory"):
        live_demo_fixtures._clear_existing_fixtures(out)
    assert len(list(out.iterdir())) == 8


def test_sy03_symlinked_entry_is_refused_and_nothing_deleted(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    out = _fixture_dir(tmp_path)
    victim = out / "record.json"
    monkeypatch.setattr(Path, "is_symlink", lambda self: self == victim)
    with pytest.raises(ValueError, match="unexpected fixture directory"):
        live_demo_fixtures._clear_existing_fixtures(out)
    assert len(list(out.iterdir())) == 8


def test_sy04_windows_reparse_point_entry_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    out = _fixture_dir(tmp_path)
    victim = out / "inventory.json"
    real = Path.lstat

    def fake(self: Path, **kw: Any) -> Any:
        result = real(self, **kw)
        if self == victim:
            return SimpleNamespace(
                st_file_attributes=stat.FILE_ATTRIBUTE_REPARSE_POINT,
                st_mode=result.st_mode,
            )
        return result

    monkeypatch.setattr(Path, "lstat", fake)
    with pytest.raises(ValueError, match="unexpected fixture directory"):
        live_demo_fixtures._clear_existing_fixtures(out)
    assert len(list(out.iterdir())) == 8


def test_sy05_real_symlink_is_refused_where_the_host_can_create_one(
    tmp_path: Path,
) -> None:
    out = _fixture_dir(tmp_path)
    outside = tmp_path / "outside.txt"
    outside.write_text("precious", encoding="utf-8")
    (out / "record.json").unlink()
    try:
        os.symlink(outside, out / "record.json")
    except OSError, NotImplementedError:
        # This host cannot create symlinks (Windows without the privilege):
        # the monkeypatched probes above carry the property; hosted Linux CI
        # runs the real-symlink variant of this very test.
        assert not (out / "record.json").exists()
        return
    with pytest.raises(ValueError, match="unexpected fixture directory"):
        live_demo_fixtures._clear_existing_fixtures(out)
    assert outside.read_text(encoding="utf-8") == "precious"


# --- interrupted fixture replacement -----------------------------------------


def test_ir01_partial_set_is_refused_untouched_and_holds_no_private_key(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    out = tmp_path / "interrupted"

    def interrupted(*_a: Any, **_k: Any) -> Any:
        raise RuntimeError("simulated interruption")

    monkeypatch.setattr(live_admin, "sign_inventory", interrupted)
    with pytest.raises(RuntimeError):
        live_demo_fixtures.prepare(out)
    before = {p.name: p.read_bytes() for p in out.iterdir()}
    assert before, "an interrupted run leaves a partial directory"
    assert all(b"PRIVATE KEY" not in data for data in before.values())
    with pytest.raises(ValueError, match="unexpected fixture directory"):
        live_demo_fixtures.prepare(out, replace=True)
    assert {p.name: p.read_bytes() for p in out.iterdir()} == before


@pytest.mark.parametrize(
    "operation", ["flow", "generate", "embed", "authorize", "reserve"]
)
def test_f01_unexpected_exception_is_propagated_without_telemetry(
    operation: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    from opentelemetry.sdk.trace import Span

    from track2.adapters.live.vertex_ai import VertexAgentModel, VertexEmbedding
    from track2.ports import BudgetUsage

    provider, exporter = _provider()
    error = _Boom(CANARY)

    def fail_attribute(*args: Any, **kwargs: Any) -> None:
        raise error

    monkeypatch.setattr(Span, "set_attribute", fail_attribute)
    tracer = provider.get_tracer("f01")
    call: Callable[[], object]
    if operation == "flow":
        obj = HttpsFlowTransport.__new__(HttpsFlowTransport)
        obj._tracer = tracer
        call = lambda: obj.send(None, timeout_seconds=1)  # type: ignore[arg-type]
        expected = "pa.flow.send"
    elif operation == "generate":
        model = VertexAgentModel.__new__(VertexAgentModel)
        model._tracer = tracer
        call = lambda: model.complete(None)  # type: ignore[arg-type]
        expected = "vertex.generate"
    elif operation == "embed":
        embeddings = VertexEmbedding.__new__(VertexEmbedding)
        embeddings._tracer = tracer
        call = lambda: embeddings.embed("synthetic")
        expected = "vertex.embed"
    else:
        gate = LiveGate.__new__(LiveGate)
        gate._tracer = tracer
        if operation == "authorize":
            call = lambda: gate.check("vertex_ai")
            expected = "live.authorize"
        else:
            monkeypatch.setattr(
                gate,
                "check",
                lambda *a, **k: SimpleNamespace(budget=BudgetUsage(model_calls=2)),
            )
            gate._run_limit = None
            call = lambda: gate.reserve("vertex_ai", BudgetUsage(model_calls=1))
            expected = "live.budget.reserve"
    try:
        with pytest.raises(_Boom) as raised:
            call()
        assert raised.value is error
        spans = exporter.get_finished_spans()
        assert [s.name for s in spans] == [expected]
        assert not _leaks(exporter)
        assert all(CANARY not in str(dict(s.attributes or {})) for s in spans)
    finally:
        provider.shutdown()
