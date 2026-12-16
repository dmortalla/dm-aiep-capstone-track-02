"""S12 observability: SCN-01 span tree, metrics, logs, redaction, canary.

Deterministic (E2). DETERMINISTIC — SIMULATED TARGET SYSTEM — NOT A LIVE
PROVIDER. Identities are SYNTHETIC local fixture principals. The approval MAC
key and flow token embed a per-run canary; they never leave the secrets port.
Acceptance IDs (Step 142 section 9): AC-01 to AC-10, AC-22, AC-24, AC-26.
"""

import ast
import contextlib
import hashlib
import json
import socket
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pytest
from opentelemetry.sdk.metrics import MeterProvider
from opentelemetry.sdk.metrics.export import InMemoryMetricReader
from opentelemetry.sdk.trace import ReadableSpan, TracerProvider
from opentelemetry.sdk.trace.export import SimpleSpanProcessor
from opentelemetry.sdk.trace.export.in_memory_span_exporter import (
    InMemorySpanExporter,
)

from track2.composition import (
    LifecycleRuntime,
    compose_lifecycle_runtime,
    synthetic_dispatch_secrets,
)
from track2.evaluation import drive_lifecycle
from track2.observability import (
    REDACTED,
    S12_ATTRIBUTE_KEYS,
    Redactor,
    StructuredLog,
    Telemetry,
    checked_attributes,
    is_sensitive_key,
)
from track2.orchestrator import TELEMETRY_ATTRIBUTE_KEYS
from track2.policy import APPROVAL_MAC_KEY
from track2.tool_harness import (
    AgentRole,
    ToolCallRefused,
    ToolCallRequest,
    ToolInvocationContext,
)
from track2.workflow import AuditEventType, InvalidTransition, WorkflowState

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src" / "track2"
TENANT = "tenant-a"
CANARY = "canary-s12-" + hashlib.sha256(b"s12-observability").hexdigest()[:16]
S12_SPANS = frozenset(
    {
        "intake.submit_signal",
        "tool.call",
        "tool.execute",
        "retrieval.search",
        "verification.verify",
        "verification.plan_compensation",
        "verification.verify_compensation",
        "compensation.dispatch",
    }
)


@pytest.fixture(autouse=True)
def no_network(monkeypatch: pytest.MonkeyPatch) -> None:
    def deny(*args: object, **kwargs: object) -> object:
        raise AssertionError("network access attempted")

    monkeypatch.setattr(socket, "socket", deny)
    monkeypatch.setattr(socket, "create_connection", deny)


class Obs:
    """In-memory exporters (dev-only SDK); nothing leaves the process."""

    def __init__(self) -> None:
        self.exporter = InMemorySpanExporter()
        self.traces = TracerProvider()
        self.traces.add_span_processor(SimpleSpanProcessor(self.exporter))
        self.reader = InMemoryMetricReader()
        self.meters = MeterProvider(metric_readers=[self.reader])

    @property
    def tracer(self) -> Any:
        return self.traces.get_tracer("s12-test")

    @property
    def meter(self) -> Any:
        return self.meters.get_meter("s12-test")

    def spans(self) -> list[ReadableSpan]:
        return list(self.exporter.get_finished_spans())

    def points(self) -> dict[str, list[dict[str, Any]]]:
        data = self.reader.get_metrics_data()
        out: dict[str, list[dict[str, Any]]] = {}
        if data is None:
            return out
        for resource in data.resource_metrics:
            for scope in resource.scope_metrics:
                for metric in scope.metrics:
                    out.setdefault(metric.name, []).extend(
                        dict(p.attributes or {}) for p in metric.data.data_points
                    )
        return out

    def metrics_json(self) -> str:
        data = self.reader.get_metrics_data()
        return "" if data is None else data.to_json()


Make = Callable[..., LifecycleRuntime]


@pytest.fixture
def obs() -> Obs:
    return Obs()


@pytest.fixture
def make(tmp_path: Path) -> Iterator[Make]:
    built: list[LifecycleRuntime] = []

    def build(name: str = "run", **kwargs: Any) -> LifecycleRuntime:
        kwargs.setdefault("secrets", synthetic_dispatch_secrets(marker=CANARY))
        directory = tmp_path / name
        directory.mkdir(parents=True, exist_ok=True)
        runtime = compose_lifecycle_runtime(
            directory / "wf.sqlite3", directory / "ledger.sqlite3", **kwargs
        )
        built.append(runtime)
        return runtime

    yield build
    for runtime in built:
        runtime.close()


def scn01(rt: LifecycleRuntime, obs: Obs, **kwargs: Any) -> tuple[str, str]:
    """SCN-01 inside one driver span, so one trace covers the whole lifecycle."""
    with obs.tracer.start_as_current_span("scenario.scn01"):
        tenant, workflow_id, _ = drive_lifecycle(rt, "s11-restart", **kwargs)
    return tenant, workflow_id


def attr(span: ReadableSpan, *names: str) -> object:
    for name in names:
        if name in (span.attributes or {}):
            return (span.attributes or {})[name]
    return None


# --- AC-01 to AC-03: the SCN-01 span tree ---------------------------------------------


def test_obs01_scn01_span_tree_covers_every_stage_in_one_trace(
    make: Make, obs: Obs
) -> None:
    rt = make(tracer=obs.tracer, meter=obs.meter)
    tenant, workflow_id = scn01(rt, obs)
    assert rt.service.get(tenant, workflow_id).state is WorkflowState.VERIFIED
    spans = obs.spans()
    by_id = {s.context.span_id: s for s in spans}
    root = next(s for s in spans if s.name == "scenario.scn01")
    assert root.parent is None
    assert len({s.context.trace_id for s in spans}) == 1
    for span in spans:
        if span is not root:
            assert span.parent is not None and span.parent.span_id in by_id, span.name
    names = {s.name for s in spans}
    required = {
        "intake.submit_signal",  # intake (R-08)
        "orchestration.run",
        "agent.step",
        "chat fixture-agent-model@s07-v1",
        "tool.call",  # tool calls (R-08)
        "retrieval.search",  # retrieval (R-08)
        "policy.evaluate",
        "policy.target_check",
        "approval.decide",
        "dispatch.authorize",
        "dispatch.step",
        "dispatch.attempt",
        "verification.verify",  # S11 verification
        "plan.validate",
    }
    assert required <= names, required - names
    roles = {attr(s, "gen_ai.agent.name") for s in spans if s.name == "agent.step"}
    assert {"triage", "context", "planning", "risk_policy", "verification"} <= roles
    start = {s.name: s.start_time for s in reversed(spans) if s.start_time}
    order = [
        "intake.submit_signal",
        "orchestration.run",
        "policy.evaluate",
        "approval.decide",
        "dispatch.authorize",
        "verification.verify",
    ]
    assert [start[n] for n in order] == sorted(start[n] for n in order)


def test_obs01_tool_and_retrieval_nest_under_the_agent_step(
    make: Make, obs: Obs
) -> None:
    rt = make(tracer=obs.tracer, meter=obs.meter)
    scn01(rt, obs)
    spans = obs.spans()
    by_id = {s.context.span_id: s for s in spans}

    def parent(span: ReadableSpan) -> ReadableSpan:
        assert span.parent is not None
        return by_id[span.parent.span_id]

    retrievals = [s for s in spans if s.name == "retrieval.search"]
    assert retrievals
    for retrieval in retrievals:
        assert parent(retrieval).name == "tool.call"
        assert parent(parent(retrieval)).name == "agent.step"
    executes = [s for s in spans if s.name == "tool.execute"]
    assert executes and all(parent(s).name == "tool.call" for s in executes)
    verify = next(s for s in spans if s.name == "verification.verify")
    assert any(parent(s) is verify for s in spans if s.name == "agent.step")


def test_obs01_every_span_carries_workflow_tenant_and_mode(
    make: Make, obs: Obs
) -> None:
    rt = make(tracer=obs.tracer, meter=obs.meter)
    tenant, workflow_id = scn01(rt, obs)
    checked = 0
    for span in obs.spans():
        if span.name == "scenario.scn01":
            continue
        assert attr(span, "track2.workflow.id", "track2.workflow") == workflow_id, (
            span.name
        )
        assert attr(span, "track2.tenant.id", "track2.tenant") == tenant, span.name
        assert attr(span, "track2.mode") == "deterministic", span.name
        checked += 1
    assert checked >= 20


def test_obs01_s12_spans_use_only_allowlisted_keys_and_carry_no_content(
    make: Make, obs: Obs
) -> None:
    rt = make(tracer=obs.tracer, meter=obs.meter)
    scn01(rt, obs)
    scenario = rt.policy_runtime.orchestration.scenarios.get("s11-restart")
    content = [str(v) for v in scenario.signal.values() if len(str(v)) > 8]
    s12 = [s for s in obs.spans() if s.name in S12_SPANS]
    assert {s.name for s in s12} >= {
        "intake.submit_signal",
        "tool.call",
        "retrieval.search",
        "verification.verify",
    }
    for span in s12:
        assert set(span.attributes or {}) <= S12_ATTRIBUTE_KEYS, span.name
    everything = "".join(s.to_json() for s in obs.spans())
    for text in content:
        assert text not in everything, text  # no titles, queries, or free text
    for span in obs.spans():
        assert not span.events, span.name  # no exception text or free-form events


def test_obs01_instrumentation_is_behaviour_neutral(make: Make, obs: Obs) -> None:
    def observed(rt: LifecycleRuntime) -> tuple[object, ...]:
        tenant, workflow_id, state = drive_lifecycle(rt, "s11-restart")
        audit = [
            (e.event_type, e.from_state, e.to_state, e.reason, e.actor_kind)
            for e in rt.service.audit(tenant, workflow_id)
        ]
        steps = [
            (s.agent_role, s.outcome, s.output, s.plan_hash, s.input_tokens)
            for s in rt.service.agent_steps(tenant, workflow_id)
        ]
        return (workflow_id, state, audit, steps)

    plain = observed(make("plain"))
    traced = observed(make("traced", tracer=obs.tracer, meter=obs.meter))
    assert plain == traced
    assert obs.spans()


def test_obs01_without_tracer_nothing_is_instrumented(make: Make) -> None:
    rt = make("plain")
    assert "_s12_instrumented" not in rt.service.__dict__
    assert "_s12_instrumented" not in rt.verification.__dict__


def test_obs01_instrumenting_twice_does_not_double_wrap(make: Make, obs: Obs) -> None:
    from track2.observability import instrument_lifecycle_runtime

    rt = make(tracer=obs.tracer, meter=obs.meter)
    instrument_lifecycle_runtime(rt, obs.tracer, obs.meter)
    scn01(rt, obs)
    intake = [s for s in obs.spans() if s.name == "intake.submit_signal"]
    assert len(intake) == 1
    assert len([s for s in obs.spans() if s.name == "verification.verify"]) == 1


# --- governed refusals versus errors (stage outcomes) -----------------------------------


def test_obs01_governed_tool_refusal_is_refused_not_an_error(
    make: Make, obs: Obs
) -> None:
    rt = make(tracer=obs.tracer, meter=obs.meter)
    harness = rt.policy_runtime.orchestration.tools.harness
    context = ToolInvocationContext(TENANT, "wf-refusal-001", AgentRole.CONTEXT)
    with harness.session(context) as session, pytest.raises(ToolCallRefused):
        session.call(ToolCallRequest("run_shell", {"command": "id"}))
    span = next(s for s in obs.spans() if s.name == "tool.call")
    assert attr(span, "track2.outcome") == "refused"
    assert attr(span, "track2.reason") == "unknown_tool"
    assert "track2.errors" not in obs.points()


def test_sec06b_exception_message_never_enters_span(obs: Obs) -> None:
    telemetry = Telemetry(tracer=obs.tracer, meter=obs.meter)
    with pytest.raises(ValueError, match=CANARY), telemetry.stage("tool.call", "tool"):
        raise ValueError(CANARY)
    span = obs.spans()[0]
    assert all(CANARY not in str(dict(event.attributes or {})) for event in span.events)
    assert CANARY not in (span.status.description or "")
    assert attr(span, "track2.reason") == "ValueError"


def test_obs01_errors_are_counted_with_a_reason_code_and_reraised(
    make: Make, obs: Obs
) -> None:
    rt = make(tracer=obs.tracer, meter=obs.meter)
    tenant, workflow_id = scn01(rt, obs)
    with pytest.raises(InvalidTransition):
        rt.verification.verify(tenant, workflow_id)  # Already VERIFIED.
    failed = [
        s
        for s in obs.spans()
        if s.name == "verification.verify" and attr(s, "track2.outcome") == "error"
    ]
    assert len(failed) == 1
    assert attr(failed[0], "track2.reason") == "InvalidTransition"
    errors = obs.points()["track2.errors"]
    assert {
        "track2.mode": "deterministic",
        "track2.stage": "verification",
        "track2.reason": "InvalidTransition",
    } in errors


# --- AC-03 and AC-06: verification failures, compensation, metrics --------------------------


def test_obs02_false_success_counts_a_verification_failure(
    make: Make, obs: Obs
) -> None:
    rt = make(tracer=obs.tracer, meter=obs.meter, faults=["false_success"])
    _, _, state = drive_lifecycle(rt, "s11-restart")
    assert state is WorkflowState.ESCALATED  # Never VERIFIED on a false success.
    failures = obs.points()["track2.verification.failures"]
    assert failures and all(
        set(p) == {"track2.mode", "track2.stage", "track2.reason"} for p in failures
    )
    verify = next(s for s in obs.spans() if s.name == "verification.verify")
    assert attr(verify, "track2.outcome") == "escalated"


def test_obs01_compensation_path_is_traced(make: Make, obs: Obs) -> None:
    rt = make(tracer=obs.tracer, meter=obs.meter, faults=["false_success"])
    tenant, workflow_id, state = drive_lifecycle(rt, "s11-scale")
    assert state is WorkflowState.AWAITING_COMPENSATION_APPROVAL
    with contextlib.suppress(Exception):  # Unapproved: refused; the span is the point.
        rt.compensation.dispatch(tenant, workflow_id)
    with contextlib.suppress(Exception):
        rt.verification.verify_compensation(tenant, workflow_id)
    names = {s.name for s in obs.spans()}
    assert {
        "verification.verify",
        "verification.plan_compensation",
        "compensation.dispatch",
        "verification.verify_compensation",
    } <= names
    for span in obs.spans():
        if span.name == "compensation.dispatch":
            assert attr(span, "track2.workflow.id") == workflow_id


def test_obs02_metrics_cover_the_required_signals_without_tenant_labels(
    make: Make, obs: Obs, tmp_path: Path
) -> None:
    rt = make("ok", tracer=obs.tracer, meter=obs.meter)
    tenant, workflow_id = scn01(rt, obs)
    with pytest.raises(InvalidTransition):
        rt.verification.verify(tenant, workflow_id)
    bad = make("bad", tracer=obs.tracer, meter=obs.meter, faults=["false_success"])
    drive_lifecycle(bad, "s11-restart")
    points = obs.points()
    required = {
        "track2.stage.duration",  # latency
        "track2.agent.step.duration",
        "track2.policy.evaluation.duration",
        "track2.dispatch.duration",
        "track2.errors",  # errors
        "track2.agent.steps",
        "track2.approvals.pending",  # pending approvals
        "track2.dispatch.attempts",  # action success
        "track2.verification.failures",  # verification failure
        "gen_ai.client.token.usage",  # tokens
        "track2.agent.cost.estimate",  # cost
    }
    assert required <= set(points), required - set(points)
    forbidden = {
        "track2.tenant.id",
        "track2.tenant",
        "track2.workflow.id",
        "track2.workflow",
    }
    for name, attributes in points.items():
        for entry in attributes:
            assert not forbidden & set(entry), name
    for name in ("track2.stage.duration", "track2.errors"):
        for entry in points[name]:
            assert set(entry) <= S12_ATTRIBUTE_KEYS, name
            assert entry["track2.mode"] == "deterministic"
    bases = {p["track2.cost_basis"] for p in points["track2.agent.cost.estimate"]}
    assert bases == {"deterministic-fixture"}
    assert S12_ATTRIBUTE_KEYS <= TELEMETRY_ATTRIBUTE_KEYS | S12_ATTRIBUTE_KEYS


def test_obs02_ledger_metric_uses_the_cost_basis_only(obs: Obs) -> None:
    from track2.cost import CostLine

    telemetry = Telemetry(obs.tracer, obs.meter)
    line = CostLine(
        "t",
        "w",
        1,
        "triage",
        1,
        "deterministic",
        "m",
        10,
        5,
        "deterministic-fixture",
        None,
        None,
    )
    telemetry.record_ledger([line])
    points = obs.points()
    assert points["track2.cost.ledger.steps"] == [
        {"track2.mode": "deterministic", "track2.cost_basis": "deterministic-fixture"}
    ]
    assert len(points["track2.cost.ledger.tokens"]) == 2


# --- AC-07: structured logs ---------------------------------------------------------------------


def test_obs02_structured_logs_are_deterministic_labeled_and_redacted() -> None:
    lines: list[str] = []
    log = StructuredLog(lines.append, redactor=Redactor(secret_values=[CANARY]))
    log.emit("stage.completed", tenant=TENANT, workflow="wf-1", stage="intake", n=3)
    log.emit(
        "stage.failed",
        "error",
        workflow="wf-2",
        note=f"failed with {CANARY}",
        authorization="Bearer abcdefghijklmnop",
    )
    first = [json.loads(x) for x in lines]
    assert first[0] == {
        "event": "stage.completed",
        "level": "info",
        "mode": "deterministic",
        "n": 3,
        "stage": "intake",
        "tenant": TENANT,
        "workflow": "wf-1",
    }
    assert first[1]["mode"] == "deterministic"
    assert first[1]["authorization"] == REDACTED
    assert CANARY not in "".join(lines)
    again: list[str] = []
    replay = StructuredLog(again.append, redactor=Redactor(secret_values=[CANARY]))
    replay.emit("stage.completed", tenant=TENANT, workflow="wf-1", stage="intake", n=3)
    assert again[0] == lines[0]  # Byte-identical: no timestamp without a clock.


def test_obs02_log_rejects_invalid_event_or_level() -> None:
    log = StructuredLog(lambda line: None)
    with pytest.raises(ValueError):
        log.emit("Bad Event")
    with pytest.raises(ValueError):
        log.emit("ok.event", "fatal")


# --- AC-08: redaction unit tests -----------------------------------------------------------------


@pytest.mark.parametrize(
    "name",
    [
        "password",
        "Authorization",
        "api_key",
        "x-api-key",
        "client_secret",
        "access_token",
        "refreshToken",
        "private_key",
        "mac_key",
        "Set-Cookie",
        "signature",
    ],
)
def test_sec07_secret_looking_field_names_are_sensitive(name: str) -> None:
    assert is_sensitive_key(name)


@pytest.mark.parametrize(
    "name", ["input_tokens", "output_tokens", "tokens", "workflow", "tenant", "stage"]
)
def test_sec07_token_counts_and_identifiers_are_not_redacted(name: str) -> None:
    assert not is_sensitive_key(name)


def test_sec07_configured_sensitive_fields_are_redacted() -> None:
    redactor = Redactor(sensitive_fields=["customer_email"])
    assert redactor.value({"Customer_Email": "a@example.test", "ok": 1}) == {
        "Customer_Email": REDACTED,
        "ok": 1,
    }


def test_sec07_secret_shaped_strings_are_redacted() -> None:
    redactor = Redactor()
    # Built from parts so the repository secret scan sees no literal key or token.
    begin, end = "-----BEGIN " + "PRIVATE KEY-----", "-----END " + "PRIVATE KEY-----"
    pem = f"{begin}\nMIIBVgIBADANBgkq\n{end}"
    jwt = ".".join(
        ["ey" + "JhbGciOiJIUzI1NiJ9", "ey" + "JzdWIiOiIxMjM0NTY3ODkwIn0", "sig_value-1"]
    )
    text = (
        f"call Bearer abcdef0123456789xyz then {pem} and {jwt} via "
        "https://host.test/path?access_token=hunter2hunter2&page=2"
    )
    out = redactor.text(text)
    for leaked in ("abcdef0123456789xyz", "MIIBVgIBADANBgkq", jwt, "hunter2hunter2"):
        assert leaked not in out
    assert "page=2" in out


def test_sec07_known_secret_values_are_replaced_everywhere_nested() -> None:
    redactor = Redactor(secret_values=["s3cr3t-value-123", "short"])
    value = {"a": ["x s3cr3t-value-123 y", {"b": ("s3cr3t-value-123", "short")}]}
    out = redactor.value(value)
    assert "s3cr3t-value-123" not in json.dumps(out)
    assert "short" in json.dumps(out)  # Below the minimum length: not a secret.


def test_sec07_redaction_is_non_mutating_and_fails_closed() -> None:
    source = {"password": "p", "nested": {"token": "t", "n": 1}}
    snapshot = json.loads(json.dumps(source))
    redactor = Redactor()
    out = redactor.value(source)
    assert source == snapshot
    assert out == {"password": REDACTED, "nested": {"token": REDACTED, "n": 1}}

    class Opaque:
        def __repr__(self) -> str:
            return "secret-in-repr"

    assert redactor.value(Opaque()) == REDACTED
    deep: object = "leaf-secret-0123456789"
    for _ in range(20):
        deep = {"k": deep}
    assert "leaf-secret" not in json.dumps(redactor.value(deep))
    assert "<redacted>" in repr(redactor) and "Redactor(" in repr(redactor)


def test_sec07_attribute_allowlist_is_enforced() -> None:
    assert checked_attributes({"track2.mode": "deterministic"})
    with pytest.raises(ValueError):
        checked_attributes({"prompt": "free text"})


# --- AC-09 and AC-10: the canary ------------------------------------------------------------------


def _everything(rt: LifecycleRuntime, obs: Obs, logs: list[str]) -> str:
    audits = []
    for tenant, workflow_id in {
        (e.tenant_id, e.workflow_id) for e in rt.service.audit(TENANT) if e.workflow_id
    }:
        audits += [repr(e.as_view()) for e in rt.service.audit(tenant, workflow_id)]
    return "".join(
        [
            "".join(s.to_json() for s in obs.spans()),
            obs.metrics_json(),
            "".join(logs),
            "".join(audits),
        ]
    )


def test_sec06b_canary_is_absent_from_traces_metrics_logs_and_audit(
    make: Make, obs: Obs
) -> None:
    secrets = synthetic_dispatch_secrets(marker=CANARY)
    key = secrets.get(APPROVAL_MAC_KEY)
    assert key is not None and CANARY in key  # The canary is genuinely in play.
    logs: list[str] = []
    log = StructuredLog(logs.append, redactor=Redactor(secret_values=[key]))
    ok = make("ok", secrets=secrets, tracer=obs.tracer, meter=obs.meter)
    tenant, workflow_id = scn01(ok, obs)
    log.emit("scn01.done", tenant=tenant, workflow=workflow_id, note=f"key={key}")
    bad = make(
        "bad",
        secrets=secrets,
        tracer=obs.tracer,
        meter=obs.meter,
        faults=["false_success"],
    )
    drive_lifecycle(bad, "s11-restart")
    with contextlib.suppress(Exception):
        ok.verification.verify(tenant, workflow_id)
    haystack = _everything(ok, obs, logs) + _everything(bad, obs, logs)
    assert len(obs.spans()) > 40 and "track2.stage.duration" in obs.metrics_json()
    assert CANARY not in haystack
    assert key not in haystack
    assert "scn01.done" in "".join(logs)


def test_sec06b_canary_scan_detects_a_planted_canary(obs: Obs) -> None:
    """Positive control: the scan used above would catch a leak."""
    telemetry = Telemetry(obs.tracer, obs.meter)
    with telemetry.stage("probe", "intake", tenant=TENANT) as record:
        record.reason = CANARY  # A deliberately leaking reason code.
    assert CANARY in "".join(s.to_json() for s in obs.spans())
    unredacted: list[str] = []
    StructuredLog(unredacted.append).emit("probe.leak", note=CANARY)
    assert CANARY in "".join(unredacted)


# --- AC-22, AC-24, AC-26: mode label, deterministic only, boundaries ---------------------------------


def test_dm03_telemetry_mode_label_is_set_on_every_s12_record(
    make: Make, obs: Obs
) -> None:
    rt = make(tracer=obs.tracer, meter=obs.meter)
    scn01(rt, obs)
    for span in obs.spans():
        if span.name in S12_SPANS:
            assert attr(span, "track2.mode") == "deterministic"
    for entry in obs.points()["track2.stage.duration"]:
        assert entry["track2.mode"] == "deterministic"
    assert {e.mode.value for e in rt.service.audit(TENANT) if e.workflow_id} == {
        "deterministic"
    }
    assert AuditEventType.WORKFLOW_CREATED in {
        e.event_type for e in rt.service.audit(TENANT)
    }


def _imports(path: Path) -> set[str]:
    names: set[str] = set()
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        if isinstance(node, ast.Import):
            names.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            names.add(node.module)
    return names


def test_s12_modules_respect_the_telemetry_boundaries() -> None:
    for name in ("cost.py", "evaluation.py"):
        assert not any(n.startswith("opentelemetry") for n in _imports(SRC / name))
    for path in SRC.rglob("*.py"):
        for imported in _imports(path):
            assert not imported.startswith(
                ("opentelemetry.sdk", "opentelemetry.exporter")
            ), path.name
    observability = _imports(SRC / "observability.py")
    assert any(n.startswith("opentelemetry") for n in observability)
    assert not any(
        n.startswith(("track2.adapters", "track2.composition", "track2.workflow"))
        for n in observability
    )
    text = (SRC / "observability.py").read_text(encoding="utf-8")
    for forbidden in ("OTLP", "ConsoleSpanExporter", "opentelemetry.sdk", "socket"):
        assert forbidden not in text
