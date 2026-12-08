"""S09 Power Automate adapter contract, allowlist, simulator, telemetry, secrets.

Deterministic (E2). DETERMINISTIC — SIMULATED POWER AUTOMATE — NOT A LIVE
PROVIDER. No live transport exists in S09 (owner decision B2: S10). The PA-03
shared contract runs over the simulator and a deterministic in-memory
contract double; it does **not** claim any HTTPS transport was tested.
"""

import ast
import json
import os
import socket
import sqlite3
import subprocess
import sys
from collections.abc import Iterator
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest
from opentelemetry.sdk.metrics import MeterProvider
from opentelemetry.sdk.metrics.export import InMemoryMetricReader
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import SimpleSpanProcessor
from opentelemetry.sdk.trace.export.in_memory_span_exporter import (
    InMemorySpanExporter,
)
from test_s08_approvals import call
from test_s09_dispatch import ROOT, SRC, TENANT, Clock, approved, compose, steps

from track2.action_dispatch import (
    DISPATCH_TELEMETRY_KEYS,
    ApprovedDispatcher,
    CallbackIntake,
)
from track2.adapters.deterministic import EnvironmentSecrets
from track2.adapters.power_automate_simulator import SimulatedFlowTransport
from track2.composition import compose_dispatch_runtime, synthetic_dispatch_secrets
from track2.contracts import Mode
from track2.dispatch import dispatch_key
from track2.ports import (
    ActionTimeout,
    DispatchRequest,
    FlowRequest,
    FlowResponse,
    FlowTransportError,
)
from track2.power_automate import (
    ACK_OPTIONAL,
    ACK_REQUIRED,
    CALLBACK_REQUIRED,
    ENVELOPE_FIELDS,
    FLOW_ALLOWLIST,
    FLOW_ALLOWLIST_PIN,
    SIMULATED_FLOW_TOKEN,
    FlowAllowlist,
    FlowNotAllowlisted,
    PowerAutomateActionAdapter,
    ProviderPermanentError,
    ProviderTransientError,
    classify_response,
    flow_fingerprint,
)
from track2.workflow import WorkflowState

TEMPLATE = ROOT / "fixtures" / "power_automate" / "flow-definition-template-v1.json"
REF = dispatch_key("wf-1", "s1", "a" * 64)
TOKEN = "t" * 43
FLOW_TOKEN = "flow-token-for-contract-tests-0001"


def request(**overrides: Any) -> DispatchRequest:
    fields: dict[str, Any] = {
        "idempotency_key": REF,
        "tenant_id": TENANT,
        "workflow_id": "wf-1",
        "step_id": "s1",
        "action": "restart_service",
        "target": "svc-a-web",
        "parameters_json": '{"reason_code":"unhealthy"}',
        "plan_hash": "a" * 64,
        "flow_id": "s09-restart-service-v1",
        "correlation_id": "corr-1",
        "callback_token": TOKEN,
        "callback_not_after": "2026-11-19T12:15:00+00:00",
    }
    fields.update(overrides)
    return DispatchRequest(**fields)


def ack(status: str, ref: str = REF, **extra: object) -> bytes:
    return json.dumps(
        {"schema": "track2.pa-ack.v1", "dispatch_ref": ref, "status": status, **extra}
    ).encode()


class ContractDouble:
    """Deterministic in-memory FlowTransport double (not an HTTPS transport)."""

    def __init__(self, replies: list[object]) -> None:
        self.replies = list(replies)
        self.sent: list[FlowRequest] = []

    def send(self, request: FlowRequest, *, timeout_seconds: float) -> FlowResponse:
        self.sent.append(request)
        reply = self.replies.pop(0)
        if isinstance(reply, Exception):
            raise reply
        assert isinstance(reply, FlowResponse)
        return reply


def adapter_for(transport: Any) -> PowerAutomateActionAdapter:
    return PowerAutomateActionAdapter(
        transport,
        EnvironmentSecrets({SIMULATED_FLOW_TOKEN: FLOW_TOKEN}),
        now=lambda: "2026-11-19T12:00:00+00:00",
    )


# --- PA3 response classification (shared by every transport) -------------------------------


@pytest.mark.parametrize(
    ("status", "body", "expected"),
    [
        (200, ack("succeeded", provider_run_id="run-1"), "completed"),
        (201, ack("succeeded"), "completed"),
        (202, ack("accepted"), "accepted"),
        (200, ack("failed"), "provider_reported_failure"),
        (202, ack("succeeded"), "provider_response_invalid"),
        (200, ack("accepted"), "provider_response_invalid"),
        (
            200,
            ack("succeeded", ref="dispatch-" + "0" * 64),
            "provider_response_invalid",
        ),
        (200, ack("succeeded", extra_field=1), "provider_response_invalid"),
        (
            200,
            ack("succeeded", provider_run_id="bad ref with spaces"),
            "provider_response_invalid",
        ),
        (200, b"not json", "provider_response_invalid"),
        (200, b"{" + b" " * 5000 + b"}", "provider_response_invalid"),
        (302, b"", "provider_redirect_refused"),
        (401, b"", "flow_auth_failed"),
        (403, b"", "flow_auth_failed"),
        (409, b"", "provider_conflict"),
        (400, b"", "provider_rejected"),
        (422, b"", "provider_rejected"),
        (418, b"", "provider_response_invalid"),
        (429, b"", "transient"),
        (503, b"", "transient"),
        (504, b"", "transient"),
    ],
)
def test_pa3_classification_table(status: int, body: bytes, expected: str) -> None:
    response = FlowResponse(status=status, body=body)
    if expected in ("completed", "accepted"):
        receipt = classify_response(response, REF)
        assert receipt.status == expected and receipt.idempotency_key == REF
    elif expected == "transient":
        with pytest.raises(ProviderTransientError):
            classify_response(response, REF)
    else:
        with pytest.raises(ProviderPermanentError) as caught:
            classify_response(response, REF)
        assert caught.value.reason == expected


# --- PA3 shared contract over the simulator and a deterministic double ---------------------


CONTRACT = [
    ("ok_sync", FlowResponse(200, ack("succeeded")), "completed"),
    ("ok_async", FlowResponse(202, ack("accepted")), "accepted"),
    ("transient_503", FlowResponse(503, b""), "transient"),
    ("permanent_400", FlowResponse(400, b""), "provider_rejected"),
    ("auth_401", FlowResponse(401, b""), "flow_auth_failed"),
    ("redirect_302", FlowResponse(302, b""), "provider_redirect_refused"),
    ("malformed_response", FlowResponse(200, b"<html>"), "provider_response_invalid"),
    ("timeout", ActionTimeout("t"), "timeout"),
]


def _outcome(adapter: PowerAutomateActionAdapter) -> str:
    try:
        return adapter.execute(request(), timeout_seconds=2.0).status
    except ActionTimeout:
        return "timeout"
    except ProviderTransientError:
        return "transient"
    except ProviderPermanentError as error:
        return error.reason


@pytest.mark.parametrize(("fault", "reply", "expected"), CONTRACT)
def test_pa3_shared_contract_simulator_and_double_agree(
    tmp_path: Path, fault: str, reply: object, expected: str
) -> None:
    simulator = SimulatedFlowTransport(
        tmp_path / "ledger.sqlite3",
        {"s09-restart-service-v1": FLOW_TOKEN},
        [fault],
    )
    double = ContractDouble([reply])
    assert _outcome(adapter_for(simulator)) == expected
    assert _outcome(adapter_for(double)) == expected


def test_pa3_transport_fault_is_transient() -> None:
    assert _outcome(adapter_for(ContractDouble([FlowTransportError()]))) == "transient"


def test_pa3_envelope_is_minimal_and_bounded() -> None:
    double = ContractDouble([FlowResponse(200, ack("succeeded"))])
    adapter_for(double).execute(request(), timeout_seconds=5.0)
    sent = double.sent[0]
    envelope = json.loads(sent.body)
    assert set(envelope) == ENVELOPE_FIELDS
    assert envelope["parameters"] == {"reason_code": "unhealthy"}
    assert envelope["mode"] == "deterministic"
    text = sent.body.decode()
    for forbidden in ("tenant", "wf-1", "title", "rationale", "narrative", FLOW_TOKEN):
        assert forbidden not in text
    headers = dict(sent.headers)
    assert headers["Idempotency-Key"] == REF
    assert headers["X-Track2-Flow-Token"] == FLOW_TOKEN
    assert "headers=" not in repr(sent) or FLOW_TOKEN not in repr(sent)
    assert TOKEN not in repr(request())
    big = request(parameters_json=json.dumps({"x": "y" * 5000}))
    for bad in (
        big,
        request(idempotency_key="not-a-key"),
        request(callback_token="short"),
        request(flow_id="s09-scale-service-v1"),
        request(parameters_json="[1]"),
    ):
        with pytest.raises(ProviderPermanentError) as caught:
            adapter_for(ContractDouble([])).execute(bad, timeout_seconds=1.0)
        assert caught.value.reason == "dispatch_request_invalid"


def test_pa3_allowlist_is_pinned() -> None:
    assert flow_fingerprint(FLOW_ALLOWLIST) == FLOW_ALLOWLIST_PIN
    assert "no_action" not in FLOW_ALLOWLIST
    good = FlowAllowlist()
    assert good.binding_for("restart_service").flow_id == "s09-restart-service-v1"
    with pytest.raises(FlowNotAllowlisted):
        good.binding_for("delete_everything")
    widened = dict(FLOW_ALLOWLIST)
    widened["restart_service"] = replace(
        FLOW_ALLOWLIST["restart_service"], max_attempts=9
    )
    tampered = FlowAllowlist(widened)
    with pytest.raises(FlowNotAllowlisted):
        tampered.binding_for("restart_service")
    changed_alias = dict(FLOW_ALLOWLIST)
    original = FLOW_ALLOWLIST["restart_service"]
    changed_alias["restart_service"] = replace(
        original, token_secret=original.token_secret + "_OTHER"
    )
    with pytest.raises(FlowNotAllowlisted):
        FlowAllowlist(changed_alias).binding_for("restart_service")
    adapter = adapter_for(ContractDouble([]))
    with pytest.raises(ProviderPermanentError) as caught:
        adapter.execute(request(action="no_action"), timeout_seconds=1.0)
    assert caught.value.reason == "flow_not_allowlisted"


def test_pa3_tampered_allowlist_refuses_dispatch(tmp_path: Path) -> None:
    widened = {
        **FLOW_ALLOWLIST,
        "restart_service": replace(FLOW_ALLOWLIST["restart_service"], max_attempts=9),
    }
    clock = Clock()
    runtime = compose(
        tmp_path, synthetic_dispatch_secrets(), clock, allowlist=FlowAllowlist(widened)
    )
    try:
        workflow_id = approved(runtime)
        outcome = runtime.dispatcher.dispatch(TENANT, workflow_id)
        assert (outcome.state, outcome.reason) == (
            WorkflowState.ESCALATED,
            "flow_not_allowlisted",
        )
        assert runtime.transport.effect_count() == 0
    finally:
        runtime.close()


def test_pa3_simulator_rejects_bad_token_bad_envelope_and_key_conflict(
    tmp_path: Path,
) -> None:
    simulator = SimulatedFlowTransport(
        tmp_path / "l.sqlite3", {"s09-restart-service-v1": FLOW_TOKEN}
    )
    wrong = PowerAutomateActionAdapter(
        simulator,
        EnvironmentSecrets({SIMULATED_FLOW_TOKEN: "wrong-token-0000000000"}),
        now=lambda: "2026-11-19T12:00:00+00:00",
    )
    with pytest.raises(ProviderPermanentError) as caught:
        wrong.execute(request(), timeout_seconds=1.0)
    assert caught.value.reason == "flow_auth_failed"
    bad = FlowRequest(
        "s09-restart-service-v1",
        "1",
        (("X-Track2-Flow-Token", FLOW_TOKEN), ("Idempotency-Key", REF)),
        b'{"schema":"x"}',
    )
    assert simulator.send(bad, timeout_seconds=1.0).status == 400
    adapter = adapter_for(simulator)
    assert adapter.execute(request(), timeout_seconds=1.0).status == "completed"
    duplicate = adapter.execute(request(), timeout_seconds=1.0)
    assert duplicate.applied_now is False
    with pytest.raises(ProviderPermanentError) as caught:
        adapter.execute(
            request(parameters_json='{"reason_code":"deadlock"}'), timeout_seconds=1.0
        )
    assert caught.value.reason == "provider_conflict"
    assert simulator.effect_count() == 1
    assert [o for o, _ in simulator.calls(REF)] == ["ok_sync", "ok_sync", "conflict"]
    assert "redacted" in repr(simulator) and FLOW_TOKEN not in repr(adapter)


def test_pa3_template_is_secret_free_and_matches_the_contract() -> None:
    template = json.loads(TEMPLATE.read_text(encoding="utf-8"))
    assert "NOT AN EXPORTED POWER AUTOMATE FLOW" in template["status"]
    trigger = template["trigger"]["request_schema"]
    assert set(trigger["required"]) == ENVELOPE_FIELDS == set(trigger["properties"])
    ack_schema = template["ack_schema"]
    assert set(ack_schema["required"]) == ACK_REQUIRED
    assert set(ack_schema["properties"]) == ACK_REQUIRED | ACK_OPTIONAL
    assert set(template["callback"]["schema"]["required"]) == CALLBACK_REQUIRED
    assert sorted(template["flow_ids"]) == sorted(
        b.flow_id for b in FLOW_ALLOWLIST.values()
    )
    text = TEMPLATE.read_text(encoding="utf-8").lower()
    for marker in ("https://", "http://", "sig=", "logic.azure", 'token":"', "@"):
        assert marker not in text


# --- DM-S09-1 live refused and no network --------------------------------------------------


def test_dm_s09_1_live_mode_is_refused_everywhere(tmp_path: Path) -> None:
    with pytest.raises(ValueError):
        compose_dispatch_runtime(tmp_path / "w", tmp_path / "l", mode=Mode.LIVE)
    with pytest.raises(ValueError):
        ApprovedDispatcher(
            object(),  # type: ignore[arg-type]
            object(),  # type: ignore[arg-type]
            verify_stored=lambda t, w: None,
            check_target=lambda t, r, v, k: None,
            mac=lambda t, f: "",
            verify_mac=lambda t, f, m: False,
            allowlist=FlowAllowlist(),
            mode=Mode.LIVE,
        )
    with pytest.raises(ValueError):
        CallbackIntake(object(), mode=Mode.LIVE)  # type: ignore[arg-type]
    # S10-C2 (authorized adaptation): ``adapters/live`` now exists for Vertex
    # AI. The obsolete existence checks are replaced by stronger ones: no
    # live flow binding exists, composition imports live adapters
    # only lazily inside the live path (never at module level), deterministic
    # dispatch composition loads no live adapter, live adapter imports stay
    # within the composition root and the live package, and unauthorized live
    # orchestration still refuses.
    # S10-C3 (authorized adaptation): the live transport exists; the shipped
    # live flow binding table is empty and pinned, so nothing can dispatch live.
    from track2.power_automate import LIVE_FLOW_ALLOWLIST, LiveFlowAllowlist

    assert dict(LIVE_FLOW_ALLOWLIST) == {}
    with pytest.raises(FlowNotAllowlisted):
        LiveFlowAllowlist().binding_for("restart_service")
    composition = ast.parse((SRC / "composition.py").read_text(encoding="utf-8"))
    for node in composition.body:
        if isinstance(node, ast.ImportFrom):
            assert not (node.module or "").startswith("track2.adapters.live")
    for path in SRC.rglob("*.py"):
        relative = path.relative_to(SRC).as_posix()
        tree = ast.parse(path.read_text(encoding="utf-8"))
        names = {
            n.module or "" for n in ast.walk(tree) if isinstance(n, ast.ImportFrom)
        } | {
            a.name for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names
        }
        if any(n.startswith("track2.adapters.live") for n in names):
            assert relative == "composition.py" or relative.startswith(
                "adapters/live/"
            ), relative
    database = tmp_path / "p.sqlite3"
    ledger = tmp_path / "p-ledger.sqlite3"
    compose_call = (
        f"rt = compose_dispatch_runtime(Path(r'{database}'), Path(r'{ledger}'))"
    )
    report = "print(sorted(m for m in sys.modules if 'adapters.live' in m))"
    probe_lines = (
        "import sys",
        "from pathlib import Path",
        "from track2.composition import compose_dispatch_runtime",
        compose_call,
        "rt.close()",
        report,
    )
    probe = "\n".join(probe_lines)
    loaded = subprocess.run(
        [sys.executable, "-c", probe],
        capture_output=True,
        text=True,
        check=True,
        env={
            "PYTHONPATH": str(SRC.parent),
            "SYSTEMROOT": os.environ.get("SYSTEMROOT", ""),
        },
    )
    assert loaded.stdout.strip() == "[]"
    from track2.composition import compose_orchestration_runtime

    with pytest.raises(ValueError):
        compose_orchestration_runtime(tmp_path / "o", mode=Mode.LIVE)


def test_dm_s09_1_dispatch_runs_with_network_blocked(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def deny(*args: object, **kwargs: object) -> object:
        raise AssertionError("network access attempted")

    monkeypatch.setattr(socket, "socket", deny)
    monkeypatch.setattr(socket, "create_connection", deny)
    runtime = compose(tmp_path, synthetic_dispatch_secrets(), Clock())
    try:
        workflow_id = approved(runtime)
        assert runtime.dispatcher.dispatch(TENANT, workflow_id).state is (
            WorkflowState.VERIFYING
        )
    finally:
        runtime.close()
    for name in ("power_automate.py", "action_dispatch.py"):
        tree = ast.parse((SRC / name).read_text(encoding="utf-8"))
        modules = {
            n.module or "" for n in ast.walk(tree) if isinstance(n, ast.ImportFrom)
        } | {
            a.name for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names
        }
        assert not any(
            m.startswith(("urllib", "http", "socket", "ssl", "requests"))
            for m in modules
        ), name


# --- OBS-S09-1..3 telemetry, SEC-S09-1 canary, DM-S09-2 mode -----------------------------


@pytest.fixture
def telemetry() -> Iterator[
    tuple[InMemorySpanExporter, InMemoryMetricReader, Any, Any]
]:
    exporter = InMemorySpanExporter()
    tracer_provider = TracerProvider()
    tracer_provider.add_span_processor(SimpleSpanProcessor(exporter))
    reader = InMemoryMetricReader()
    meter_provider = MeterProvider(metric_readers=[reader])
    yield (
        exporter,
        reader,
        tracer_provider.get_tracer("test"),
        meter_provider.get_meter("test"),
    )
    meter_provider.shutdown()


CANARY = "canary-s09-secret-7731"


def test_obs_sec_dm_s09_telemetry_canary_and_mode(
    tmp_path: Path,
    telemetry: tuple[InMemorySpanExporter, InMemoryMetricReader, Any, Any],
) -> None:
    exporter, reader, tracer, meter = telemetry
    secrets = synthetic_dispatch_secrets(marker=CANARY)
    clock = Clock()
    runtime = compose(
        tmp_path,
        secrets,
        clock,
        faults=["transient_503", "ok_async"],
        tracer=tracer,
        meter=meter,
    )
    try:
        workflow_id = approved(runtime)
        runtime.dispatcher.dispatch(TENANT, workflow_id)
        key = steps(runtime, workflow_id)[0].dispatch_key
        token = runtime.transport.last_callback_token(key)
        assert token is not None
        body = runtime.transport.build_callback(
            key, token, "succeeded", timestamp=clock().isoformat(), nonce="n" * 20
        )
        status, payload = call(
            runtime.security.api,
            "POST",
            "/v1/integrations/power-automate/callbacks",
            "svc-callback-a",
            body,
        )
        assert status == 202 and payload["mode"] == "deterministic"
        assert runtime.service.get(TENANT, workflow_id).state is WorkflowState.VERIFYING
        spans = exporter.get_finished_spans()
        names = {s.name for s in spans}
        assert {
            "dispatch.authorize",
            "dispatch.step",
            "dispatch.attempt",
            "dispatch.callback",
        } <= names
        for span in spans:
            if span.name.startswith("dispatch."):
                assert set(span.attributes or {}) <= DISPATCH_TELEMETRY_KEYS
                assert (span.attributes or {}).get("track2.mode") == "deterministic"
        metrics_data = reader.get_metrics_data()
        seen: dict[str, list[dict[str, object]]] = {}
        assert metrics_data is not None
        for resource in metrics_data.resource_metrics:
            for scope in resource.scope_metrics:
                for metric in scope.metrics:
                    seen[metric.name] = [
                        dict(p.attributes or {}) for p in metric.data.data_points
                    ]
        for name in (
            "track2.dispatch.attempts",
            "track2.dispatch.duration",
            "track2.dispatch.callbacks",
            "track2.dispatch.in_flight",
        ):
            assert name in seen, name
            for attributes in seen[name]:
                assert not {"tenant", "workflow", "track2.tenant"} & set(attributes)
        evidence = json.dumps(
            [
                [e.as_view() for e in runtime.service.audit(TENANT, workflow_id)],
                [
                    r.__dict__
                    for r in runtime.service.store.dispatch_records(TENANT, workflow_id)
                ],
                [s.__dict__ for s in steps(runtime, workflow_id)],
                [dict(s.attributes or {}) for s in spans],
                payload,
                repr(runtime.adapter),
                repr(runtime.transport),
            ],
            default=str,
        )
        assert CANARY not in evidence and token not in evidence
        for path in (tmp_path / "wf.sqlite3", tmp_path / "ledger.sqlite3"):
            assert CANARY.encode() not in path.read_bytes()
            assert token.encode() not in path.read_bytes()
        db = sqlite3.connect(tmp_path / "wf.sqlite3")
        try:
            modes = {m for (m,) in db.execute("SELECT mode FROM dispatch_records")}
            modes |= {m for (m,) in db.execute("SELECT mode FROM dispatch_steps")}
            modes |= {m for (m,) in db.execute("SELECT mode FROM audit_events")}
        finally:
            db.close()
        assert modes == {"deterministic"}
    finally:
        runtime.close()
