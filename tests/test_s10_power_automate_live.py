"""S10-C3 live Power Automate transport and governed live dispatch (PAL cases).

DETERMINISTIC — FAKE PROVIDER TRANSPORTS — NOT LIVE (E2). The real live
composition, C1 live gate and control store, validated inventory, S07-S09
components, Vertex adapters, and ``HttpsFlowTransport`` run; only the two
HTTPS openers are replaced (a fake Vertex endpoint and a fake flow receiver
with a request ledger). Sockets are blocked. Synthetic signing keys are
generated in memory by the tests through the out-of-band admin functions.
"""

from __future__ import annotations

import io
import json
import socket
import subprocess
import sys
import urllib.request
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import pytest
from opentelemetry.sdk.metrics import MeterProvider
from opentelemetry.sdk.metrics.export import InMemoryMetricReader
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import SimpleSpanProcessor
from opentelemetry.sdk.trace.export.in_memory_span_exporter import (
    InMemorySpanExporter,
)
from test_s09_power_automate import CONTRACT, FLOW_TOKEN, ack
from test_s09_power_automate import request as dispatch_request
from test_s10_live_runtime import (
    NOW,
    TENANT,
    FakeResponse,
    LiveEnv,
    http_error,
)

from track2.action_dispatch import ApprovedDispatcher, CallbackIntake
from track2.adapters.deterministic import EnvironmentSecrets
from track2.adapters.live.https_json import HttpsJsonClient, TransportError
from track2.adapters.live.power_automate_http import (
    MAX_PROCESS_FLOW_CALLS,
    PROCESS_FLOW_CALLS,
    HttpsFlowTransport,
    ProcessCallCap,
)
from track2.adapters.power_automate_simulator import SimulatedFlowTransport
from track2.composition import (
    S08_SCENARIOS,
    LiveDispatchRuntime,
    LiveModeRefused,
    compose_live_authority,
    compose_live_dispatch_runtime,
)
from track2.contracts import Mode
from track2.operations import OperationUnavailable
from track2.ports import (
    ActionTimeout,
    BudgetUsage,
    FlowRequest,
    FlowResponse,
    FlowTransportError,
    ModelReply,
    ModelRequest,
)
from track2.power_automate import (
    FLOW_ALLOWLIST,
    FLOW_ALLOWLIST_PIN,
    LIVE_FLOW_ALLOWLIST,
    LIVE_FLOW_ALLOWLIST_PIN,
    REVIEWED_LIVE_FLOW_BINDINGS,
    FlowAllowlist,
    FlowNotAllowlisted,
    LiveFlowAllowlist,
    LiveFlowBinding,
    PowerAutomateActionAdapter,
    ProviderPermanentError,
    ProviderTransientError,
    flow_fingerprint,
    live_flow_fingerprint,
    trusted_host,
)
from track2.workflow import (
    AuditReason,
    LiveRuntimeAuthority,
    WorkflowState,
)

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / "src" / "track2"
sys.path.insert(0, str(ROOT / "scripts"))
import live_admin

SUFFIX = "flows.synthetic.invalid"
FLOW_URL = (
    "https://prod-07.flows.synthetic.invalid/workflows/abc123/triggers/manual/paths/"
    "invoke?api-version=2016-06-01&sp=%2Ftriggers%2Fmanual%2Frun&sv=1.0"
    "&sig=CANARYsigPAL0123456789"
)
PA_TOKEN = "synthetic-CANARY-pa-flow-token-0001"
RESTART = LiveFlowBinding(
    action="restart_service",
    flow_id="pal-restart-service-v1",
    flow_version="1",
    alias="PAL_RESTART",
    host_suffix=SUFFIX,
    timeout_seconds=5.0,
)
FLOW_BUDGET = BudgetUsage(
    model_calls=60,
    input_tokens=2_000_000,
    output_tokens=200_000,
    embedding_calls=200,
    flow_calls=10,
)


def body_of(request: urllib.request.Request) -> bytes:
    data = request.data
    assert isinstance(data, bytes)
    return data


def allowlist(*bindings: LiveFlowBinding) -> LiveFlowAllowlist:
    table = {b.action: b for b in bindings}
    return LiveFlowAllowlist(
        table, live_flow_fingerprint({k: v.as_record() for k, v in table.items()})
    )


def snapshot(**overrides: object) -> dict[str, object]:
    def record(resource_id: str, resource_type: str, environment: str) -> object:
        return {
            "resource_id": resource_id,
            "owner_tenant_id": TENANT,
            "resource_type": resource_type,
            "environment": environment,
            "version": 3,
            "as_of": "2026-11-19T10:30:00Z",
        }

    value: dict[str, object] = {
        "tenant_id": TENANT,
        "source": "synthetic-pal-inventory",
        "as_of": "2026-11-19T11:00:00Z",
        "max_age_seconds": 6 * 3600,
        "records": [
            record("svc-a-web", "service", "production"),
            record("svc-a-api", "service", "staging"),
            record("svc-a-lab", "service", "sandbox"),
            record("db-a-main", "database", "production"),
        ],
    }
    value.update(overrides)
    return value


class Receiver:
    """Fake Power Automate trigger with a request ledger."""

    def __init__(self, env: DispatchEnv | None = None) -> None:
        self.replies: list[object] = []
        self.requests: list[urllib.request.Request] = []
        self.flow_calls_at_send: list[int] = []
        self.env = env

    def __call__(self, request: urllib.request.Request, timeout: float) -> Any:
        self.requests.append(request)
        if self.env is not None:
            self.flow_calls_at_send.append(self.env.usage().flow_calls)
        reply = self.replies.pop(0) if self.replies else "ack"
        if reply in ("ack", "accepted"):
            body = json.loads(body_of(request))
            if reply == "accepted":
                return FakeResponse(202, ack("accepted", ref=body["dispatch_ref"]))
            return FakeResponse(200, ack("succeeded", ref=body["dispatch_ref"]))
        if isinstance(reply, ActionTimeout):
            raise TimeoutError("fake deadline")
        if isinstance(reply, FlowTransportError):
            raise ConnectionResetError("fake reset")
        if isinstance(reply, BaseException):
            raise reply
        assert isinstance(reply, FlowResponse)
        if 200 <= reply.status < 300:
            return FakeResponse(reply.status, reply.body)
        if reply.status in (302, 307):
            return FakeResponse(reply.status, b"")
        raise http_error(request.full_url, reply.status)


class DispatchEnv(LiveEnv):
    """Both providers, a signed validated inventory, and synthetic flow secrets."""

    def __init__(self, tmp: Path, *, budget: BudgetUsage = FLOW_BUDGET) -> None:
        super().__init__(
            tmp,
            budget=budget,
            providers=("power_automate", "vertex_ai"),
            scenarios=S08_SCENARIOS,
        )
        self.inventory = tmp / "inventory.json"
        self.inventory.write_bytes(self.sign_inventory())
        self.secrets[RESTART.url_secret] = FLOW_URL
        self.secrets[RESTART.token_secret] = PA_TOKEN
        self.receiver = Receiver(self)
        self.cap = ProcessCallCap()

    def sign_inventory(self, **overrides: object) -> bytes:
        return live_admin.sign_inventory(
            self.store,
            self.key,
            live_admin.fixture_directories(),
            snapshot(**overrides),
            admin="adam",
            origin="test-console",
            now=NOW,
        )

    def config(self, **extra: str) -> dict[str, str]:
        values = {
            "TRACK2_LIVE_PROVIDERS": "power_automate,vertex_ai",
            "TRACK2_LIVE_INVENTORY_PATH": str(self.inventory),
        }
        values.update(extra)
        return super().config(**values)

    def compose_dispatch(
        self,
        *,
        flows: LiveFlowAllowlist | None = None,
        tracer: Any = None,
        meter: Any = None,
        **extra: str,
    ) -> LiveDispatchRuntime:
        runtime = compose_live_dispatch_runtime(
            self.db,
            config=self.config(**extra),
            secrets=EnvironmentSecrets(self.secrets),
            clock=self.clock,
            opener=self.vertex,
            flow_opener=self.receiver,
            live_allowlist=flows if flows is not None else allowlist(RESTART),
            flow_call_cap=self.cap,
            budgets={
                r: {"timeout_seconds": 30.0}
                for r in ("triage", "context", "planning", "risk_policy")
            },
            tracer=tracer,
            meter=meter,
        )
        original = runtime.orchestration.model.complete

        def spy(request: ModelRequest) -> ModelReply:
            self.vertex.local.current = request
            return original(request)

        runtime.orchestration.model.complete = spy  # type: ignore[method-assign]
        return runtime


@pytest.fixture
def env(tmp_path: Path) -> DispatchEnv:
    return DispatchEnv(tmp_path)


@pytest.fixture
def rt(env: DispatchEnv) -> Iterator[LiveDispatchRuntime]:
    runtime = env.compose_dispatch()
    yield runtime
    runtime.close()


def submit(runtime: LiveDispatchRuntime, scenario_id: str) -> str:
    from track2.adapters.fixture_model import load_scenarios
    from track2.workflow import IdempotencyRequest, request_hash

    signal = dict(load_scenarios(S08_SCENARIOS).get(scenario_id).signal)
    key = IdempotencyRequest(
        "pal-" + scenario_id, request_hash("POST", "/v1/signals", signal)
    )
    principal = runtime.security.verifier.authenticate(
        "Bearer local-fixture.svc-signal-a"
    )
    result = runtime.security.operations.submit_signal(principal, signal, key)
    return str(result.payload["workflow_id"])


_KEYS = iter(range(10**6))


def approve(runtime: LiveDispatchRuntime, workflow_id: str, handle: str) -> int:
    _, record = runtime.service.current_decision(TENANT, workflow_id)
    assert record is not None
    body = json.dumps(
        {
            "decision": "approve",
            "plan_hash": record.plan_hash,
            "workflow_version": record.plan_version,
            "steps": [step.binding().as_record() for step in record.steps],
        }
    ).encode()
    environ: dict[str, object] = {
        "REQUEST_METHOD": "POST",
        "PATH_INFO": f"/v1/workflows/{workflow_id}/approvals",
        "QUERY_STRING": "",
        "CONTENT_LENGTH": str(len(body)),
        "CONTENT_TYPE": "application/json",
        "wsgi.input": io.BytesIO(body),
        "HTTP_AUTHORIZATION": f"Bearer local-fixture.{handle}",
        "HTTP_IDEMPOTENCY_KEY": f"pal-key-{next(_KEYS):08d}",
    }
    captured: list[str] = []

    def start(status: str, headers: list[tuple[str, str]], exc: object = None) -> None:
        captured.append(status)

    b"".join(runtime.security.api(environ, start))  # type: ignore[arg-type]
    return int(captured[0].split(" ")[0])


def approved(runtime: LiveDispatchRuntime, scenario_id: str = "s08-restart") -> str:
    workflow_id = submit(runtime, scenario_id)
    runtime.orchestration.orchestrator.advance(TENANT, workflow_id)
    result = runtime.orchestration.policy.evaluate(TENANT, workflow_id)
    assert result.state is WorkflowState.AWAITING_APPROVAL, result
    assert approve(runtime, workflow_id, "avery") == 200
    assert runtime.service.get(TENANT, workflow_id).state is WorkflowState.APPROVED
    return workflow_id


def flow_usage(env: DispatchEnv) -> int:
    return env.usage().flow_calls


# --- direct transport fixture ------------------------------------------------------


class Direct:
    """A verified C1 gate and an ``HttpsFlowTransport`` over a fake receiver."""

    def __init__(
        self,
        env: DispatchEnv,
        flows: LiveFlowAllowlist | None = None,
        run_id: str = "run-live-1",
        tracer: Any = None,
    ) -> None:
        self.env = env
        self.authority = compose_live_authority(
            env.config(TRACK2_LIVE_RUN_ID=run_id), clock=env.clock
        )
        self.receiver = env.receiver
        self.flows = flows if flows is not None else allowlist(RESTART)
        self.cap = ProcessCallCap()
        self.transport = HttpsFlowTransport(
            self.flows,
            EnvironmentSecrets(env.secrets),
            self.authority.gate,
            opener=self.receiver,
            call_cap=self.cap,
            tracer=tracer,
        )
        self.adapter = PowerAutomateActionAdapter(
            self.transport,
            EnvironmentSecrets(env.secrets),
            now=lambda: "2026-11-19T12:00:00+00:00",
            allowlist=self.flows,
            mode="live",
        )

    def outcome(self) -> str:
        try:
            return self.adapter.execute(
                dispatch_request(flow_id=RESTART.flow_id), timeout_seconds=2.0
            ).status
        except ActionTimeout:
            return "timeout"
        except ProviderTransientError:
            return "transient"
        except ProviderPermanentError as error:
            return error.reason


@pytest.fixture
def direct(env: DispatchEnv) -> Direct:
    return Direct(env)


# --- PAL-01 shared PA-03 contract: simulator and HTTPS transport agree --------------


@pytest.mark.parametrize(("fault", "reply", "expected"), CONTRACT)
def test_pal01_shared_contract_simulator_and_https_transport_agree(
    tmp_path: Path, fault: str, reply: object, expected: str
) -> None:
    simulator = SimulatedFlowTransport(
        tmp_path / "ledger.sqlite3", {"s09-restart-service-v1": FLOW_TOKEN}, [fault]
    )
    simulated = PowerAutomateActionAdapter(
        simulator,
        EnvironmentSecrets({"PA_FLOW_TOKEN__S09_SIMULATED": FLOW_TOKEN}),
        now=lambda: "2026-11-19T12:00:00+00:00",
    )
    try:
        simulated_outcome = simulated.execute(
            dispatch_request(), timeout_seconds=2.0
        ).status
    except ActionTimeout:
        simulated_outcome = "timeout"
    except ProviderTransientError:
        simulated_outcome = "transient"
    except ProviderPermanentError as error:
        simulated_outcome = error.reason
    live = Direct(DispatchEnv(tmp_path / "live"))
    live.receiver.replies.append(reply)  # same dispatch reference as S09
    assert simulated_outcome == expected
    assert live.outcome() == expected
    assert len(live.receiver.requests) == 1
    assert live.env.usage().flow_calls == 1  # reserved once, never refunded


def test_pal01b_transport_faults_and_shipped_tables(direct: Direct) -> None:
    direct.receiver.replies.append(FlowTransportError())
    assert direct.outcome() == "transient"
    assert dict(LIVE_FLOW_ALLOWLIST) == {} and dict(REVIEWED_LIVE_FLOW_BINDINGS) == {}
    assert LIVE_FLOW_ALLOWLIST_PIN == live_flow_fingerprint({})
    assert flow_fingerprint(FLOW_ALLOWLIST) == FLOW_ALLOWLIST_PIN  # S09 untouched
    assert FlowAllowlist().binding_for("restart_service").receiver_idempotent


# --- PAL-02 / PAL-03 destination, redirect, TLS context ----------------------------


def test_pal02_redirect_is_refused_and_never_followed(direct: Direct) -> None:
    direct.receiver.replies.append(FlowResponse(302, b""))
    assert direct.outcome() == "provider_redirect_refused"
    assert len(direct.receiver.requests) == 1


@pytest.mark.parametrize(
    "url",
    [
        "http://prod-07.flows.synthetic.invalid/workflows/a/triggers/manual/paths/invoke",
        "https://evilflows.synthetic.invalid/workflows/a/triggers/x",
        "https://flows.synthetic.invalid.evil.example/workflows/a/triggers/x",
        "https://synthetic.invalid/workflows/a/triggers/x",
        "https://user@prod-07.flows.synthetic.invalid/workflows/a/triggers/x",
        "https://prod-07.flows.synthetic.invalid:8443/workflows/a/triggers/x",
        "https://prod-07.flows.synthetic.invalid/workflows/a#fragment",
        "https://PROD-07.flows.synthetic.invalid/workflows/a/triggers/x",
        "https://10.0.0.1/workflows/a/triggers/x",
        "https://prod-07.flows.synthetic.invalid/workflows/../a",
        "https://prod-07.flows.synthetic.invalid/workflows/a?x=<script>",
        "",
    ],
)
def test_pal03_untrusted_destination_refused_before_reservation(
    env: DispatchEnv, url: str
) -> None:
    env.secrets[RESTART.url_secret] = url
    direct = Direct(env)
    assert direct.outcome() == "flow_config_unavailable"
    assert direct.receiver.requests == [] and env.usage().flow_calls == 0
    assert direct.cap.used == 0


@pytest.mark.parametrize(
    "mutate",
    [
        lambda url: url.split("?", 1)[0],
        lambda url: url.split("&sig=", 1)[0] + "&sig=",
        lambda url: url + "&sig=duplicate",
        lambda url: url + "&%73ig=duplicate",
        lambda url: url + "&SIG=duplicate",
        lambda url: url.split("&sig=", 1)[0] + "&sig=invalid%0Dvalue",
        lambda url: url.replace("https://", "https://\t"),
    ],
)
def test_pal22_requires_one_well_formed_signed_query(
    direct: Direct, mutate: Any
) -> None:
    direct.env.secrets[RESTART.url_secret] = mutate(FLOW_URL)
    assert direct.outcome() == "flow_config_unavailable"
    assert direct.receiver.requests == [] and direct.env.usage().flow_calls == 0
    assert direct.cap.used == 0


def test_pal03b_label_boundary_host_matching_and_explicit_443() -> None:
    assert trusted_host("flows.synthetic.invalid", SUFFIX)
    assert trusted_host("a.b.flows.synthetic.invalid", SUFFIX)
    for host in (
        "xflows.synthetic.invalid",
        "flows.synthetic.invalid.example",
        "synthetic.invalid",
        "FLOWS.synthetic.invalid",
        "",
    ):
        assert not trusted_host(host, SUFFIX), host


def test_pal03c_explicit_default_port_and_headers_on_the_wire(env: DispatchEnv) -> None:
    env.secrets[RESTART.url_secret] = FLOW_URL.replace(".invalid/", ".invalid:443/")
    direct = Direct(env)
    assert direct.outcome() == "completed"
    (sent,) = direct.receiver.requests
    url = urlsplit(sent.full_url)
    assert url.hostname == "prod-07.flows.synthetic.invalid" and url.port is None
    assert "sig=CANARYsigPAL0123456789" in url.query
    headers = {k.lower() for k, _ in sent.header_items()}
    assert headers == {
        "content-type",
        "idempotency-key",
        "x-track2-flow-token",
        "x-track2-timestamp",
    }
    assert "authorization" not in headers  # SAS URL scheme only; never both


def test_pal03d_tls_context_and_no_proxy_for_real_connections() -> None:
    import ssl

    client = HttpsJsonClient(
        "prod-07.flows.synthetic.invalid",
        timeout_seconds=1,
        deadline_seconds=1,
        max_request_bytes=4096,
        max_response_bytes=4096,
    )
    context = client._context
    assert context.verify_mode == ssl.CERT_REQUIRED and context.check_hostname
    assert context.keylog_filename is None


# --- PAL-04 request and response bounds -----------------------------------------------


def test_pal04_oversized_reply_refused_during_read(direct: Direct) -> None:
    ref = dispatch_request(flow_id=RESTART.flow_id).idempotency_key
    big = json.dumps(
        {
            "schema": "track2.pa-ack.v1",
            "dispatch_ref": ref,
            "status": "succeeded",
            "provider_run_id": "r" * 100,
            "pad": "x" * 5000,
        }
    ).encode()

    class Counting(FakeResponse):
        reads = 0

        def read(self, amount: int) -> bytes:
            Counting.reads += amount
            return super().read(amount)

    def oversized(request: urllib.request.Request, timeout: float) -> FakeResponse:
        direct.receiver.requests.append(request)
        return Counting(200, big)

    direct.transport._opener = oversized
    assert direct.outcome() == "provider_response_invalid"
    assert Counting.reads <= 4096 + 1  # never read past the 4 KiB cap + 1


def test_pal04b_oversized_request_refused_before_send(direct: Direct) -> None:
    request = dispatch_request(
        flow_id=RESTART.flow_id, parameters_json=json.dumps({"x": "y" * 5000})
    )
    with pytest.raises(ProviderPermanentError) as caught:
        direct.adapter.execute(request, timeout_seconds=2.0)
    assert caught.value.reason == "dispatch_request_invalid"
    raw = FlowRequest(
        RESTART.flow_id,
        "1",
        (
            ("Content-Type", "application/json"),
            ("Idempotency-Key", "k"),
            ("X-Track2-Flow-Token", PA_TOKEN),
            ("X-Track2-Timestamp", "t"),
        ),
        b"x" * 4097,
    )
    with pytest.raises(ProviderPermanentError):
        direct.transport.send(raw, timeout_seconds=1.0)
    assert direct.receiver.requests == [] and direct.env.usage().flow_calls == 0


@pytest.mark.parametrize(
    "headers",
    [
        (("Authorization", "Bearer x"),),
        (("Content-Type", "application/json"), ("Host", "evil.example")),
        (("X-Other", "1"),),
        (("Content-Type", "a\r\nInjected: 1"),),
    ],
)
def test_pal04c_only_the_envelope_headers_are_forwarded(
    direct: Direct, headers: tuple[tuple[str, str], ...]
) -> None:
    request = FlowRequest(RESTART.flow_id, "1", headers, b"{}")
    with pytest.raises(ProviderPermanentError):
        direct.transport.send(request, timeout_seconds=1.0)
    assert direct.receiver.requests == [] and direct.env.usage().flow_calls == 0


def test_pal04d_post_bytes_validation_is_sanitized() -> None:
    client = HttpsJsonClient(
        "a.example.com",
        timeout_seconds=1,
        deadline_seconds=1,
        max_request_bytes=8,
        max_response_bytes=8,
        opener=lambda r, t: FakeResponse(200, b""),
    )
    for path, query, headers in (
        ("/a", "sig=x y", ()),
        ("/a", None, (("Authorization", "x"),)),
        ("/a", None, (("X-A", "1"), ("x-a", "2"))),
        ("a", None, ()),
        ("/a/../b", None, ()),
    ):
        with pytest.raises(TransportError) as caught:
            client.post_bytes(path, b"{}", query=query, headers=headers)
        assert caught.value.kind == "invalid_request" and "sig" not in str(caught.value)
    with pytest.raises(TransportError) as large:
        client.post_bytes("/a", b"x" * 9)
    assert large.value.kind == "request_too_large"


# --- PAL-05..08 single attempt, ambiguity, no retry, no refund ---------------------


@pytest.mark.parametrize(
    ("reply", "reason"),
    [
        (ActionTimeout("t"), "timeout"),
        (FlowResponse(429, b""), "transient_failure"),
        (FlowResponse(503, b""), "transient_failure"),
        (FlowResponse(504, b""), "transient_failure"),
        (FlowTransportError(), "transient_failure"),
    ],
)
def test_pal05_ambiguous_outcomes_escalate_without_retry_or_refund(
    env: DispatchEnv, rt: LiveDispatchRuntime, reply: object, reason: str
) -> None:
    workflow_id = approved(rt)
    env.receiver.replies.append(reply)
    outcome = rt.dispatcher.dispatch(TENANT, workflow_id)
    assert outcome.state is WorkflowState.ESCALATED and outcome.reason == reason
    assert len(env.receiver.requests) == 1  # one attempt, no retry
    assert flow_usage(env) == 1  # reserved before the call, never refunded
    (step,) = rt.service.store.dispatch_steps(TENANT, workflow_id)
    assert step.attempts == 1 and step.status == "failed" and step.mode == "live"
    # Recovery and a replayed dispatch never re-send a live attempt.
    rt.dispatcher.recover()
    rt.dispatcher.resume(TENANT, workflow_id)
    assert len(env.receiver.requests) == 1 and flow_usage(env) == 1


def test_pal06_live_bindings_are_single_attempt_and_non_idempotent() -> None:
    import dataclasses

    for change in (
        {"max_attempts": 2},
        {"receiver_idempotent": True},
        {"timeout_seconds": 0},
        {"timeout_seconds": 31},
        {"alias": "lower"},
        {"host_suffix": "Not_A_Host"},
        {"host_suffix": "localhost"},
        {"flow_id": "Bad Flow"},
        {"flow_version": "v1"},
    ):
        bad = dataclasses.replace(RESTART, **change)
        flows = allowlist(bad)
        with pytest.raises(FlowNotAllowlisted):
            flows.binding_for("restart_service")
    binding = allowlist(RESTART).binding_for("restart_service")
    assert binding.max_attempts == 1 and binding.receiver_idempotent is False
    assert binding.token_secret == RESTART.token_secret
    assert binding.token_secret.endswith("__" + RESTART.alias)
    tampered = LiveFlowAllowlist({"restart_service": RESTART}, LIVE_FLOW_ALLOWLIST_PIN)
    with pytest.raises(FlowNotAllowlisted):
        tampered.binding_for("restart_service")
    renamed = LiveFlowAllowlist(
        {"scale_service": RESTART},
        live_flow_fingerprint({"scale_service": RESTART.as_record()}),
    )
    with pytest.raises(FlowNotAllowlisted):
        renamed.binding_for("scale_service")


def test_pal07_accepted_202_is_not_a_live_completion(
    env: DispatchEnv, rt: LiveDispatchRuntime
) -> None:
    workflow_id = approved(rt)
    env.receiver.replies.append("accepted")
    outcome = rt.dispatcher.dispatch(TENANT, workflow_id)
    assert outcome.state is WorkflowState.ESCALATED
    assert outcome.reason == "provider_response_invalid"
    assert len(env.receiver.requests) == 1 and flow_usage(env) == 1


def test_pal08_every_physical_attempt_is_reserved_first_and_exactly_once(
    env: DispatchEnv, rt: LiveDispatchRuntime
) -> None:
    first = approved(rt)
    assert rt.dispatcher.dispatch(TENANT, first).state is WorkflowState.VERIFYING
    assert env.receiver.flow_calls_at_send == [1]  # reservation precedes the send
    assert flow_usage(env) == len(env.receiver.requests) == 1
    assert env.usage("run-live-1").flow_calls == 1


# --- PAL-09 secrets never leak -------------------------------------------------------


def test_pal09_flow_url_and_token_canaries_absent_everywhere(env: DispatchEnv) -> None:
    exporter = InMemorySpanExporter()
    provider = TracerProvider()
    provider.add_span_processor(SimpleSpanProcessor(exporter))
    reader = InMemoryMetricReader()
    meters = MeterProvider(metric_readers=[reader])
    runtime = env.compose_dispatch(
        tracer=provider.get_tracer("pal"), meter=meters.get_meter("pal")
    )
    try:
        workflow_id = approved(runtime)
        env.receiver.replies.append(FlowResponse(503, b"CANARYsig provider body"))
        runtime.dispatcher.dispatch(TENANT, workflow_id)
        second = approved(runtime, "s08-clear-cache")
        runtime.dispatcher.dispatch(TENANT, second)
        texts = [
            repr(runtime),
            repr(runtime.transport),
            repr(runtime.adapter),
            repr(runtime.allowlist),
            json.dumps(
                [dict(s.attributes or {}) for s in exporter.get_finished_spans()],
                default=str,
            ),
            str(reader.get_metrics_data()),
        ]
    finally:
        runtime.close()
    for canary in ("CANARYsig", PA_TOKEN, "sig="):
        for text in texts:
            assert canary not in text
        for file in (env.db, env.store_path):
            assert canary.encode() not in file.read_bytes()
    spans = [s for s in exporter.get_finished_spans() if s.name == "pa.flow.send"]
    assert spans and all(
        dict(s.attributes or {})["track2.mode"] == "live" for s in spans
    )
    assert set().union(*(set(dict(s.attributes or {})) for s in spans)) <= {
        "track2.mode",
        "track2.provider",
        "track2.outcome",
        "track2.reason",
        "track2.http_status_class",
    }
    meters.shutdown()


def test_pal09b_errors_and_spans_carry_only_fixed_codes(env: DispatchEnv) -> None:
    exporter = InMemorySpanExporter()
    provider = TracerProvider()
    provider.add_span_processor(SimpleSpanProcessor(exporter))
    direct = Direct(env, tracer=provider.get_tracer("pal"))
    direct.receiver.replies += [FlowTransportError(), ActionTimeout("t")]
    with pytest.raises(ProviderTransientError) as caught:
        direct.adapter.execute(
            dispatch_request(flow_id=RESTART.flow_id), timeout_seconds=1.0
        )
    with pytest.raises(ActionTimeout) as timed_out:
        direct.adapter.execute(
            dispatch_request(flow_id=RESTART.flow_id), timeout_seconds=1.0
        )
    env.secrets[RESTART.url_secret] = FLOW_URL.replace("prod-07.", "evil")
    assert direct.outcome() == "flow_config_unavailable"
    spans = json.dumps(
        [dict(s.attributes or {}) for s in exporter.get_finished_spans()]
    )
    assert '"flow_destination_refused"' in spans and '"connection"' in spans
    for text in (
        str(caught.value),
        repr(caught.value),
        str(timed_out.value),
        repr(direct.transport),
        spans,
    ):
        assert PA_TOKEN not in text and "CANARYsig" not in text and "sig=" not in text
        assert "synthetic.invalid" not in text


# --- PAL-10 .. PAL-14 authority, inventory, allowlist, configuration -------------------


def test_pal10_inventory_replaced_mid_run_makes_zero_calls(
    env: DispatchEnv, rt: LiveDispatchRuntime
) -> None:
    workflow_id = approved(rt)
    env.inventory.write_bytes(
        env.inventory.read_bytes().replace(b"svc-a-lab", b"svc-a-lbb")
    )
    outcome = rt.dispatcher.dispatch(TENANT, workflow_id)
    assert outcome.reason == "approval_target_changed"
    assert outcome.state is not WorkflowState.EXECUTING
    assert env.receiver.requests == [] and flow_usage(env) == 0


def test_pal10b_unvalidated_inventory_refuses_composition(env: DispatchEnv) -> None:
    for content in (b"", b"{}", env.inventory.read_bytes()[:-3]):
        env.inventory.write_bytes(content)
        with pytest.raises(LiveModeRefused):
            env.compose_dispatch()
    assert env.receiver.requests == [] and env.vertex.requests == []


def test_pal11_process_call_cap_is_hard_and_bounded(env: DispatchEnv) -> None:
    assert MAX_PROCESS_FLOW_CALLS == 5 and PROCESS_FLOW_CALLS.limit == 5
    for bad in (0, 6, True, 5.0):
        with pytest.raises(ValueError):
            ProcessCallCap(bad)  # type: ignore[arg-type]
    direct = Direct(env)
    for _ in range(5):
        assert direct.outcome() == "completed"
    assert direct.outcome() == "live_budget_exhausted"
    assert len(direct.receiver.requests) == 5 and env.usage().flow_calls == 5


def test_pal11b_durable_run_and_tenant_flow_budgets(tmp_path: Path) -> None:
    import dataclasses

    env = DispatchEnv(tmp_path, budget=dataclasses.replace(FLOW_BUDGET, flow_calls=2))
    direct = Direct(env)
    assert [direct.outcome() for _ in range(3)] == [
        "completed",
        "completed",
        "live_budget_exhausted",
    ]
    assert len(direct.receiver.requests) == 2
    # A new run and a fresh process allowance cannot reset tenant usage.
    again = Direct(env, run_id="run-live-2")
    assert again.outcome() == "live_budget_exhausted"
    assert len(env.receiver.requests) == 2 and env.usage().flow_calls == 2


def test_pal12_shipped_empty_live_allowlist_makes_zero_calls(env: DispatchEnv) -> None:
    runtime = env.compose_dispatch(flows=LiveFlowAllowlist())
    try:
        outcome = runtime.dispatcher.dispatch(TENANT, approved(runtime))
    finally:
        runtime.close()
    assert outcome.state is WorkflowState.ESCALATED
    assert outcome.reason == AuditReason.FLOW_NOT_ALLOWLISTED.value
    assert env.receiver.requests == [] and flow_usage(env) == 0


@pytest.mark.parametrize("missing", ["url", "token", "short_token"])
def test_pal13_missing_flow_configuration_never_falls_back(
    env: DispatchEnv, missing: str
) -> None:
    if missing == "url":
        env.secrets.pop(RESTART.url_secret)
    elif missing == "token":
        env.secrets.pop(RESTART.token_secret)
    else:
        env.secrets[RESTART.token_secret] = PA_TOKEN[:5]
    runtime = env.compose_dispatch()
    try:
        outcome = runtime.dispatcher.dispatch(TENANT, approved(runtime))
        assert type(runtime.transport) is HttpsFlowTransport
    finally:
        runtime.close()
    assert outcome.state is WorkflowState.ESCALATED
    assert outcome.reason == "flow_config_unavailable"
    assert env.receiver.requests == [] and flow_usage(env) == 0


def test_pal14_authority_is_bound_to_tenant_provider_and_exact_types(
    env: DispatchEnv, rt: LiveDispatchRuntime
) -> None:
    assert (
        rt.dispatcher._live_refusal("tenant-b")
        is AuditReason.LIVE_AUTHORIZATION_INVALID
    )
    assert rt.dispatcher._live_refusal(TENANT) is None
    gate = rt.orchestration.authority.gate

    class Fake(LiveRuntimeAuthority):
        pass

    def dispatcher(**kwargs: Any) -> ApprovedDispatcher:
        return ApprovedDispatcher(
            object(),  # type: ignore[arg-type]
            object(),  # type: ignore[arg-type]
            verify_stored=lambda t, w: None,
            check_target=lambda t, r, v, k: None,
            mac=lambda t, f: "",
            verify_mac=lambda t, f, m: False,
            allowlist=FlowAllowlist(),
            **kwargs,
        )

    for kwargs in (
        {"mode": Mode.LIVE},
        {"mode": Mode.LIVE, "live_authority": LiveRuntimeAuthority(gate, "vertex_ai")},
        {"mode": Mode.LIVE, "live_authority": Fake(gate, "power_automate")},
        {
            "mode": Mode.LIVE,
            "live_authority": LiveRuntimeAuthority(
                object(),  # type: ignore[arg-type]
                "power_automate",
            ),
        },
        {"live_authority": LiveRuntimeAuthority(gate, "power_automate")},
    ):
        with pytest.raises(ValueError):
            dispatcher(**kwargs)
    with pytest.raises(ValueError):
        HttpsFlowTransport(FlowAllowlist(), EnvironmentSecrets({}), gate)  # type: ignore[arg-type]
    with pytest.raises(LiveModeRefused) as refused:
        env.compose_dispatch(TRACK2_LIVE_TENANT="tenant-b")
    assert refused.value.reason == "live_authorization_wrong_tenant"


@pytest.mark.parametrize(
    ("point", "reservation"),
    [(1, False), (2, False), (3, False), (5, False), (0, True)],
)
def test_pal14b_authority_verified_at_each_dispatch_point(
    env: DispatchEnv, rt: LiveDispatchRuntime, point: int, reservation: bool
) -> None:
    """Revocation seen at gate (1), begin (2), re-gate (3), before the attempt
    (5), or at the transport reservation: escalated with zero requests."""
    import shutil

    from track2.adapters.sqlite_live_control import SqliteLiveControlStore

    copy = env.tmp / "revoke-copy.db"
    shutil.copyfile(env.store_path, copy)
    revoked = live_admin.revoke_record(
        SqliteLiveControlStore(copy),
        env.key,
        live_admin.fixture_directories(),
        env.record.read_bytes(),
        admin="adam",
        origin="test-console",
        now=NOW,
    )
    workflow_id = approved(rt)
    gate = rt.orchestration.authority.gate
    original = gate.check
    calls = {"n": 0}

    def check(provider: str, *, for_reservation: bool = False) -> Any:
        if provider == "power_automate":
            if for_reservation and reservation:
                env.record.write_bytes(revoked)
            elif not for_reservation:
                calls["n"] += 1
                if calls["n"] == point:
                    env.record.write_bytes(revoked)
        return original(provider, for_reservation=for_reservation)

    gate.check = check  # type: ignore[method-assign]
    outcome = rt.dispatcher.dispatch(TENANT, workflow_id)
    assert outcome.state is WorkflowState.ESCALATED, outcome
    assert outcome.reason == "live_authorization_invalid", outcome
    assert env.receiver.requests == [] and flow_usage(env) == 0


def test_pal13b_flow_token_must_match_the_reviewed_binding(direct: Direct) -> None:
    request = FlowRequest(
        RESTART.flow_id,
        "1",
        (
            ("Content-Type", "application/json"),
            ("Idempotency-Key", "dispatch-" + "a" * 64),
            ("X-Track2-Flow-Token", "another-flows-token-0000000000"),
            ("X-Track2-Timestamp", "2026-11-19T12:00:00+00:00"),
        ),
        b"{}",
    )
    with pytest.raises(ProviderPermanentError) as caught:
        direct.transport.send(request, timeout_seconds=1.0)
    assert caught.value.reason == "flow_config_unavailable"
    unknown = FlowRequest("pal-other-flow-v1", "1", request.headers, b"{}")
    with pytest.raises(ProviderPermanentError) as missing:
        direct.transport.send(unknown, timeout_seconds=1.0)
    assert missing.value.reason == "flow_not_allowlisted"
    assert direct.receiver.requests == [] and direct.env.usage().flow_calls == 0


# --- PAL-15 .. PAL-18 acknowledgement, callbacks, action binding, ledger -----------------


@pytest.mark.parametrize(
    "body",
    [
        b"",
        b"[]",
        b"{not json",
        json.dumps({"schema": "track2.pa-ack.v1", "status": "succeeded"}).encode(),
        json.dumps(
            {"schema": "x", "dispatch_ref": "dispatch-" + "0" * 64, "status": "ok"}
        ).encode(),
    ],
)
def test_pal15_malformed_acknowledgement_escalates(direct: Direct, body: bytes) -> None:
    direct.receiver.replies.append(FlowResponse(200, body))
    assert direct.outcome() == "provider_response_invalid"


def test_pal16_live_runtime_refuses_every_callback(
    rt: LiveDispatchRuntime,
) -> None:
    assert rt.callbacks is None
    with pytest.raises(ValueError):
        CallbackIntake(rt.service, mode=Mode.LIVE)
    principal = rt.security.verifier.authenticate("Bearer local-fixture.svc-callback-a")
    with pytest.raises(OperationUnavailable):
        rt.security.operations.report_dispatch_status(principal, {"status": "x"})


def test_pal17_action_outside_reviewed_live_bindings_is_refused(
    env: DispatchEnv, rt: LiveDispatchRuntime
) -> None:
    outcome = rt.dispatcher.dispatch(TENANT, approved(rt, "s08-scale"))
    assert outcome.reason == "flow_not_allowlisted"
    assert env.receiver.requests == [] and flow_usage(env) == 0


def test_pal18_ledger_one_request_only_for_the_eligible_case(
    env: DispatchEnv, rt: LiveDispatchRuntime
) -> None:
    pending = submit(rt, "s08-restart")
    rt.orchestration.orchestrator.advance(TENANT, pending)
    rt.orchestration.policy.evaluate(TENANT, pending)
    from track2.workflow import InvalidTransition

    with pytest.raises(InvalidTransition):
        rt.dispatcher.dispatch(TENANT, pending)  # not approved
    assert env.receiver.requests == []
    assert approve(rt, pending, "avery") == 200
    outcome = rt.dispatcher.dispatch(TENANT, pending)
    assert outcome.state is WorkflowState.VERIFYING and outcome.reason is None
    assert len(env.receiver.requests) == 1 and flow_usage(env) == 1
    sent = env.receiver.requests[0]
    envelope = json.loads(body_of(sent))
    assert envelope["mode"] == "live" and envelope["flow_id"] == RESTART.flow_id
    audit = rt.service.audit(TENANT, pending)
    assert audit and all(e.mode == "live" for e in audit)
    records = rt.service.store.dispatch_records(TENANT, pending)
    assert records and all(r.mode == "live" for r in records)
    with pytest.raises(InvalidTransition):  # replay of a dispatched workflow
        rt.dispatcher.dispatch(TENANT, pending)
    assert len(env.receiver.requests) == 1
    events = [e for e, _ in env.events()]
    assert "live_runtime_composed" in events


# --- composition and demonstration -----------------------------------------------------


def test_pal19_live_dispatch_composition_requires_both_providers(
    tmp_path: Path,
) -> None:
    vertex_only = LiveEnv(tmp_path / "v", budget=FLOW_BUDGET)
    with pytest.raises(LiveModeRefused) as refused:
        compose_live_dispatch_runtime(
            vertex_only.db,
            config=vertex_only.config(),
            secrets=EnvironmentSecrets(vertex_only.secrets),
            clock=vertex_only.clock,
            opener=vertex_only.vertex,
        )
    assert refused.value.reason == "live_adapters_unavailable"
    assert vertex_only.vertex.requests == []


def _run_demo(tmp_path: Path, name: str) -> dict[str, Any]:
    fixtures = tmp_path / f"fixtures-{name}"
    out = tmp_path / f"demo-{name}.json"
    env_vars = {
        "PYTHONPATH": str(ROOT / "src"),
        "SYSTEMROOT": __import__("os").environ.get("SYSTEMROOT", ""),
    }
    subprocess.run(
        [
            sys.executable,
            str(ROOT / "scripts" / "live_demo_fixtures.py"),
            "--out",
            str(fixtures),
        ],
        check=True,
        capture_output=True,
        env=env_vars,
        cwd=ROOT,
    )
    result = subprocess.run(
        [
            sys.executable,
            "-m",
            "track2.live_demo",
            "--fixtures",
            str(fixtures),
            "--out",
            str(out),
        ],
        check=False,
        capture_output=True,
        text=True,
        env=env_vars,
        cwd=ROOT,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert "DETERMINISTIC — FAKE PROVIDER TRANSPORTS — NOT LIVE" in result.stdout
    manifest = (fixtures / "manifest.json").read_text(encoding="utf-8")
    assert "PRIVATE KEY" not in manifest
    for path in fixtures.rglob("*"):
        if path.is_file():
            assert b"PRIVATE KEY" not in path.read_bytes()
    return dict(json.loads(out.read_text(encoding="utf-8")))


def test_pal20_demo_is_reproducible_and_shows_every_gate(tmp_path: Path) -> None:
    first, second = _run_demo(tmp_path, "a"), _run_demo(tmp_path, "b")
    assert first == second  # independent fixture keys, identical results
    assert first["all_passed"] is True and first["label"].endswith("NOT LIVE")
    by_id = {s["id"]: s for s in first["scenarios"]}
    assert len(by_id) == 12
    assert sum(s["fake_receiver_requests"] for s in first["scenarios"]) == 3
    for case in (
        "provider_failure_without_fallback",
        "ambiguous_outcome_without_retry",
        "permitted_synthetic_dispatch",
    ):
        assert by_id[case]["fake_receiver_requests"] == 1
    for text in (json.dumps(first),):
        assert "sig=" not in text and "token-not-a-secret" not in text


def test_pal21_live_entry_refuses_without_trusted_configuration(
    tmp_path: Path,
) -> None:
    from track2.live_demo import run_live

    for config in (
        {},
        {"TRACK2_MODE": "deterministic"},
        {"TRACK2_MODE": "live"},
        {"TRACK2_MODE": "live", "TRACK2_LIVE_RUN_ID": "r1"},
        {
            "TRACK2_MODE": "live",
            "TRACK2_LIVE_RUN_ID": "r1",
            "TRACK2_LIVE_DATABASE_PATH": str(tmp_path / "w.db"),
        },
    ):
        with pytest.raises(LiveModeRefused):
            run_live(config, EnvironmentSecrets({}), evidence_dir=tmp_path)
    assert not list(tmp_path.glob("s10-live-*.json"))


def test_pal23_real_transport_refuses_synthetic_overrides(env: DispatchEnv) -> None:
    for options in (
        {"live_allowlist": allowlist(RESTART)},
        {"flow_call_cap": ProcessCallCap()},
    ):
        with pytest.raises(LiveModeRefused, match="live_config_invalid"):
            compose_live_dispatch_runtime(
                env.db,
                config=env.config(),
                secrets=EnvironmentSecrets(env.secrets),
                clock=env.clock,
                opener=env.vertex,
                **options,
            )
    assert env.vertex.requests == [] and env.receiver.requests == []
    assert env.usage() == BudgetUsage()


def test_pal24_fixture_replace_preserves_unrelated_files(tmp_path: Path) -> None:
    from live_demo_fixtures import prepare

    existing = tmp_path / "unrelated"
    existing.mkdir()
    marker = existing / "keep.txt"
    marker.write_text("keep", encoding="utf-8")
    with pytest.raises(ValueError, match="unexpected fixture"):
        prepare(existing, replace=True)
    assert marker.read_text(encoding="utf-8") == "keep"

    fixtures = tmp_path / "fixtures"
    before = prepare(fixtures)
    after = prepare(fixtures, replace=True)
    assert before["public_key_hex"] != after["public_key_hex"]
    assert before["files"] == after["files"]


def test_pal25_concurrent_sends_respect_cap_and_durable_budget(tmp_path: Path) -> None:
    from dataclasses import replace

    direct = Direct(DispatchEnv(tmp_path, budget=replace(FLOW_BUDGET, flow_calls=3)))
    with ThreadPoolExecutor(max_workers=8) as workers:
        results = list(workers.map(lambda _: direct.outcome(), range(8)))
    assert results.count("completed") == 3
    assert results.count("live_budget_exhausted") == 5
    assert direct.cap.used == 5
    assert len(direct.receiver.requests) == direct.env.usage().flow_calls == 3


@pytest.fixture(autouse=True)
def _sockets_blocked(monkeypatch: pytest.MonkeyPatch) -> None:
    def deny(*args: object, **kwargs: object) -> object:
        raise AssertionError("network access attempted")

    monkeypatch.setattr(socket, "socket", deny)
    monkeypatch.setattr(socket, "create_connection", deny)
