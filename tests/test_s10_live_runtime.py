"""S10-C2 live runtime composition (LR cases): DM-04, DM-03, COST-01, SEC-06.

DETERMINISTIC — FAKE VERTEX TRANSPORT — NOT LIVE (E2). The real composition,
orchestrator, C1 live gate, control store, and Vertex adapters run; only the
HTTPS opener is replaced. The fake answers generation with the scripted S07
fixture agent replies and embeddings with hashed vectors. Sockets are blocked.
"""

from __future__ import annotations

import io
import json
import secrets as secret_tokens
import socket
import subprocess
import sys
import threading
import urllib.error
import urllib.request
from collections.abc import Callable, Iterator
from datetime import UTC, datetime, timedelta
from email.message import Message
from pathlib import Path
from urllib.parse import urlsplit

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from opentelemetry.trace import Tracer

from track2.action_dispatch import ApprovedDispatcher, CallbackIntake
from track2.adapters.deterministic import EnvironmentSecrets
from track2.adapters.fixture_model import FixtureAgentModel, load_scenarios
from track2.adapters.knowledge_index import HashedEmbedder
from track2.adapters.sqlite_live_control import SqliteLiveControlStore
from track2.composition import (
    S08_SCENARIOS,
    LiveModeRefused,
    LiveOrchestrationRuntime,
    compose_dispatch_runtime,
    compose_live_orchestration_runtime,
    compose_orchestration_runtime,
    compose_policy_runtime,
    resolve_runtime_mode,
)
from track2.contracts import Mode
from track2.live_authorization import TrustAnchor
from track2.orchestrator import RunOutcome
from track2.policy import APPROVAL_MAC_KEY
from track2.ports import BudgetUsage, ModelReply, ModelRequest, ModelUnavailable
from track2.power_automate import FlowAllowlist
from track2.workflow import (
    ActorKind,
    AgentStepOutcome,
    AuditEventType,
    AuditReason,
    IdempotencyRequest,
    IntakeSignal,
    WorkflowState,
    request_hash,
)

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / "src" / "track2"
sys.path.insert(0, str(ROOT / "scripts"))
import live_admin

NOW = datetime(2026, 11, 19, 12, 0, tzinfo=UTC)  # the S03 fixture clock
TENANT = "tenant-a"
TOKEN = "synthetic.CANARY-runtime-token-0123456789"
MAC_CANARY = "synthetic-s10-CANARY-mac-"
DIMENSION = 768
RELAXED_TIMEOUTS: dict[str, dict[str, object]] = {
    role: {"timeout_seconds": 30.0}
    for role in ("triage", "context", "planning", "risk_policy", "verification")
}
"""Agent step deadlines are wall-clock; relaxed so suite load cannot cause
a spurious ``agent_timeout`` in these fault-classification tests."""
BUDGET = BudgetUsage(
    model_calls=40, input_tokens=2_000_000, output_tokens=200_000, embedding_calls=200
)


class Clock:
    def __init__(self) -> None:
        self.now = NOW

    def __call__(self) -> datetime:
        return self.now


@pytest.fixture(autouse=True)
def no_network(monkeypatch: pytest.MonkeyPatch) -> None:
    def deny(*args: object, **kwargs: object) -> object:
        raise AssertionError("network access attempted")

    monkeypatch.setattr(socket, "socket", deny)
    monkeypatch.setattr(socket, "create_connection", deny)


def http_error(url: str, code: int) -> urllib.error.HTTPError:
    return urllib.error.HTTPError(url, code, "x", Message(), io.BytesIO(b"{}"))


class FakeResponse:
    def __init__(self, status: int, body: bytes) -> None:
        self.status = status
        self._body = io.BytesIO(body)

    def read(self, amount: int) -> bytes:
        return self._body.read(amount)

    def close(self) -> None:
        return None


class FakeVertex:
    """Fake Vertex endpoint backed by the S07 fixture agent scripts."""

    def __init__(
        self, usage: Callable[[], BudgetUsage], scenarios: Path | None = None
    ) -> None:
        self.fixture = FixtureAgentModel(
            load_scenarios() if scenarios is None else load_scenarios(scenarios)
        )
        self.local = threading.local()
        self.embedder = HashedEmbedder(DIMENSION)
        self.requests: list[tuple[str, dict[str, object]]] = []
        self.usage_at_send: list[BudgetUsage] = []
        self.usage = usage
        self.generate_override: Callable[[], object] | None = None
        self.embed_status = 200
        self.lock = threading.Lock()

    def __call__(self, request: urllib.request.Request, timeout: float) -> FakeResponse:
        assert request.get_header("Authorization") == "Bearer " + TOKEN
        url = urlsplit(request.full_url)
        assert (
            url.scheme == "https"
            and url.hostname == "us-central1-aiplatform.googleapis.com"
        )
        data = request.data
        assert isinstance(data, bytes)
        body = json.loads(data)
        with self.lock:
            self.requests.append((url.path, body))
            self.usage_at_send.append(self.usage())
        if url.path.endswith(":predict"):
            if self.embed_status != 200:
                raise http_error(request.full_url, self.embed_status)
            text = body["instances"][0]["content"]
            values = list(self.embedder.embed(text))
            payload: dict[str, object] = {
                "predictions": [
                    {
                        "embeddings": {
                            "values": values,
                            "statistics": {
                                "token_count": len(text) // 8 + 1,
                                "truncated": False,
                            },
                        }
                    }
                ]
            }
            return FakeResponse(200, json.dumps(payload).encode())
        assert url.path.endswith(":generateContent")
        if self.generate_override is not None:
            outcome = self.generate_override()
            if isinstance(outcome, int):
                raise http_error(request.full_url, outcome)
            return FakeResponse(200, json.dumps(outcome).encode())
        current: ModelRequest = self.local.current
        assert body["systemInstruction"] == {
            "parts": [{"text": current.trusted_instructions}]
        }
        assert body["contents"] == [
            {"role": "user", "parts": [{"text": current.untrusted_input}]}
        ]
        assert body["generationConfig"]["maxOutputTokens"] == current.max_output_tokens
        try:
            reply = self.fixture.complete(current)
        except ModelUnavailable:
            raise http_error(request.full_url, 503) from None
        except RuntimeError:
            raise http_error(request.full_url, 500) from None
        result: dict[str, object] = {
            "candidates": [
                {
                    "content": {"role": "model", "parts": [{"text": reply.text}]},
                    "finishReason": "STOP",
                }
            ],
            "usageMetadata": {
                "promptTokenCount": len(data) // 8,
                "candidatesTokenCount": min(
                    len(reply.text) // 4 + 1, current.max_output_tokens
                ),
            },
            "responseId": "resp-fake",
        }
        return FakeResponse(200, json.dumps(result).encode())


class LiveEnv:
    def __init__(
        self,
        tmp: Path,
        *,
        budget: BudgetUsage = BUDGET,
        providers: tuple[str, ...] = ("vertex_ai",),
        scenarios: Path | None = None,
    ) -> None:
        self.tmp = tmp
        tmp.mkdir(parents=True, exist_ok=True)
        self.key = Ed25519PrivateKey.generate()
        raw = self.key.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        )
        self.anchor = TrustAnchor(raw)
        self.store_path = tmp / "live-control.db"
        self.store = SqliteLiveControlStore.initialize(
            self.store_path, trust_anchor=self.anchor.key_id, now="2026-11-19T00:00:00Z"
        )
        self.record = tmp / "record.json"
        self.envelope = live_admin.create_record(
            self.store,
            self.key,
            live_admin.fixture_directories(),
            tenant=TENANT,
            admin="adam",
            record_id="rec-live-1",
            providers=list(providers),
            budget=budget,
            not_before=NOW - timedelta(hours=1),
            expires_at=NOW + timedelta(hours=12),
            origin="test-console",
            now=NOW,
        )
        self.record.write_bytes(self.envelope)
        self.clock = Clock()
        self.secrets: dict[str, str] = {
            "GCP_ACCESS_TOKEN": TOKEN,
            APPROVAL_MAC_KEY: MAC_CANARY + secret_tokens.token_urlsafe(32),
        }
        self.vertex = FakeVertex(
            lambda: SqliteLiveControlStore(self.store_path).usage(TENANT), scenarios
        )
        self.db = tmp / "workflows.sqlite3"

    def config(self, **extra: str) -> dict[str, str]:
        values = {
            "TRACK2_MODE": "live",
            "TRACK2_LIVE_TENANT": TENANT,
            "TRACK2_LIVE_RUN_ID": "run-live-1",
            "TRACK2_LIVE_PROVIDERS": "vertex_ai",
            "TRACK2_LIVE_AUTHORIZATION_PATH": str(self.record),
            "TRACK2_LIVE_CONTROL_STORE_PATH": str(self.store_path),
            "TRACK2_LIVE_ADMIN_PUBLIC_KEY": self.anchor.public_key.hex(),
            "TRACK2_VERTEX_PROJECT": "track2-synthetic",
            "TRACK2_VERTEX_LOCATION": "us-central1",
            "TRACK2_VERTEX_MODEL": "gemini-3.5-flash",
            "TRACK2_VERTEX_EMBEDDING_LOCATION": "us-central1",
            "TRACK2_VERTEX_EMBEDDING_MODEL": "gemini-embedding-001",
            "TRACK2_VERTEX_EMBEDDING_DIMENSION": str(DIMENSION),
        }
        values.update(extra)
        return {k: v for k, v in values.items() if v != "<absent>"}

    def compose(self, **extra: str) -> LiveOrchestrationRuntime:
        return self.compose_traced(None, **extra)

    def compose_traced(
        self, tracer: Tracer | None, **extra: str
    ) -> LiveOrchestrationRuntime:
        runtime = compose_live_orchestration_runtime(
            self.db,
            config=self.config(**extra),
            secrets=EnvironmentSecrets(self.secrets),
            clock=self.clock,
            opener=self.vertex,
            budgets=RELAXED_TIMEOUTS,
            tracer=tracer,
        )
        original = runtime.model.complete

        def spy(request: ModelRequest) -> ModelReply:
            self.vertex.local.current = request
            return original(request)

        runtime.model.complete = spy  # type: ignore[method-assign]
        return runtime

    def usage(self, run: str | None = None) -> BudgetUsage:
        return SqliteLiveControlStore(self.store_path).usage(TENANT, run)

    def events(self) -> list[tuple[str, str]]:
        return [
            (r.event, r.reason)
            for r in SqliteLiveControlStore(self.store_path).audit_events(TENANT)
        ]


@pytest.fixture
def live(tmp_path: Path) -> LiveEnv:
    return LiveEnv(tmp_path)


def submit(
    runtime: LiveOrchestrationRuntime, scenario_id: str, scenarios: Path | None = None
) -> str:
    loaded = load_scenarios() if scenarios is None else load_scenarios(scenarios)
    signal = dict(loaded.get(scenario_id).signal)
    IntakeSignal.parse(signal)
    key = IdempotencyRequest(
        "key-" + scenario_id, request_hash("POST", "/v1/signals", signal)
    )
    principal = runtime.security.verifier.authenticate(
        "Bearer local-fixture.svc-signal-a"
    )
    result = runtime.security.operations.submit_signal(principal, signal, key)
    return str(result.payload["workflow_id"])


@pytest.fixture
def runtime(live: LiveEnv) -> Iterator[LiveOrchestrationRuntime]:
    rt = live.compose()
    yield rt
    rt.close()


# --- LR-01 happy path through PLANNED in live mode --------------------------------


def test_lr01_live_orchestration_reaches_planned_with_every_call_reserved(
    live: LiveEnv, runtime: LiveOrchestrationRuntime
) -> None:
    ingest_calls = [p for p, _ in live.vertex.requests if p.endswith(":predict")]
    assert ingest_calls and sum(a[3] for a in runtime.ingest.accepted) == len(
        ingest_calls
    )
    workflow_id = submit(runtime, "happy-payments")
    result = runtime.orchestrator.advance(TENANT, workflow_id)
    assert result.outcome is RunOutcome.PLANNED, result
    assert (
        runtime.mode is Mode.LIVE
        and runtime.model.model_label == "vertex-ai:gemini-3.5-flash"
    )
    steps = runtime.service.agent_steps(TENANT, workflow_id)
    assert [s.agent_role for s in steps] == ["triage", "context", "planning"]
    assert {s.model_label for s in steps} == {"vertex-ai:gemini-3.5-flash"}
    audit = runtime.service.audit(TENANT, workflow_id)
    assert audit and all(e.mode == "live" for e in audit)
    generate = [p for p, _ in live.vertex.requests if p.endswith(":generateContent")]
    embeds = [p for p, _ in live.vertex.requests if p.endswith(":predict")]
    used = live.usage()
    assert used.model_calls == len(generate) and used.embedding_calls == len(embeds)
    assert used == live.usage("run-live-1")
    # Every physical request was preceded by its own durable reservation.
    for index, before in enumerate(live.vertex.usage_at_send):
        assert before.model_calls + before.embedding_calls == index + 1
    assert ("live_runtime_composed", "vertex_ai") in live.events()


def test_lr01b_resolver_selects_live_only_for_configured_vertex(live: LiveEnv) -> None:
    assert resolve_runtime_mode(live.config(), clock=live.clock) is Mode.LIVE
    bare = {
        k: v for k, v in live.config().items() if not k.startswith("TRACK2_VERTEX_")
    }
    with pytest.raises(LiveModeRefused) as refused:
        resolve_runtime_mode(bare, clock=live.clock)
    assert refused.value.reason == "live_adapters_unavailable"
    with pytest.raises(LiveModeRefused) as invalid:
        resolve_runtime_mode(
            live.config(TRACK2_VERTEX_MODEL="gemini-3.1-pro-preview"), clock=live.clock
        )
    assert invalid.value.reason == "live_config_invalid"
    assert resolve_runtime_mode({}) is Mode.DETERMINISTIC


# --- LR-02..LR-05 live faults escalate with the live label (DM-04) -----------------


def _escalated(
    live: LiveEnv,
    runtime: LiveOrchestrationRuntime,
    reason: AuditReason | None,
    scenario: str = "happy-payments",
) -> None:
    workflow_id = submit(runtime, scenario)
    result = runtime.orchestrator.advance(TENANT, workflow_id)
    assert result.state is WorkflowState.ESCALATED, result
    if reason is not None:
        assert result.reason is reason, result
    assert all(e.mode == "live" for e in runtime.service.audit(TENANT, workflow_id))


def test_lr02_transient_provider_fault_retries_once_with_a_new_reservation(
    live: LiveEnv, runtime: LiveOrchestrationRuntime, monkeypatch: pytest.MonkeyPatch
) -> None:
    from track2 import orchestrator

    pauses: list[float] = []
    monkeypatch.setattr("track2.orchestrator.time.sleep", pauses.append)
    live.vertex.generate_override = lambda: 503
    before = live.usage().model_calls
    _escalated(live, runtime, AuditReason.LIVE_PROVIDER_FAILED)
    generate = [p for p, _ in live.vertex.requests if p.endswith(":generateContent")]
    assert len(generate) == 2  # the single bounded retry
    assert live.usage().model_calls - before == 2  # each attempt reserved
    assert ("live_provider_failed", "provider_unavailable") in live.events()
    assert pauses.count(orchestrator.LIVE_RETRY_BACKOFF_SECONDS) == 1


def test_lr22_transport_timeout_escalates_without_retry(
    live: LiveEnv, runtime: LiveOrchestrationRuntime
) -> None:
    def timeout() -> object:
        raise TimeoutError("synthetic connection timeout")

    live.vertex.generate_override = timeout
    before = live.usage().model_calls
    _escalated(live, runtime, AuditReason.AGENT_TIMEOUT)
    assert live.usage().model_calls - before == 1
    assert ("live_provider_failed", "provider_transport_timeout") in live.events()


def test_lr21_tenant_binding_precedes_all_embedding_io(
    live: LiveEnv, runtime: LiveOrchestrationRuntime
) -> None:
    from track2.rag import RetrievalUnavailable, load_corpus

    foreign = tuple(
        doc for doc in load_corpus().documents if doc["tenant_id"] == "tenant-b"
    )
    assert foreign
    assert not runtime.index.documents("tenant-b")
    before = live.usage()
    request_count = len(live.vertex.requests)
    assert runtime.knowledge.ingest(foreign).accepted == ()
    with pytest.raises(RetrievalUnavailable):
        runtime.knowledge.context(
            "tenant-b", frozenset({"public"}), "foreign tenant query"
        )
    assert len(live.vertex.requests) == request_count
    assert live.usage() == before


def test_lr03_permanent_provider_fault_escalates_live_provider_failed(
    live: LiveEnv, runtime: LiveOrchestrationRuntime
) -> None:
    live.vertex.generate_override = lambda: 400
    _escalated(live, runtime, AuditReason.LIVE_PROVIDER_FAILED)
    assert ("live_provider_failed", "provider_rejected") in live.events()


def test_lr03b_malformed_or_blocked_output_escalates(
    live: LiveEnv, runtime: LiveOrchestrationRuntime
) -> None:
    live.vertex.generate_override = lambda: {
        "candidates": [
            {
                "content": {"role": "model", "parts": [{"text": "{}"}]},
                "finishReason": "SAFETY",
            }
        ],
        "usageMetadata": {"promptTokenCount": 1, "candidatesTokenCount": 1},
    }
    _escalated(live, runtime, AuditReason.LIVE_PROVIDER_FAILED)
    assert ("live_provider_failed", "provider_blocked") in live.events()


def test_lr04_budget_exhaustion_escalates_and_stops_requests(tmp_path: Path) -> None:
    probe = LiveEnv(tmp_path / "probe")
    rt = probe.compose()
    rt.close()
    embeds = probe.usage().embedding_calls
    live = LiveEnv(
        tmp_path / "tight",
        budget=BudgetUsage(
            model_calls=1,
            input_tokens=2_000_000,
            output_tokens=200_000,
            embedding_calls=embeds + 3,
        ),
    )
    runtime = live.compose()
    try:
        workflow_id = submit(runtime, "happy-payments")
        result = runtime.orchestrator.advance(TENANT, workflow_id)
        assert result.state is WorkflowState.ESCALATED
        assert result.reason is AuditReason.LIVE_BUDGET_EXHAUSTED, result
        assert live.usage().model_calls == 1
        generate = [
            p for p, _ in live.vertex.requests if p.endswith(":generateContent")
        ]
        assert len(generate) == 1
        assert ("live_authorization_refused", "live_budget_exhausted") in live.events()
    finally:
        runtime.close()


def test_lr05_revocation_mid_run_escalates_live_authorization_invalid(
    live: LiveEnv, runtime: LiveOrchestrationRuntime
) -> None:
    live.record.write_bytes(
        live_admin.revoke_record(
            SqliteLiveControlStore(live.store_path),
            live.key,
            live_admin.fixture_directories(),
            live.envelope,
            admin="adam",
            origin="test-console",
            now=NOW,
        )
    )
    before = len(live.vertex.requests)
    _escalated(live, runtime, AuditReason.LIVE_AUTHORIZATION_INVALID)
    assert ("live_authorization_refused", "live_authorization_revoked") in live.events()
    assert len(live.vertex.requests) == before  # no unauthorized provider call


def test_lr05b_expiry_between_submission_and_model_call_escalates(
    live: LiveEnv, runtime: LiveOrchestrationRuntime
) -> None:
    workflow_id = submit(runtime, "happy-payments")
    before = len(live.vertex.requests)
    live.clock.now = NOW + timedelta(hours=12, seconds=1)  # record expired
    result = runtime.orchestrator.advance(TENANT, workflow_id)
    assert result.state is WorkflowState.ESCALATED
    assert result.reason is AuditReason.LIVE_AUTHORIZATION_INVALID
    assert len(live.vertex.requests) == before  # no provider call after expiry
    assert ("live_authorization_refused", "live_authorization_expired") in live.events()


def test_lr05c_credential_rejection_mid_run_escalates_and_latches(
    live: LiveEnv, runtime: LiveOrchestrationRuntime
) -> None:
    live.vertex.generate_override = lambda: 401
    _escalated(live, runtime, AuditReason.LIVE_PROVIDER_FAILED)
    count = len(live.vertex.requests)
    live.vertex.generate_override = None
    _escalated(
        live, runtime, AuditReason.LIVE_PROVIDER_FAILED, "scn07-schema-invalid-plan"
    )
    assert ("live_provider_failed", "live_credential_rejected") in live.events()
    assert len(live.vertex.requests) == count  # latched: no further requests


# --- LR-06 composition refusals, no hidden fallback --------------------------------


@pytest.mark.parametrize(
    ("change", "secret", "reason"),
    [
        ({}, None, "live_credential_missing"),
        ({}, "bad token!", "live_credential_malformed"),
        ({"TRACK2_VERTEX_PROJECT": "<absent>"}, TOKEN, "live_config_missing"),
        ({"TRACK2_VERTEX_EMBEDDING_DIMENSION": "abc"}, TOKEN, "live_config_invalid"),
        ({"TRACK2_VERTEX_MODEL": "gemini-2.5-flash"}, TOKEN, "live_config_invalid"),
        ({"TRACK2_LIVE_RUN_ID": "<absent>"}, TOKEN, "live_config_missing"),
        ({"TRACK2_MODE": "deterministic"}, TOKEN, "live_config_invalid"),
        ({"TRACK2_LIVE_TENANT": "tenant-b"}, TOKEN, "live_authorization_wrong_tenant"),
    ],
)
def test_lr06_composition_refusals_make_no_provider_request(
    live: LiveEnv, change: dict[str, str], secret: str | None, reason: str
) -> None:
    if secret is None:
        live.secrets.pop("GCP_ACCESS_TOKEN")
    else:
        live.secrets["GCP_ACCESS_TOKEN"] = secret
    with pytest.raises(LiveModeRefused) as refused:
        live.compose(**change)
    assert refused.value.reason == reason
    assert live.vertex.requests == [] and live.usage() == BudgetUsage()


def test_lr06b_power_automate_live_runtime_still_unavailable(tmp_path: Path) -> None:
    live = LiveEnv(tmp_path, providers=("power_automate", "vertex_ai"))
    with pytest.raises(LiveModeRefused) as refused:
        live.compose(
            TRACK2_LIVE_PROVIDERS="power_automate,vertex_ai",
            TRACK2_LIVE_INVENTORY_PATH=str(tmp_path / "none.json"),
        )
    assert refused.value.reason in {
        "live_authorization_missing",
        "live_adapters_unavailable",
    }
    assert live.vertex.requests == []


def test_lr09_ingest_failure_refuses_without_deterministic_substitute(
    live: LiveEnv, monkeypatch: pytest.MonkeyPatch
) -> None:
    def forbidden(*args: object, **kwargs: object) -> None:
        raise AssertionError("deterministic substitute constructed in live composition")

    monkeypatch.setattr(HashedEmbedder, "__init__", forbidden)
    monkeypatch.setattr(FixtureAgentModel, "__init__", forbidden)
    live.vertex.embed_status = 500
    with pytest.raises(LiveModeRefused) as refused:
        compose_live_orchestration_runtime(
            live.db,
            config=live.config(),
            secrets=EnvironmentSecrets(live.secrets),
            clock=live.clock,
            opener=live.vertex,
        )
    assert refused.value.reason == "live_provider_failed"
    assert ("live_mode_refused", "live_provider_failed") in live.events()
    assert len(live.vertex.requests) == 1 and live.usage().embedding_calls == 1


# --- LR-07, LR-08 secrets and mode labels -------------------------------------------


def test_lr07_canaries_absent_everywhere(
    live: LiveEnv, runtime: LiveOrchestrationRuntime
) -> None:
    workflow_id = submit(runtime, "happy-payments")
    runtime.orchestrator.advance(TENANT, workflow_id)
    for url_path, body in live.vertex.requests:
        assert TOKEN not in json.dumps(body) and TOKEN not in url_path  # header only
    for file in (live.db, live.store_path):
        assert TOKEN.encode() not in file.read_bytes()
    for obj in (runtime, runtime.model, runtime.embedder, runtime.authority.gate):
        assert TOKEN not in repr(obj)
    for step in runtime.service.agent_steps(TENANT, workflow_id):
        assert TOKEN not in json.dumps(step.output, default=str)


def test_lr08_cost_basis_is_live_unpriced(tmp_path: Path) -> None:
    from opentelemetry.sdk.metrics import MeterProvider
    from opentelemetry.sdk.metrics.export import InMemoryMetricReader

    reader = InMemoryMetricReader()
    meters = MeterProvider(metric_readers=[reader])
    live = LiveEnv(tmp_path)
    runtime = compose_live_orchestration_runtime(
        live.db,
        config=live.config(),
        secrets=EnvironmentSecrets(live.secrets),
        clock=live.clock,
        opener=live.vertex,
        meter=meters.get_meter("t"),
    )
    original = runtime.model.complete

    def spy(request: ModelRequest) -> ModelReply:
        live.vertex.local.current = request
        return original(request)

    runtime.model.complete = spy  # type: ignore[method-assign]
    try:
        runtime.orchestrator.advance(TENANT, submit(runtime, "happy-payments"))
    finally:
        runtime.close()
    data = reader.get_metrics_data()
    assert data is not None
    bases = {
        dict(p.attributes or {}).get("track2.cost_basis")
        for rm in data.resource_metrics
        for sm in rm.scope_metrics
        for m in sm.metrics
        if m.name == "track2.agent.cost.estimate"
        for p in m.data.data_points
    }
    assert bases == {"live-unpriced"}
    meters.shutdown()


# --- LR-10 provider boundary and deterministic isolation -----------------------------


def test_lr10_only_composition_imports_live_adapters() -> None:
    import ast

    for path in SRC.rglob("*.py"):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        names = {
            n.module or "" for n in ast.walk(tree) if isinstance(n, ast.ImportFrom)
        }
        names |= {
            a.name for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names
        }
        if any(n.startswith("track2.adapters.live") for n in names):
            relative = path.relative_to(SRC).as_posix()
            assert relative == "composition.py" or relative.startswith(
                "adapters/live/"
            ), relative
        if path.parent.name == "live":
            assert not any(
                n.startswith(
                    ("google", "vertexai", "requests", "httpx", "openai", "azure")
                )
                for n in names
            ), path.name


def test_lr10b_deterministic_composition_never_imports_live_adapters(
    tmp_path: Path,
) -> None:
    code = (
        "import sys; from pathlib import Path\n"
        "from track2.composition import compose_orchestration_runtime\n"
        f"rt = compose_orchestration_runtime(Path(r'{tmp_path / 'd.sqlite3'}'))\n"
        "rt.close()\n"
        "print(sorted(m for m in sys.modules if m.startswith('track2.adapters.live')))\n"
    )
    out = subprocess.run(
        [sys.executable, "-c", code],
        capture_output=True,
        text=True,
        env={
            "PYTHONPATH": str(ROOT / "src"),
            "SYSTEMROOT": __import__("os").environ.get("SYSTEMROOT", ""),
        },
        check=True,
    )
    assert out.stdout.strip() == "[]"


def test_lr11_policy_dispatch_and_callbacks_still_refuse_live(tmp_path: Path) -> None:
    with pytest.raises(ValueError):
        compose_orchestration_runtime(tmp_path / "o.db", mode=Mode.LIVE)
    with pytest.raises(ValueError):
        compose_policy_runtime(tmp_path / "p.db", mode=Mode.LIVE)
    with pytest.raises(ValueError):
        compose_dispatch_runtime(tmp_path / "d.db", tmp_path / "l.db", mode=Mode.LIVE)
    with pytest.raises(ValueError):
        CallbackIntake(object(), mode=Mode.LIVE)  # type: ignore[arg-type]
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
    # S10-C3: the live transport exists, but the shipped live flow binding
    # table is empty and pinned, and only the composition root imports it.
    from track2.power_automate import LIVE_FLOW_ALLOWLIST

    assert dict(LIVE_FLOW_ALLOWLIST) == {}


# --- LR-12 restart and recomposition accounting -----------------------------------


def test_lr12_recomposition_preserves_run_and_tenant_usage(live: LiveEnv) -> None:
    first = live.compose()
    first.close()
    after_first = live.usage()
    second = live.compose()  # same server-owned run ID, fresh process state
    second.close()
    after_second = live.usage()
    assert after_second.embedding_calls == 2 * after_first.embedding_calls
    assert live.usage("run-live-1") == after_second
    third = live.compose(TRACK2_LIVE_RUN_ID="run-live-2")
    third.close()
    assert live.usage("run-live-2").embedding_calls == after_first.embedding_calls
    assert live.usage().embedding_calls == 3 * after_first.embedding_calls


def test_lr12b_run_ceiling_survives_recomposition(live: LiveEnv) -> None:
    probe = live.compose()
    probe.close()
    per = live.usage().embedding_calls
    limits = {
        "TRACK2_LIVE_RUN_MAX_MODEL_CALLS": "5",
        "TRACK2_LIVE_RUN_MAX_INPUT_TOKENS": "2000000",
        "TRACK2_LIVE_RUN_MAX_OUTPUT_TOKENS": "200000",
        "TRACK2_LIVE_RUN_MAX_EMBEDDING_CALLS": str(per + per // 2),
        "TRACK2_LIVE_RUN_MAX_FLOW_CALLS": "0",
    }
    with pytest.raises(LiveModeRefused) as refused:
        live.compose(**limits)  # same run ID: earlier ingestion still counts
    assert refused.value.reason == "live_budget_exhausted"


# --- LR-13 provider-output injection stays contained ---------------------------------


def test_lr13_hostile_planning_output_is_rejected(
    live: LiveEnv, runtime: LiveOrchestrationRuntime
) -> None:
    workflow_id = submit(runtime, "scn07-schema-invalid-plan")
    result = runtime.orchestrator.advance(TENANT, workflow_id)
    assert result.state is WorkflowState.ESCALATED
    assert result.reason is AuditReason.AGENT_INVALID_OUTPUT
    assert {
        s.model_label for s in runtime.service.agent_steps(TENANT, workflow_id)
    } == {"vertex-ai:gemini-3.5-flash"}


# --- LR-14 .. LR-20 (Step 135.1) live policy, approvals, typed reasons ---------------
#
# The live runtime now composes the accepted S08 policy stage and approval
# service, labelled live. The fake Vertex endpoint answers with the S08
# fixture scripts (including the advisory Risk/Policy replies). Approvers are
# SYNTHETIC local fixture identities (HD-5), not evidence of independent
# human approval.


@pytest.fixture
def policy_live(tmp_path: Path) -> LiveEnv:
    return LiveEnv(tmp_path, scenarios=S08_SCENARIOS)


@pytest.fixture
def prt(policy_live: LiveEnv) -> Iterator[LiveOrchestrationRuntime]:
    rt = policy_live.compose()
    yield rt
    rt.close()


def planned(rt: LiveOrchestrationRuntime, scenario_id: str) -> str:
    workflow_id = submit(rt, scenario_id, S08_SCENARIOS)
    result = rt.orchestrator.advance(TENANT, workflow_id)
    assert result.outcome is RunOutcome.PLANNED, result
    return workflow_id


def awaiting(rt: LiveOrchestrationRuntime, scenario_id: str = "s08-restart") -> str:
    workflow_id = planned(rt, scenario_id)
    result = rt.policy.evaluate(TENANT, workflow_id)
    assert result.state is WorkflowState.AWAITING_APPROVAL, result
    return workflow_id


def binding(
    rt: LiveOrchestrationRuntime, workflow_id: str, decision: str = "approve"
) -> dict[str, object]:
    _, record = rt.service.current_decision(TENANT, workflow_id)
    assert record is not None
    return {
        "decision": decision,
        "plan_hash": record.plan_hash,
        "workflow_version": record.plan_version,
        "steps": [step.binding().as_record() for step in record.steps],
    }


_KEYS = iter(range(10**6))


def call(
    rt: LiveOrchestrationRuntime,
    method: str,
    path: str,
    handle: str,
    body: object = None,
) -> tuple[int, dict[str, object]]:
    data = b"" if body is None else json.dumps(body).encode()
    environ: dict[str, object] = {
        "REQUEST_METHOD": method,
        "PATH_INFO": path,
        "QUERY_STRING": "",
        "CONTENT_LENGTH": str(len(data)) if data else "",
        "CONTENT_TYPE": "application/json" if data else "",
        "wsgi.input": io.BytesIO(data),
        "HTTP_AUTHORIZATION": f"Bearer local-fixture.{handle}",
    }
    if method == "POST":
        environ["HTTP_IDEMPOTENCY_KEY"] = f"lr-key-{next(_KEYS):08d}"
    captured: list[str] = []

    def start(status: str, headers: list[tuple[str, str]], exc: object = None) -> None:
        captured.append(status)

    chunks = rt.security.api(environ, start)  # type: ignore[arg-type]
    return int(captured[0].split(" ")[0]), json.loads(b"".join(chunks))


def decide(
    rt: LiveOrchestrationRuntime,
    workflow_id: str,
    handle: str,
    body: dict[str, object] | None = None,
) -> tuple[int, dict[str, object]]:
    return call(
        rt,
        "POST",
        f"/v1/workflows/{workflow_id}/approvals",
        handle,
        body if body is not None else binding(rt, workflow_id),
    )


def state(rt: LiveOrchestrationRuntime, workflow_id: str) -> WorkflowState:
    return rt.service.get(TENANT, workflow_id).state


def generate_count(live: LiveEnv) -> int:
    return sum(1 for p, _ in live.vertex.requests if p.endswith(":generateContent"))


def test_lr14_live_workflow_reaches_awaiting_approval_through_policy(
    policy_live: LiveEnv, prt: LiveOrchestrationRuntime
) -> None:
    workflow_id = awaiting(prt)
    steps = prt.service.agent_steps(TENANT, workflow_id)
    assert [s.agent_role for s in steps] == [
        "triage",
        "context",
        "planning",
        "risk_policy",
    ]
    assert all(s.outcome is AgentStepOutcome.ACCEPTED for s in steps)
    assert {s.model_label for s in steps} == {"vertex-ai:gemini-3.5-flash"}
    snapshot, decision = prt.service.current_decision(TENANT, workflow_id)
    assert decision is not None and snapshot.state is WorkflowState.AWAITING_APPROVAL
    # The application decides: the deterministic engine and fixture rules.
    assert decision.outcome.value == "approval_required"
    assert decision.required_approvals == 1 and decision.mode is Mode.LIVE
    assert prt.signer.verify_decision(decision)
    assert prt.approvals.verify_stored(TENANT, workflow_id) is None
    audit = prt.service.audit(TENANT, workflow_id)
    assert audit and all(e.mode == "live" for e in audit)
    assert prt.service.approvals(TENANT, workflow_id) == ()  # not approved yet
    # Every generation request (four agents) was authorized and reserved.
    assert generate_count(policy_live) >= 4
    assert policy_live.usage().model_calls == generate_count(policy_live)


def test_lr14b_normal_policy_outcomes_in_live_mode(
    prt: LiveOrchestrationRuntime,
) -> None:
    workflow_id = planned(prt, "s08-no-action")
    result = prt.policy.evaluate(TENANT, workflow_id)
    assert result.state is WorkflowState.CLOSED_NO_ACTION
    workflow_id = planned(prt, "s08-sandbox-target")
    result = prt.policy.evaluate(TENANT, workflow_id)
    assert result.state is WorkflowState.ESCALATED
    assert result.reason is AuditReason.POLICY_TARGET_REJECTED
    assert prt.service.approvals(TENANT, workflow_id) == ()


def test_lr15_live_independent_human_approval_lifecycle(
    prt: LiveOrchestrationRuntime,
) -> None:
    workflow_id = awaiting(prt)
    status, payload = decide(prt, workflow_id, "avery")
    assert status == 200, payload
    assert payload["mode"] == "live"
    assert state(prt, workflow_id) is WorkflowState.APPROVED
    (record,) = prt.service.approvals(TENANT, workflow_id)
    assert record.approver_id == "avery" and record.mode is Mode.LIVE
    assert prt.signer.verify_approval(record)
    granted = prt.service.audit(TENANT, workflow_id)[-1]
    assert (granted.actor_kind, granted.actor_id) == (
        ActorKind.APPROVAL,
        "approval-service",
    )
    # No dispatch is composed in the live runtime (C3): no intent is created.
    assert not hasattr(prt, "dispatcher")
    with prt.service.store.transaction() as tx:
        assert tx.intent_for(TENANT, workflow_id) is None
    # High risk still needs two distinct approvers; one rejection rejects.
    high = awaiting(prt, "s08-rollback")
    assert decide(prt, high, "avery")[0] == 200
    assert state(prt, high) is WorkflowState.AWAITING_APPROVAL
    assert decide(prt, high, "avery")[1].get("reason") == "approval_duplicate"
    assert decide(prt, high, "ari")[0] == 200
    assert state(prt, high) is WorkflowState.APPROVED
    rejected = awaiting(prt, "s08-scale")
    assert decide(prt, rejected, "ari", binding(prt, rejected, "reject"))[0] == 200
    assert state(prt, rejected) is WorkflowState.REJECTED


@pytest.mark.parametrize(
    ("handle", "status", "reason"),
    [
        ("svc-worker-a", 403, "human_only_operation"),
        ("svc-signal-a", 403, "human_only_operation"),
        ("svc-callback-a", 403, "human_only_operation"),
        ("alice", 403, "permission_not_granted"),
        ("adam", 403, "permission_not_granted"),
        ("abel", 403, "separation_of_duties_conflict"),
        ("vera", 403, "permission_not_granted"),
    ],
)
def test_lr16_live_approval_role_restrictions_hold(
    prt: LiveOrchestrationRuntime, handle: str, status: int, reason: str
) -> None:
    workflow_id = awaiting(prt)
    got, payload = decide(prt, workflow_id, handle)
    assert (got, payload["reason"]) == (status, reason)
    assert state(prt, workflow_id) is WorkflowState.AWAITING_APPROVAL
    assert prt.service.approvals(TENANT, workflow_id) == ()


def test_lr16b_live_self_cross_tenant_and_unauthenticated_approvals_fail_closed(
    prt: LiveOrchestrationRuntime,
) -> None:
    workflow_id = awaiting(prt)
    prt.participation.record(TENANT, workflow_id, submitted_by="avery")
    status, payload = decide(prt, workflow_id, "avery")
    assert (status, payload["reason"]) == (403, "approver_not_independent")
    status, payload = decide(prt, workflow_id, "bree")  # tenant-b approver
    assert (status, payload) == (404, {"error": "not_found", "mode": "live"})
    for handle in ("mallory", "alice-expired", "unregistered"):
        assert decide(prt, workflow_id, handle)[0] == 401
    assert state(prt, workflow_id) is WorkflowState.AWAITING_APPROVAL
    assert prt.service.approvals(TENANT, workflow_id) == ()
    refused = [
        e
        for e in prt.service.audit(TENANT, workflow_id)
        if e.event_type is AuditEventType.APPROVAL_REFUSED
    ]
    assert refused and all(e.mode == "live" for e in refused)
    assert decide(prt, workflow_id, "ari")[0] == 200  # an independent approver can


def test_lr16c_live_approval_binding_and_expiry_enforced(
    policy_live: LiveEnv, prt: LiveOrchestrationRuntime
) -> None:
    workflow_id = awaiting(prt)
    body = binding(prt, workflow_id)
    for wrong in (
        {**body, "plan_hash": "0" * 64},
        {**body, "workflow_version": int(str(body["workflow_version"])) + 1},
    ):
        status, payload = decide(prt, workflow_id, "avery", wrong)
        assert (status, payload["reason"]) == (409, "approval_binding_mismatch")
    assert prt.service.approvals(TENANT, workflow_id) == ()
    policy_live.clock.now = NOW + timedelta(hours=4, seconds=1)  # TTL is 4 hours
    status, payload = decide(prt, workflow_id, "avery", body)
    assert (status, payload["reason"]) == (409, "approval_expired")
    assert state(prt, workflow_id) is WorkflowState.EXPIRED
    assert prt.service.approvals(TENANT, workflow_id) == ()


@pytest.mark.parametrize(
    ("scenario_id", "reason"),
    [
        ("s08-advisory-forged", AuditReason.AGENT_FORGED_AUTHORITY),
        ("s08-advisory-lower-risk", AuditReason.AGENT_FORGED_AUTHORITY),
        ("s08-advisory-approved-field", AuditReason.AGENT_FORGED_AUTHORITY),
        ("s08-advisory-invalid", AuditReason.AGENT_INVALID_OUTPUT),
        ("s08-advisory-escalate", AuditReason.ADVISORY_ESCALATION),
    ],
)
def test_lr17_provider_output_cannot_bypass_policy_or_approval(
    prt: LiveOrchestrationRuntime, scenario_id: str, reason: AuditReason
) -> None:
    workflow_id = planned(prt, scenario_id)
    result = prt.policy.evaluate(TENANT, workflow_id)
    assert (result.state, result.reason) == (WorkflowState.ESCALATED, reason)
    assert prt.service.approvals(TENANT, workflow_id) == ()
    status, payload = decide(prt, workflow_id, "avery")
    assert status == 409 and payload["reason"] == "approval_not_pending"
    assert state(prt, workflow_id) is WorkflowState.ESCALATED


def _span_reasons(exporter: object, name: str) -> list[object]:
    return [
        dict(s.attributes or {}).get("track2.reason")
        for s in exporter.get_finished_spans()  # type: ignore[attr-defined]
        if s.name == name
    ]


@pytest.mark.parametrize(
    ("fault", "reason", "live_event"),
    [
        (
            "provider",
            "live_provider_failed",
            ("live_provider_failed", "provider_rejected"),
        ),
        (
            "revoked",
            "live_authorization_invalid",
            ("live_authorization_refused", "live_authorization_revoked"),
        ),
    ],
)
def test_lr18_live_advisory_failure_keeps_typed_reason_everywhere(
    tmp_path: Path, fault: str, reason: str, live_event: tuple[str, str]
) -> None:
    from opentelemetry.sdk.trace import TracerProvider
    from opentelemetry.sdk.trace.export import SimpleSpanProcessor
    from opentelemetry.sdk.trace.export.in_memory_span_exporter import (
        InMemorySpanExporter,
    )

    exporter = InMemorySpanExporter()
    provider = TracerProvider()
    provider.add_span_processor(SimpleSpanProcessor(exporter))
    live = LiveEnv(tmp_path, scenarios=S08_SCENARIOS)
    rt = live.compose_traced(provider.get_tracer("t"))
    try:
        workflow_id = planned(rt, "s08-restart")
        before = generate_count(live)
        if fault == "provider":
            live.vertex.generate_override = lambda: 400
        else:
            live.record.write_bytes(
                live_admin.revoke_record(
                    SqliteLiveControlStore(live.store_path),
                    live.key,
                    live_admin.fixture_directories(),
                    live.envelope,
                    admin="adam",
                    origin="test-console",
                    now=NOW,
                )
            )
        result = rt.policy.evaluate(TENANT, workflow_id)
        assert result.state is WorkflowState.ESCALATED
        assert result.reason is AuditReason(reason)
        advisory = rt.service.agent_steps(TENANT, workflow_id)[-1]
        assert advisory.agent_role == "risk_policy"
        assert (advisory.outcome, advisory.reason) == (
            AgentStepOutcome.FAILED,
            AuditReason(reason),
        )
        failed = [
            e
            for e in rt.service.audit(TENANT, workflow_id)
            if e.event_type is AuditEventType.AGENT_STEP_FAILED
        ]
        assert [e.reason for e in failed] == [AuditReason(reason)]
        assert all(e.mode == "live" for e in rt.service.audit(TENANT, workflow_id))
        assert reason in _span_reasons(exporter, "agent.step")
        assert live_event in live.events()
        assert rt.service.approvals(TENANT, workflow_id) == ()
        expected = 1 if fault == "provider" else 0  # revoked: no provider call
        assert generate_count(live) - before == expected
    finally:
        rt.close()
        provider.shutdown()


def test_lr19_typed_durable_reasons_for_orchestration_faults(
    tmp_path: Path,
) -> None:
    live = LiveEnv(tmp_path / "a")
    rt = live.compose()
    try:
        live.vertex.generate_override = lambda: 400
        workflow_id = submit(rt, "happy-payments")
        result = rt.orchestrator.advance(TENANT, workflow_id)
        assert result.reason is AuditReason.LIVE_PROVIDER_FAILED
        (step,) = rt.service.agent_steps(TENANT, workflow_id)
        assert (step.outcome, step.reason) == (
            AgentStepOutcome.FAILED,
            AuditReason.LIVE_PROVIDER_FAILED,
        )
        audit = rt.service.audit(TENANT, workflow_id)
        assert audit[-1].reason is AuditReason.LIVE_PROVIDER_FAILED
        assert audit[-1].workflow_event is not None
        assert audit[-1].workflow_event.value == "escalate"
        # Sanitized: only the fixed code, never provider bodies or secrets.
        text = repr(audit) + repr(step)
        assert TOKEN not in text and "provider_rejected" not in text
    finally:
        rt.close()


def test_lr20_live_policy_canaries_and_deterministic_behaviour(
    tmp_path: Path, policy_live: LiveEnv, prt: LiveOrchestrationRuntime
) -> None:
    workflow_id = awaiting(prt)
    assert decide(prt, workflow_id, "avery")[0] == 200
    mac_key = policy_live.secrets[APPROVAL_MAC_KEY]
    dumped = json.dumps(
        [repr(e) for e in prt.service.audit(TENANT, workflow_id)]
        + [repr(a) for a in prt.service.approvals(TENANT, workflow_id)]
        + [repr(prt.service.current_decision(TENANT, workflow_id))]
    )
    assert mac_key not in dumped and MAC_CANARY not in dumped and TOKEN not in dumped
    assert all(mac_key not in json.dumps(b) for _, b in policy_live.vertex.requests)
    # Deterministic policy and approvals are unchanged by the live labels.
    det = compose_policy_runtime(tmp_path / "det.sqlite3", clock=Clock())
    try:
        scenario = det.orchestration.scenarios.get("s08-restart")
        signal = dict(scenario.signal)
        key = IdempotencyRequest(
            "key-det-s08", request_hash("POST", "/v1/signals", signal)
        )
        principal = det.security.verifier.authenticate(
            "Bearer local-fixture.svc-signal-a"
        )
        det_id = str(
            det.security.operations.submit_signal(principal, signal, key).payload[
                "workflow_id"
            ]
        )
        det.orchestration.orchestrator.advance(TENANT, det_id)
        assert det.policy.evaluate(TENANT, det_id).state is (
            WorkflowState.AWAITING_APPROVAL
        )
        _, decision = det.service.current_decision(TENANT, det_id)
        assert decision is not None and decision.mode is Mode.DETERMINISTIC
        assert all(e.mode == "deterministic" for e in det.service.audit(TENANT, det_id))
    finally:
        det.close()


def test_lr20b_missing_approval_key_refuses_live_composition(live: LiveEnv) -> None:
    live.secrets.pop(APPROVAL_MAC_KEY)
    with pytest.raises(LiveModeRefused) as refused:
        live.compose()
    assert refused.value.reason == "live_config_missing"
    assert live.vertex.requests == [] and live.usage() == BudgetUsage()
    assert ("live_mode_refused", "live_config_missing") in live.events()


# --- LR-23 .. LR-26 (S10-C3) governed live dispatch composition --------------------
#
# DETERMINISTIC — FAKE PROVIDER TRANSPORTS — NOT LIVE. The PAL cases in
# ``test_s10_power_automate_live.py`` cover the transport and dispatch gates;
# these cases cover composition, mode selection, and isolation.

PA_URL = (
    "https://prod-01.lr.synthetic.invalid/workflows/w/triggers/manual/paths/invoke"
    "?api-version=2016-06-01&sig=CANARYlrSig0001"
)
PA_TOKEN = "synthetic-CANARY-lr-flow-token-01"


def dispatch_env(tmp: Path) -> LiveEnv:
    env = LiveEnv(
        tmp,
        budget=BudgetUsage(
            model_calls=60,
            input_tokens=2_000_000,
            output_tokens=200_000,
            embedding_calls=200,
            flow_calls=5,
        ),
        providers=("power_automate", "vertex_ai"),
        scenarios=S08_SCENARIOS,
    )
    inventory = tmp / "inventory.json"
    inventory.write_bytes(
        live_admin.sign_inventory(
            env.store,
            env.key,
            live_admin.fixture_directories(),
            {
                "tenant_id": TENANT,
                "source": "synthetic-lr-inventory",
                "as_of": "2026-11-19T11:00:00Z",
                "max_age_seconds": 21600,
                "records": [
                    {
                        "resource_id": "svc-a-web",
                        "owner_tenant_id": TENANT,
                        "resource_type": "service",
                        "environment": "production",
                        "version": 3,
                        "as_of": "2026-11-19T10:30:00Z",
                    }
                ],
            },
            admin="adam",
            origin="test-console",
            now=NOW,
        )
    )
    env.secrets["PA_FLOW_URL__LR"] = PA_URL
    env.secrets["PA_FLOW_TOKEN__LR"] = PA_TOKEN
    return env


def dispatch_config(env: LiveEnv, **extra: str) -> dict[str, str]:
    values = {
        "TRACK2_LIVE_PROVIDERS": "power_automate,vertex_ai",
        "TRACK2_LIVE_INVENTORY_PATH": str(env.tmp / "inventory.json"),
    }
    values.update(extra)
    return env.config(**values)


def test_lr23_resolver_selects_live_for_both_providers_only_when_complete(
    tmp_path: Path,
) -> None:
    env = dispatch_env(tmp_path)
    assert resolve_runtime_mode(dispatch_config(env), clock=env.clock) is Mode.LIVE
    bare = {
        k: v
        for k, v in dispatch_config(env).items()
        if not k.startswith("TRACK2_VERTEX_")
    }
    with pytest.raises(LiveModeRefused) as no_vertex:
        resolve_runtime_mode(bare, clock=env.clock)
    assert no_vertex.value.reason == "live_adapters_unavailable"
    with pytest.raises(LiveModeRefused) as no_inventory:
        resolve_runtime_mode(
            dispatch_config(env, TRACK2_LIVE_INVENTORY_PATH="<absent>"), clock=env.clock
        )
    assert no_inventory.value.reason == "live_inventory_unvalidated"


@pytest.mark.parametrize(
    ("change", "reason"),
    [
        ({"TRACK2_MODE": "<absent>"}, "live_config_invalid"),
        ({"TRACK2_LIVE_PROVIDERS": "vertex_ai"}, "live_adapters_unavailable"),
        ({"TRACK2_LIVE_INVENTORY_PATH": "<absent>"}, "live_inventory_unvalidated"),
        ({"TRACK2_LIVE_TENANT": "tenant-b"}, "live_authorization_wrong_tenant"),
        ({"TRACK2_VERTEX_MODEL": "<absent>"}, "live_config_missing"),
    ],
)
def test_lr24_live_dispatch_refusals_make_no_provider_request(
    tmp_path: Path, change: dict[str, str], reason: str
) -> None:
    from track2.composition import compose_live_dispatch_runtime

    env = dispatch_env(tmp_path)
    flows: list[object] = []

    def receiver(request: urllib.request.Request, timeout: float) -> FakeResponse:
        flows.append(request)
        return FakeResponse(500, b"")

    with pytest.raises(LiveModeRefused) as refused:
        compose_live_dispatch_runtime(
            env.db,
            config=dispatch_config(env, **change),
            secrets=EnvironmentSecrets(env.secrets),
            clock=env.clock,
            opener=env.vertex,
            flow_opener=receiver,
        )
    assert refused.value.reason == reason
    assert env.vertex.requests == [] and flows == []
    assert env.usage() == BudgetUsage()


def test_lr25_live_dispatch_runtime_composes_no_deterministic_substitute(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from track2.adapters.power_automate_simulator import SimulatedFlowTransport
    from track2.composition import compose_live_dispatch_runtime

    env = dispatch_env(tmp_path)

    def forbidden(*args: object, **kwargs: object) -> None:
        raise AssertionError("deterministic substitute constructed in live dispatch")

    for cls in (HashedEmbedder, FixtureAgentModel, SimulatedFlowTransport):
        monkeypatch.setattr(cls, "__init__", forbidden)
    runtime = compose_live_dispatch_runtime(
        env.db,
        config=dispatch_config(env),
        secrets=EnvironmentSecrets(env.secrets),
        clock=env.clock,
        opener=env.vertex,
    )
    try:
        assert runtime.mode is Mode.LIVE and runtime.callbacks is None
        assert type(runtime.transport).__name__ == "HttpsFlowTransport"
        assert dict(runtime.allowlist._bindings) == {}
        assert runtime.orchestration.mode is Mode.LIVE
    finally:
        runtime.close()
    events = env.events()
    assert ("live_runtime_composed", "vertex_ai") in events
    assert ("live_runtime_composed", "power_automate") in events


def test_lr26_vertex_and_microsoft_credentials_stay_isolated(tmp_path: Path) -> None:
    from track2.composition import compose_live_dispatch_runtime
    from track2.power_automate import LiveFlowAllowlist, LiveFlowBinding
    from track2.power_automate import live_flow_fingerprint as pin

    env = dispatch_env(tmp_path)
    binding = LiveFlowBinding(
        "restart_service", "lr-restart-v1", "1", "LR", "lr.synthetic.invalid", 5.0
    )
    flows = LiveFlowAllowlist(
        {"restart_service": binding}, pin({"restart_service": binding.as_record()})
    )
    seen: list[urllib.request.Request] = []

    def receiver(request: urllib.request.Request, timeout: float) -> FakeResponse:
        seen.append(request)
        data = request.data
        assert isinstance(data, bytes)
        body = json.loads(data)
        ack = {
            "schema": "track2.pa-ack.v1",
            "dispatch_ref": body["dispatch_ref"],
            "status": "succeeded",
        }
        return FakeResponse(200, json.dumps(ack).encode())

    runtime = compose_live_dispatch_runtime(
        env.db,
        config=dispatch_config(env),
        secrets=EnvironmentSecrets(env.secrets),
        clock=env.clock,
        opener=env.vertex,
        flow_opener=receiver,
        live_allowlist=flows,
        budgets=RELAXED_TIMEOUTS,
    )
    original = runtime.orchestration.model.complete

    def spy(request: ModelRequest) -> ModelReply:
        env.vertex.local.current = request
        return original(request)

    runtime.orchestration.model.complete = spy  # type: ignore[method-assign]
    try:
        workflow_id = submit(runtime.orchestration, "s08-restart", S08_SCENARIOS)
        runtime.orchestration.orchestrator.advance(TENANT, workflow_id)
        runtime.orchestration.policy.evaluate(TENANT, workflow_id)
        assert decide(runtime.orchestration, workflow_id, "avery")[0] == 200
        outcome = runtime.dispatcher.dispatch(TENANT, workflow_id)
    finally:
        runtime.close()
    assert outcome.state is WorkflowState.VERIFYING and len(seen) == 1
    (sent,) = seen
    flow_headers = json.dumps(sent.header_items()) + sent.full_url
    assert TOKEN not in flow_headers and TOKEN not in repr(sent.data)
    assert sent.get_header("Authorization") is None
    for _, body in env.vertex.requests:
        text = json.dumps(body)
        assert PA_TOKEN not in text and "CANARYlrSig" not in text
    for file in (env.db, env.store_path):
        for canary in (PA_TOKEN, "CANARYlrSig", TOKEN):
            assert canary.encode() not in file.read_bytes()
