"""S10 live-gate reviewer demonstration (S10-C3).

DETERMINISTIC — FAKE PROVIDER TRANSPORTS — NOT LIVE (evidence class E3).

Step 2 of the two-command demonstration::

    python scripts/live_demo_fixtures.py --out EVIDENCE/s10-live-demo-fixtures
    python -m track2.live_demo --fixtures EVIDENCE/s10-live-demo-fixtures

Step 1 (out-of-band, outside the runtime package) writes SYNTHETIC signed
authorization records, a signed inventory snapshot, a fresh live-control
store, and the PUBLIC key, then discards the transient private key. This
module holds no signing authority: it only verifies.

Every scenario composes the real governed live dispatch runtime
(``compose_live_dispatch_runtime``): the C1 live gate and control store, the
validated inventory, the S07 orchestrator with the live Vertex adapters, the
S08 policy and approval services, the S09 dispatcher, and the live HTTPS flow
transport. Only the two HTTPS openers are replaced: a fake Vertex endpoint
that answers with the reviewed S08 fixture agent scripts, and a fake flow
receiver with a request ledger. Sockets are blocked for the whole run, so no
external request can leave the process. The security decisions shown are
the application's own; nothing here hardcodes an outcome. Approvers are
SYNTHETIC local fixture identities (HD-5), not proof of independent human
approval.

The result (``EVIDENCE/s10-live-gate-demo.json``) holds only sanitized codes
and counts: no workflow IDs, keys, tokens, URLs, digests, or timestamps, so
two runs produce byte-identical files.

``--live`` is the separately gated live entry (E4, never run in S10). It
reads server configuration and secrets from the process environment only
(process-scoped injection, HD-3), refuses without full C1 authority, and writes
only ``EVIDENCE/s10-live-<run_id>.json``.
"""

from __future__ import annotations

import argparse
import io
import json
import os
import secrets as secret_tokens
import shutil
import socket
import sys
import tempfile
import threading
import urllib.error
import urllib.request
from collections.abc import Callable, Iterator, Mapping
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import UTC, datetime
from email.message import Message
from pathlib import Path
from urllib.parse import urlsplit

from track2.action_dispatch import CallbackIntake
from track2.composition import (
    S08_SCENARIOS,
    LiveDispatchRuntime,
    LiveModeRefused,
    compose_live_dispatch_runtime,
    deterministic_now,
    fake_provider_embedder,
    fake_provider_model,
    mapping_secrets,
    scenario_set,
    with_approval_key,
)
from track2.contracts import Mode
from track2.identity import is_identifier
from track2.live_authorization import LiveRefusal
from track2.operations import OperationUnavailable
from track2.ports import ModelReply, ModelRequest, ModelUnavailable, SecretsPort
from track2.power_automate import (
    LIVE_FLOW_ALLOWLIST,
    LiveFlowAllowlist,
    LiveFlowBinding,
    live_flow_fingerprint,
)
from track2.workflow import (
    IdempotencyRequest,
    InvalidTransition,
    request_hash,
)

BANNER = "DETERMINISTIC — FAKE PROVIDER TRANSPORTS — NOT LIVE"
SCHEMA = "track2.s10-live-gate-demo.v1"
DEFAULT_FIXTURES = Path("EVIDENCE") / "s10-live-demo-fixtures"
DEFAULT_OUT = Path("EVIDENCE") / "s10-live-gate-demo.json"
LIVE_EVIDENCE_DIR = Path("EVIDENCE")
TENANT = "tenant-a"
RUN_ID = "run-demo-1"
DIMENSION = 768
DEMO_HOST_SUFFIX = "flows.demo.invalid"
DEMO_FLOW = LiveFlowBinding(
    action="restart_service",
    flow_id="demo-restart-service-v1",
    flow_version="1",
    alias="DEMO_RESTART",
    host_suffix=DEMO_HOST_SUFFIX,
    timeout_seconds=5.0,
)
"""SYNTHETIC demo-only live binding (never part of the shipped live table)."""
DEMO_URL = (
    "https://prod-00.flows.demo.invalid/workflows/demo0001/triggers/manual/paths/"
    "invoke?api-version=2016-06-01&sp=%2Ftriggers%2Fmanual%2Frun&sv=1.0"
    "&sig=synthetic-demo-signature-not-a-secret"
)
DEMO_FLOW_TOKEN = "synthetic-demo-flow-token-not-a-secret"
DEMO_VERTEX_TOKEN = "synthetic.demo-vertex-token-not-a-secret"
RELAXED_TIMEOUTS: dict[str, dict[str, object]] = {
    role: {"timeout_seconds": 30.0}
    for role in ("triage", "context", "planning", "risk_policy", "verification")
}


def demo_allowlist() -> LiveFlowAllowlist:
    """A synthetic live allowlist with one demo binding (trusted demo code)."""
    bindings = {DEMO_FLOW.action: DEMO_FLOW}
    pin = live_flow_fingerprint({k: v.as_record() for k, v in bindings.items()})
    return LiveFlowAllowlist(bindings, pin)


# --- network block -------------------------------------------------------------


@contextmanager
def sockets_blocked() -> Iterator[None]:
    """Refuse every socket creation for the duration (no external request)."""

    def deny(*args: object, **kwargs: object) -> object:
        raise OSError("network access blocked in the deterministic demonstration")

    saved = socket.socket, socket.create_connection
    socket.socket = deny  # type: ignore[assignment, misc]
    socket.create_connection = deny  # type: ignore[assignment]
    try:
        yield
    finally:
        socket.socket, socket.create_connection = saved  # type: ignore[misc]


# --- fake provider transports -------------------------------------------------------


class _Reply:
    def __init__(self, status: int, body: bytes) -> None:
        self.status = status
        self._body = io.BytesIO(body)

    def read(self, amount: int) -> bytes:
        return self._body.read(amount)

    def close(self) -> None:
        return None


def _http_error(url: str, code: int) -> urllib.error.HTTPError:
    return urllib.error.HTTPError(url, code, "fake", Message(), io.BytesIO(b"{}"))


class FakeVertex:
    """Fake Vertex endpoint answering with the reviewed S08 fixture scripts."""

    def __init__(self) -> None:
        self._fixture = fake_provider_model(S08_SCENARIOS)
        self._embedder = fake_provider_embedder(DIMENSION)
        self.local = threading.local()
        self.requests = 0
        self._lock = threading.Lock()

    def __call__(self, request: urllib.request.Request, timeout: float) -> _Reply:
        url = urlsplit(request.full_url)
        data = request.data
        assert isinstance(data, bytes)
        body = json.loads(data)
        with self._lock:
            self.requests += 1
        if url.path.endswith(":predict"):
            text = body["instances"][0]["content"]
            payload = {
                "predictions": [
                    {
                        "embeddings": {
                            "values": list(self._embedder.embed(text)),
                            "statistics": {
                                "token_count": len(text) // 8 + 1,
                                "truncated": False,
                            },
                        }
                    }
                ]
            }
            return _Reply(200, json.dumps(payload).encode())
        current: ModelRequest = self.local.current
        try:
            reply = self._fixture.complete(current)
        except ModelUnavailable:
            raise _http_error(request.full_url, 503) from None
        except RuntimeError:
            raise _http_error(request.full_url, 500) from None
        result = {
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
            "responseId": "fake-demo-response",
        }
        return _Reply(200, json.dumps(result).encode())

    def bind(self, runtime: LiveDispatchRuntime) -> None:
        """Let the fake endpoint see which agent request it is answering."""
        model = runtime.orchestration.model
        original = model.complete

        def spy(request: ModelRequest) -> ModelReply:
            self.local.current = request
            return original(request)

        model.complete = spy  # type: ignore[method-assign]


@dataclass
class FakeFlowReceiver:
    """Fake Power Automate trigger with a request ledger (no real effect)."""

    behaviour: str = "ack"
    ledger: list[dict[str, object]] = field(default_factory=list)

    def __call__(self, request: urllib.request.Request, timeout: float) -> _Reply:
        url = urlsplit(request.full_url)
        data = request.data
        assert isinstance(data, bytes)
        envelope = json.loads(data)
        headers = {k.lower(): v for k, v in request.header_items()}
        self.ledger.append(
            {
                "host_in_reviewed_domain": url.hostname is not None
                and url.hostname.endswith("." + DEMO_HOST_SUFFIX),
                "signature_in_query_only": "sig=" in url.query,
                "authorization_header_sent": "authorization" in headers,
                "flow_token_header_sent": "x-track2-flow-token" in headers,
                "envelope_mode": envelope.get("mode"),
                "envelope_bytes_within_4k": len(data) <= 4096,
            }
        )
        if self.behaviour == "timeout":
            raise TimeoutError("fake receiver deadline")
        if self.behaviour == "unavailable":
            raise _http_error(request.full_url, 503)
        ack = {
            "schema": "track2.pa-ack.v1",
            "dispatch_ref": envelope["dispatch_ref"],
            "status": "succeeded",
            "provider_run_id": "fake-run-0001",
        }
        return _Reply(200, json.dumps(ack).encode())


# --- the demo world -------------------------------------------------------------------


class _Clock:
    def __init__(self) -> None:
        self.now = deterministic_now()

    def __call__(self) -> datetime:
        return self.now


@dataclass
class World:
    """One scenario's private copy of the synthetic signed material."""

    fixtures: Path
    root: Path
    public_key: str
    vertex: FakeVertex = field(default_factory=FakeVertex)
    receiver: FakeFlowReceiver = field(default_factory=FakeFlowReceiver)

    @property
    def record(self) -> Path:
        return self.root / "record.json"

    @property
    def inventory(self) -> Path:
        return self.root / "inventory.json"

    def install(self, name: str) -> None:
        """Replace the configured record with another prepared document."""
        shutil.copyfile(self.fixtures / name, self.record)

    def config(self, **extra: str) -> dict[str, str]:
        values = {
            "TRACK2_MODE": "live",
            "TRACK2_LIVE_TENANT": TENANT,
            "TRACK2_LIVE_RUN_ID": RUN_ID,
            "TRACK2_LIVE_PROVIDERS": "power_automate,vertex_ai",
            "TRACK2_LIVE_AUTHORIZATION_PATH": str(self.record),
            "TRACK2_LIVE_CONTROL_STORE_PATH": str(self.root / "live-control.db"),
            "TRACK2_LIVE_ADMIN_PUBLIC_KEY": self.public_key,
            "TRACK2_LIVE_INVENTORY_PATH": str(self.inventory),
            "TRACK2_VERTEX_PROJECT": "track2-synthetic-demo",
            "TRACK2_VERTEX_LOCATION": "us-central1",
            "TRACK2_VERTEX_MODEL": "gemini-3.5-flash",
            "TRACK2_VERTEX_EMBEDDING_LOCATION": "us-central1",
            "TRACK2_VERTEX_EMBEDDING_MODEL": "gemini-embedding-001",
            "TRACK2_VERTEX_EMBEDDING_DIMENSION": str(DIMENSION),
        }
        values.update(extra)
        return {k: v for k, v in values.items() if v != "<absent>"}

    def secrets(self) -> SecretsPort:
        return mapping_secrets(
            with_approval_key(
                {
                    "GCP_ACCESS_TOKEN": DEMO_VERTEX_TOKEN,
                    DEMO_FLOW.url_secret: DEMO_URL,
                    DEMO_FLOW.token_secret: DEMO_FLOW_TOKEN,
                },
                "synthetic-demo-mac-" + secret_tokens.token_urlsafe(32),
            )
        )

    def compose(
        self,
        *,
        allowlist: LiveFlowAllowlist | None = None,
        extra: Mapping[str, str] | None = None,
    ) -> LiveDispatchRuntime:
        runtime = compose_live_dispatch_runtime(
            self.root / "workflows.sqlite3",
            config=self.config(**dict(extra or {})),
            secrets=self.secrets(),
            clock=_Clock(),
            opener=self.vertex,
            flow_opener=self.receiver,
            live_allowlist=allowlist,
            budgets=RELAXED_TIMEOUTS,
        )
        self.vertex.bind(runtime)
        return runtime


def _submit(runtime: LiveDispatchRuntime, scenario_id: str) -> str:
    signal = dict(scenario_set(S08_SCENARIOS).get(scenario_id).signal)
    key = IdempotencyRequest(
        "demo-" + scenario_id, request_hash("POST", "/v1/signals", signal)
    )
    principal = runtime.security.verifier.authenticate(
        "Bearer local-fixture.svc-signal-a"
    )
    result = runtime.security.operations.submit_signal(principal, signal, key)
    return str(result.payload["workflow_id"])


def _api(
    runtime: LiveDispatchRuntime, path: str, handle: str, body: object
) -> tuple[int, dict[str, object]]:
    data = json.dumps(body).encode()
    environ: dict[str, object] = {
        "REQUEST_METHOD": "POST",
        "PATH_INFO": path,
        "QUERY_STRING": "",
        "CONTENT_LENGTH": str(len(data)),
        "CONTENT_TYPE": "application/json",
        "wsgi.input": io.BytesIO(data),
        "HTTP_AUTHORIZATION": f"Bearer local-fixture.{handle}",
        "HTTP_IDEMPOTENCY_KEY": "demo-approval-" + path.split("/")[3][-12:],
    }
    captured: list[str] = []

    def start(status: str, headers: list[tuple[str, str]], exc: object = None) -> None:
        captured.append(status)

    chunks = runtime.security.api(environ, start)  # type: ignore[arg-type]
    return int(captured[0].split(" ")[0]), json.loads(b"".join(chunks))


def awaiting(runtime: LiveDispatchRuntime, scenario_id: str) -> str:
    """Drive one S08 scenario through live orchestration and policy."""
    workflow_id = _submit(runtime, scenario_id)
    runtime.orchestration.orchestrator.advance(TENANT, workflow_id)
    runtime.orchestration.policy.evaluate(TENANT, workflow_id)
    return workflow_id


def approve(runtime: LiveDispatchRuntime, workflow_id: str) -> int:
    """One synthetic local fixture approver (HD-5) approves the exact binding."""
    _, record = runtime.service.current_decision(TENANT, workflow_id)
    if record is None:
        return 0
    body = {
        "decision": "approve",
        "plan_hash": record.plan_hash,
        "workflow_version": record.plan_version,
        "steps": [step.binding().as_record() for step in record.steps],
    }
    status, _ = _api(runtime, f"/v1/workflows/{workflow_id}/approvals", "avery", body)
    return status


def approved(runtime: LiveDispatchRuntime, scenario_id: str = "s08-restart") -> str:
    workflow_id = awaiting(runtime, scenario_id)
    approve(runtime, workflow_id)
    return workflow_id


def _flow_calls(runtime: LiveDispatchRuntime) -> int:
    return runtime.orchestration.authority.store.usage(TENANT).flow_calls


# --- scenarios ----------------------------------------------------------------------


Scenario = Callable[[World], dict[str, object]]


def _refused_composition(world: World, **extra: str) -> dict[str, object]:
    try:
        runtime = world.compose(extra=extra)
    except LiveModeRefused as refused:
        return {"composed": False, "refusal": refused.reason}
    runtime.close()
    return {"composed": True, "refusal": None}


def unauthorized_activation(world: World) -> dict[str, object]:
    world.record.unlink()
    missing = _refused_composition(world)
    world.install("record.json")
    implicit = _refused_composition(world, TRACK2_MODE="<absent>")
    return {"record_missing": missing, "mode_not_explicitly_live": implicit}


def invalid_or_replaced_authorization(world: World) -> dict[str, object]:
    raw = world.record.read_bytes()
    world.record.write_bytes(
        raw.replace(b'\\"flow_calls\\":20', b'\\"flow_calls\\":99')
    )
    tampered = _refused_composition(world)
    world.install("record-foreign-key.json")
    foreign = _refused_composition(world)
    return {"budget_edited_after_signing": tampered, "signed_by_unknown_key": foreign}


def tenant_or_provider_mismatch(world: World) -> dict[str, object]:
    tenant = _refused_composition(world, TRACK2_LIVE_TENANT="tenant-b")
    world.install("record-vertex-only.json")
    provider = _refused_composition(world)
    return {"tenant_mismatch": tenant, "power_automate_not_authorized": provider}


def _dispatch(runtime: LiveDispatchRuntime, workflow_id: str) -> dict[str, object]:
    try:
        outcome = runtime.dispatcher.dispatch(TENANT, workflow_id)
    except InvalidTransition:
        return {
            "state": runtime.service.get(TENANT, workflow_id).state.value,
            "reason": "workflow_not_approved",
        }
    audit = runtime.service.audit(TENANT, workflow_id)
    return {
        "state": outcome.state.value,
        "reason": outcome.reason,
        "audit_mode_live": bool(audit) and all(e.mode == "live" for e in audit),
    }


def expired_or_revoked(world: World) -> dict[str, object]:
    world.install("record-expired.json")
    expired = _refused_composition(world)
    world.install("record.json")
    runtime = world.compose(allowlist=demo_allowlist())
    try:
        workflow_id = approved(runtime)
        world.install("record-revoked.json")  # revoked after approval, mid-run
        revoked = _dispatch(runtime, workflow_id)
        revoked["flow_calls_reserved"] = _flow_calls(runtime)
    finally:
        runtime.close()
    return {"expired_at_composition": expired, "revoked_before_dispatch": revoked}


def budget_exhaustion(world: World) -> dict[str, object]:
    limits = {
        "TRACK2_LIVE_RUN_MAX_MODEL_CALLS": "400",
        "TRACK2_LIVE_RUN_MAX_INPUT_TOKENS": "4000000",
        "TRACK2_LIVE_RUN_MAX_OUTPUT_TOKENS": "400000",
        "TRACK2_LIVE_RUN_MAX_EMBEDDING_CALLS": "400",
        "TRACK2_LIVE_RUN_MAX_FLOW_CALLS": "0",
    }
    runtime = world.compose(allowlist=demo_allowlist(), extra=limits)
    try:
        result = _dispatch(runtime, approved(runtime))
        result["flow_calls_reserved"] = _flow_calls(runtime)
    finally:
        runtime.close()
    return {"run_flow_budget_zero": result}


def invalid_inventory(world: World) -> dict[str, object]:
    raw = world.inventory.read_bytes()
    world.inventory.write_bytes(raw.replace(b"svc-a-lab", b"svc-a-lbb"))
    at_composition = _refused_composition(world)
    shutil.copyfile(world.fixtures / "inventory.json", world.inventory)
    runtime = world.compose(allowlist=demo_allowlist())
    try:
        workflow_id = approved(runtime)
        world.inventory.write_bytes(raw.replace(b"svc-a-lab", b"svc-a-lbb"))
        replaced = _dispatch(runtime, workflow_id)
        replaced["flow_calls_reserved"] = _flow_calls(runtime)
    finally:
        runtime.close()
    return {
        "tampered_at_composition": at_composition,
        "replaced_before_dispatch": replaced,
    }


def empty_live_allowlist(world: World) -> dict[str, object]:
    runtime = world.compose()  # the shipped, EMPTY live binding table
    try:
        result = _dispatch(runtime, approved(runtime))
        result["shipped_live_bindings"] = len(LIVE_FLOW_ALLOWLIST)
        result["flow_calls_reserved"] = _flow_calls(runtime)
    finally:
        runtime.close()
    return {"shipped_table": result}


def unapproved_action_or_workflow(world: World) -> dict[str, object]:
    runtime = world.compose(allowlist=demo_allowlist())
    try:
        unbound = _dispatch(runtime, approved(runtime, "s08-scale"))
        pending = _dispatch(runtime, awaiting(runtime, "s08-restart"))
        flow_calls = _flow_calls(runtime)
    finally:
        runtime.close()
    return {
        "action_without_live_binding": unbound,
        "workflow_awaiting_approval": pending,
        "flow_calls_reserved": flow_calls,
    }


def provider_failure_no_fallback(world: World) -> dict[str, object]:
    world.receiver.behaviour = "unavailable"
    runtime = world.compose(allowlist=demo_allowlist())
    try:
        result = _dispatch(runtime, approved(runtime))
        result["flow_calls_reserved"] = _flow_calls(runtime)
        result["transport"] = type(runtime.transport).__name__
        result["simulator_composed"] = hasattr(runtime, "simulator") or (
            type(runtime.transport).__name__ != "HttpsFlowTransport"
        )
    finally:
        runtime.close()
    return {"receiver_503": result}


def ambiguous_outcome_no_retry(world: World) -> dict[str, object]:
    world.receiver.behaviour = "timeout"
    runtime = world.compose(allowlist=demo_allowlist())
    try:
        result = _dispatch(runtime, approved(runtime))
        result["flow_calls_reserved"] = _flow_calls(runtime)
    finally:
        runtime.close()
    return {"receiver_timeout": result}


def live_callback_refused(world: World) -> dict[str, object]:
    runtime = world.compose(allowlist=demo_allowlist())
    try:
        try:
            CallbackIntake(runtime.service, mode=Mode.LIVE)
            intake = "constructed"
        except ValueError:
            intake = "refused"
        principal = runtime.security.verifier.authenticate(
            "Bearer local-fixture.svc-callback-a"
        )
        try:
            runtime.security.operations.report_dispatch_status(
                principal, {"schema": "track2.pa-callback.v1"}
            )
            api = "accepted"
        except OperationUnavailable:
            api = "unavailable"
    finally:
        runtime.close()
    return {
        "live_callback_intake": intake,
        "callback_operation": api,
        "runtime_callbacks": runtime.callbacks,
    }


def permitted_synthetic_dispatch(world: World) -> dict[str, object]:
    runtime = world.compose(allowlist=demo_allowlist())
    try:
        result = _dispatch(runtime, approved(runtime))
        result["flow_calls_reserved"] = _flow_calls(runtime)
    finally:
        runtime.close()
    return {"approved_single_attempt": result, "receiver_view": world.receiver.ledger}


@dataclass(frozen=True)
class Case:
    """One reviewer-visible gate scenario and its expected application result."""

    case_id: str
    gate: str
    run: Scenario
    expected: Mapping[str, object]
    expected_receiver_requests: int


def _refused(reason: str) -> dict[str, object]:
    return {"composed": False, "refusal": reason}


def _escalated(reason: str, flow_calls: int) -> dict[str, object]:
    return {
        "state": "ESCALATED",
        "reason": reason,
        "audit_mode_live": True,
        "flow_calls_reserved": flow_calls,
    }


CASES: tuple[Case, ...] = (
    Case(
        "unauthorized_live_activation",
        "DM-02/SCN-08: live needs explicit server config and a signed record",
        unauthorized_activation,
        {
            "record_missing": _refused(LiveRefusal.MISSING.value),
            "mode_not_explicitly_live": _refused(LiveRefusal.CONFIG_INVALID.value),
        },
        0,
    ),
    Case(
        "invalid_or_replaced_authorization",
        "DM-02: signature binds the grant; unknown signer refused",
        invalid_or_replaced_authorization,
        {
            "budget_edited_after_signing": _refused(
                LiveRefusal.SIGNATURE_INVALID.value
            ),
            "signed_by_unknown_key": _refused(LiveRefusal.TRUST_ANCHOR_MISMATCH.value),
        },
        0,
    ),
    Case(
        "tenant_or_provider_mismatch",
        "DM-02: record binds tenant and provider",
        tenant_or_provider_mismatch,
        {
            "tenant_mismatch": _refused(LiveRefusal.WRONG_TENANT.value),
            "power_automate_not_authorized": _refused(
                LiveRefusal.PROVIDER_NOT_AUTHORIZED.value
            ),
        },
        0,
    ),
    Case(
        "expired_or_revoked_authorization",
        "DM-02: verified at every use (composition and each dispatch point)",
        expired_or_revoked,
        {
            "expired_at_composition": _refused(LiveRefusal.EXPIRED.value),
            "revoked_before_dispatch": _escalated("live_authorization_invalid", 0),
        },
        0,
    ),
    Case(
        "budget_exhaustion",
        "COST-01: durable run budget refuses before any send",
        budget_exhaustion,
        {"run_flow_budget_zero": _escalated("live_budget_exhausted", 0)},
        0,
    ),
    Case(
        "invalid_or_unvalidated_inventory",
        "SEC-02: signed inventory validated at composition and every resolve",
        invalid_inventory,
        {
            "tampered_at_composition": _refused(LiveRefusal.SIGNATURE_INVALID.value),
            "replaced_before_dispatch": {
                "state": "ESCALATED",
                "reason": "approval_target_changed",
                "audit_mode_live": True,
                "flow_calls_reserved": 0,
            },
        },
        0,
    ),
    Case(
        "empty_live_flow_allowlist",
        "PA-03/H.6: shipped live binding table is empty",
        empty_live_allowlist,
        {
            "shipped_table": {
                **_escalated("flow_not_allowlisted", 0),
                "shipped_live_bindings": 0,
            }
        },
        0,
    ),
    Case(
        "unapproved_action_or_workflow",
        "FR-06/PA-01: only approved plans with a reviewed binding dispatch",
        unapproved_action_or_workflow,
        {
            "action_without_live_binding": {
                "state": "ESCALATED",
                "reason": "flow_not_allowlisted",
                "audit_mode_live": True,
            },
            "workflow_awaiting_approval": {
                "state": "AWAITING_APPROVAL",
                "reason": "workflow_not_approved",
            },
            "flow_calls_reserved": 0,
        },
        0,
    ),
    Case(
        "provider_failure_without_fallback",
        "DM-04: live fault escalates; no simulator exists",
        provider_failure_no_fallback,
        {
            "receiver_503": {
                **_escalated("transient_failure", 1),
                "transport": "HttpsFlowTransport",
                "simulator_composed": False,
            }
        },
        1,
    ),
    Case(
        "ambiguous_outcome_without_retry",
        "REL-05: non-idempotent live flow, one attempt, no refund",
        ambiguous_outcome_no_retry,
        {"receiver_timeout": _escalated("timeout", 1)},
        1,
    ),
    Case(
        "live_callback_refusal",
        "PA-02: live callbacks stay refused (sync ack only)",
        live_callback_refused,
        {
            "live_callback_intake": "refused",
            "callback_operation": "unavailable",
            "runtime_callbacks": None,
        },
        0,
    ),
    Case(
        "permitted_synthetic_dispatch",
        "Approved, authorized, validated, reviewed-binding single attempt",
        permitted_synthetic_dispatch,
        {
            "approved_single_attempt": {
                "state": "VERIFYING",
                "reason": None,
                "audit_mode_live": True,
                "flow_calls_reserved": 1,
            },
            "receiver_view": [
                {
                    "host_in_reviewed_domain": True,
                    "signature_in_query_only": True,
                    "authorization_header_sent": False,
                    "flow_token_header_sent": True,
                    "envelope_mode": "live",
                    "envelope_bytes_within_4k": True,
                }
            ],
        },
        1,
    ),
)


def run_demo(fixtures: Path) -> dict[str, object]:
    """Run every scenario against the real live composition (sockets blocked)."""
    manifest = json.loads((fixtures / "manifest.json").read_text(encoding="utf-8"))
    public_key = str(manifest["public_key_hex"])
    results: list[dict[str, object]] = []
    with (
        sockets_blocked(),
        tempfile.TemporaryDirectory(dir=fixtures, prefix="work-") as scratch,
    ):
        for index, case in enumerate(CASES):
            root = Path(scratch) / f"{index:02d}"
            root.mkdir()
            for name in ("live-control.db", "record.json", "inventory.json"):
                shutil.copyfile(fixtures / name, root / name)
            world = World(fixtures, root, public_key)
            observed = case.run(world)
            requests = len(world.receiver.ledger)
            results.append(
                {
                    "id": case.case_id,
                    "gate": case.gate,
                    "expected": dict(case.expected),
                    "observed": observed,
                    "expected_fake_receiver_requests": case.expected_receiver_requests,
                    "fake_receiver_requests": requests,
                    "passed": observed == dict(case.expected)
                    and requests == case.expected_receiver_requests,
                }
            )
    return {
        "schema": SCHEMA,
        "label": BANNER,
        "evidence_class": "E3",
        "mode": "deterministic-demonstration-of-live-gates",
        "provider_transports": "fake (in-process HTTPS openers); sockets blocked",
        "signed_material": "synthetic demo-only (scripts/live_demo_fixtures.py)",
        "approvers": "synthetic local fixture identities (HD-5)",
        "cost_basis": "live-unpriced; no currency computed; no paid call",
        "shipped_live_flow_bindings": len(LIVE_FLOW_ALLOWLIST),
        "excluded_from_output": [
            "workflow identifiers",
            "keys, signatures, digests, tokens, URLs",
            "timestamps and durations",
        ],
        "scenarios": results,
        "fake_receiver_requests_total": sum(
            int(str(r["fake_receiver_requests"])) for r in results
        ),
        "all_passed": all(r["passed"] for r in results),
    }


# --- separately gated live entry (E4; never run in S10) ---------------------------


LIVE_CONFIG_PREFIXES = ("TRACK2_",)


def run_live(
    config: Mapping[str, str],
    secrets: SecretsPort,
    *,
    evidence_dir: Path = LIVE_EVIDENCE_DIR,
    clock: Callable[[], datetime] | None = None,
) -> Path:
    """Compose the governed LIVE runtime and record its composition (E4 only).

    Requires explicit ``TRACK2_MODE=live`` and the full C1 authority (signed
    record for both providers, validated inventory, pinned trust anchor,
    control store). Refuses before any provider request otherwise. The
    reviewed live binding table is the shipped one; nothing here can add a
    binding. Workflow processing, approvals, and dispatch then go through
    the normal authenticated API and operations (see the README E4 runbook).

    Raises:
        LiveModeRefused: Any missing precondition (no output is written).
    """
    if config.get("TRACK2_MODE") != Mode.LIVE.value:
        raise LiveModeRefused("live_config_invalid")
    run_id = config.get("TRACK2_LIVE_RUN_ID", "")
    database = config.get("TRACK2_LIVE_DATABASE_PATH", "")
    if not run_id or not database:
        raise LiveModeRefused("live_config_missing")
    if not is_identifier(run_id) or not evidence_dir.is_dir():
        raise LiveModeRefused("live_config_invalid")
    target = evidence_dir / f"s10-live-{run_id}.json"
    if target.exists():
        raise LiveModeRefused("live_evidence_exists")
    runtime = compose_live_dispatch_runtime(
        Path(database),
        config=config,
        secrets=secrets,
        clock=clock if clock is not None else (lambda: datetime.now(UTC)),
    )
    try:
        evidence = {
            "schema": "track2.s10-live-run.v1",
            "label": "LIVE COMPOSITION RECORD — E4 REQUIRES SEPARATE PROVIDER EVIDENCE",
            "mode": runtime.mode.value,
            "run_id": run_id,
            "providers": list(runtime.orchestration.authority.settings.providers),
            "shipped_live_flow_bindings": len(LIVE_FLOW_ALLOWLIST),
            "composed": True,
        }
    finally:
        runtime.close()
    try:
        with target.open("x", encoding="utf-8") as handle:
            handle.write(json.dumps(evidence, indent=2, sort_keys=True) + "\n")
    except FileExistsError:
        raise LiveModeRefused("live_evidence_exists") from None
    return target


def main(argv: list[str] | None = None) -> int:
    """Command-line entry point."""
    parser = argparse.ArgumentParser(prog="python -m track2.live_demo")
    parser.add_argument("--fixtures", type=Path, default=DEFAULT_FIXTURES)
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT)
    parser.add_argument(
        "--live",
        action="store_true",
        help="separately authorized live E4 entry; never run in S10",
    )
    args = parser.parse_args(argv)
    if args.live:
        values = dict(os.environ)
        config = {k: v for k, v in values.items() if k.startswith(LIVE_CONFIG_PREFIXES)}
        try:
            target = run_live(config, mapping_secrets(values))
        except LiveModeRefused as refused:
            print(f"LIVE refused: {refused.reason}", file=sys.stderr)
            return 2
        print(f"LIVE composition recorded: {target}")
        return 0
    print(BANNER)
    if not (args.fixtures / "manifest.json").is_file():
        print(
            "refused: run 'python scripts/live_demo_fixtures.py --out "
            f"{args.fixtures}' first",
            file=sys.stderr,
        )
        return 2
    result = run_demo(args.fixtures)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(
        json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    for scenario in result["scenarios"]:  # type: ignore[attr-defined]
        mark = "PASS" if scenario["passed"] else "FAIL"
        print(
            f"{mark}  {scenario['id']:<36} "
            f"fake_receiver_requests={scenario['fake_receiver_requests']}"
        )
    print(f"all_passed={result['all_passed']}  wrote {args.out}")
    return 0 if result["all_passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
