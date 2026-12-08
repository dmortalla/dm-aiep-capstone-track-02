"""S10-C1 live authority foundation: DM-02, SCN-08, COST-01 and SEC-06 contributions.

DETERMINISTIC — SYNTHETIC RECORDS AND THROWAWAY KEYS — NO PROVIDER ADAPTER.
Every key here is generated in memory per test; no real record, key,
credential, or provider is used, and sockets are never opened.
"""

from __future__ import annotations

import ast
import base64
import io
import json
import socket
import sqlite3
import sys
import threading
from collections.abc import Iterator, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from opentelemetry.sdk.metrics import MeterProvider
from opentelemetry.sdk.metrics.export import InMemoryMetricReader
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import SimpleSpanProcessor
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter

from track2.adapters.sqlite_live_control import SqliteLiveControlStore
from track2.authorization import Operation, Reason
from track2.composition import (
    LiveModeRefused,
    compose,
    compose_live_authority,
    compose_security,
    resolve_runtime_mode,
)
from track2.contracts import Mode
from track2.live_authorization import (
    AUTHORIZATION_SCHEMA,
    INVENTORY_SCHEMA,
    TELEMETRY_ATTRIBUTES,
    LiveAuthority,
    LiveGate,
    LiveRefusal,
    TrustAnchor,
    canonical_json,
    format_timestamp,
)
from track2.ports import (
    BudgetUsage,
    LiveAuthorizationInvalid,
    LiveBudgetExhausted,
    LiveControlUnavailable,
)
from track2.workflow import AuditReason

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / "src" / "track2"
sys.path.insert(0, str(ROOT / "scripts"))
import live_admin

NOW = datetime(2026, 11, 19, 12, 0, tzinfo=UTC)
TENANT = "tenant-a"
BUDGET = BudgetUsage(
    model_calls=10,
    input_tokens=1000,
    output_tokens=500,
    embedding_calls=5,
    flow_calls=2,
)


class Clock:
    def __init__(self, now: datetime = NOW) -> None:
        self.now = now

    def __call__(self) -> datetime:
        return self.now


def raw_public(key: Ed25519PrivateKey) -> bytes:
    return key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )


@dataclass
class Env:
    tmp: Path
    key: Ed25519PrivateKey
    anchor: TrustAnchor
    store: SqliteLiveControlStore
    clock: Clock
    record_path: Path

    @property
    def store_path(self) -> Path:
        return self.tmp / "live-control.db"

    def create(self, **overrides: object) -> bytes:
        args: dict[str, object] = {
            "tenant": TENANT,
            "admin": "adam",
            "record_id": "rec-a1",
            "providers": ["vertex_ai", "power_automate"],
            "budget": BUDGET,
            "not_before": NOW - timedelta(hours=1),
            "expires_at": NOW + timedelta(hours=24),
            "origin": "test-console",
            "now": NOW,
        }
        args.update(overrides)
        return live_admin.create_record(
            self.store,
            self.key,
            live_admin.fixture_directories(),
            **args,  # type: ignore[arg-type]
        )

    def install(self, envelope: bytes) -> bytes:
        self.record_path.write_bytes(envelope)
        return envelope

    def authority(self) -> LiveAuthority:
        return LiveAuthority(self.anchor, self.store, clock=self.clock)

    def gate(
        self, run_id: str = "run-1", run_limit: BudgetUsage | None = None
    ) -> LiveGate:
        return LiveGate(
            self.authority(),
            self.record_path.read_bytes,
            tenant_id=TENANT,
            run_id=run_id,
            run_limit=run_limit,
        )

    def config(self, **extra: str) -> dict[str, str]:
        values = {
            "TRACK2_MODE": "live",
            "TRACK2_LIVE_TENANT": TENANT,
            "TRACK2_LIVE_RUN_ID": "run-config",
            "TRACK2_LIVE_PROVIDERS": "vertex_ai",
            "TRACK2_LIVE_AUTHORIZATION_PATH": str(self.record_path),
            "TRACK2_LIVE_CONTROL_STORE_PATH": str(self.store_path),
            "TRACK2_LIVE_ADMIN_PUBLIC_KEY": raw_public(self.key).hex(),
        }
        values.update(extra)
        return values

    def events(self) -> list[tuple[str, str]]:
        return [(row.event, row.reason) for row in self.store.audit_events(TENANT)]


@pytest.fixture
def env(tmp_path: Path) -> Env:
    key = Ed25519PrivateKey.generate()
    anchor = TrustAnchor(raw_public(key))
    store = SqliteLiveControlStore.initialize(
        tmp_path / "live-control.db",
        trust_anchor=anchor.key_id,
        now="2026-11-19T00:00:00Z",
    )
    return Env(tmp_path, key, anchor, store, Clock(), tmp_path / "record.json")


@pytest.fixture(autouse=True)
def no_network(monkeypatch: pytest.MonkeyPatch) -> None:
    def deny(*args: object, **kwargs: object) -> object:
        raise AssertionError("network access attempted")

    monkeypatch.setattr(socket, "socket", deny)
    monkeypatch.setattr(socket, "create_connection", deny)


def reason_of(error: pytest.ExceptionInfo[LiveAuthorizationInvalid]) -> str:
    return error.value.reason


def forge(
    env: Env, mutate: Mapping[str, object], key: Ed25519PrivateKey | None = None
) -> bytes:
    """Sign a modified copy of the current record body with ``key``."""
    current = json.loads(json.loads(env.record_path.read_bytes())["payload"])
    current.update(mutate)
    return live_admin.sign_document(key or env.key, AUTHORIZATION_SCHEMA, current)


def edit_payload(envelope: bytes, mutate: Mapping[str, object]) -> bytes:
    """Change the payload without re-signing (tampering)."""
    outer = json.loads(envelope)
    body = json.loads(outer["payload"])
    body.update(mutate)
    outer["payload"] = canonical_json(body)
    return canonical_json(outer).encode("ascii")


# --- LA-01 valid record --------------------------------------------------------


def test_la01_valid_record_verifies_and_reserves(env: Env) -> None:
    env.install(env.create())
    gate = env.gate()
    record = gate.check("vertex_ai")
    assert (record.version, record.tenant_id, record.status) == (1, TENANT, "active")
    assert record.providers == {"vertex_ai", "power_automate"}
    reservation = gate.reserve(
        "vertex_ai", BudgetUsage(model_calls=1, input_tokens=100)
    )
    assert reservation.reservation_id >= 1
    assert env.store.usage(TENANT) == BudgetUsage(model_calls=1, input_tokens=100)
    assert gate.check("power_automate").record_id == "rec-a1"


# --- LA-02..LA-06 refusal boundaries ---------------------------------------------


def test_la02_missing_record_refused_and_audited(env: Env) -> None:
    gate = env.gate()
    with pytest.raises(LiveAuthorizationInvalid) as missing:
        gate.check("vertex_ai")  # record file does not exist
    assert reason_of(missing) == LiveRefusal.MISSING
    assert ("live_authorization_refused", "live_authorization_missing") in env.events()
    with pytest.raises(LiveAuthorizationInvalid) as empty:
        env.authority().verify(None, tenant_id=TENANT)
    assert reason_of(empty) == LiveRefusal.MISSING


@pytest.mark.parametrize(
    ("moment", "reason"),
    [
        (NOW + timedelta(hours=24), LiveRefusal.EXPIRED),
        (NOW + timedelta(days=3), LiveRefusal.EXPIRED),
        (NOW - timedelta(hours=2), LiveRefusal.NOT_YET_VALID),
    ],
)
def test_la03_la04_validity_window(
    env: Env, moment: datetime, reason: LiveRefusal
) -> None:
    env.install(env.create())
    env.clock.now = moment
    with pytest.raises(LiveAuthorizationInvalid) as refused:
        env.gate().check("vertex_ai")
    assert reason_of(refused) == reason


def test_la05_wrong_tenant(env: Env) -> None:
    env.install(env.create())
    with pytest.raises(LiveAuthorizationInvalid) as refused:
        env.authority().verify(env.record_path.read_bytes(), tenant_id="tenant-b")
    assert reason_of(refused) == LiveRefusal.WRONG_TENANT


def test_la06_provider_not_listed(env: Env) -> None:
    env.install(env.create(providers=["vertex_ai"]))
    with pytest.raises(LiveAuthorizationInvalid) as refused:
        env.gate().check("power_automate")
    assert reason_of(refused) == LiveRefusal.PROVIDER_NOT_AUTHORIZED
    with pytest.raises(LiveAuthorizationInvalid):
        env.gate().reserve("power_automate", BudgetUsage(flow_calls=1))
    with pytest.raises(LiveAuthorizationInvalid) as unknown:
        env.gate().reserve("shell", BudgetUsage(model_calls=1))
    assert reason_of(unknown) == LiveRefusal.PROVIDER_NOT_AUTHORIZED
    assert env.store.usage(TENANT) == BudgetUsage()


# --- LA-07..LA-10 integrity ----------------------------------------------------


@pytest.mark.parametrize(
    "mutate",
    [
        {
            "budget": {
                "model_calls": 99999,
                "input_tokens": 1000,
                "output_tokens": 500,
                "embedding_calls": 5,
                "flow_calls": 2,
            }
        },
        {"expires_at": "2026-11-26T11:00:00Z"},
        {"tenant_id": "tenant-b"},
        {"providers": ["vertex_ai"]},
        {"status": "active", "version": 1, "origin": "elsewhere"},
    ],
)
def test_la07_la08_edited_record_fails_signature(
    env: Env, mutate: dict[str, object]
) -> None:
    tampered = edit_payload(env.create(), mutate)
    with pytest.raises(LiveAuthorizationInvalid) as refused:
        env.authority().verify(tampered, tenant_id=TENANT)
    assert reason_of(refused) == LiveRefusal.SIGNATURE_INVALID


def test_la09_foreign_key_refused(env: Env) -> None:
    env.install(env.create())
    other = Ed25519PrivateKey.generate()
    by_other = forge(env, {}, key=other)
    with pytest.raises(LiveAuthorizationInvalid) as named:
        env.authority().verify(by_other, tenant_id=TENANT)
    assert reason_of(named) == LiveRefusal.TRUST_ANCHOR_MISMATCH
    # Claiming the trusted key ID does not help: the signature fails.
    outer = json.loads(by_other)
    outer["key_id"] = env.anchor.key_id
    with pytest.raises(LiveAuthorizationInvalid) as claimed:
        env.authority().verify(canonical_json(outer).encode(), tenant_id=TENANT)
    assert reason_of(claimed) == LiveRefusal.SIGNATURE_INVALID


@pytest.mark.parametrize(
    "signature",
    [
        "",
        "AAAA",
        "A" * 86,
        "!" * 86,
        base64.urlsafe_b64encode(b"\0" * 64).decode()[:86],
    ],
)
def test_la10_garbage_signature(env: Env, signature: str) -> None:
    outer = json.loads(env.create())
    outer["signature"] = signature
    with pytest.raises(LiveAuthorizationInvalid) as refused:
        env.authority().verify(canonical_json(outer).encode(), tenant_id=TENANT)
    assert reason_of(refused) == LiveRefusal.SIGNATURE_INVALID


@pytest.mark.parametrize(
    "mutate",
    [
        {
            "budget": {
                "model_calls": 1.5,
                "input_tokens": 1,
                "output_tokens": 1,
                "embedding_calls": 0,
                "flow_calls": 0,
            }
        },
        {
            "budget": {
                "model_calls": True,
                "input_tokens": 1,
                "output_tokens": 1,
                "embedding_calls": 0,
                "flow_calls": 0,
            }
        },
        {
            "budget": {
                "model_calls": -1,
                "input_tokens": 1,
                "output_tokens": 1,
                "embedding_calls": 0,
                "flow_calls": 0,
            }
        },
        {
            "budget": {
                "model_calls": 10**9,
                "input_tokens": 1,
                "output_tokens": 1,
                "embedding_calls": 0,
                "flow_calls": 0,
            }
        },
        {"budget": {"model_calls": 1}},
        {"providers": ["vertex_ai", "shell"]},
        {"providers": ["vertex_ai", "power_automate"]},
        {"providers": []},
        {"record_id": "Not An Identifier"},
        {"not_before": "2026-11-19 11:00:00"},
        {"status": "suspended"},
        {"control_store_id": "x"},
        {"extra": 1},
        {"version": "1"},
        {"version": 0},
    ],
)
def test_malformed_signed_records_refused(env: Env, mutate: dict[str, object]) -> None:
    env.install(env.create())
    with pytest.raises(LiveAuthorizationInvalid) as refused:
        env.authority().verify(forge(env, mutate), tenant_id=TENANT)
    assert reason_of(refused) in {
        LiveRefusal.MALFORMED,
        LiveRefusal.INCONSISTENT_SUPERSESSION,
    }


def test_ambiguous_serialization_refused(env: Env) -> None:
    envelope = env.create()
    outer = json.loads(envelope)
    body = json.loads(outer["payload"])
    # Non-canonical payload text, validly signed: still refused.
    loose = json.dumps(body, indent=1)
    sig = env.key.sign(AUTHORIZATION_SCHEMA.encode() + b"\x00" + loose.encode())
    outer.update(
        payload=loose, signature=base64.urlsafe_b64encode(sig).decode().rstrip("=")
    )
    with pytest.raises(LiveAuthorizationInvalid) as loose_refused:
        env.authority().verify(canonical_json(outer).encode(), tenant_id=TENANT)
    assert reason_of(loose_refused) == LiveRefusal.MALFORMED
    for raw in (
        envelope.replace(b'"schema":', b'"schema":"x","schema":', 1),
        b'{"a": NaN}',
        b"\xff\xfe",
        b"[1,2]",
        b"x" * 70000,
    ):
        with pytest.raises(LiveAuthorizationInvalid) as refused:
            env.authority().verify(raw, tenant_id=TENANT)
        assert reason_of(refused) == LiveRefusal.MALFORMED


def test_unknown_schemas_refused(env: Env) -> None:
    outer = json.loads(env.create())
    for field, value in (
        ("schema", "track2.signed.v2"),
        ("payload_type", INVENTORY_SCHEMA),
    ):
        changed = dict(outer, **{field: value})
        with pytest.raises(LiveAuthorizationInvalid) as refused:
            env.authority().verify(canonical_json(changed).encode(), tenant_id=TENANT)
        assert reason_of(refused) == LiveRefusal.UNSUPPORTED_SCHEMA
    env.install(env.create(record_id="rec-a2"))
    with pytest.raises(LiveAuthorizationInvalid) as body_schema:
        env.authority().verify(
            forge(env, {"schema": "track2.live-authorization.v2"}), tenant_id=TENANT
        )
    assert reason_of(body_schema) == LiveRefusal.UNSUPPORTED_SCHEMA


def test_lifetime_ceiling(env: Env) -> None:
    with pytest.raises(live_admin.AdminError):
        env.create(expires_at=NOW + timedelta(days=8))
    env.install(env.create())
    with pytest.raises(LiveAuthorizationInvalid) as refused:
        env.authority().verify(
            forge(
                env,
                {"expires_at": "2026-11-27T12:00:00Z", "version": 2, "supersedes": 1},
            ),
            tenant_id=TENANT,
        )
    assert reason_of(refused) == LiveRefusal.LIFETIME_EXCEEDED


# --- LA-11, LA-12 rollback, conflict, supersession, revocation --------------------


def test_refused_successors_do_not_advance_runtime_high_water(env: Env) -> None:
    original = env.install(env.create())
    gate = env.gate()
    cases: tuple[tuple[dict[str, object], LiveRefusal], ...] = (
        (
            {"created_at": format_timestamp(NOW + timedelta(minutes=1))},
            LiveRefusal.MALFORMED,
        ),
        (
            {"providers": ["power_automate"], "record_id": "new-record"},
            LiveRefusal.PROVIDER_NOT_AUTHORIZED,
        ),
        ({}, LiveRefusal.BUDGET_EXHAUSTED),
    )
    for changes, reason in cases:
        env.install(forge(env, {"version": 2, "supersedes": 1, **changes}))
        with pytest.raises(LiveAuthorizationInvalid) as refused:
            gate.reserve("vertex_ai", BudgetUsage(model_calls=100))
        assert refused.value.reason == reason
        current = env.store.latest_version(TENANT, "authorization")
        assert current is not None and current.version == 1
        assert env.store.usage(TENANT) == BudgetUsage()
        env.install(original)
    assert gate.reserve("vertex_ai", BudgetUsage(model_calls=1)).units.model_calls == 1


def test_schema_guard_replaced_with_no_op_refuses(env: Env) -> None:
    env.install(env.create())
    gate = env.gate()
    with sqlite3.connect(env.store_path) as db:
        db.execute("DROP TRIGGER reservations_no_delete")
        db.execute(
            "CREATE TRIGGER reservations_no_delete BEFORE DELETE ON reservations "
            "BEGIN SELECT 1; END"
        )
    with pytest.raises(LiveAuthorizationInvalid) as refused:
        gate.reserve("vertex_ai", BudgetUsage(model_calls=1))
    assert refused.value.reason == LiveRefusal.CONTROL_UNAVAILABLE


def test_expiry_rechecked_inside_reservation_transaction(env: Env) -> None:
    expiry = NOW + timedelta(seconds=1)
    raw = env.create(expires_at=expiry)
    readings = iter((NOW, NOW, expiry))
    authority = LiveAuthority(
        env.anchor, env.store, clock=lambda: next(readings, expiry)
    )
    gate = LiveGate(authority, lambda: raw, tenant_id=TENANT, run_id="run-1")
    with pytest.raises(LiveAuthorizationInvalid) as refused:
        gate.reserve("vertex_ai", BudgetUsage(model_calls=1))
    assert refused.value.reason == LiveRefusal.EXPIRED
    assert env.store.usage(TENANT) == BudgetUsage()


def test_admin_audit_failure_rolls_back_record_registration(
    env: Env, monkeypatch: pytest.MonkeyPatch
) -> None:
    def fail_audit(*args: object) -> int:
        raise sqlite3.OperationalError("synthetic audit failure")

    monkeypatch.setattr(
        SqliteLiveControlStore, "_append_audit", staticmethod(fail_audit)
    )
    with pytest.raises(LiveControlUnavailable):
        env.create()
    assert env.store.latest_version(TENANT, "authorization") is None
    assert env.store.audit_events(TENANT) == ()


def test_la11_rollback_refused(env: Env) -> None:
    first = env.install(env.create())
    env.gate().check("vertex_ai")
    second = env.install(
        live_admin.extend_record(
            env.store,
            env.key,
            live_admin.fixture_directories(),
            first,
            admin="adam",
            expires_at=NOW + timedelta(hours=48),
            origin="test-console",
            now=NOW,
        )
    )
    assert env.gate().check("vertex_ai").version == 2
    with pytest.raises(LiveAuthorizationInvalid) as refused:
        env.authority().verify(first, tenant_id=TENANT)
    assert reason_of(refused) == LiveRefusal.ROLLED_BACK
    assert env.authority().verify(second, tenant_id=TENANT).version == 2


def test_same_version_conflict_refused(env: Env) -> None:
    env.install(env.create())
    env.gate().check("vertex_ai")
    twin = forge(env, {"origin": "other-console"})
    with pytest.raises(LiveAuthorizationInvalid) as refused:
        env.authority().verify(twin, tenant_id=TENANT)
    assert reason_of(refused) == LiveRefusal.CONFLICT


def test_inconsistent_supersession_and_unauthorized_increase(env: Env) -> None:
    env.install(env.create())
    env.gate().check("vertex_ai")
    with pytest.raises(LiveAuthorizationInvalid) as skipped:
        env.authority().verify(
            forge(env, {"version": 3, "supersedes": 1}), tenant_id=TENANT
        )
    assert reason_of(skipped) == LiveRefusal.INCONSISTENT_SUPERSESSION
    # Even a correctly signed successor of the same record ID may not raise
    # the budget, add a provider, or change the admin: that needs a new
    # record ID (create), which the admin tool audits.
    larger = dict(BUDGET.__dict__, model_calls=11)
    attempt = forge(env, {"budget": larger, "version": 2, "supersedes": 1})
    with pytest.raises(LiveAuthorizationInvalid) as refused:
        env.authority().verify(attempt, tenant_id=TENANT)
    assert reason_of(refused) == LiveRefusal.INCONSISTENT_SUPERSESSION


@pytest.mark.parametrize(
    "mutate",
    [
        {
            "providers": ["power_automate", "vertex_ai"],
            "budget": dict(BUDGET.__dict__, flow_calls=3),
        },
        {"authorizing_admin": "ada"},
        {"tenant_id": "tenant-a", "budget": dict(BUDGET.__dict__, embedding_calls=6)},
    ],
)
def test_same_record_successor_cannot_change_grant(
    env: Env, mutate: dict[str, object]
) -> None:
    env.install(env.create())
    env.gate().check("vertex_ai")
    attempt = forge(env, {**mutate, "version": 2, "supersedes": 1})
    with pytest.raises(LiveAuthorizationInvalid) as refused:
        env.authority().verify(attempt, tenant_id=TENANT)
    assert reason_of(refused) == LiveRefusal.INCONSISTENT_SUPERSESSION


def test_la12_revocation(env: Env) -> None:
    first = env.install(env.create())
    env.gate().check("vertex_ai")
    revoked = env.install(
        live_admin.revoke_record(
            env.store,
            env.key,
            live_admin.fixture_directories(),
            first,
            admin="ada",
            origin="test-console",
            now=NOW,
        )
    )
    with pytest.raises(LiveAuthorizationInvalid) as refused:
        env.gate().check("vertex_ai")
    assert reason_of(refused) == LiveRefusal.REVOKED
    env.install(first)  # restoring the older file is a rollback
    with pytest.raises(LiveAuthorizationInvalid) as rolled:
        env.gate().check("vertex_ai")
    assert reason_of(rolled) == LiveRefusal.ROLLED_BACK
    with pytest.raises(live_admin.AdminError):
        live_admin.extend_record(
            env.store,
            env.key,
            live_admin.fixture_directories(),
            revoked,
            admin="adam",
            expires_at=NOW + timedelta(hours=30),
            origin="test-console",
            now=NOW,
        )


def test_la20_replaced_record_takes_effect_at_next_use(env: Env) -> None:
    first = env.install(env.create())
    gate = env.gate()
    gate.reserve("vertex_ai", BudgetUsage(model_calls=1))
    env.install(
        edit_payload(
            first,
            {
                "budget": {
                    "model_calls": 10**4,
                    "input_tokens": 1,
                    "output_tokens": 1,
                    "embedding_calls": 0,
                    "flow_calls": 0,
                }
            },
        )
    )
    with pytest.raises(LiveAuthorizationInvalid) as refused:
        gate.reserve("vertex_ai", BudgetUsage(model_calls=1))
    assert reason_of(refused) == LiveRefusal.SIGNATURE_INVALID
    assert env.store.usage(TENANT) == BudgetUsage(model_calls=1)


# --- LA-15..LA-19 runtime cannot administer; admin authority and audit -----------


def test_la15_no_runtime_principal_may_manage_live_authorization() -> None:
    rt = compose_security()
    handles = [
        "alice",
        "avery",
        "adam",
        "vera",
        "nora",
        "noel",
        "bob",
        "beth",
        "ari",
        "ada",
        "abel",
        "bree",
        "svc-worker-a",
        "svc-agent-a",
        "svc-callback-a",
        "svc-misrole-a",
        "svc-signal-a",
    ]
    for handle in handles:
        principal = rt.verifier.authenticate(f"Bearer local-fixture.{handle}")
        decision = rt.authorizer.authorize(
            principal, Operation.LIVE_AUTHORIZATION_MANAGE
        )
        assert decision.reason is not Reason.ALLOWED, handle
    # Denial is structural (OUT_OF_BAND_OPERATIONS): no role or principal kind
    # can hold the operation, so no runtime path can reach the admin tool.
    assert all(
        rt.authorizer.authorize(
            rt.verifier.authenticate(f"Bearer local-fixture.{h}"),
            "live_authorization.manage",
        ).reason
        in {
            Reason.OUT_OF_BAND_ONLY,
            Reason.HUMAN_ONLY_OPERATION,
            Reason.PERMISSION_NOT_GRANTED,
            Reason.NO_ROLE_IN_TENANT,
            Reason.UNKNOWN_ROLE,
            Reason.ROLE_KIND_MISMATCH,
            Reason.SOD_CONFLICT,
        }
        for h in handles
    )


def test_la16_no_api_route_creates_or_changes_live_authority() -> None:
    rt = compose_security()
    for path in (
        "/v1/live-authorizations",
        "/v1/live/authorize",
        "/v1/mode",
        "/v1/admin/live",
    ):
        body = json.dumps({"mode": "live", "budget": 999}).encode()
        environ = {
            "REQUEST_METHOD": "POST",
            "PATH_INFO": path,
            "CONTENT_LENGTH": str(len(body)),
            "CONTENT_TYPE": "application/json",
            "HTTP_AUTHORIZATION": "Bearer local-fixture.adam",
            "HTTP_IDEMPOTENCY_KEY": "k-0001",
            "wsgi.input": io.BytesIO(body),
        }
        statuses: list[str] = []

        def start(
            status: str, headers: object, *rest: object, seen: list[str] = statuses
        ) -> None:
            seen.append(status)

        rt.api(environ, start)  # type: ignore[arg-type]
        assert statuses and not statuses[0].startswith("2"), path
    for name in ("api.py", "operations.py", "authorization.py", "orchestrator.py"):
        text = (SRC / name).read_text(encoding="utf-8")
        assert "live_authorization" not in text.replace(
            "LIVE_AUTHORIZATION_MANAGE", ""
        ).replace("live_authorization.manage", ""), name


def test_la17_runtime_written_record_refused_and_audited(env: Env) -> None:
    env.install(env.create())
    runtime_key = Ed25519PrivateKey.generate()  # a runtime has no admin key
    env.install(
        forge(
            env,
            {"version": 2, "supersedes": 1, "expires_at": "2026-11-21T12:00:00Z"},
            key=runtime_key,
        )
    )
    with pytest.raises(LiveAuthorizationInvalid) as refused:
        env.gate().check("vertex_ai")
    assert reason_of(refused) == LiveRefusal.TRUST_ANCHOR_MISMATCH
    env.install(json.dumps({"record_id": "rec-a1", "budget": 10**6}).encode())
    with pytest.raises(LiveAuthorizationInvalid):
        env.gate().check("vertex_ai")
    refusals = [e for e in env.events() if e[0] == "live_authorization_refused"]
    assert len(refusals) == 2


@pytest.mark.parametrize(
    ("admin", "tenant"),
    [
        ("alice", TENANT),  # operator
        ("avery", TENANT),  # approver
        ("abel", TENANT),  # admin + approver: separation-of-duties conflict
        ("svc-misrole-a", TENANT),  # service principal holding "admin"
        ("beth", TENANT),  # admin of another tenant
        ("mallory", TENANT),  # unknown
        ("dora", TENANT),  # inactive
        ("Adam", TENANT),  # not an identifier
    ],
)
def test_la18_admin_tool_refuses_unauthorized_administrator(
    env: Env, admin: str, tenant: str
) -> None:
    with pytest.raises(live_admin.AdminError):
        env.create(admin=admin, tenant=tenant)
    assert env.store.latest_version(TENANT, "authorization") is None


def test_la18_admin_tool_refuses_unpinned_key_and_bad_input(env: Env) -> None:
    other = Ed25519PrivateKey.generate()
    with pytest.raises(live_admin.AdminError):
        live_admin.create_record(
            env.store,
            other,
            live_admin.fixture_directories(),
            tenant=TENANT,
            admin="adam",
            record_id="rec-x",
            providers=["vertex_ai"],
            budget=BUDGET,
            not_before=NOW,
            expires_at=NOW + timedelta(hours=1),
            origin="test-console",
            now=NOW,
        )
    for overrides in (
        {"providers": ["vertex_ai", "shell"]},
        {"budget": BudgetUsage(model_calls=10**9)},
        {"origin": "has space"},
        {"not_before": NOW, "expires_at": NOW},
    ):
        with pytest.raises(live_admin.AdminError):
            env.create(**overrides)
    env.create()
    with pytest.raises(live_admin.AdminError):
        env.create()  # record ID reuse must go through extend or revoke


def test_la19_admin_audit_and_append_only(env: Env) -> None:
    first = env.create()
    live_admin.extend_record(
        env.store,
        env.key,
        live_admin.fixture_directories(),
        first,
        admin="ada",
        expires_at=NOW + timedelta(hours=30),
        origin="admin-host",
        now=NOW,
    )
    rows = env.store.audit_events(TENANT)
    assert [(r.event, r.actor_kind, r.actor_id, r.version, r.origin) for r in rows] == [
        ("live_authorization_created", "human", "adam", 1, "test-console"),
        ("live_authorization_extended", "human", "ada", 2, "admin-host"),
    ]
    assert all(
        r.recorded_at == "2026-11-19T12:00:00Z" and r.document_id == "rec-a1"
        for r in rows
    )
    db = sqlite3.connect(env.store_path)
    try:
        for statement in (
            "UPDATE audit SET actor_id = 'x'",
            "DELETE FROM audit",
            "UPDATE accepted_versions SET version = 9",
            "DELETE FROM accepted_versions",
            "UPDATE schema_info SET trust_anchor = 'x'",
            "DELETE FROM schema_info",
        ):
            with pytest.raises(sqlite3.DatabaseError):
                db.execute(statement)
    finally:
        db.close()


def test_runtime_package_holds_no_signing_authority() -> None:
    forbidden = (
        "Ed25519PrivateKey",
        "load_pem_private_key",
        "private_bytes",
        "PrivateFormat",
    )
    for path in SRC.rglob("*.py"):
        text = path.read_text(encoding="utf-8")
        assert not any(word in text for word in forbidden), path.name
        tree = ast.parse(text)
        for node in ast.walk(tree):
            names: list[str] = []
            if isinstance(node, ast.Import):
                names = [alias.name for alias in node.names]
            elif isinstance(node, ast.ImportFrom):
                names = [node.module or ""]
            assert not any(n.startswith(("live_admin", "scripts")) for n in names), (
                path.name
            )
    # Only the composition root wires live authority into a runtime.
    for path in SRC.rglob("*.py"):
        text = path.read_text(encoding="utf-8")
        if "compose_live_authority" in text or "SqliteLiveControlStore" in text:
            assert path.name in {"composition.py", "sqlite_live_control.py"}, path.name


# --- trust anchor ------------------------------------------------------------------


def test_trust_anchor_substitution_refused(env: Env) -> None:
    env.install(env.create())
    other = TrustAnchor(raw_public(Ed25519PrivateKey.generate()))
    with pytest.raises(LiveAuthorizationInvalid) as refused:
        LiveAuthority(other, env.store, clock=env.clock)
    assert reason_of(refused) == LiveRefusal.TRUST_ANCHOR_MISMATCH
    substituted = env.config(
        TRACK2_LIVE_ADMIN_PUBLIC_KEY=raw_public(Ed25519PrivateKey.generate()).hex()
    )
    with pytest.raises(LiveModeRefused) as mode:
        resolve_runtime_mode(substituted, clock=env.clock)
    assert mode.value.reason == LiveRefusal.TRUST_ANCHOR_MISMATCH
    for bad in ("", "00" * 31, "zz" * 32, "AA" * 32, "0" * 65):
        with pytest.raises(LiveAuthorizationInvalid) as invalid:
            TrustAnchor.from_hex(bad)
        assert reason_of(invalid) == LiveRefusal.TRUST_ANCHOR_INVALID
    assert "key_id=" in repr(env.anchor) and env.anchor.public_key.hex() not in repr(
        env.anchor
    )


# --- LA-21 budgets: atomic, per run and tenant, durable, no reset ----------------


def test_la21_per_run_and_per_tenant_ceilings(env: Env) -> None:
    env.install(env.create())
    run_limit = BudgetUsage(
        model_calls=3,
        input_tokens=1000,
        output_tokens=500,
        embedding_calls=5,
        flow_calls=2,
    )
    first = env.gate("run-1", run_limit)
    for _ in range(3):
        first.reserve("vertex_ai", BudgetUsage(model_calls=1, input_tokens=10))
    with pytest.raises(LiveBudgetExhausted) as run_cap:
        first.reserve("vertex_ai", BudgetUsage(model_calls=1))
    assert reason_of(run_cap) == LiveRefusal.BUDGET_EXHAUSTED
    later = [env.gate(f"run-{n}", run_limit) for n in range(2, 6)]
    reserved = 3
    for gate in later:
        for _ in range(3):
            if reserved < BUDGET.model_calls:
                gate.reserve("vertex_ai", BudgetUsage(model_calls=1))
                reserved += 1
    assert env.store.usage(TENANT).model_calls == 10
    with pytest.raises(LiveBudgetExhausted):
        env.gate("run-9", run_limit).reserve("vertex_ai", BudgetUsage(model_calls=1))
    assert env.store.usage(TENANT, "run-9") == BudgetUsage()
    # Token ceilings are enforced at reservation time, not after the call.
    with pytest.raises(LiveBudgetExhausted):
        env.gate("run-10").reserve(
            "vertex_ai", BudgetUsage(model_calls=0, input_tokens=971)
        )
    assert ("live_authorization_refused", "live_budget_exhausted") in env.events()


def test_la21_restart_new_run_replacement_extension_revocation_never_reset(
    env: Env,
) -> None:
    first = env.install(env.create(budget=BudgetUsage(model_calls=4)))
    env.gate("run-1").reserve("vertex_ai", BudgetUsage(model_calls=2))
    # Restart: a new store handle and a new authority see the same usage.
    env.store = SqliteLiveControlStore(env.store_path)
    assert env.store.usage(TENANT) == BudgetUsage(model_calls=2)
    env.gate("run-2").reserve("vertex_ai", BudgetUsage(model_calls=1))
    # Extension keeps the grant and the accumulated usage.
    extended = env.install(
        live_admin.extend_record(
            env.store,
            env.key,
            live_admin.fixture_directories(),
            first,
            admin="adam",
            expires_at=NOW + timedelta(hours=40),
            origin="test-console",
            now=NOW,
        )
    )
    env.gate("run-3").reserve("vertex_ai", BudgetUsage(model_calls=1))
    with pytest.raises(LiveBudgetExhausted):
        env.gate("run-4").reserve("vertex_ai", BudgetUsage(model_calls=1))
    # Revocation then a replacement record with the same budget: still exhausted.
    live_admin.revoke_record(
        env.store,
        env.key,
        live_admin.fixture_directories(),
        extended,
        admin="adam",
        origin="test-console",
        now=NOW,
    )
    env.install(env.create(record_id="rec-a2", budget=BudgetUsage(model_calls=4)))
    with pytest.raises(LiveBudgetExhausted):
        env.gate("run-5").reserve("vertex_ai", BudgetUsage(model_calls=1))
    # An explicit administrative renewal with a larger cumulative ceiling is
    # the only way to allow more calls; it is a new signed, audited record.
    env.install(env.create(record_id="rec-a3", budget=BudgetUsage(model_calls=6)))
    env.gate("run-6").reserve("vertex_ai", BudgetUsage(model_calls=2))
    assert env.store.usage(TENANT) == BudgetUsage(model_calls=6)
    events = [e[0] for e in env.events()]
    assert events.count("live_authorization_created") == 3


def test_la21_concurrent_reservations_never_overspend(env: Env) -> None:
    env.install(env.create(budget=BudgetUsage(model_calls=10)))
    record = env.record_path.read_bytes()
    successes: list[int] = []
    refusals: list[str] = []
    lock = threading.Lock()
    start = threading.Barrier(24)

    def worker(index: int) -> None:
        store = SqliteLiveControlStore(env.store_path)  # own handle per thread
        gate = LiveGate(
            LiveAuthority(env.anchor, store, clock=env.clock),
            lambda: record,
            tenant_id=TENANT,
            run_id=f"run-{index % 3}",
        )
        start.wait()
        try:
            gate.reserve("vertex_ai", BudgetUsage(model_calls=1))
            with lock:
                successes.append(index)
        except LiveBudgetExhausted as refused:
            with lock:
                refusals.append(refused.reason)

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(24)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert len(successes) == 10 and len(refusals) == 14
    assert env.store.usage(TENANT).model_calls == 10


@pytest.mark.parametrize(
    ("provider", "units"),
    [
        ("vertex_ai", BudgetUsage(model_calls=-1)),
        ("vertex_ai", BudgetUsage(model_calls=True)),
        ("vertex_ai", BudgetUsage(model_calls=1.0)),  # type: ignore[arg-type]
        ("vertex_ai", BudgetUsage()),
        ("vertex_ai", BudgetUsage(flow_calls=1)),
        ("power_automate", BudgetUsage(model_calls=1)),
        ("vertex_ai", BudgetUsage(model_calls=2**41)),
    ],
)
def test_invalid_reservation_quantities(
    env: Env, provider: str, units: BudgetUsage
) -> None:
    env.install(env.create())
    with pytest.raises(LiveAuthorizationInvalid) as refused:
        env.gate().reserve(provider, units)
    assert reason_of(refused) == LiveRefusal.BUDGET_INVALID_QUANTITY
    with pytest.raises(LiveAuthorizationInvalid):
        env.gate().reserve(provider, object())  # type: ignore[arg-type]
    assert env.store.usage(TENANT) == BudgetUsage()


def test_overage_is_recorded_and_nothing_is_refunded(env: Env) -> None:
    env.install(env.create())
    gate = env.gate()
    reservation = gate.reserve(
        "vertex_ai", BudgetUsage(model_calls=1, output_tokens=100)
    )
    gate.record_overage(reservation, BudgetUsage(output_tokens=450))
    assert env.store.usage(TENANT) == BudgetUsage(model_calls=1, output_tokens=550)
    with pytest.raises(LiveBudgetExhausted):
        gate.reserve("vertex_ai", BudgetUsage(model_calls=1, output_tokens=1))
    for name in dir(SqliteLiveControlStore):
        assert not any(
            word in name.lower() for word in ("refund", "release", "delete", "reset")
        )


def test_reservation_against_superseded_version_refused(env: Env) -> None:
    first = env.install(env.create())
    gate = env.gate()
    gate.check("vertex_ai")
    record = gate.check("vertex_ai")
    live_admin.revoke_record(
        env.store,
        env.key,
        live_admin.fixture_directories(),
        first,
        admin="adam",
        origin="test-console",
        now=NOW,
    )
    with pytest.raises(LiveAuthorizationInvalid) as refused:
        env.store.reserve(
            tenant_id=TENANT,
            run_id="run-1",
            provider="vertex_ai",
            document_id=record.record_id,
            version=record.version,
            units=BudgetUsage(model_calls=1),
            run_limit=BUDGET,
            tenant_limit=BUDGET,
            now="2026-11-19T12:00:00Z",
        )
    assert reason_of(refused) == LiveRefusal.ROLLED_BACK


# --- control-store integrity --------------------------------------------------


def test_control_store_never_created_implicitly(env: Env, tmp_path: Path) -> None:
    with pytest.raises(LiveControlUnavailable):
        SqliteLiveControlStore(tmp_path / "absent.db")
    assert not (tmp_path / "absent.db").exists()
    with pytest.raises(LiveControlUnavailable):
        SqliteLiveControlStore.initialize(
            env.store_path, trust_anchor=env.anchor.key_id, now="2026-11-19T00:00:00Z"
        )
    with pytest.raises(LiveControlUnavailable):
        SqliteLiveControlStore.initialize(
            tmp_path / "n.db", trust_anchor="bad", now="2026-11-19T00:00:00Z"
        )


def test_lost_and_reinitialized_store_refuses_old_records(env: Env) -> None:
    record = env.install(env.create())
    env.gate().reserve("vertex_ai", BudgetUsage(model_calls=1))
    env.store_path.unlink()
    with pytest.raises(LiveAuthorizationInvalid) as gone:
        env.gate().check("vertex_ai")
    assert reason_of(gone) == LiveRefusal.CONTROL_UNAVAILABLE
    fresh = SqliteLiveControlStore.initialize(
        env.store_path, trust_anchor=env.anchor.key_id, now="2026-11-19T00:00:00Z"
    )
    with pytest.raises(LiveAuthorizationInvalid) as reset:
        LiveAuthority(env.anchor, fresh, clock=env.clock).verify(
            record, tenant_id=TENANT
        )
    assert reason_of(reset) == LiveRefusal.STORE_MISMATCH


@pytest.mark.parametrize("damage", ["garbage", "drop_trigger", "empty", "swap"])
def test_corrupt_or_replaced_store_fails_closed(
    env: Env, damage: str, tmp_path: Path
) -> None:
    env.install(env.create())
    gate = env.gate()
    gate.check("vertex_ai")
    if damage == "garbage":
        env.store_path.write_bytes(b"not a database" * 100)
    elif damage == "empty":
        env.store_path.write_bytes(b"")
    elif damage == "drop_trigger":
        db = sqlite3.connect(env.store_path)
        db.execute("DROP TRIGGER reservations_no_delete")
        db.commit()
        db.close()
    else:
        other = SqliteLiveControlStore.initialize(
            tmp_path / "other.db",
            trust_anchor=env.anchor.key_id,
            now="2026-11-19T00:00:00Z",
        )
        assert other.store_id != env.store.store_id
        (tmp_path / "other.db").replace(env.store_path)
    with pytest.raises(LiveAuthorizationInvalid) as refused:
        gate.reserve("vertex_ai", BudgetUsage(model_calls=1))
    assert reason_of(refused) == LiveRefusal.CONTROL_UNAVAILABLE
    if damage != "swap":
        with pytest.raises(LiveControlUnavailable):
            SqliteLiveControlStore(env.store_path)


def test_inconsistent_accounting_fails_closed(env: Env) -> None:
    env.install(env.create())
    env.gate().check("vertex_ai")
    db = sqlite3.connect(env.store_path)
    db.execute(
        "INSERT INTO reservations (tenant_id, run_id, provider, entry, document_id, version,"
        " model_calls, input_tokens, output_tokens, embedding_calls, flow_calls, recorded_at)"
        " VALUES ('tenant-a', 'run-x', 'vertex_ai', 'reservation', 'ghost', 7, 0, 0, 0, 0, 0, 'x')"
    )
    db.commit()
    db.close()
    with pytest.raises(LiveAuthorizationInvalid) as refused:
        env.gate().reserve("vertex_ai", BudgetUsage(model_calls=1))
    assert reason_of(refused) == LiveRefusal.CONTROL_UNAVAILABLE


# --- composition and SCN-08 -------------------------------------------------------


def test_la13_deterministic_default_needs_no_keys_or_store() -> None:
    assert resolve_runtime_mode() is Mode.DETERMINISTIC
    assert resolve_runtime_mode({}) is Mode.DETERMINISTIC
    assert (
        resolve_runtime_mode(
            {"TRACK2_MODE": "deterministic", "TRACK2_LIVE_TENANT": TENANT}
        )
        is Mode.DETERMINISTIC
    )
    assert compose().mode is Mode.DETERMINISTIC
    with pytest.raises(ValueError, match="not implemented"):
        compose(Mode.LIVE)


@pytest.mark.parametrize("value", ["LIVE", "live ", "true", "1", "production"])
def test_unrecognized_mode_value_refused(value: str) -> None:
    with pytest.raises(LiveModeRefused) as refused:
        resolve_runtime_mode({"TRACK2_MODE": value})
    assert refused.value.reason == LiveRefusal.CONFIG_INVALID


def test_la14_valid_authority_still_refused_adapters_unavailable(env: Env) -> None:
    env.install(env.create())
    with pytest.raises(LiveModeRefused) as refused:
        resolve_runtime_mode(env.config(), clock=env.clock)
    assert refused.value.reason == LiveRefusal.ADAPTERS_UNAVAILABLE
    assert isinstance(refused.value, ValueError)
    assert env.events()[-2:] == [
        ("live_authorization_verified", "verified"),
        ("live_mode_refused", "live_adapters_unavailable"),
    ]
    runtime = compose_live_authority(env.config(), clock=env.clock)
    assert runtime.settings.run_id == "run-config" and runtime.inventory is None


@pytest.mark.parametrize(
    ("extra", "reason"),
    [
        ({"TRACK2_LIVE_TENANT": ""}, LiveRefusal.CONFIG_MISSING),
        ({"TRACK2_LIVE_PROVIDERS": "vertex_ai,shell"}, LiveRefusal.CONFIG_INVALID),
        ({"TRACK2_LIVE_TENANT": "Tenant A"}, LiveRefusal.CONFIG_INVALID),
        (
            {"TRACK2_LIVE_PROVIDERS": "power_automate"},
            LiveRefusal.INVENTORY_UNVALIDATED,
        ),
        ({"TRACK2_LIVE_RUN_MAX_MODEL_CALLS": "5"}, LiveRefusal.RUN_LIMIT_INVALID),
        ({"TRACK2_LIVE_RUN_MAX_MODEL_CALLS": "-5"}, LiveRefusal.RUN_LIMIT_INVALID),
        ({"TRACK2_LIVE_ADMIN_PUBLIC_KEY": "abc"}, LiveRefusal.TRUST_ANCHOR_INVALID),
        ({"TRACK2_LIVE_TENANT": "tenant-b"}, LiveRefusal.WRONG_TENANT),
    ],
)
def test_live_configuration_refusals(
    env: Env, extra: dict[str, str], reason: LiveRefusal
) -> None:
    env.install(env.create())
    with pytest.raises(LiveModeRefused) as refused:
        resolve_runtime_mode(env.config(**extra), clock=env.clock)
    assert refused.value.reason == reason


def test_recomposition_reuses_run_budget_and_requires_run_identity(env: Env) -> None:
    env.install(env.create())
    config = env.config(
        TRACK2_LIVE_RUN_MAX_MODEL_CALLS="1",
        TRACK2_LIVE_RUN_MAX_INPUT_TOKENS="0",
        TRACK2_LIVE_RUN_MAX_OUTPUT_TOKENS="0",
        TRACK2_LIVE_RUN_MAX_EMBEDDING_CALLS="0",
        TRACK2_LIVE_RUN_MAX_FLOW_CALLS="0",
    )
    first = compose_live_authority(config, clock=env.clock)
    first.gate.reserve("vertex_ai", BudgetUsage(model_calls=1))
    resumed = compose_live_authority(config, clock=env.clock)
    with pytest.raises(LiveBudgetExhausted):
        resumed.gate.reserve("vertex_ai", BudgetUsage(model_calls=1))
    without_opt_in = dict(config)
    del without_opt_in["TRACK2_MODE"]
    with pytest.raises(LiveModeRefused) as implicit:
        compose_live_authority(without_opt_in, clock=env.clock)
    assert implicit.value.reason == LiveRefusal.CONFIG_INVALID
    del config["TRACK2_LIVE_RUN_ID"]
    with pytest.raises(LiveModeRefused) as refused:
        compose_live_authority(config, clock=env.clock)
    assert refused.value.reason == LiveRefusal.CONFIG_MISSING


def test_scn08_unauthorized_live_mode_fails_closed_and_is_audited(env: Env) -> None:
    config = env.config()
    # 1. Live requested with no record at all.
    with pytest.raises(LiveModeRefused) as missing:
        resolve_runtime_mode(config, clock=env.clock)
    assert missing.value.reason == LiveRefusal.MISSING
    # 2. A runtime identity writes its own record (no admin key).
    env.install(env.create())
    good = env.record_path.read_bytes()
    env.install(
        forge(env, {"version": 2, "supersedes": 1}, key=Ed25519PrivateKey.generate())
    )
    with pytest.raises(LiveModeRefused) as forged:
        resolve_runtime_mode(config, clock=env.clock)
    assert forged.value.reason == LiveRefusal.TRUST_ANCHOR_MISMATCH
    # 3. A runtime identity raises the budget / extends expiry by editing.
    env.install(edit_payload(good, {"expires_at": "2026-11-25T00:00:00Z"}))
    with pytest.raises(LiveModeRefused) as tampered:
        resolve_runtime_mode(config, clock=env.clock)
    assert tampered.value.reason == LiveRefusal.SIGNATURE_INVALID
    # 4. Expired authority.
    env.install(good)
    env.clock.now = NOW + timedelta(days=2)
    with pytest.raises(LiveModeRefused) as expired:
        resolve_runtime_mode(config, clock=env.clock)
    assert expired.value.reason == LiveRefusal.EXPIRED
    # 5. Over budget.
    env.clock.now = NOW
    gate = env.gate()
    for _ in range(BUDGET.model_calls):
        gate.reserve("vertex_ai", BudgetUsage(model_calls=1))
    with pytest.raises(LiveBudgetExhausted):
        gate.reserve("vertex_ai", BudgetUsage(model_calls=1))
    # Every refusal is audited; nothing switched to a live-labelled runtime;
    # deterministic mode is still the default.
    refused = [reason for event, reason in env.events() if event == "live_mode_refused"]
    assert refused == [
        "live_authorization_missing",
        "live_trust_anchor_mismatch",
        "live_authorization_signature_invalid",
        "live_authorization_expired",
    ]
    assert resolve_runtime_mode({}) is Mode.DETERMINISTIC


def test_existing_live_refusal_contracts_preserved(tmp_path: Path) -> None:
    from track2.composition import (
        compose_dispatch_runtime,
        compose_orchestration_runtime,
        compose_policy_runtime,
    )

    with pytest.raises(ValueError):
        compose_security(Mode.LIVE)
    with pytest.raises(ValueError):
        compose_orchestration_runtime(tmp_path / "o.db", mode=Mode.LIVE)
    with pytest.raises(ValueError):
        compose_policy_runtime(tmp_path / "p.db", mode=Mode.LIVE)
    with pytest.raises(ValueError):
        compose_dispatch_runtime(tmp_path / "d.db", tmp_path / "l.db", mode=Mode.LIVE)
    from track2.power_automate import LIVE_FLOW_ALLOWLIST  # S10-C3: ships empty

    assert dict(LIVE_FLOW_ALLOWLIST) == {}
    assert {r.value for r in AuditReason if r.value.startswith("live_")} == {
        "live_authorization_invalid",
        "live_budget_exhausted",
        "live_provider_failed",
        "live_inventory_unvalidated",
        "live_mode_refused",
    }


# --- telemetry and secret handling --------------------------------------------------


@pytest.fixture
def telemetry() -> Iterator[
    tuple[InMemorySpanExporter, InMemoryMetricReader, TracerProvider, MeterProvider]
]:
    exporter = InMemorySpanExporter()
    provider = TracerProvider()
    provider.add_span_processor(SimpleSpanProcessor(exporter))
    reader = InMemoryMetricReader()
    meters = MeterProvider(metric_readers=[reader])
    yield exporter, reader, provider, meters
    provider.shutdown()
    meters.shutdown()


def test_telemetry_spans_and_metrics_use_allowlisted_attributes(
    env: Env,
    telemetry: tuple[
        InMemorySpanExporter, InMemoryMetricReader, TracerProvider, MeterProvider
    ],
) -> None:
    exporter, reader, provider, meters = telemetry
    env.install(env.create())
    runtime = compose_live_authority(
        env.config(),
        clock=env.clock,
        tracer=provider.get_tracer("test"),
        meter=meters.get_meter("test"),
    )
    runtime.gate.reserve("vertex_ai", BudgetUsage(model_calls=1))
    with pytest.raises(LiveBudgetExhausted):
        runtime.gate.reserve("vertex_ai", BudgetUsage(model_calls=100))
    spans = exporter.get_finished_spans()
    names = [span.name for span in spans]
    assert (
        names.count("live.authorize") >= 3 and names.count("live.budget.reserve") == 2
    )
    for span in spans:
        attributes = dict(span.attributes or {})
        assert set(attributes) <= TELEMETRY_ATTRIBUTES
        assert attributes["track2.mode"] == "live"
        assert TENANT not in json.dumps(attributes) and "rec-a1" not in json.dumps(
            attributes
        )
    data = reader.get_metrics_data()
    assert data is not None
    points = [
        point
        for resource in data.resource_metrics
        for scope in resource.scope_metrics
        for metric in scope.metrics
        if metric.name == "track2.live.budget.reservations"
        for point in metric.data.data_points
    ]
    assert {dict(p.attributes or {})["track2.outcome"] for p in points} == {
        "reserved",
        "refused",
    }
    for point in points:
        assert set(dict(point.attributes or {})) <= TELEMETRY_ATTRIBUTES


def test_no_secret_or_record_content_leaks(env: Env) -> None:
    private = env.key.private_bytes(
        serialization.Encoding.Raw,
        serialization.PrivateFormat.Raw,
        serialization.NoEncryption(),
    )
    pem = env.key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    envelope = env.install(env.create())
    gate = env.gate()
    record = gate.check("vertex_ai")
    signature = json.loads(envelope)["signature"]
    for text in (
        repr(gate),
        repr(record),
        repr(env.store),
        repr(env.anchor),
        repr(env.authority()),
    ):
        assert (
            signature not in text and "budget" not in text and private.hex() not in text
        )
    data = env.store_path.read_bytes()
    assert private not in data and pem not in data and signature.encode() not in data
    with pytest.raises(LiveAuthorizationInvalid) as refused:
        env.authority().verify(
            edit_payload(envelope, {"origin": "canary-x9"}), tenant_id=TENANT
        )
    assert str(refused.value) == "live_authorization_signature_invalid"
    for row in env.store.audit_events(TENANT):
        assert signature not in json.dumps(row.__dict__)
