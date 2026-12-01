"""S10-C1 validated live inventory (SEC-02 S10 slice, HD-4 option a).

DETERMINISTIC — SYNTHETIC SNAPSHOTS AND THROWAWAY KEYS. No CMDB, cloud asset
inventory, or real target is consulted. A valid signature proves integrity and
signer provenance only; these tests also prove the runtime's own semantic
refusals do not depend on the signature.
"""

from __future__ import annotations

import json
import sys
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from track2.adapters.fixture_security import FixtureResourceInventory
from track2.adapters.sqlite_live_control import SqliteLiveControlStore
from track2.authorization import Reason
from track2.composition import LiveModeRefused, compose_security, resolve_runtime_mode
from track2.live_authorization import (
    AUTHORIZATION_SCHEMA,
    INVENTORY_SCHEMA,
    LiveRefusal,
    TrustAnchor,
    canonical_json,
)
from track2.live_inventory import (
    MAX_RECORDS,
    InventoryRefusal,
    LiveInventoryUnvalidated,
    ValidatedInventory,
)
from track2.ports import BudgetUsage, ResourceInventory

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
import live_admin

NOW = datetime(2026, 11, 19, 12, 0, tzinfo=UTC)  # the S03 fixture clock
FRESH = "2026-11-19T06:00:00Z"
TENANT = "tenant-a"


class Clock:
    def __init__(self, now: datetime = NOW) -> None:
        self.now = now

    def __call__(self) -> datetime:
        return self.now


def record(
    resource_id: str,
    *,
    owner: str = TENANT,
    resource_type: str = "service",
    environment: str = "production",
    version: int = 3,
    as_of: str = FRESH,
) -> dict[str, object]:
    return {
        "resource_id": resource_id,
        "owner_tenant_id": owner,
        "resource_type": resource_type,
        "environment": environment,
        "version": version,
        "as_of": as_of,
    }


# Mirrors the S03 fixture inventory for tenant-a, minus its deliberately
# corrupted foreign-owned record (refused as a whole snapshot below).
CURATED_RECORDS = [
    record("svc-a-web"),
    record("svc-a-api", environment="staging"),
    record("svc-a-lab", environment="sandbox"),
    record("db-a-main", resource_type="database"),
    record("svc-a-old", as_of="2026-11-01T00:00:00Z"),
    record("svc-a-dup"),
    record("svc-a-dup", environment="staging"),
]


def curated(**overrides: object) -> dict[str, object]:
    snapshot: dict[str, object] = {
        "tenant_id": TENANT,
        "source": "owner-curated-cmdb-export",
        "as_of": "2026-11-19T11:00:00Z",
        "max_age_seconds": 6 * 3600,
        "records": CURATED_RECORDS,
    }
    snapshot.update(overrides)
    return snapshot


@dataclass
class Env:
    tmp: Path
    key: Ed25519PrivateKey
    anchor: TrustAnchor
    store: SqliteLiveControlStore
    clock: Clock
    path: Path

    def sign(
        self, snapshot: dict[str, object] | None = None, admin: str = "adam"
    ) -> bytes:
        envelope = live_admin.sign_inventory(
            self.store,
            self.key,
            live_admin.fixture_directories(),
            snapshot if snapshot is not None else curated(),
            admin=admin,
            origin="test-console",
            now=NOW,
        )
        self.path.write_bytes(envelope)
        return envelope

    def inventory(self) -> ValidatedInventory:
        return ValidatedInventory(
            self.anchor,
            self.store,
            self.path.read_bytes,
            tenant_id=TENANT,
            clock=self.clock,
        )


@pytest.fixture
def env(tmp_path: Path) -> Env:
    key = Ed25519PrivateKey.generate()
    raw = key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    anchor = TrustAnchor(raw)
    store = SqliteLiveControlStore.initialize(
        tmp_path / "live-control.db",
        trust_anchor=anchor.key_id,
        now="2026-11-19T00:00:00Z",
    )
    return Env(tmp_path, key, anchor, store, Clock(), tmp_path / "inventory.json")


def check(inventory: ResourceInventory, resource_id: str, version: int = 3) -> Reason:
    authorizer = compose_security(inventory=inventory).authorizer
    return authorizer.check_policy_target(
        TENANT, resource_id, expected_version=version
    ).reason


def tampered(envelope: bytes, mutate: dict[str, object]) -> bytes:
    outer = json.loads(envelope)
    body = json.loads(outer["payload"])
    body.update(mutate)
    outer["payload"] = canonical_json(body)
    return canonical_json(outer).encode("ascii")


def resign(env: Env, envelope: bytes, mutate: dict[str, object]) -> bytes:
    body = json.loads(json.loads(envelope)["payload"])
    body.update(mutate)
    return live_admin.sign_document(env.key, INVENTORY_SCHEMA, body)


# --- LI-01 shared contract with the fixture inventory ----------------------------


@pytest.mark.parametrize(
    ("resource_id", "version", "expected"),
    [
        ("svc-a-web", 3, Reason.ALLOWED),
        ("svc-a-api", 3, Reason.ALLOWED),
        ("svc-a-lab", 3, Reason.OUT_OF_SCOPE),
        ("db-a-main", 3, Reason.OUT_OF_SCOPE),
        ("svc-a-old", 3, Reason.STALE_RESOURCE),
        ("svc-a-dup", 3, Reason.OWNERSHIP_AMBIGUOUS),
        ("svc-a-web", 2, Reason.VERSION_MISMATCH),
        ("svc-a-none", 3, Reason.RESOURCE_NOT_FOUND),
        ("svc-b-web", 3, Reason.RESOURCE_NOT_FOUND),  # tenant-b's resource
    ],
)
def test_li01_shared_contract_fixture_and_live_source_agree(
    env: Env, resource_id: str, version: int, expected: Reason
) -> None:
    env.sign()
    assert check(FixtureResourceInventory(), resource_id, version) == expected
    assert check(env.inventory(), resource_id, version) == expected


def test_li01_duplicates_are_not_deduplicated(env: Env) -> None:
    env.sign()
    assert len(env.inventory().resolve(TENANT, "svc-a-dup")) == 2
    assert env.inventory().resolve("tenant-b", "svc-a-web") == ()
    records = env.inventory().resolve(TENANT, "svc-a-web")
    assert [r.source for r in records] == ["owner-curated-cmdb-export"]


# --- LI-02..LI-06 refusal boundaries ------------------------------------------------


def unvalidated(env: Env, raw: bytes) -> str:
    env.path.write_bytes(raw)
    with pytest.raises(LiveInventoryUnvalidated) as refused:
        env.inventory().validate()
    assert check(env.inventory(), "svc-a-web") == Reason.AUTHORITY_SOURCE_UNAVAILABLE
    return refused.value.reason


def test_li02_unsigned_or_missing_snapshot(env: Env) -> None:
    unsigned = json.dumps(curated()).encode()
    assert unvalidated(env, unsigned) == LiveRefusal.MALFORMED
    env.path.unlink()
    with pytest.raises(LiveInventoryUnvalidated) as missing:
        env.inventory().validate()
    assert missing.value.reason == LiveRefusal.MISSING


def test_li03_wrong_tenant_snapshot(env: Env) -> None:
    envelope = live_admin.sign_inventory(
        env.store,
        env.key,
        live_admin.fixture_directories(),
        curated(tenant_id="tenant-b", records=[record("svc-b-web", owner="tenant-b")]),
        admin="beth",
        origin="test-console",
        now=NOW,
    )
    assert unvalidated(env, envelope) == InventoryRefusal.WRONG_TENANT


@pytest.mark.parametrize(
    ("moment", "reason"),
    [
        (NOW + timedelta(hours=6), InventoryRefusal.STALE),
        (datetime(2026, 11, 19, 10, 0, tzinfo=UTC), InventoryRefusal.FUTURE),
    ],
)
def test_li04_stale_or_future_snapshot(env: Env, moment: datetime, reason: str) -> None:
    env.sign()
    env.clock.now = moment
    with pytest.raises(LiveInventoryUnvalidated) as refused:
        env.inventory().validate()
    assert refused.value.reason == reason


def test_li05_tampered_snapshot(env: Env) -> None:
    envelope = env.sign()
    mutations: list[dict[str, object]] = [
        {"records": CURATED_RECORDS + [record("svc-a-new")]},
        {"max_age_seconds": 7 * 24 * 3600},
        {"tenant_id": "tenant-b"},
    ]
    for mutate in mutations:
        assert (
            unvalidated(env, tampered(envelope, mutate))
            == LiveRefusal.SIGNATURE_INVALID
        )


def test_future_successor_does_not_advance_inventory_version(env: Env) -> None:
    first = env.sign()
    successor = resign(
        env,
        first,
        {"snapshot_version": 2, "supersedes": 1, "as_of": "2026-11-19T13:00:00Z"},
    )
    assert unvalidated(env, successor) == InventoryRefusal.FUTURE
    env.path.write_bytes(first)
    reopened = SqliteLiveControlStore(env.tmp / "live-control.db")
    inventory = ValidatedInventory(
        env.anchor,
        reopened,
        env.path.read_bytes,
        tenant_id=TENANT,
        clock=env.clock,
    )
    assert inventory.validate().snapshot_version == 1


def test_li06_replacement_rollback_and_conflict(env: Env) -> None:
    first = env.sign()
    assert check(env.inventory(), "svc-a-web") == Reason.ALLOWED
    second = env.sign(curated(records=[record("svc-a-api", environment="staging")]))
    inventory = env.inventory()
    assert check(inventory, "svc-a-web") == Reason.RESOURCE_NOT_FOUND
    assert unvalidated(env, first) == LiveRefusal.ROLLED_BACK
    conflict = resign(env, second, {"source": "other-export"})
    assert unvalidated(env, conflict) == LiveRefusal.CONFLICT
    gap = resign(env, second, {"snapshot_version": 4, "supersedes": 3})
    assert unvalidated(env, gap) == LiveRefusal.INCONSISTENT_SUPERSESSION
    skipped = resign(env, second, {"snapshot_version": 4, "supersedes": 2})
    assert unvalidated(env, skipped) == InventoryRefusal.MALFORMED
    env.path.write_bytes(second)
    assert check(env.inventory(), "svc-a-api") == Reason.ALLOWED


def test_li07_foreign_owned_record_refuses_whole_snapshot(env: Env) -> None:
    with pytest.raises(live_admin.AdminError):
        env.sign(
            curated(
                records=CURATED_RECORDS + [record("svc-a-conflict", owner="tenant-b")]
            )
        )
    forged = live_admin.sign_document(
        env.key,
        INVENTORY_SCHEMA,
        {
            **curated(records=[record("svc-a-conflict", owner="tenant-b")]),
            "schema": INVENTORY_SCHEMA,
            "snapshot_version": 1,
            "supersedes": None,
            "validated_by": "adam",
            "control_store_id": env.store.store_id,
        },
    )
    assert unvalidated(env, forged) == InventoryRefusal.CROSS_TENANT_RECORD


@pytest.mark.parametrize(
    "mutate",
    [
        {"records": [dict(record("svc-a-web"), extra=1)]},
        {"records": [record("SVC A")]},
        {"records": [record("svc-a-web", as_of="2026-11-19T11:30:00Z")]},
        {"records": [record("svc-a-web", version=True)]},
        {"records": [record("svc-a-web")] * (MAX_RECORDS + 1)},
        {"max_age_seconds": 30},
        {"max_age_seconds": 8 * 24 * 3600},
        {"as_of": "yesterday"},
        {"source": ""},
        {"validated_by": "Adam"},
        {"extra": True},
        {"snapshot_version": 0},
    ],
)
def test_li08_malformed_signed_snapshots(env: Env, mutate: dict[str, object]) -> None:
    envelope = env.sign()
    refused = unvalidated(env, resign(env, envelope, mutate))
    assert refused in {InventoryRefusal.MALFORMED, LiveRefusal.MALFORMED}


def test_li09_domain_separation(env: Env) -> None:
    inventory_envelope = env.sign()
    # An inventory envelope relabelled as an authorization record, and the
    # reverse, never verify (payload type and schema both differ).
    outer = json.loads(inventory_envelope)
    outer["payload_type"] = AUTHORIZATION_SCHEMA
    assert (
        unvalidated(env, canonical_json(outer).encode())
        == LiveRefusal.UNSUPPORTED_SCHEMA
    )
    body = json.loads(json.loads(inventory_envelope)["payload"])
    cross_signed = live_admin.sign_document(env.key, AUTHORIZATION_SCHEMA, body)
    assert unvalidated(env, cross_signed) == LiveRefusal.UNSUPPORTED_SCHEMA
    authorization = live_admin.create_record(
        env.store,
        env.key,
        live_admin.fixture_directories(),
        tenant=TENANT,
        admin="adam",
        record_id="rec-a1",
        providers=["power_automate"],
        budget=BudgetUsage(flow_calls=1),
        not_before=NOW - timedelta(hours=1),
        expires_at=NOW + timedelta(hours=1),
        origin="test-console",
        now=NOW,
    )
    assert unvalidated(env, authorization) == LiveRefusal.UNSUPPORTED_SCHEMA


def test_li09_signature_is_not_semantic_validation(env: Env) -> None:
    # Signed by the trusted key, yet issued for another store / tenant.
    envelope = env.sign()
    assert (
        unvalidated(env, resign(env, envelope, {"control_store_id": "0" * 32}))
        == LiveRefusal.STORE_MISMATCH
    )
    other_key = Ed25519PrivateKey.generate()
    body = json.loads(json.loads(envelope)["payload"])
    foreign = live_admin.sign_document(other_key, INVENTORY_SCHEMA, body)
    assert unvalidated(env, foreign) == LiveRefusal.TRUST_ANCHOR_MISMATCH
    other_anchor = TrustAnchor(
        other_key.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        )
    )
    with pytest.raises(LiveInventoryUnvalidated) as substituted:
        ValidatedInventory(
            other_anchor,
            env.store,
            env.path.read_bytes,
            tenant_id=TENANT,
            clock=env.clock,
        )
    assert substituted.value.reason == LiveRefusal.TRUST_ANCHOR_MISMATCH


@pytest.mark.parametrize("admin", ["alice", "abel", "beth", "svc-misrole-a"])
def test_li09_unauthorized_administrator_cannot_sign(env: Env, admin: str) -> None:
    with pytest.raises(live_admin.AdminError):
        env.sign(admin=admin)
    assert env.store.latest_version(TENANT, "inventory") is None
    with pytest.raises(live_admin.AdminError):
        env.sign(dict(curated(), validated_by="adam"))


def test_li10_composition_requires_validated_inventory_for_dispatch(env: Env) -> None:
    record_path = env.tmp / "record.json"
    record_path.write_bytes(
        live_admin.create_record(
            env.store,
            env.key,
            live_admin.fixture_directories(),
            tenant=TENANT,
            admin="adam",
            record_id="rec-a1",
            providers=["power_automate", "vertex_ai"],
            budget=BudgetUsage(flow_calls=1),
            not_before=NOW - timedelta(hours=1),
            expires_at=NOW + timedelta(hours=1),
            origin="test-console",
            now=NOW,
        )
    )
    config = {
        "TRACK2_MODE": "live",
        "TRACK2_LIVE_TENANT": TENANT,
        "TRACK2_LIVE_RUN_ID": "run-inventory",
        "TRACK2_LIVE_PROVIDERS": "power_automate",
        "TRACK2_LIVE_AUTHORIZATION_PATH": str(record_path),
        "TRACK2_LIVE_CONTROL_STORE_PATH": str(env.tmp / "live-control.db"),
        "TRACK2_LIVE_ADMIN_PUBLIC_KEY": env.anchor.public_key.hex(),
        "TRACK2_LIVE_INVENTORY_PATH": str(env.path),
    }
    with pytest.raises(LiveModeRefused) as missing:
        resolve_runtime_mode(config, clock=env.clock)
    assert missing.value.reason == LiveRefusal.MISSING
    env.sign()
    env.clock.now = NOW + timedelta(minutes=50)
    with pytest.raises(LiveModeRefused) as stale_free:
        resolve_runtime_mode(config, clock=env.clock)
    assert stale_free.value.reason == LiveRefusal.ADAPTERS_UNAVAILABLE
    env.clock.now = NOW
    env.path.write_bytes(tampered(env.path.read_bytes(), {"max_age_seconds": 100000}))
    with pytest.raises(LiveModeRefused) as bad:
        resolve_runtime_mode(config, clock=env.clock)
    assert bad.value.reason == LiveRefusal.SIGNATURE_INVALID
    reasons = [
        r.reason
        for r in env.store.audit_events(TENANT)
        if r.event == "live_mode_refused"
    ]
    assert reasons == [
        "live_authorization_missing",
        "live_adapters_unavailable",
        "live_authorization_signature_invalid",
    ]


def test_inventory_audit_and_no_record_content_in_repr(env: Env) -> None:
    env.sign()
    snapshot = env.inventory().validate()
    assert "svc-a-web" not in repr(snapshot) and "svc-a-web" not in repr(
        env.inventory()
    )
    rows = [
        r for r in env.store.audit_events(TENANT) if r.event == "inventory_validated"
    ]
    assert [(r.actor_id, r.document_id, r.version) for r in rows] == [
        ("adam", "owner-curated-cmdb-export", 1)
    ]
