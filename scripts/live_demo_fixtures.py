"""Prepare SYNTHETIC, demo-only signed material for ``python -m track2.live_demo``.

Step 1 of the two-command S10 deterministic demonstration (S10-C3):

    python scripts/live_demo_fixtures.py --out EVIDENCE/s10-live-demo-fixtures
    python -m track2.live_demo --fixtures EVIDENCE/s10-live-demo-fixtures

This is out-of-band administrator tooling, like ``scripts/live_admin.py``, and
deliberately lives outside the ``src/track2`` runtime package: the runtime
holds no signing authority. It generates a transient Ed25519 key in memory,
uses the reviewed ``live_admin`` functions to initialize a fresh live-control
store and sign records and an inventory snapshot for the fixed fixture clock,
writes only signed envelopes, the control store, and the PUBLIC key, and then
discards the private key (it is never written or printed). Nothing here is
an owner authorization, a real identity, or a real endpoint; the material is
valid only for the synthetic demonstration store it was created with.
"""

from __future__ import annotations

import argparse
import json
import shutil
import stat
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path

import live_admin
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from track2.adapters.sqlite_live_control import SqliteLiveControlStore
from track2.live_authorization import TrustAnchor, format_timestamp
from track2.ports import BudgetUsage

DEMO_NOW = datetime(2026, 11, 19, 12, 0, tzinfo=UTC)
"""The fixed deterministic fixture clock (``composition.deterministic_now``)."""
TENANT = "tenant-a"
ADMIN = "adam"
ORIGIN = "synthetic-demo"
BUDGET = BudgetUsage(
    model_calls=400,
    input_tokens=4_000_000,
    output_tokens=400_000,
    embedding_calls=400,
    flow_calls=20,
)
DEFAULT_OUT = Path("EVIDENCE") / "s10-live-demo-fixtures"
NOTICE = (
    "SYNTHETIC DEMO-ONLY SIGNED MATERIAL - transient key discarded - "
    "not an owner authorization - DETERMINISTIC - FAKE PROVIDER TRANSPORTS - "
    "NOT LIVE"
)
FIXTURE_FILES = frozenset(
    {
        "manifest.json",
        "live-control.db",
        "record.json",
        "inventory.json",
        "record-revoked.json",
        "record-expired.json",
        "record-vertex-only.json",
        "record-foreign-key.json",
    }
)


def _redirected(path: Path) -> bool:
    return path.is_symlink() or bool(
        getattr(path.lstat(), "st_file_attributes", 0)
        & stat.FILE_ATTRIBUTE_REPARSE_POINT
    )


def _clear_existing_fixtures(out: Path) -> None:
    """Remove only the ordinary files in a recognized synthetic fixture set."""
    if not out.is_dir() or _redirected(out):
        raise ValueError("expected a synthetic fixture directory")
    entries = {file.name: file for file in out.iterdir()}
    if entries.keys() != FIXTURE_FILES or any(
        not file.is_file() or _redirected(file) for file in entries.values()
    ):
        raise ValueError("unexpected fixture directory contents")
    with entries["manifest.json"].open("rb") as handle:
        manifest = json.loads(handle.read(4096))
    if not isinstance(manifest, dict) or manifest.get("notice") != NOTICE:
        raise ValueError("expected a synthetic fixture manifest")
    for file in entries.values():
        file.unlink()


def _record(
    resource_id: str, resource_type: str, environment: str
) -> dict[str, object]:
    return {
        "resource_id": resource_id,
        "owner_tenant_id": TENANT,
        "resource_type": resource_type,
        "environment": environment,
        "version": 3,
        "as_of": "2026-11-19T10:30:00Z",
    }


SNAPSHOT: dict[str, object] = {
    "tenant_id": TENANT,
    "source": "synthetic-demo-curated-inventory",
    "as_of": "2026-11-19T11:00:00Z",
    "max_age_seconds": 6 * 3600,
    "records": [
        _record("svc-a-web", "service", "production"),
        _record("svc-a-api", "service", "staging"),
        _record("svc-a-lab", "service", "sandbox"),
        _record("db-a-main", "database", "production"),
    ],
}


def _create(
    store: SqliteLiveControlStore,
    key: Ed25519PrivateKey,
    *,
    record_id: str,
    providers: list[str],
    now: datetime,
    not_before: datetime,
    expires_at: datetime,
) -> bytes:
    return live_admin.create_record(
        store,
        key,
        live_admin.fixture_directories(),
        tenant=TENANT,
        admin=ADMIN,
        record_id=record_id,
        providers=providers,
        budget=BUDGET,
        not_before=not_before,
        expires_at=expires_at,
        origin=ORIGIN,
        now=now,
    )


def _scratch(base: Path, out: Path, name: str) -> SqliteLiveControlStore:
    """A throwaway copy of the base store (keeps the base high-water at v1)."""
    copy = out / f".scratch-{name}.db"
    shutil.copyfile(base, copy)
    return SqliteLiveControlStore(copy)


def prepare(out: Path, *, replace: bool = False) -> dict[str, object]:
    """Write the demo material into ``out`` and return its manifest."""
    if out.exists() or out.is_symlink():
        if not replace:
            raise SystemExit(f"refused: {out} exists; pass --replace")
        _clear_existing_fixtures(out)
    else:
        out.mkdir(parents=True)
    key = Ed25519PrivateKey.generate()
    public = key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    stamp = format_timestamp(DEMO_NOW - timedelta(days=1))
    base_db = out / "live-control.db"
    store = SqliteLiveControlStore.initialize(
        base_db, trust_anchor=TrustAnchor(public).key_id, now=stamp
    )
    valid_from, valid_to = DEMO_NOW - timedelta(hours=1), DEMO_NOW + timedelta(hours=12)
    both = ["power_automate", "vertex_ai"]
    record = _create(
        store,
        key,
        record_id="rec-demo-1",
        providers=both,
        now=DEMO_NOW - timedelta(minutes=30),
        not_before=valid_from,
        expires_at=valid_to,
    )
    inventory = live_admin.sign_inventory(
        store,
        key,
        live_admin.fixture_directories(),
        SNAPSHOT,
        admin=ADMIN,
        origin=ORIGIN,
        now=DEMO_NOW - timedelta(minutes=30),
    )
    files: dict[str, bytes] = {"record.json": record, "inventory.json": inventory}
    revoke_store = _scratch(base_db, out, "revoke")
    files["record-revoked.json"] = live_admin.revoke_record(
        revoke_store,
        key,
        live_admin.fixture_directories(),
        record,
        admin=ADMIN,
        origin=ORIGIN,
        now=DEMO_NOW - timedelta(minutes=20),
    )
    expired_store = _scratch(base_db, out, "expired")
    files["record-expired.json"] = _create(
        expired_store,
        key,
        record_id="rec-demo-expired",
        providers=both,
        now=DEMO_NOW - timedelta(hours=5),
        not_before=DEMO_NOW - timedelta(hours=6),
        expires_at=DEMO_NOW - timedelta(hours=1),
    )
    vertex_store = _scratch(base_db, out, "vertex")
    files["record-vertex-only.json"] = _create(
        vertex_store,
        key,
        record_id="rec-demo-vertex",
        providers=["vertex_ai"],
        now=DEMO_NOW - timedelta(minutes=10),
        not_before=valid_from,
        expires_at=valid_to,
    )
    other = Ed25519PrivateKey.generate()
    other_public = other.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    other_store = SqliteLiveControlStore.initialize(
        out / ".scratch-foreign.db",
        trust_anchor=TrustAnchor(other_public).key_id,
        now=stamp,
    )
    files["record-foreign-key.json"] = _create(
        other_store,
        other,
        record_id="rec-demo-foreign",
        providers=both,
        now=DEMO_NOW - timedelta(minutes=30),
        not_before=valid_from,
        expires_at=valid_to,
    )
    del key, other  # The private keys are never written or printed.
    for scratch in out.glob(".scratch-*.db*"):
        scratch.unlink()
    for name, data in files.items():
        (out / name).write_bytes(data)
    manifest: dict[str, object] = {
        "notice": NOTICE,
        "tenant_id": TENANT,
        "fixture_clock": format_timestamp(DEMO_NOW),
        "public_key_hex": public.hex(),
        "control_store": base_db.name,
        "files": sorted(files),
    }
    (out / "manifest.json").write_text(
        json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    return manifest


def main(argv: list[str] | None = None) -> int:
    """Command-line entry point."""
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT)
    parser.add_argument("--replace", action="store_true")
    args = parser.parse_args(argv)
    try:
        manifest = prepare(args.out, replace=args.replace)
    except (live_admin.AdminError, OSError, ValueError) as error:
        print(f"refused: {type(error).__name__}", file=sys.stderr)
        return 2
    print(NOTICE)
    print(f"wrote {len(manifest['files'])} signed documents to {args.out}")  # type: ignore[arg-type]
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
