"""Out-of-band live administration tool (S10-C1, DM-02). Not part of the runtime.

Run by a human administrator on their own machine, outside the API, UI,
workers, and agents. It is the ONLY code in the repository that loads an
Ed25519 private key or signs. The runtime package (``src/track2``) never
imports this script and holds only the public verification key.

Commands: ``create``, ``extend``, ``revoke``, ``sign-inventory``, ``show``.

Trust model, stated plainly:

* The cryptographic authority boundary is possession of the private signing
  key, whose public half is pinned in the live-control store at
  initialization. The key must live outside the repository and outside the
  runtime's file access. This tool never generates, imports, rotates, or
  prints private keys; the administrator creates the key with their own
  tooling (key management is outside S10-C1).
* The administrator principal named on the command line is checked against
  the application's principal and role directories (human, active, home
  tenant, ``admin`` role, no admin/approver separation-of-duties conflict).
  In local development those are FIXTURE directories: the check proves the
  label is a fixture admin, not that a real person was authenticated.
* When tests or a local operator run this tool and the runtime under one
  operating-system account, no OS-level isolation exists between them.
* Before ``sign-inventory`` the administrator must have validated each target's
  identity, ownership, authorized scope, provenance, and freshness against the
  real system of record. A signature proves integrity and signer provenance,
  not that the claims are true.

No real key, record, inventory, or credential is created in S10-C1; tests use
disposable synthetic keys only.
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import re
import sys
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from track2.adapters.fixture_security import (
    FixturePrincipalDirectory,
    FixtureRoleDirectory,
)
from track2.adapters.sqlite_live_control import SqliteLiveControlStore
from track2.authorization import has_sod_conflict
from track2.identity import is_identifier
from track2.live_authorization import (
    AUTHORIZATION_SCHEMA,
    ENVELOPE_SCHEMA,
    INVENTORY_SCHEMA,
    KIND_AUTHORIZATION,
    KIND_INVENTORY,
    MAX_RECORD_LIFETIME,
    PROVIDERS,
    TrustAnchor,
    budget_dict,
    canonical_json,
    document_digest,
    format_timestamp,
    parse_authorization,
    parse_budget,
    parse_timestamp,
    signing_message,
    strict_json,
    verify_envelope,
)
from track2.live_inventory import parse_snapshot
from track2.ports import (
    BudgetUsage,
    LiveAuditRow,
    LiveAuthorizationInvalid,
    LiveControlUnavailable,
    PrincipalDirectory,
    RoleDirectory,
)

_ORIGIN = re.compile(r"[A-Za-z0-9._-]{1,64}")


class AdminError(Exception):
    """A refused administrative operation (sanitized message)."""


@dataclass(frozen=True)
class Directories:
    """Principal and role sources used to check the administrator."""

    principals: PrincipalDirectory
    roles: RoleDirectory


def fixture_directories() -> Directories:
    """The local fixture directories (labels, not authenticated identities)."""
    return Directories(FixturePrincipalDirectory(), FixtureRoleDirectory())


def check_admin(directories: Directories, admin: str, tenant: str) -> None:
    """Refuse unless ``admin`` is an active human admin of ``tenant`` without SoD conflict."""
    if not is_identifier(admin) or not is_identifier(tenant):
        raise AdminError("invalid administrator or tenant")
    record = directories.principals.get(admin)
    if (
        record is None
        or record.kind != "human"
        or not record.active
        or record.tenant_id != tenant
    ):
        raise AdminError("administrator not authorized")
    held = frozenset(directories.roles.roles_for(admin, tenant))
    if "admin" not in held or has_sod_conflict(held):
        raise AdminError("administrator not authorized")


def _key_id(key: Ed25519PrivateKey) -> str:
    raw = key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    return TrustAnchor(raw).key_id


def public_key_hex(key: Ed25519PrivateKey) -> str:
    """Hex of the raw public key, for server-side trust-anchor configuration."""
    return (
        key.public_key()
        .public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        .hex()
    )


def sign_document(
    key: Ed25519PrivateKey, payload_type: str, body: Mapping[str, object]
) -> bytes:
    """Return a signed envelope over the canonical, domain-separated payload."""
    payload = canonical_json(dict(body))
    signature = key.sign(signing_message(payload_type, payload))
    envelope = {
        "schema": ENVELOPE_SCHEMA,
        "payload_type": payload_type,
        "key_id": _key_id(key),
        "payload": payload,
        "signature": base64.urlsafe_b64encode(signature).decode("ascii").rstrip("="),
    }
    return (canonical_json(envelope) + "\n").encode("ascii")


def _check_key(store: SqliteLiveControlStore, key: Ed25519PrivateKey) -> None:
    if _key_id(key) != store.trust_anchor:
        raise AdminError("signing key is not the store's pinned trust anchor")


def _register(
    store: SqliteLiveControlStore,
    envelope: bytes,
    anchor: TrustAnchor,
    *,
    kind: str,
    now: datetime,
    event: str,
    admin: str,
    origin: str,
) -> None:
    payload_type = (
        AUTHORIZATION_SCHEMA if kind == KIND_AUTHORIZATION else INVENTORY_SCHEMA
    )
    payload, body = verify_envelope(
        envelope, anchor, payload_type=payload_type, max_bytes=1048576
    )
    if kind == KIND_AUTHORIZATION:
        record = parse_authorization(payload, body)
        tenant, version, doc, supersedes = (
            record.tenant_id,
            record.version,
            record.record_id,
            record.supersedes,
        )
    else:
        snapshot = parse_snapshot(payload, body)
        if snapshot.as_of > now or now - snapshot.as_of > snapshot.max_age:
            raise AdminError("inventory snapshot is outside its freshness window")
        tenant, version, doc, supersedes = (
            snapshot.tenant_id,
            snapshot.snapshot_version,
            snapshot.source,
            snapshot.supersedes,
        )
    store.accept_version(
        tenant_id=tenant,
        kind=kind,
        version=version,
        document_id=doc,
        digest=document_digest(payload_type, payload),
        payload=payload,
        supersedes=supersedes,
        now=format_timestamp(now),
        audit=LiveAuditRow(
            sequence=0,
            tenant_id=tenant,
            event=event,
            actor_kind="human",
            actor_id=admin,
            document_id=doc,
            version=version,
            reason="admin_out_of_band",
            mode="live",
            origin=origin,
            recorded_at=format_timestamp(now),
        ),
    )


def _anchor(key: Ed25519PrivateKey) -> TrustAnchor:
    return TrustAnchor(bytes.fromhex(public_key_hex(key)))


def _validity(not_before: datetime, expires_at: datetime, now: datetime) -> None:
    if not not_before < expires_at or expires_at <= now:
        raise AdminError("validity interval is empty")
    if (
        expires_at - not_before > MAX_RECORD_LIFETIME
        or expires_at - now > MAX_RECORD_LIFETIME
    ):
        raise AdminError("record lifetime exceeds the seven-day ceiling")


def create_record(
    store: SqliteLiveControlStore,
    key: Ed25519PrivateKey,
    directories: Directories,
    *,
    tenant: str,
    admin: str,
    record_id: str,
    providers: Sequence[str],
    budget: BudgetUsage,
    not_before: datetime,
    expires_at: datetime,
    origin: str,
    now: datetime,
) -> bytes:
    """Sign and register a new record (new record ID, explicit new budget)."""
    check_admin(directories, admin, tenant)
    _check_key(store, key)
    if not is_identifier(record_id) or not _ORIGIN.fullmatch(origin):
        raise AdminError("invalid record identifier or origin")
    chosen = sorted(set(providers))
    if not chosen or any(p not in PROVIDERS for p in chosen):
        raise AdminError("invalid providers")
    try:
        parse_budget(budget_dict(budget))
    except ValueError, TypeError:
        raise AdminError("invalid or unbounded budget") from None
    _validity(not_before, expires_at, now)
    latest = store.latest_version(tenant, KIND_AUTHORIZATION)
    if latest is not None and latest.document_id == record_id:
        raise AdminError("record ID already in use; use extend or revoke")
    body = {
        "schema": AUTHORIZATION_SCHEMA,
        "record_id": record_id,
        "version": 1 if latest is None else latest.version + 1,
        "tenant_id": tenant,
        "authorizing_admin": admin,
        "providers": chosen,
        "budget": budget_dict(budget),
        "not_before": format_timestamp(not_before),
        "expires_at": format_timestamp(expires_at),
        "created_at": format_timestamp(now),
        "origin": origin,
        "supersedes": None if latest is None else latest.version,
        "status": "active",
        "control_store_id": store.store_id,
    }
    envelope = sign_document(key, AUTHORIZATION_SCHEMA, body)
    _register(
        store,
        envelope,
        _anchor(key),
        kind=KIND_AUTHORIZATION,
        event="live_authorization_created",
        admin=admin,
        origin=origin,
        now=now,
    )
    return envelope


def _successor(
    store: SqliteLiveControlStore,
    key: Ed25519PrivateKey,
    directories: Directories,
    current: bytes,
    *,
    admin: str,
    origin: str,
    now: datetime,
    status: str,
    not_before: datetime | None,
    expires_at: datetime | None,
    event: str,
) -> bytes:
    _check_key(store, key)
    if not _ORIGIN.fullmatch(origin):
        raise AdminError("invalid origin")
    payload, raw_body = verify_envelope(
        current, _anchor(key), payload_type=AUTHORIZATION_SCHEMA, max_bytes=65536
    )
    record = parse_authorization(payload, raw_body)
    check_admin(directories, admin, record.tenant_id)
    latest = store.latest_version(record.tenant_id, KIND_AUTHORIZATION)
    if (
        latest is None
        or latest.version != record.version
        or latest.digest != record.digest
    ):
        raise AdminError("record is not the current accepted version")
    if record.status == "revoked":
        raise AdminError("record is revoked; create a new record")
    body = dict(raw_body)
    start = not_before if not_before is not None else record.not_before
    end = expires_at if expires_at is not None else record.expires_at
    if status == "revoked":
        # The window is kept; the signed status makes every use refuse, and
        # the higher version makes every earlier version a rollback.
        start, end = record.not_before, record.expires_at
        if now > end:
            raise AdminError("record already expired; nothing to revoke")
    else:
        _validity(start, end, now)
    body.update(
        {
            "version": record.version + 1,
            "supersedes": record.version,
            "status": status,
            "not_before": format_timestamp(start),
            "expires_at": format_timestamp(end),
            "created_at": format_timestamp(now),
            "origin": origin,
            "authorizing_admin": record.authorizing_admin,
        }
    )
    envelope = sign_document(key, AUTHORIZATION_SCHEMA, body)
    _register(
        store,
        envelope,
        _anchor(key),
        kind=KIND_AUTHORIZATION,
        event=event,
        admin=admin,
        origin=origin,
        now=now,
    )
    return envelope


def extend_record(
    store: SqliteLiveControlStore,
    key: Ed25519PrivateKey,
    directories: Directories,
    current: bytes,
    *,
    admin: str,
    expires_at: datetime,
    origin: str,
    now: datetime,
    not_before: datetime | None = None,
) -> bytes:
    """Sign the next version with a new validity window only (same grant)."""
    return _successor(
        store,
        key,
        directories,
        current,
        admin=admin,
        origin=origin,
        now=now,
        status="active",
        not_before=not_before,
        expires_at=expires_at,
        event="live_authorization_extended",
    )


def revoke_record(
    store: SqliteLiveControlStore,
    key: Ed25519PrivateKey,
    directories: Directories,
    current: bytes,
    *,
    admin: str,
    origin: str,
    now: datetime,
) -> bytes:
    """Sign a revoking successor; older versions become rolled back."""
    return _successor(
        store,
        key,
        directories,
        current,
        admin=admin,
        origin=origin,
        now=now,
        status="revoked",
        not_before=None,
        expires_at=None,
        event="live_authorization_revoked",
    )


def sign_inventory(
    store: SqliteLiveControlStore,
    key: Ed25519PrivateKey,
    directories: Directories,
    snapshot: Mapping[str, object],
    *,
    admin: str,
    origin: str,
    now: datetime,
) -> bytes:
    """Sign an administrator-validated inventory snapshot as the next version."""
    _check_key(store, key)
    if not _ORIGIN.fullmatch(origin):
        raise AdminError("invalid origin")
    allowed = {"tenant_id", "source", "as_of", "max_age_seconds", "records"}
    if set(snapshot) != allowed:
        raise AdminError("snapshot must contain exactly the curated fields")
    tenant = snapshot["tenant_id"]
    if not isinstance(tenant, str):
        raise AdminError("invalid tenant")
    check_admin(directories, admin, tenant)
    latest = store.latest_version(tenant, KIND_INVENTORY)
    body = {
        **snapshot,
        "schema": INVENTORY_SCHEMA,
        "snapshot_version": 1 if latest is None else latest.version + 1,
        "supersedes": None if latest is None else latest.version,
        "validated_by": admin,
        "control_store_id": store.store_id,
    }
    envelope = sign_document(key, INVENTORY_SCHEMA, body)
    try:
        _register(
            store,
            envelope,
            _anchor(key),
            kind=KIND_INVENTORY,
            now=now,
            event="inventory_validated",
            admin=admin,
            origin=origin,
        )
    except LiveAuthorizationInvalid as refused:
        raise AdminError(f"snapshot refused: {refused.reason}") from None
    return envelope


def show(store: SqliteLiveControlStore, tenant: str) -> dict[str, object]:
    """Sanitized summary: latest versions, usage, and audit (no secrets)."""
    latest = store.latest_version(tenant, KIND_AUTHORIZATION)
    inventory = store.latest_version(tenant, KIND_INVENTORY)
    return {
        "store_id": store.store_id,
        "trust_anchor": store.trust_anchor,
        "authorization": None
        if latest is None
        else {
            "record_id": latest.document_id,
            "version": latest.version,
        },
        "inventory_version": None if inventory is None else inventory.version,
        "tenant_usage": budget_dict(store.usage(tenant)),
        "audit": [
            {
                "sequence": row.sequence,
                "event": row.event,
                "actor_id": row.actor_id,
                "document_id": row.document_id,
                "version": row.version,
                "reason": row.reason,
                "origin": row.origin,
                "recorded_at": row.recorded_at,
            }
            for row in store.audit_events(tenant)
        ],
    }


# --- command line -------------------------------------------------------------


def load_private_key(path: Path, passphrase_env: str | None) -> Ed25519PrivateKey:
    """Load the administrator's PEM (PKCS#8) Ed25519 key; never printed."""
    password = None
    if passphrase_env:
        value = os.environ.get(passphrase_env)
        if not value:
            raise AdminError("passphrase variable is not set")
        password = value.encode("utf-8")
    try:
        key = serialization.load_pem_private_key(path.read_bytes(), password=password)
    except OSError, ValueError, TypeError:
        raise AdminError("private key unreadable") from None
    if not isinstance(key, Ed25519PrivateKey):
        raise AdminError("private key is not Ed25519")
    return key


def _write(path: Path, data: bytes, replace: bool) -> None:
    if path.exists() and not replace:
        raise AdminError("output exists; pass --replace to replace it atomically")
    temporary = path.with_name(path.name + ".tmp")
    temporary.write_bytes(data)
    os.replace(temporary, path)


def _when(value: str | None, default: datetime) -> datetime:
    return default if value is None else parse_timestamp(value)


def main(argv: Sequence[str] | None = None) -> int:
    """Command-line entry point (exit code 0 on success, 2 on refusal)."""
    parser = argparse.ArgumentParser(
        prog="live_admin", description=__doc__.splitlines()[0]
    )
    sub = parser.add_subparsers(dest="command", required=True)
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--store", type=Path, required=True)
    signing = argparse.ArgumentParser(add_help=False)
    signing.add_argument("--private-key", type=Path, required=True)
    signing.add_argument("--passphrase-env")
    signing.add_argument("--admin", required=True)
    signing.add_argument("--origin", default="local-admin")
    signing.add_argument("--out", type=Path, required=True)
    signing.add_argument("--replace", action="store_true")
    create = sub.add_parser("create", parents=[common, signing])
    create.add_argument("--init-store", action="store_true")
    create.add_argument("--tenant", required=True)
    create.add_argument("--record-id", required=True)
    create.add_argument("--providers", required=True)
    create.add_argument(
        "--budget", required=True, help="JSON object of the five limits"
    )
    create.add_argument("--not-before")
    create.add_argument("--expires-at", required=True)
    extend = sub.add_parser("extend", parents=[common, signing])
    extend.add_argument("--record", type=Path, required=True)
    extend.add_argument("--expires-at", required=True)
    revoke = sub.add_parser("revoke", parents=[common, signing])
    revoke.add_argument("--record", type=Path, required=True)
    inventory = sub.add_parser("sign-inventory", parents=[common, signing])
    inventory.add_argument("--snapshot", type=Path, required=True)
    shown = sub.add_parser("show", parents=[common])
    shown.add_argument("--tenant", required=True)
    args = parser.parse_args(argv)
    now = datetime.now(UTC).replace(microsecond=0)
    directories = fixture_directories()
    try:
        if args.command == "show":
            print(
                json.dumps(
                    show(SqliteLiveControlStore(args.store), args.tenant), indent=2
                )
            )
            return 0
        if args.out.exists() and not args.replace:
            raise AdminError("output exists; pass --replace to replace it atomically")
        if args.command == "create":
            check_admin(directories, args.admin, args.tenant)
        key = load_private_key(args.private_key, args.passphrase_env)
        if args.command == "create" and args.init_store:
            store = SqliteLiveControlStore.initialize(
                args.store, trust_anchor=_key_id(key), now=format_timestamp(now)
            )
        else:
            store = SqliteLiveControlStore(args.store)
        if args.command == "create":
            budget = parse_budget(strict_json(args.budget))
            envelope = create_record(
                store,
                key,
                directories,
                tenant=args.tenant,
                admin=args.admin,
                record_id=args.record_id,
                providers=[p.strip() for p in args.providers.split(",")],
                budget=budget,
                not_before=_when(args.not_before, now),
                expires_at=parse_timestamp(args.expires_at),
                origin=args.origin,
                now=now,
            )
        elif args.command in ("extend", "revoke"):
            current = args.record.read_bytes()
            if args.command == "extend":
                envelope = extend_record(
                    store,
                    key,
                    directories,
                    current,
                    admin=args.admin,
                    expires_at=parse_timestamp(args.expires_at),
                    origin=args.origin,
                    now=now,
                )
            else:
                envelope = revoke_record(
                    store,
                    key,
                    directories,
                    current,
                    admin=args.admin,
                    origin=args.origin,
                    now=now,
                )
        else:
            snapshot = strict_json(args.snapshot.read_text(encoding="utf-8"))
            if not isinstance(snapshot, dict):
                raise AdminError("snapshot must be a JSON object")
            envelope = sign_inventory(
                store,
                key,
                directories,
                snapshot,
                admin=args.admin,
                origin=args.origin,
                now=now,
            )
        _write(args.out, envelope, args.replace)
        print(f"signed; trust anchor public key {public_key_hex(key)}")
        return 0
    except (
        AdminError,
        LiveAuthorizationInvalid,
        LiveControlUnavailable,
        ValueError,
        OSError,
    ) as error:
        if isinstance(error, LiveAuthorizationInvalid):
            reason = error.reason
        elif isinstance(error, (AdminError, LiveControlUnavailable)):
            reason = str(error)
        else:
            reason = "administration input or file operation failed"
        print(f"refused: {reason}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
