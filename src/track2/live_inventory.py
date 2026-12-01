"""Validated live tenant resource inventory (SEC-02 S10 slice, HD-4 option a).

S10-C1. An owner-curated, administrator-signed snapshot
(``track2.live-inventory.v1``) behind the existing ``ResourceInventory`` port.

What the signature does and does not prove: a valid signature establishes the
snapshot's integrity and that the trusted administrator key signed it. It does
**not** prove the inventory claims are factually true. Before signing, the
administrator must validate each target's identity, ownership, authorized
scope, source provenance, and freshness against the real system of record.

Runtime rules (all fail closed):

* The snapshot is re-read and fully re-verified on **every** ``resolve``, so a
  replaced, tampered, or aged snapshot takes effect at the next lookup.
* Signature domain ``track2.live-inventory.v1`` differs from the live
  authorization domain, so neither document can stand in for the other.
* The snapshot version is accepted atomically in the live-control store
  (high-water, same-version conflict, supersession), so an older snapshot
  cannot silently roll back resource authority.
* A snapshot must be for this tenant, issued for this control store, signed
  by the pinned trust anchor, within its maximum age, and may contain only
  records owned by its tenant. Duplicate resource IDs are all returned so the
  existing authorizer reports ownership ambiguity; nothing is deduplicated.
* Per-record freshness, scope, ownership, and version checks remain the
  unchanged S03 authorizer checks.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta

from track2.identity import Clock, aware_now, is_identifier
from track2.live_authorization import (
    INVENTORY_SCHEMA,
    KIND_INVENTORY,
    MAX_INVENTORY_ENVELOPE_BYTES,
    LiveAuthority,
    LiveRefusal,
    TrustAnchor,
    document_digest,
    format_timestamp,
    parse_timestamp,
    verify_envelope,
)
from track2.ports import (
    InventoryRecord,
    LiveAuthorizationInvalid,
    LiveControlStore,
    LiveControlUnavailable,
)

MAX_RECORDS = 1000
MIN_MAX_AGE_SECONDS = 60
MAX_MAX_AGE_SECONDS = 7 * 24 * 3600
_STORE_ID = re.compile(r"[0-9a-f]{32}")

_SNAPSHOT_FIELDS = frozenset(
    {
        "schema",
        "tenant_id",
        "source",
        "snapshot_version",
        "supersedes",
        "as_of",
        "max_age_seconds",
        "validated_by",
        "control_store_id",
        "records",
    }
)
_RECORD_FIELDS = frozenset(
    {
        "resource_id",
        "owner_tenant_id",
        "resource_type",
        "environment",
        "version",
        "as_of",
    }
)


class InventoryRefusal:
    """Inventory-specific sanitized reasons (others reuse ``LiveRefusal``)."""

    MALFORMED = "live_inventory_malformed"
    WRONG_TENANT = "live_inventory_wrong_tenant"
    CROSS_TENANT_RECORD = "live_inventory_cross_tenant_record"
    STALE = "live_inventory_stale"
    FUTURE = "live_inventory_from_future"


class LiveInventoryUnvalidated(LiveAuthorizationInvalid):
    """The live inventory snapshot is not validated; lookups fail closed."""


@dataclass(frozen=True)
class InventorySnapshot:
    """A verified, validated inventory snapshot."""

    tenant_id: str
    source: str
    snapshot_version: int
    as_of: datetime
    max_age: timedelta
    validated_by: str
    digest: str
    records: tuple[InventoryRecord, ...]
    supersedes: int | None
    control_store_id: str

    def __repr__(self) -> str:
        return (
            f"InventorySnapshot(version={self.snapshot_version}, "
            f"records={len(self.records)})"
        )


def _strict_int(value: object, low: int, high: int) -> int:
    if type(value) is not int or not low <= value <= high:
        raise ValueError("integer")
    return value


def parse_snapshot(payload: str, body: Mapping[str, object]) -> InventorySnapshot:
    """Validate snapshot payload fields (structure only; no time checks)."""
    if body.get("schema") != INVENTORY_SCHEMA:
        raise LiveInventoryUnvalidated(LiveRefusal.UNSUPPORTED_SCHEMA.value)
    if set(body) != _SNAPSHOT_FIELDS:
        raise LiveInventoryUnvalidated(InventoryRefusal.MALFORMED)
    try:
        tenant = body["tenant_id"]
        source = body["source"]
        validated_by = body["validated_by"]
        for value in (tenant, source, validated_by):
            if not is_identifier(value):
                raise ValueError("identifier")
        version = _strict_int(body["snapshot_version"], 1, 2**31)
        supersedes_raw = body["supersedes"]
        supersedes = (
            None if supersedes_raw is None else _strict_int(supersedes_raw, 1, 2**31)
        )
        if (supersedes is None) != (version == 1) or (
            supersedes is not None and supersedes != version - 1
        ):
            raise ValueError("supersedes")
        store_id = body["control_store_id"]
        if not isinstance(store_id, str) or not _STORE_ID.fullmatch(store_id):
            raise ValueError("store")
        as_of = parse_timestamp(body["as_of"])
        max_age = _strict_int(
            body["max_age_seconds"], MIN_MAX_AGE_SECONDS, MAX_MAX_AGE_SECONDS
        )
        raw_records = body["records"]
        if not isinstance(raw_records, list) or len(raw_records) > MAX_RECORDS:
            raise ValueError("records")
        records: list[InventoryRecord] = []
        for item in raw_records:
            if not isinstance(item, dict) or set(item) != _RECORD_FIELDS:
                raise ValueError("record")
            for name in (
                "resource_id",
                "owner_tenant_id",
                "resource_type",
                "environment",
            ):
                if not is_identifier(item[name]):
                    raise ValueError(name)
            record_as_of = parse_timestamp(item["as_of"])
            if record_as_of > as_of:
                raise ValueError("record newer than snapshot")
            records.append(
                InventoryRecord(
                    resource_id=str(item["resource_id"]),
                    owner_tenant_id=str(item["owner_tenant_id"]),
                    resource_type=str(item["resource_type"]),
                    environment=str(item["environment"]),
                    source=str(source),
                    version=_strict_int(item["version"], 0, 2**31),
                    as_of=record_as_of,
                )
            )
    except ValueError, KeyError, TypeError:
        raise LiveInventoryUnvalidated(InventoryRefusal.MALFORMED) from None
    if any(record.owner_tenant_id != tenant for record in records):
        raise LiveInventoryUnvalidated(InventoryRefusal.CROSS_TENANT_RECORD)
    snapshot = InventorySnapshot(
        tenant_id=str(tenant),
        source=str(source),
        snapshot_version=version,
        as_of=as_of,
        max_age=timedelta(seconds=max_age),
        validated_by=str(validated_by),
        digest=document_digest(INVENTORY_SCHEMA, payload),
        records=tuple(records),
        supersedes=supersedes,
        control_store_id=store_id,
    )
    return snapshot


class ValidatedInventory:
    """``ResourceInventory`` over a signed snapshot, re-validated per lookup."""

    def __init__(
        self,
        anchor: TrustAnchor,
        store: LiveControlStore,
        snapshot_source: Callable[[], bytes | None],
        *,
        tenant_id: str,
        clock: Clock,
    ) -> None:
        """Bind the inventory to one tenant, trust anchor, and control store.

        Raises:
            LiveInventoryUnvalidated: The anchor is not the store's pinned
                anchor, or the store is unavailable.
        """
        try:
            LiveAuthority(anchor, store, clock=clock)
        except LiveAuthorizationInvalid as refused:
            raise LiveInventoryUnvalidated(refused.reason) from None
        if not is_identifier(tenant_id):
            raise LiveInventoryUnvalidated(InventoryRefusal.MALFORMED)
        self._anchor = anchor
        self._store = store
        self._source = snapshot_source
        self._tenant = tenant_id
        self._clock = clock

    def __repr__(self) -> str:
        return "ValidatedInventory(<signed snapshot>)"

    def validate(self) -> InventorySnapshot:
        """Fully verify the current snapshot now.

        Raises:
            LiveInventoryUnvalidated: With a sanitized reason.
        """
        try:
            raw = self._source()
        except Exception:  # noqa: BLE001 - unreadable means missing.
            raw = None
        if raw is None:
            raise LiveInventoryUnvalidated(LiveRefusal.MISSING.value)
        try:
            payload, body = verify_envelope(
                raw,
                self._anchor,
                payload_type=INVENTORY_SCHEMA,
                max_bytes=MAX_INVENTORY_ENVELOPE_BYTES,
            )
        except LiveAuthorizationInvalid as refused:
            raise LiveInventoryUnvalidated(refused.reason) from None
        snapshot = parse_snapshot(payload, body)
        if snapshot.tenant_id != self._tenant:
            raise LiveInventoryUnvalidated(InventoryRefusal.WRONG_TENANT)
        if snapshot.control_store_id != self._store.store_id:
            raise LiveInventoryUnvalidated(LiveRefusal.STORE_MISMATCH.value)
        now = aware_now(self._clock)
        if snapshot.as_of > now:
            raise LiveInventoryUnvalidated(InventoryRefusal.FUTURE)
        if now - snapshot.as_of > snapshot.max_age:
            raise LiveInventoryUnvalidated(InventoryRefusal.STALE)
        try:
            self._store.accept_version(
                tenant_id=snapshot.tenant_id,
                kind=KIND_INVENTORY,
                version=snapshot.snapshot_version,
                document_id=snapshot.source,
                digest=snapshot.digest,
                payload=payload,
                supersedes=snapshot.supersedes,
                now=format_timestamp(now),
            )
        except LiveControlUnavailable:
            raise LiveInventoryUnvalidated(
                LiveRefusal.CONTROL_UNAVAILABLE.value
            ) from None
        except LiveAuthorizationInvalid as refused:
            raise LiveInventoryUnvalidated(refused.reason) from None
        return snapshot

    def resolve(self, tenant_id: str, resource_id: str) -> Sequence[InventoryRecord]:
        """Return every record for the resource after full re-validation.

        Raises:
            LiveInventoryUnvalidated: Any validation failure (the S03
                authorizer turns this into a fail-closed denial).
        """
        snapshot = self.validate()
        if tenant_id != snapshot.tenant_id:
            return ()
        return tuple(r for r in snapshot.records if r.resource_id == resource_id)
