"""SQLite live-control store: a separate, durable ledger for live authority.

S10-C1 (HD-6 option a). This store is **separate** from the S04 workflow
store (whose schema v4 is unchanged) and is its own transaction boundary;
nothing here is atomic with workflow transitions.

Design:

* Never created implicitly. ``initialize`` creates a new store (refusing if
  any file already exists at the path) with a random ``store_id`` and the
  pinned trust-anchor fingerprint. Opening requires an existing, intact,
  version-1 store; a missing, unreadable, corrupt, or unexpected database
  raises ``LiveControlUnavailable``. A lost store is therefore never silently
  replaced by an empty one: a re-initialized store has a new ``store_id``,
  and every signed record names the store it was issued for.
* One short-lived connection per operation, ``BEGIN IMMEDIATE`` for every
  write (serialized check-then-write), ``synchronous=FULL``, bound parameters.
* ``accepted_versions``, ``reservations``, and ``audit`` are append-only:
  triggers abort every ``UPDATE`` and ``DELETE``. There is no refund path.
* Every transaction re-reads ``schema_info`` and refuses if the store
  identity changed under the open handle.

Residual limits (documented): SQLite triggers do not stop a sufficiently
privileged operator from replacing or rolling back the whole database file
with an older copy of the same store; S14 deployment storage and identity
controls own that protection.
"""

from __future__ import annotations

import re
import secrets
import sqlite3
from collections.abc import Callable, Iterator, Sequence
from contextlib import contextmanager
from functools import cache
from pathlib import Path

from track2.live_authorization import LiveRefusal, exhausted, refusal
from track2.ports import (
    BUDGET_FIELDS,
    AcceptedVersion,
    BudgetUsage,
    LiveAuditRow,
    LiveControlUnavailable,
    Reservation,
)

SCHEMA_VERSION = 1
BUSY_TIMEOUT_MS = 10000
_STORE_ID = re.compile(r"[0-9a-f]{32}")
_HEX64 = re.compile(r"[0-9a-f]{64}")
_TIMESTAMP = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z")
_KINDS = ("authorization", "inventory")

_DDL = """
CREATE TABLE schema_info (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    version INTEGER NOT NULL,
    store_id TEXT NOT NULL,
    trust_anchor TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE TRIGGER schema_info_no_update BEFORE UPDATE ON schema_info
BEGIN SELECT RAISE(ABORT, 'live-control schema is immutable'); END;
CREATE TRIGGER schema_info_no_delete BEFORE DELETE ON schema_info
BEGIN SELECT RAISE(ABORT, 'live-control schema is immutable'); END;
CREATE TABLE accepted_versions (
    tenant_id TEXT NOT NULL,
    kind TEXT NOT NULL CHECK (kind IN ('authorization', 'inventory')),
    version INTEGER NOT NULL CHECK (version >= 1),
    document_id TEXT NOT NULL,
    digest TEXT NOT NULL,
    payload TEXT NOT NULL,
    accepted_at TEXT NOT NULL,
    PRIMARY KEY (tenant_id, kind, version)
);
CREATE TRIGGER accepted_versions_no_update BEFORE UPDATE ON accepted_versions
BEGIN SELECT RAISE(ABORT, 'accepted versions are append-only'); END;
CREATE TRIGGER accepted_versions_no_delete BEFORE DELETE ON accepted_versions
BEGIN SELECT RAISE(ABORT, 'accepted versions are append-only'); END;
CREATE TABLE reservations (
    reservation_id INTEGER PRIMARY KEY AUTOINCREMENT,
    tenant_id TEXT NOT NULL,
    run_id TEXT NOT NULL,
    provider TEXT NOT NULL,
    entry TEXT NOT NULL CHECK (entry IN ('reservation', 'overage')),
    document_id TEXT NOT NULL,
    version INTEGER NOT NULL,
    model_calls INTEGER NOT NULL CHECK (model_calls >= 0),
    input_tokens INTEGER NOT NULL CHECK (input_tokens >= 0),
    output_tokens INTEGER NOT NULL CHECK (output_tokens >= 0),
    embedding_calls INTEGER NOT NULL CHECK (embedding_calls >= 0),
    flow_calls INTEGER NOT NULL CHECK (flow_calls >= 0),
    recorded_at TEXT NOT NULL
);
CREATE INDEX reservations_by_tenant ON reservations (tenant_id, run_id);
CREATE TRIGGER reservations_no_update BEFORE UPDATE ON reservations
BEGIN SELECT RAISE(ABORT, 'reservations are append-only'); END;
CREATE TRIGGER reservations_no_delete BEFORE DELETE ON reservations
BEGIN SELECT RAISE(ABORT, 'reservations are append-only'); END;
CREATE TABLE audit (
    sequence INTEGER PRIMARY KEY AUTOINCREMENT,
    tenant_id TEXT NOT NULL,
    event TEXT NOT NULL,
    actor_kind TEXT NOT NULL,
    actor_id TEXT NOT NULL,
    document_id TEXT NOT NULL,
    version INTEGER NOT NULL,
    reason TEXT NOT NULL,
    mode TEXT NOT NULL,
    origin TEXT NOT NULL,
    recorded_at TEXT NOT NULL
);
CREATE TRIGGER audit_no_update BEFORE UPDATE ON audit
BEGIN SELECT RAISE(ABORT, 'live audit is append-only'); END;
CREATE TRIGGER audit_no_delete BEFORE DELETE ON audit
BEGIN SELECT RAISE(ABORT, 'live audit is append-only'); END;
"""

_SUM = ", ".join(f"COALESCE(SUM({name}), 0)" for name in BUDGET_FIELDS)


def _schema(db: sqlite3.Connection) -> frozenset[tuple[str, str, str, str]]:
    return frozenset(
        db.execute(
            "SELECT type, name, tbl_name, sql FROM sqlite_schema WHERE sql IS NOT NULL"
        ).fetchall()
    )


@cache
def _expected_schema() -> frozenset[tuple[str, str, str, str]]:
    db = sqlite3.connect(":memory:")
    try:
        db.executescript(_DDL)
        return _schema(db)
    finally:
        db.close()


def _check_schema(db: sqlite3.Connection) -> None:
    if _schema(db) != _expected_schema():
        raise LiveControlUnavailable("live-control store schema mismatch")


class SqliteLiveControlStore:
    """Durable implementation of the ``LiveControlStore`` port."""

    def __init__(self, path: Path) -> None:
        """Open an existing, intact store.

        Raises:
            LiveControlUnavailable: Missing, unreadable, corrupt, incomplete,
                or unexpected-version database. Never creates a database.
        """
        self._path = Path(path)
        if not self._path.is_file():
            raise LiveControlUnavailable("live-control store missing")
        try:
            with self._connect() as db:
                check = db.execute("PRAGMA quick_check").fetchone()
                if check is None or check[0] != "ok":
                    raise LiveControlUnavailable("live-control store corrupt")
                _check_schema(db)
                self._store_id, self._anchor = self._identity(db)
        except sqlite3.Error:
            raise LiveControlUnavailable("live-control store unavailable") from None

    def __repr__(self) -> str:
        return "SqliteLiveControlStore(<path>)"

    @classmethod
    def initialize(
        cls, path: Path, *, trust_anchor: str, now: str
    ) -> SqliteLiveControlStore:
        """Create a new store; refuse if anything exists at ``path``.

        Only the out-of-band administrator tool calls this. Legitimate
        first-time setup is therefore an explicit act, distinct from a lost
        or reset store, which the runtime refuses to recreate.
        """
        if not _HEX64.fullmatch(trust_anchor) or not _TIMESTAMP.fullmatch(now):
            raise LiveControlUnavailable("invalid initialization input")
        target = Path(path)
        try:
            with target.open("xb"):
                pass
        except OSError:
            raise LiveControlUnavailable("live-control store already exists") from None
        store_id = secrets.token_hex(16)
        # Values are validated hex and timestamp literals, so the schema and
        # the identity row commit in one transaction.
        identity = (
            f"INSERT INTO schema_info VALUES (1, {SCHEMA_VERSION}, "
            f"'{store_id}', '{trust_anchor}', '{now}');\n"
        )
        try:
            db = sqlite3.connect(target, isolation_level=None)
            try:
                db.execute("PRAGMA synchronous = FULL")
                db.executescript("BEGIN IMMEDIATE;\n" + _DDL + identity + "COMMIT;")
            finally:
                db.close()
        except sqlite3.Error:
            raise LiveControlUnavailable(
                "live-control store initialization failed"
            ) from None
        return cls(target)

    @staticmethod
    def _identity(db: sqlite3.Connection) -> tuple[str, str]:
        rows = db.execute(
            "SELECT version, store_id, trust_anchor FROM schema_info"
        ).fetchall()
        if len(rows) != 1:
            raise LiveControlUnavailable("live-control identity missing")
        version, store_id, anchor = rows[0]
        if (
            version != SCHEMA_VERSION
            or not isinstance(store_id, str)
            or not _STORE_ID.fullmatch(store_id)
            or not isinstance(anchor, str)
            or not _HEX64.fullmatch(anchor)
        ):
            raise LiveControlUnavailable("unexpected live-control schema")
        return store_id, anchor

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        if not self._path.is_file():
            raise LiveControlUnavailable("live-control store missing")
        connection = sqlite3.connect(
            self._path.resolve().as_uri() + "?mode=rw",
            uri=True,
            timeout=BUSY_TIMEOUT_MS / 1000,
            isolation_level=None,
        )
        try:
            connection.execute(f"PRAGMA busy_timeout = {BUSY_TIMEOUT_MS}")
            connection.execute("PRAGMA synchronous = FULL")
            yield connection
        finally:
            connection.close()

    @contextmanager
    def _transaction(self) -> Iterator[sqlite3.Connection]:
        """One exclusive transaction that re-verifies the store identity."""
        try:
            with self._connect() as db:
                db.execute("BEGIN IMMEDIATE")
                try:
                    if self._identity(db) != (self._store_id, self._anchor):
                        raise LiveControlUnavailable("live-control store replaced")
                    _check_schema(db)
                    yield db
                except BaseException:
                    db.execute("ROLLBACK")
                    raise
                db.execute("COMMIT")
        except sqlite3.Error:
            raise LiveControlUnavailable("live-control store unavailable") from None

    @property
    def store_id(self) -> str:
        """Random identity fixed at initialization."""
        return self._store_id

    @property
    def trust_anchor(self) -> str:
        """Pinned admin public-key fingerprint."""
        return self._anchor

    # --- versions -------------------------------------------------------------

    @staticmethod
    def _version_row(row: tuple[object, ...]) -> AcceptedVersion:
        tenant, kind, version, document_id, digest, payload = row
        if not (
            isinstance(tenant, str)
            and isinstance(kind, str)
            and type(version) is int
            and isinstance(document_id, str)
            and isinstance(digest, str)
            and isinstance(payload, str)
        ):
            raise LiveControlUnavailable("inconsistent accepted version")
        return AcceptedVersion(tenant, kind, version, document_id, digest, payload)

    def _fetch_version(
        self, db: sqlite3.Connection, tenant_id: str, kind: str, version: int
    ) -> AcceptedVersion | None:
        row = db.execute(
            "SELECT tenant_id, kind, version, document_id, digest, payload "
            "FROM accepted_versions WHERE tenant_id = ? AND kind = ? AND version = ?",
            (tenant_id, kind, version),
        ).fetchone()
        return None if row is None else self._version_row(row)

    def _latest(
        self, db: sqlite3.Connection, tenant_id: str, kind: str
    ) -> AcceptedVersion | None:
        row = db.execute(
            "SELECT tenant_id, kind, version, document_id, digest, payload "
            "FROM accepted_versions WHERE tenant_id = ? AND kind = ? "
            "ORDER BY version DESC LIMIT 1",
            (tenant_id, kind),
        ).fetchone()
        return None if row is None else self._version_row(row)

    def accept_version(
        self,
        *,
        tenant_id: str,
        kind: str,
        version: int,
        document_id: str,
        digest: str,
        payload: str,
        supersedes: int | None,
        now: str,
        audit: LiveAuditRow | None = None,
    ) -> AcceptedVersion | None:
        """Atomic high-water acceptance (see the port contract)."""
        if kind not in _KINDS or type(version) is not int or version < 1:
            raise refusal(LiveRefusal.MALFORMED)
        with self._transaction() as db:
            previous = self._accept_version(
                db,
                AcceptedVersion(tenant_id, kind, version, document_id, digest, payload),
                supersedes,
                now,
            )
            if audit is not None:
                self._append_audit(db, audit)
            return previous

    def _accept_version(
        self,
        db: sqlite3.Connection,
        row: AcceptedVersion,
        supersedes: int | None,
        now: str,
    ) -> AcceptedVersion | None:
        latest = self._latest(db, row.tenant_id, row.kind)
        if latest is not None and row.version < latest.version:
            raise refusal(LiveRefusal.ROLLED_BACK)
        if latest is not None and row.version == latest.version:
            if latest.digest != row.digest or latest.document_id != row.document_id:
                raise refusal(LiveRefusal.CONFLICT)
            return (
                None
                if supersedes is None
                else self._fetch_version(db, row.tenant_id, row.kind, supersedes)
            )
        expected = None if latest is None else latest.version
        if supersedes != expected or row.version != (expected or 0) + 1:
            raise refusal(LiveRefusal.INCONSISTENT_SUPERSESSION)
        db.execute(
            "INSERT INTO accepted_versions VALUES (?, ?, ?, ?, ?, ?, ?)",
            (
                row.tenant_id,
                row.kind,
                row.version,
                row.document_id,
                row.digest,
                row.payload,
                now,
            ),
        )
        return latest

    def latest_version(self, tenant_id: str, kind: str) -> AcceptedVersion | None:
        """The highest accepted version."""
        with self._transaction() as db:
            return self._latest(db, tenant_id, kind)

    # --- budgets --------------------------------------------------------------

    @staticmethod
    def _sum(db: sqlite3.Connection, tenant_id: str, run_id: str | None) -> BudgetUsage:
        if run_id is None:
            row = db.execute(
                f"SELECT {_SUM} FROM reservations WHERE tenant_id = ?", (tenant_id,)
            ).fetchone()
        else:
            row = db.execute(
                f"SELECT {_SUM} FROM reservations WHERE tenant_id = ? AND run_id = ?",
                (tenant_id, run_id),
            ).fetchone()
        if row is None or any(type(v) is not int or v < 0 for v in row):
            raise LiveControlUnavailable("inconsistent accounting")
        return BudgetUsage(*row)

    def reserve(
        self,
        *,
        tenant_id: str,
        run_id: str,
        provider: str,
        document_id: str,
        version: int,
        units: BudgetUsage,
        run_limit: BudgetUsage,
        tenant_limit: BudgetUsage,
        now: str,
        successor: AcceptedVersion | None = None,
        check_time: Callable[[], str] | None = None,
    ) -> Reservation:
        """Check both ceilings and insert the reservation in one transaction."""
        quantities = units.as_tuple()
        if any(type(q) is not int or q < 0 for q in quantities) or not any(quantities):
            raise refusal(LiveRefusal.BUDGET_INVALID_QUANTITY)
        with self._transaction() as db:
            if check_time is not None:
                now = check_time()
            if successor is not None:
                if (
                    successor.tenant_id != tenant_id
                    or successor.kind != "authorization"
                    or successor.document_id != document_id
                    or successor.version != version
                ):
                    raise LiveControlUnavailable("inconsistent reservation authority")
                self._accept_version(db, successor, version - 1 or None, now)
            current = self._latest(db, tenant_id, "authorization")
            if current is None:
                raise LiveControlUnavailable("inconsistent accounting")
            if current.version != version or current.document_id != document_id:
                # Verified record was superseded between check and reserve.
                raise refusal(LiveRefusal.ROLLED_BACK)
            orphans = db.execute(
                "SELECT COUNT(*) FROM reservations r WHERE r.tenant_id = ? AND NOT "
                "EXISTS (SELECT 1 FROM accepted_versions a WHERE a.tenant_id = "
                "r.tenant_id AND a.kind = 'authorization' AND a.version = r.version "
                "AND a.document_id = r.document_id)",
                (tenant_id,),
            ).fetchone()
            if orphans is None or orphans[0] != 0:
                raise LiveControlUnavailable("inconsistent accounting")
            for used, limit in (
                (self._sum(db, tenant_id, None), tenant_limit),
                (self._sum(db, tenant_id, run_id), run_limit),
            ):
                for have, add, cap in zip(
                    used.as_tuple(), quantities, limit.as_tuple(), strict=True
                ):
                    if add and have + add > cap:
                        raise exhausted()
            cursor = db.execute(
                "INSERT INTO reservations (tenant_id, run_id, provider, entry, "
                "document_id, version, model_calls, input_tokens, output_tokens, "
                "embedding_calls, flow_calls, recorded_at) "
                "VALUES (?, ?, ?, 'reservation', ?, ?, ?, ?, ?, ?, ?, ?)",
                (tenant_id, run_id, provider, document_id, version, *quantities, now),
            )
            reservation_id = cursor.lastrowid
        if reservation_id is None:
            raise LiveControlUnavailable("reservation not recorded")
        return Reservation(reservation_id, tenant_id, run_id, provider, units)

    def record_overage(
        self, reservation: Reservation, units: BudgetUsage, *, now: str
    ) -> None:
        """Append observed usage beyond a reservation (never a refund)."""
        quantities = units.as_tuple()
        if any(type(q) is not int or q < 0 for q in quantities):
            raise refusal(LiveRefusal.BUDGET_INVALID_QUANTITY)
        with self._transaction() as db:
            row = db.execute(
                "SELECT document_id, version FROM reservations WHERE reservation_id = ? "
                "AND tenant_id = ? AND run_id = ? AND entry = 'reservation'",
                (reservation.reservation_id, reservation.tenant_id, reservation.run_id),
            ).fetchone()
            if row is None:
                raise LiveControlUnavailable("unknown reservation")
            db.execute(
                "INSERT INTO reservations (tenant_id, run_id, provider, entry, "
                "document_id, version, model_calls, input_tokens, output_tokens, "
                "embedding_calls, flow_calls, recorded_at) "
                "VALUES (?, ?, ?, 'overage', ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    reservation.tenant_id,
                    reservation.run_id,
                    reservation.provider,
                    row[0],
                    row[1],
                    *quantities,
                    now,
                ),
            )

    def usage(self, tenant_id: str, run_id: str | None = None) -> BudgetUsage:
        """Accumulated usage (reservations plus overages)."""
        with self._transaction() as db:
            return self._sum(db, tenant_id, run_id)

    # --- audit ----------------------------------------------------------------

    def append_audit(self, row: LiveAuditRow) -> int:
        """Append one sanitized audit event."""
        with self._transaction() as db:
            return self._append_audit(db, row)

    @staticmethod
    def _append_audit(db: sqlite3.Connection, row: LiveAuditRow) -> int:
        cursor = db.execute(
            "INSERT INTO audit (tenant_id, event, actor_kind, actor_id, "
            "document_id, version, reason, mode, origin, recorded_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                row.tenant_id,
                row.event,
                row.actor_kind,
                row.actor_id,
                row.document_id,
                row.version,
                row.reason,
                row.mode,
                row.origin,
                row.recorded_at,
            ),
        )
        sequence = cursor.lastrowid
        if sequence is None:
            raise LiveControlUnavailable("audit not recorded")
        return sequence

    def audit_events(self, tenant_id: str) -> Sequence[LiveAuditRow]:
        """The tenant's audit events in order."""
        with self._transaction() as db:
            rows = db.execute(
                "SELECT sequence, tenant_id, event, actor_kind, actor_id, document_id, "
                "version, reason, mode, origin, recorded_at FROM audit "
                "WHERE tenant_id = ? ORDER BY sequence",
                (tenant_id,),
            ).fetchall()
        return tuple(LiveAuditRow(*row) for row in rows)
