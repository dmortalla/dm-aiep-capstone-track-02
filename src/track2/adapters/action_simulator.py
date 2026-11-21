"""Deterministic external-action simulator with a durable side-effect ledger.

The simulator stands in for an external system (Power Automate in S09). Its
ledger is a separate SQLite file, so whether an effect already happened is
known from durable storage, never from the memory of the process that asked.
An effect is applied at most once per idempotency key, which is bound to its
request identity.

This shows the S04 dispatch path replays safely against an idempotent
receiver. It does not prove exactly-once behavior for a real provider, which
depends on that provider honoring the key (S09).

Fault plans make timeouts, transient failures, and permanent failures
deterministic. ``apply_then_timeout`` applies the effect and then reports a
timeout, the case where the caller cannot know whether the action ran.
"""

import sqlite3
from collections.abc import Iterable
from enum import StrEnum
from pathlib import Path
from threading import Lock

from track2.ports import (
    ActionTimeout,
    DispatchReceipt,
    DispatchRequest,
    PermanentActionError,
    TransientActionError,
)


class SimulatedOutcome(StrEnum):
    """One scripted outcome for a simulator call."""

    OK = "ok"
    TIMEOUT = "timeout"
    APPLY_THEN_TIMEOUT = "apply_then_timeout"
    TRANSIENT = "transient"
    PERMANENT = "permanent"


_SCHEMA = """
CREATE TABLE IF NOT EXISTS effects (
    idempotency_key TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    workflow_id TEXT NOT NULL,
    action TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS calls (
    call_id INTEGER PRIMARY KEY AUTOINCREMENT,
    idempotency_key TEXT NOT NULL,
    outcome TEXT NOT NULL,
    applied_now INTEGER NOT NULL
);
"""


class SqliteActionSimulator:
    """Idempotent simulated action receiver backed by a SQLite ledger."""

    def __init__(
        self, path: Path, faults: Iterable[SimulatedOutcome | str] = ()
    ) -> None:
        """Open the ledger.

        Args:
            path: Ledger database file (separate from the workflow store).
            faults: Scripted outcomes consumed one per call; afterwards ``OK``.
        """
        self._path = Path(path)
        self._faults = [SimulatedOutcome(f) for f in faults]
        self._lock = Lock()
        db = self._connect()
        try:
            db.executescript(f"BEGIN;{_SCHEMA}COMMIT;")
        finally:
            db.close()

    def _connect(self, timeout: float = 5) -> sqlite3.Connection:
        db = sqlite3.connect(self._path, timeout=timeout, isolation_level=None)
        try:
            db.execute("PRAGMA synchronous = FULL")
        except sqlite3.Error:
            db.close()
            raise
        return db

    def execute(
        self, request: DispatchRequest, *, timeout_seconds: float
    ) -> DispatchReceipt:
        """Apply the action at most once per key, honoring the fault plan.

        Raises:
            ActionTimeout: Scripted timeout (the effect may or may not exist).
            TransientActionError: Scripted retryable failure (no effect).
            PermanentActionError: Scripted permanent failure (no effect).
        """
        if timeout_seconds <= 0:
            raise ActionTimeout("No time left for the action")
        with self._lock:
            outcome = self._faults.pop(0) if self._faults else SimulatedOutcome.OK
        applies = outcome in (SimulatedOutcome.OK, SimulatedOutcome.APPLY_THEN_TIMEOUT)
        try:
            db = self._connect(timeout_seconds)
            try:
                db.execute("BEGIN IMMEDIATE")
                identity = (request.tenant_id, request.workflow_id, request.action)
                previous = db.execute(
                    "SELECT tenant_id, workflow_id, action FROM effects WHERE idempotency_key = ?",
                    (request.idempotency_key,),
                ).fetchone()
                if previous is not None and previous != identity:
                    raise PermanentActionError("Dispatch key content conflict")
                applied_now = applies and previous is None
                if applied_now:
                    db.execute(
                        "INSERT INTO effects (idempotency_key, tenant_id, workflow_id, action) "
                        "VALUES (?, ?, ?, ?)",
                        (request.idempotency_key, *identity),
                    )
                db.execute(
                    "INSERT INTO calls (idempotency_key, outcome, applied_now) VALUES (?, ?, ?)",
                    (request.idempotency_key, outcome.value, int(applied_now)),
                )
                db.execute("COMMIT")
            finally:
                db.close()
        except sqlite3.OperationalError as error:
            code = getattr(error, "sqlite_errorcode", 0) & 255
            if code in (sqlite3.SQLITE_BUSY, sqlite3.SQLITE_LOCKED):
                raise ActionTimeout("Simulator ledger deadline reached") from None
            raise
        if outcome in (SimulatedOutcome.TIMEOUT, SimulatedOutcome.APPLY_THEN_TIMEOUT):
            raise ActionTimeout("Simulated timeout")
        if outcome is SimulatedOutcome.TRANSIENT:
            raise TransientActionError("Simulated transient failure")
        if outcome is SimulatedOutcome.PERMANENT:
            raise PermanentActionError("Simulated permanent failure")
        return DispatchReceipt(
            idempotency_key=request.idempotency_key,
            applied_now=applied_now,
            external_ref="sim-" + request.idempotency_key[:16],
        )

    def effect_count(self, idempotency_key: str | None = None) -> int:
        """Return how many distinct side effects exist (optionally for one key)."""
        db = self._connect()
        try:
            if idempotency_key is None:
                row = db.execute("SELECT COUNT(*) FROM effects").fetchone()
            else:
                row = db.execute(
                    "SELECT COUNT(*) FROM effects WHERE idempotency_key = ?",
                    (idempotency_key,),
                ).fetchone()
        finally:
            db.close()
        return int(row[0])

    def calls(self, idempotency_key: str) -> list[tuple[str, bool]]:
        """Return the ordered (outcome, applied_now) history for one key."""
        db = self._connect()
        try:
            rows = db.execute(
                "SELECT outcome, applied_now FROM calls WHERE idempotency_key = ? "
                "ORDER BY call_id",
                (idempotency_key,),
            ).fetchall()
        finally:
            db.close()
        return [(str(outcome), bool(applied)) for outcome, applied in rows]
