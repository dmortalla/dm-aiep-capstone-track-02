"""Deterministic simulated target system and its independent observer (S11).

DETERMINISTIC — SIMULATED TARGET SYSTEM — NOT A LIVE PROVIDER.

The simulated Power Automate flow (``power_automate_simulator``) applies its
effects to this target system **inside its own ledger transaction**: a
physical state change is written if and only if the flow's effect row is
written, so a ``false_success``, a rejection, or a timeout before apply
changes nothing observable. Target state lives in the same ledger file as
the flow's effect ledger (a separate file from the workflow store).

``SimulatedTargetObserver`` is the independent read path (FR-07): it opens
the ledger **read-only**, is tenant-scoped (a foreign or unknown target is
``not_found``), and never sees adapter receipts or callbacks. Seeds mirror
the fixture MCP server's status table, so S07 and S08 behaviour is unchanged
when the S11 runtime routes ``service_status`` through this system.

Effects per catalog action (one physical change at most per dispatch ref):

* ``restart_service``: status ``healthy``, restart generation +1.
* ``scale_service``: replicas set to the requested count (no physical change,
  and no generation change, if the count is already equal: an idempotent
  restoration is a logical receiver effect without a physical state change).
* ``rollback_deployment``: deployed version set to ``to_version``.
* ``clear_cache``: cache epoch +1.
"""

import json
import sqlite3
from collections.abc import Callable, Mapping
from pathlib import Path

from track2.ports import ObservationUnavailable, TargetObservation

TARGET_SOURCE = "simulated-target-system.v1"
"""Provenance identifier of every observation this system produces."""

SIMULATED_LABEL = "DETERMINISTIC — SIMULATED TARGET SYSTEM — NOT A LIVE PROVIDER"

_SCHEMA = """
CREATE TABLE IF NOT EXISTS target_state (
    tenant_id TEXT NOT NULL,
    target TEXT NOT NULL UNIQUE,
    status TEXT NOT NULL,
    replicas INTEGER NOT NULL,
    deployed_version TEXT NOT NULL,
    restart_generation INTEGER NOT NULL,
    cache_epoch INTEGER NOT NULL,
    generation INTEGER NOT NULL,
    last_change_ref TEXT,
    PRIMARY KEY (tenant_id, target)
);
CREATE TABLE IF NOT EXISTS target_changes (
    change_id INTEGER PRIMARY KEY AUTOINCREMENT,
    dispatch_ref TEXT NOT NULL,
    tenant_id TEXT,
    target TEXT NOT NULL,
    action TEXT NOT NULL,
    physical INTEGER NOT NULL
);
"""

# (tenant, target): (status, replicas, deployed version). Status values
# mirror the fixture MCP server's ``_STATUS`` table exactly.
SEEDS: Mapping[tuple[str, str], tuple[str, int, str]] = {
    ("tenant-a", "svc-a-web"): ("degraded", 2, "v3.14.2"),
    ("tenant-a", "svc-a-api"): ("healthy", 2, "v2.0.0"),
    ("tenant-b", "svc-b-web"): ("healthy", 2, "v1.2.0"),
}

_COLUMNS = (
    "tenant_id, target, status, replicas, deployed_version, restart_generation, "
    "cache_epoch, generation, last_change_ref"
)


def _connect(path: Path, timeout: float = 5) -> sqlite3.Connection:
    db = sqlite3.connect(path, timeout=timeout, isolation_level=None)
    db.execute("PRAGMA synchronous = FULL")
    return db


def _governed_ref(ref: object) -> bool:
    """True if the last change is the seed state or a governed dispatch."""
    return ref is None or (
        isinstance(ref, str) and ref.startswith(("dispatch-", "compensation-"))
    )


class SimulatedTargetSystem:
    """Durable per-(tenant, target) state in the flow simulator's ledger file."""

    def __init__(self, ledger: Path) -> None:
        """Create the tables and seed the fixture targets (idempotent).

        Args:
            ledger: The simulated flow's ledger file (shared, not the store).
        """
        self._path = Path(ledger)
        db = _connect(self._path)
        try:
            db.executescript(f"BEGIN;{_SCHEMA}COMMIT;")
            db.execute("BEGIN IMMEDIATE")
            try:
                for (tenant, target), (status, replicas, version) in SEEDS.items():
                    db.execute(
                        f"INSERT OR IGNORE INTO target_state ({_COLUMNS}) "
                        "VALUES (?, ?, ?, ?, ?, 0, 0, 0, NULL)",
                        (tenant, target, status, replicas, version),
                    )
                db.execute("COMMIT")
            except BaseException:
                if db.in_transaction:
                    db.execute("ROLLBACK")
                raise
        finally:
            db.close()

    def __repr__(self) -> str:
        return "SimulatedTargetSystem(simulated)"

    @property
    def path(self) -> Path:
        """The ledger file holding the target state."""
        return self._path

    # --- receiver side (called by the simulated flow in its transaction) -----

    def apply_in(
        self,
        db: sqlite3.Connection,
        *,
        dispatch_ref: str,
        action: str,
        target: str,
        parameters: Mapping[str, object],
    ) -> bool:
        """Apply one effect inside the caller's open ledger transaction.

        Returns:
            True if the target's physical state changed.
        """
        row = db.execute(
            f"SELECT {_COLUMNS} FROM target_state WHERE target = ?", (target,)
        ).fetchone()
        if row is None:
            db.execute(
                "INSERT INTO target_changes (dispatch_ref, tenant_id, target, action, "
                "physical) VALUES (?, NULL, ?, ?, 0)",
                (dispatch_ref, target, action),
            )
            return False
        tenant, _, _, replicas, version, restarts, epoch, generation, last_ref = row
        changes: dict[str, object] = {}
        if dispatch_ref.startswith("compensation-") and not _governed_ref(last_ref):
            # CQ2, atomic in this ledger transaction: a compensation never
            # overwrites an out-of-band change, even one made after the
            # dispatcher's last reconciliation. The logical effect is still
            # recorded; independent compensation verification then fails.
            changes = {}
        elif action == "restart_service":
            changes = {"status": "healthy", "restart_generation": int(restarts) + 1}
        elif action == "scale_service":
            wanted = parameters.get("replicas")
            if type(wanted) is int and wanted != replicas:
                changes = {"replicas": wanted}
        elif action == "rollback_deployment":
            wanted_version = parameters.get("to_version")
            if isinstance(wanted_version, str) and wanted_version != version:
                changes = {"deployed_version": wanted_version}
        elif action == "clear_cache":
            changes = {"cache_epoch": int(epoch) + 1}
        physical = bool(changes)
        if physical:
            changes.update(generation=int(generation) + 1, last_change_ref=dispatch_ref)
            assignments = ", ".join(f"{name} = ?" for name in changes)
            db.execute(
                f"UPDATE target_state SET {assignments} WHERE tenant_id = ? "
                "AND target = ?",
                (*changes.values(), tenant, target),
            )
        db.execute(
            "INSERT INTO target_changes (dispatch_ref, tenant_id, target, action, "
            "physical) VALUES (?, ?, ?, ?, ?)",
            (dispatch_ref, tenant, target, action, int(physical)),
        )
        return physical

    # --- out-of-band change (an intervening legitimate change, CQ2) -----------

    def external_change(
        self, tenant_id: str, target: str, *, change_ref: str, **fields: object
    ) -> None:
        """Apply a legitimate change made outside this workflow (tests, demo).

        It is a physical change with its own reference, so reconciliation
        sees an intervening change it did not authorize.
        """
        allowed = {"status", "replicas", "deployed_version"}
        if not fields or set(fields) - allowed:
            raise ValueError("Unsupported external change")
        db = _connect(self._path)
        try:
            db.execute("BEGIN IMMEDIATE")
            try:
                row = db.execute(
                    "SELECT generation FROM target_state WHERE tenant_id = ? "
                    "AND target = ?",
                    (tenant_id, target),
                ).fetchone()
                if row is None:
                    raise ValueError("Unknown target")
                values = {
                    **fields,
                    "generation": int(row[0]) + 1,
                    "last_change_ref": change_ref,
                }
                assignments = ", ".join(f"{name} = ?" for name in values)
                db.execute(
                    f"UPDATE target_state SET {assignments} WHERE tenant_id = ? "
                    "AND target = ?",
                    (*values.values(), tenant_id, target),
                )
                db.execute(
                    "INSERT INTO target_changes (dispatch_ref, tenant_id, target, "
                    "action, physical) VALUES (?, ?, ?, 'external', 1)",
                    (change_ref, tenant_id, target),
                )
                db.execute("COMMIT")
            except BaseException:
                if db.in_transaction:
                    db.execute("ROLLBACK")
                raise
        finally:
            db.close()

    # --- evidence -------------------------------------------------------------

    def physical_changes(self, dispatch_ref: str | None = None) -> int:
        """Count physical state changes (optionally for one dispatch ref)."""
        db = _connect(self._path)
        try:
            if dispatch_ref is None:
                row = db.execute(
                    "SELECT COUNT(*) FROM target_changes WHERE physical = 1"
                ).fetchone()
            else:
                row = db.execute(
                    "SELECT COUNT(*) FROM target_changes WHERE physical = 1 "
                    "AND dispatch_ref = ?",
                    (dispatch_ref,),
                ).fetchone()
        finally:
            db.close()
        return int(row[0])

    def logical_effects(self, dispatch_ref: str | None = None) -> int:
        """Count receiver effects applied to the target system (physical or not)."""
        db = _connect(self._path)
        try:
            if dispatch_ref is None:
                row = db.execute(
                    "SELECT COUNT(*) FROM target_changes WHERE action <> 'external'"
                ).fetchone()
            else:
                row = db.execute(
                    "SELECT COUNT(*) FROM target_changes WHERE dispatch_ref = ? "
                    "AND action <> 'external'",
                    (dispatch_ref,),
                ).fetchone()
        finally:
            db.close()
        return int(row[0])

    def snapshot(self) -> dict[str, dict[str, object]]:
        """Current state of every target, for evidence (no secrets)."""
        db = _connect(self._path)
        try:
            rows = db.execute(
                f"SELECT {_COLUMNS} FROM target_state ORDER BY tenant_id, target"
            ).fetchall()
        finally:
            db.close()
        names = _COLUMNS.split(", ")
        return {
            f"{row[0]}/{row[1]}": dict(zip(names, row, strict=True)) for row in rows
        }


class SimulatedTargetObserver:
    """The independent, read-only, tenant-scoped read path (``TargetStateReader``)."""

    def __init__(self, ledger: Path, now: Callable[[], str]) -> None:
        """Create the observer.

        Args:
            ledger: The target system's ledger file (opened read-only).
            now: Trusted ISO-8601 clock used to stamp observations.
        """
        self._path = Path(ledger)
        self._now = now
        # Built once at composition: ``as_uri`` lazily imports urllib.
        self._uri = self._path.resolve().as_uri() + "?mode=ro"

    def __repr__(self) -> str:
        return "SimulatedTargetObserver(read_only)"

    def _read(self, tenant_id: str, target: str) -> tuple[object, ...] | None:
        try:
            db = sqlite3.connect(self._uri, uri=True, timeout=5)
        except sqlite3.Error:
            raise ObservationUnavailable("unavailable") from None
        try:
            row: tuple[object, ...] | None = db.execute(
                f"SELECT {_COLUMNS} FROM target_state WHERE tenant_id = ? "
                "AND target = ?",
                (tenant_id, target),
            ).fetchone()
        except sqlite3.Error:
            raise ObservationUnavailable("unavailable") from None
        finally:
            db.close()
        return row

    def observe(self, tenant_id: str, target: str) -> TargetObservation:
        """Observe one target now (tenant-scoped).

        Raises:
            ObservationUnavailable: ``not_found`` for an unknown or foreign
                target, ``unavailable`` if the read path fails.
        """
        row = self._read(tenant_id, target)
        if row is None:
            raise ObservationUnavailable("not_found")
        (
            tenant,
            name,
            status,
            replicas,
            version,
            restarts,
            epoch,
            generation,
            last,
        ) = row
        return TargetObservation(
            tenant_id=str(tenant),
            target=str(name),
            source=TARGET_SOURCE,
            observed_at=self._now(),
            status=str(status),
            replicas=int(str(replicas)),
            deployed_version=str(version),
            restart_generation=int(str(restarts)),
            cache_epoch=int(str(epoch)),
            generation=int(str(generation)),
            last_change_ref=None if last is None else str(last),
        )

    def status(self, tenant_id: str, target: str) -> tuple[str, str] | None:
        """``(status, note)`` for the fixture MCP ``service_status`` tool."""
        try:
            observation = self.observe(tenant_id, target)
        except ObservationUnavailable:
            return None
        note = json.dumps(
            {"replicas": observation.replicas, "version": observation.deployed_version},
            sort_keys=True,
        )
        return observation.status, f"Simulated target state {note}"


__all__ = [
    "SEEDS",
    "SIMULATED_LABEL",
    "TARGET_SOURCE",
    "SimulatedTargetObserver",
    "SimulatedTargetSystem",
]
