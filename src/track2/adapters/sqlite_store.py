"""SQLite workflow store: local durable adapter for the workflow store port.

Design (S04, owner-approved SQLite for local durability):

* One short-lived connection per operation; no connection is shared across
  threads or processes.
* Every write runs inside ``BEGIN IMMEDIATE``, so check-then-write sequences
  (deduplication, idempotency, version compare-and-set) are serialized.
  Waits for the database lock are bounded by ``busy_timeout``.
* ``synchronous=FULL`` plus SQLite's rollback journal make a committed
  transaction durable across connection closure and process exit; a failed
  transaction leaves no partial state or audit.
* All values are bound parameters. The adapter holds no business rules; the
  workflow service validates every row it reads.
* Audit rows are append-only at the database level: triggers abort any
  ``UPDATE`` and any ``DELETE`` outside a retention purge window.
* Schema version 2 (S07) adds the append-only ``agent_steps`` table.
* Schema version 3 (S08) adds the append-only, tenant-owned
  ``policy_decisions`` and ``approvals`` tables. A version-2 database is
  migrated to version 3 in one exclusive transaction, and a version-1
  database is migrated through version 2 to version 3 in one exclusive
  transaction. A failed migration rolls back completely and leaves the
  database at its previous version; existing rows are never rewritten. Any
  other version, or a database missing an object its version requires,
  fails closed.
"""

import sqlite3
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from pathlib import Path

from track2.ports import (
    AgentStepRow,
    ApprovalRow,
    AuditEventRow,
    DispatchIntentRow,
    IdempotencyRow,
    PolicyDecisionRow,
    StoreCorrupted,
    StoreUnavailable,
    WorkflowRow,
    WorkflowTransaction,
)

SCHEMA_VERSION = 3
BUSY_TIMEOUT_MS = 5000
MAX_AGENT_OUTPUT_BYTES = 8192
MAX_STEPS_JSON_BYTES = 4096

_SCHEMA_V2_OBJECTS = (
    "agent_steps",
    "agent_steps_by_workflow",
    "agent_steps_no_update",
    "agent_steps_no_delete",
    "agent_steps_owned_workflow",
)

_AGENT_STEPS_DDL = f"""
CREATE TABLE IF NOT EXISTS agent_steps (
    step_seq INTEGER PRIMARY KEY AUTOINCREMENT,
    tenant_id TEXT NOT NULL,
    workflow_id TEXT NOT NULL,
    agent_role TEXT NOT NULL,
    attempt INTEGER NOT NULL CHECK (attempt >= 1),
    outcome TEXT NOT NULL CHECK (outcome IN ('accepted', 'rejected', 'failed')),
    reason TEXT,
    output_json TEXT CHECK (
        output_json IS NULL OR length(CAST(output_json AS BLOB))
        <= {MAX_AGENT_OUTPUT_BYTES}
    ),
    output_sha256 TEXT,
    plan_hash TEXT,
    catalog_version TEXT NOT NULL,
    input_tokens INTEGER NOT NULL CHECK (input_tokens >= 0),
    output_tokens INTEGER NOT NULL CHECK (output_tokens >= 0),
    tool_calls INTEGER NOT NULL CHECK (tool_calls >= 0),
    latency_ms INTEGER NOT NULL CHECK (latency_ms >= 0),
    injection_flags INTEGER NOT NULL CHECK (injection_flags >= 0),
    model_label TEXT NOT NULL,
    mode TEXT NOT NULL,
    recorded_at TEXT NOT NULL,
    CHECK ((outcome = 'accepted') = (output_json IS NOT NULL)),
    CHECK ((outcome = 'accepted') = (reason IS NULL))
);
CREATE INDEX IF NOT EXISTS agent_steps_by_workflow
    ON agent_steps (tenant_id, workflow_id, step_seq);
CREATE TRIGGER IF NOT EXISTS agent_steps_no_update BEFORE UPDATE ON agent_steps
BEGIN
    SELECT RAISE(ABORT, 'agent steps are append-only');
END;
CREATE TRIGGER IF NOT EXISTS agent_steps_no_delete BEFORE DELETE ON agent_steps
BEGIN
    SELECT RAISE(ABORT, 'agent steps are append-only');
END;
CREATE TRIGGER IF NOT EXISTS agent_steps_owned_workflow BEFORE INSERT ON agent_steps
WHEN NOT EXISTS (
    SELECT 1 FROM workflows
    WHERE workflows.workflow_id = NEW.workflow_id
    AND workflows.tenant_id = NEW.tenant_id
)
BEGIN
    SELECT RAISE(ABORT, 'agent step workflow not owned by tenant');
END;
"""

_MIGRATION_V1_TO_V2 = (
    _AGENT_STEPS_DDL + "UPDATE schema_info SET version = 2 WHERE version = 1;\n"
)
"""Applied in one exclusive transaction to a version-1 database."""

_SCHEMA_V3_OBJECTS = (
    "policy_decisions",
    "policy_decisions_by_workflow",
    "policy_decisions_no_update",
    "policy_decisions_no_delete",
    "policy_decisions_owned_workflow",
    "approvals",
    "approvals_by_workflow",
    "approvals_no_update",
    "approvals_no_delete",
    "approvals_bound_decision",
)

_POLICY_DDL = f"""
CREATE TABLE IF NOT EXISTS policy_decisions (
    decision_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    workflow_id TEXT NOT NULL,
    plan_kind TEXT NOT NULL CHECK (plan_kind IN ('action', 'compensation')),
    plan_hash TEXT NOT NULL,
    plan_version INTEGER NOT NULL CHECK (plan_version >= 1),
    outcome TEXT NOT NULL CHECK (outcome IN (
        'deny', 'no_action', 'approval_required', 'target_rejected', 'policy_error'
    )),
    reason TEXT,
    scope_policy_version TEXT,
    decision_policy_version TEXT,
    catalog_version TEXT NOT NULL,
    plan_risk TEXT NOT NULL,
    required_approvals INTEGER NOT NULL
        CHECK (required_approvals >= 0 AND required_approvals <= 3),
    approver_role TEXT,
    steps_json TEXT NOT NULL
        CHECK (length(CAST(steps_json AS BLOB)) <= {MAX_STEPS_JSON_BYTES}),
    decided_at TEXT NOT NULL,
    expires_at TEXT,
    decision_digest TEXT NOT NULL,
    decision_mac TEXT NOT NULL,
    mode TEXT NOT NULL,
    UNIQUE (tenant_id, workflow_id, plan_kind, plan_hash),
    CHECK ((outcome = 'approval_required') = (required_approvals >= 1)),
    CHECK ((outcome = 'approval_required') = (expires_at IS NOT NULL)),
    CHECK ((outcome = 'approval_required') = (approver_role IS NOT NULL))
);
CREATE INDEX IF NOT EXISTS policy_decisions_by_workflow
    ON policy_decisions (tenant_id, workflow_id);
CREATE TRIGGER IF NOT EXISTS policy_decisions_no_update
BEFORE UPDATE ON policy_decisions
BEGIN
    SELECT RAISE(ABORT, 'policy decisions are append-only');
END;
CREATE TRIGGER IF NOT EXISTS policy_decisions_no_delete
BEFORE DELETE ON policy_decisions
BEGIN
    SELECT RAISE(ABORT, 'policy decisions are append-only');
END;
CREATE TRIGGER IF NOT EXISTS policy_decisions_owned_workflow
BEFORE INSERT ON policy_decisions
WHEN NOT EXISTS (
    SELECT 1 FROM workflows
    WHERE workflows.workflow_id = NEW.workflow_id
    AND workflows.tenant_id = NEW.tenant_id
)
BEGIN
    SELECT RAISE(ABORT, 'policy decision workflow not owned by tenant');
END;
CREATE TABLE IF NOT EXISTS approvals (
    approval_seq INTEGER PRIMARY KEY AUTOINCREMENT,
    approval_id TEXT NOT NULL UNIQUE,
    tenant_id TEXT NOT NULL,
    workflow_id TEXT NOT NULL,
    decision_id TEXT NOT NULL,
    plan_kind TEXT NOT NULL CHECK (plan_kind IN ('action', 'compensation')),
    plan_hash TEXT NOT NULL,
    plan_version INTEGER NOT NULL CHECK (plan_version >= 1),
    steps_json TEXT NOT NULL
        CHECK (length(CAST(steps_json AS BLOB)) <= {MAX_STEPS_JSON_BYTES}),
    approver_id TEXT NOT NULL,
    decision TEXT NOT NULL CHECK (decision IN ('approve', 'reject')),
    expires_at TEXT NOT NULL,
    scope_policy_version TEXT NOT NULL,
    decision_policy_version TEXT NOT NULL,
    recorded_at TEXT NOT NULL,
    approval_mac TEXT NOT NULL,
    mode TEXT NOT NULL,
    UNIQUE (tenant_id, workflow_id, decision_id, approver_id)
);
CREATE INDEX IF NOT EXISTS approvals_by_workflow
    ON approvals (tenant_id, workflow_id, approval_seq);
CREATE TRIGGER IF NOT EXISTS approvals_no_update BEFORE UPDATE ON approvals
BEGIN
    SELECT RAISE(ABORT, 'approvals are append-only');
END;
CREATE TRIGGER IF NOT EXISTS approvals_no_delete BEFORE DELETE ON approvals
BEGIN
    SELECT RAISE(ABORT, 'approvals are append-only');
END;
CREATE TRIGGER IF NOT EXISTS approvals_bound_decision BEFORE INSERT ON approvals
WHEN NOT EXISTS (
    SELECT 1 FROM policy_decisions d
    WHERE d.decision_id = NEW.decision_id
    AND d.tenant_id = NEW.tenant_id
    AND d.workflow_id = NEW.workflow_id
    AND d.plan_kind = NEW.plan_kind
    AND d.plan_hash = NEW.plan_hash
    AND d.plan_version = NEW.plan_version
    AND d.outcome = 'approval_required'
)
BEGIN
    SELECT RAISE(ABORT, 'approval not bound to a tenant decision');
END;
"""

_MIGRATION_V2_TO_V3 = (
    _POLICY_DDL + "UPDATE schema_info SET version = 3 WHERE version = 2;\n"
)
"""Applied in one exclusive transaction to a version-2 database (S08)."""

_DECISION_COLUMNS = (
    "decision_id, tenant_id, workflow_id, plan_kind, plan_hash, plan_version, "
    "outcome, reason, scope_policy_version, decision_policy_version, "
    "catalog_version, plan_risk, required_approvals, approver_role, steps_json, "
    "decided_at, expires_at, decision_digest, decision_mac, mode"
)
_APPROVAL_COLUMNS = (
    "approval_seq, approval_id, tenant_id, workflow_id, decision_id, plan_kind, "
    "plan_hash, plan_version, steps_json, approver_id, decision, expires_at, "
    "scope_policy_version, decision_policy_version, recorded_at, approval_mac, mode"
)

_AGENT_COLUMNS = (
    "step_seq, tenant_id, workflow_id, agent_role, attempt, outcome, reason, "
    "output_json, output_sha256, plan_hash, catalog_version, input_tokens, "
    "output_tokens, tool_calls, latency_ms, injection_flags, model_label, mode, "
    "recorded_at"
)

_SCHEMA = """
CREATE TABLE IF NOT EXISTS schema_info (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    version INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS workflows (
    workflow_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    state TEXT NOT NULL,
    version INTEGER NOT NULL CHECK (version >= 1),
    kind TEXT NOT NULL,
    severity TEXT NOT NULL,
    source TEXT NOT NULL,
    source_event_id TEXT NOT NULL,
    service TEXT NOT NULL,
    title TEXT NOT NULL,
    submitted_by TEXT NOT NULL,
    submitter_kind TEXT NOT NULL,
    plan_hash TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE (tenant_id, source, source_event_id)
);
CREATE INDEX IF NOT EXISTS workflows_by_tenant ON workflows (tenant_id);
CREATE INDEX IF NOT EXISTS workflows_by_state ON workflows (state);
CREATE TABLE IF NOT EXISTS audit_events (
    sequence INTEGER PRIMARY KEY AUTOINCREMENT,
    tenant_id TEXT NOT NULL,
    workflow_id TEXT NOT NULL,
    event_type TEXT NOT NULL,
    actor_kind TEXT NOT NULL,
    actor_id TEXT NOT NULL,
    from_state TEXT,
    to_state TEXT,
    workflow_event TEXT,
    version INTEGER NOT NULL,
    reason TEXT,
    correlation_id TEXT NOT NULL,
    mode TEXT NOT NULL,
    recorded_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS audit_by_tenant ON audit_events (tenant_id, workflow_id);
CREATE TABLE IF NOT EXISTS retention_window (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    cutoff TEXT NOT NULL
);
CREATE TRIGGER IF NOT EXISTS audit_no_update BEFORE UPDATE ON audit_events
BEGIN
    SELECT RAISE(ABORT, 'audit events are append-only');
END;
CREATE TRIGGER IF NOT EXISTS audit_keep_lifecycle BEFORE DELETE ON audit_events
WHEN OLD.event_type <> 'duplicate_signal'
BEGIN
    SELECT RAISE(ABORT, 'audit events are append-only');
END;
CREATE TRIGGER IF NOT EXISTS audit_delete_only_by_retention
BEFORE DELETE ON audit_events
WHEN NOT EXISTS (
    SELECT 1 FROM retention_window WHERE OLD.recorded_at < retention_window.cutoff
)
BEGIN
    SELECT RAISE(ABORT, 'audit events are append-only');
END;
CREATE TABLE IF NOT EXISTS idempotency_keys (
    tenant_id TEXT NOT NULL,
    principal_id TEXT NOT NULL,
    operation TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    request_hash TEXT NOT NULL,
    status INTEGER NOT NULL,
    response_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY (tenant_id, principal_id, operation, idempotency_key)
);
CREATE TABLE IF NOT EXISTS dispatch_intents (
    dispatch_key TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    workflow_id TEXT NOT NULL,
    step_id TEXT NOT NULL,
    plan_hash TEXT NOT NULL,
    status TEXT NOT NULL,
    attempts INTEGER NOT NULL CHECK (attempts >= 0),
    last_error TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE (tenant_id, workflow_id)
);
"""

_WORKFLOW_COLUMNS = (
    "workflow_id, tenant_id, state, version, kind, severity, source, "
    "source_event_id, service, title, submitted_by, submitter_kind, plan_hash, "
    "created_at, updated_at"
)
_WORKFLOW_WITH_AUDIT = (
    "SELECT "
    + ", ".join(f"w.{column}" for column in _WORKFLOW_COLUMNS.split(", "))
    + ", a.to_state, a.version FROM workflows w LEFT JOIN audit_events a "
    "ON a.sequence = (SELECT sequence FROM audit_events "
    "WHERE tenant_id = w.tenant_id AND workflow_id = w.workflow_id "
    "AND event_type IN ('workflow_created', 'transition_applied') "
    "ORDER BY sequence DESC LIMIT 1) "
)
_AUDIT_COLUMNS = (
    "sequence, tenant_id, workflow_id, event_type, actor_kind, actor_id, "
    "from_state, to_state, workflow_event, version, reason, correlation_id, "
    "mode, recorded_at"
)
_INTENT_COLUMNS = (
    "dispatch_key, tenant_id, workflow_id, step_id, plan_hash, status, attempts, "
    "last_error, created_at, updated_at"
)


def _workflow(row: tuple[object, ...] | None) -> WorkflowRow | None:
    if row is None:
        return None
    workflow = WorkflowRow(*row[:-2])  # type: ignore[arg-type]
    if row[-2:] != (workflow.state, workflow.version):
        raise StoreCorrupted("Workflow state does not match its lifecycle audit")
    return workflow


def _intent(row: tuple[object, ...] | None) -> DispatchIntentRow | None:
    return None if row is None else DispatchIntentRow(*row)  # type: ignore[arg-type]


def _required_workflow(row: tuple[object, ...]) -> WorkflowRow:
    workflow = _workflow(row)
    assert workflow is not None
    return workflow


class _Transaction:
    """Transaction-scoped primitives over one open connection."""

    def __init__(self, connection: sqlite3.Connection) -> None:
        self._db = connection

    def workflow(self, tenant_id: str, workflow_id: str) -> WorkflowRow | None:
        return _workflow(
            self._db.execute(
                _WORKFLOW_WITH_AUDIT + "WHERE w.tenant_id = ? AND w.workflow_id = ?",
                (tenant_id, workflow_id),
            ).fetchone()
        )

    def workflow_by_source(
        self, tenant_id: str, source: str, source_event_id: str
    ) -> WorkflowRow | None:
        return _workflow(
            self._db.execute(
                _WORKFLOW_WITH_AUDIT
                + "WHERE w.tenant_id = ? AND w.source = ? AND w.source_event_id = ?",
                (tenant_id, source, source_event_id),
            ).fetchone()
        )

    def insert_workflow(self, row: WorkflowRow) -> None:
        self._db.execute(
            f"INSERT INTO workflows ({_WORKFLOW_COLUMNS}) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                row.workflow_id,
                row.tenant_id,
                row.state,
                row.version,
                row.kind,
                row.severity,
                row.source,
                row.source_event_id,
                row.service,
                row.title,
                row.submitted_by,
                row.submitter_kind,
                row.plan_hash,
                row.created_at,
                row.updated_at,
            ),
        )

    def compare_and_set(
        self,
        tenant_id: str,
        workflow_id: str,
        *,
        expected_version: int,
        expected_state: str,
        new_state: str,
        updated_at: str,
        plan_hash: str | None,
    ) -> bool:
        cursor = self._db.execute(
            "UPDATE workflows SET state = ?, version = version + 1, "
            "updated_at = ?, plan_hash = ? "
            "WHERE tenant_id = ? AND workflow_id = ? AND version = ? AND state = ?",
            (
                new_state,
                updated_at,
                plan_hash,
                tenant_id,
                workflow_id,
                expected_version,
                expected_state,
            ),
        )
        return cursor.rowcount == 1

    def append_audit(self, event: AuditEventRow) -> int:
        cursor = self._db.execute(
            "INSERT INTO audit_events (tenant_id, workflow_id, event_type, "
            "actor_kind, actor_id, from_state, to_state, workflow_event, version, "
            "reason, correlation_id, mode, recorded_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                event.tenant_id,
                event.workflow_id,
                event.event_type,
                event.actor_kind,
                event.actor_id,
                event.from_state,
                event.to_state,
                event.workflow_event,
                event.version,
                event.reason,
                event.correlation_id,
                event.mode,
                event.recorded_at,
            ),
        )
        sequence = cursor.lastrowid
        if sequence is None:
            raise StoreUnavailable("Audit append failed")
        return sequence

    def idempotency(
        self, tenant_id: str, principal_id: str, operation: str, key: str
    ) -> IdempotencyRow | None:
        row = self._db.execute(
            "SELECT tenant_id, principal_id, operation, idempotency_key, "
            "request_hash, status, response_json, created_at FROM idempotency_keys "
            "WHERE tenant_id = ? AND principal_id = ? AND operation = ? "
            "AND idempotency_key = ?",
            (tenant_id, principal_id, operation, key),
        ).fetchone()
        return None if row is None else IdempotencyRow(*row)

    def put_idempotency(self, row: IdempotencyRow) -> None:
        self._db.execute(
            "INSERT INTO idempotency_keys (tenant_id, principal_id, operation, "
            "idempotency_key, request_hash, status, response_json, created_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (
                row.tenant_id,
                row.principal_id,
                row.operation,
                row.idempotency_key,
                row.request_hash,
                row.status,
                row.response_json,
                row.created_at,
            ),
        )

    def intent_for(self, tenant_id: str, workflow_id: str) -> DispatchIntentRow | None:
        return _intent(
            self._db.execute(
                f"SELECT {_INTENT_COLUMNS} FROM dispatch_intents "
                "WHERE tenant_id = ? AND workflow_id = ?",
                (tenant_id, workflow_id),
            ).fetchone()
        )

    def put_intent(self, row: DispatchIntentRow) -> None:
        self._db.execute(
            f"INSERT INTO dispatch_intents ({_INTENT_COLUMNS}) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                row.dispatch_key,
                row.tenant_id,
                row.workflow_id,
                row.step_id,
                row.plan_hash,
                row.status,
                row.attempts,
                row.last_error,
                row.created_at,
                row.updated_at,
            ),
        )

    def update_intent(
        self,
        dispatch_key: str,
        *,
        status: str,
        attempts: int,
        last_error: str | None,
        updated_at: str,
    ) -> None:
        cursor = self._db.execute(
            "UPDATE dispatch_intents SET status = ?, attempts = ?, last_error = ?, "
            "updated_at = ? WHERE dispatch_key = ?",
            (status, attempts, last_error, updated_at, dispatch_key),
        )
        if cursor.rowcount != 1:
            raise StoreUnavailable("Dispatch intent not found")

    def append_agent_step(self, row: AgentStepRow) -> int:
        cursor = self._db.execute(
            "INSERT INTO agent_steps ("
            + _AGENT_COLUMNS.removeprefix("step_seq, ")
            + ") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                row.tenant_id,
                row.workflow_id,
                row.agent_role,
                row.attempt,
                row.outcome,
                row.reason,
                row.output_json,
                row.output_sha256,
                row.plan_hash,
                row.catalog_version,
                row.input_tokens,
                row.output_tokens,
                row.tool_calls,
                row.latency_ms,
                row.injection_flags,
                row.model_label,
                row.mode,
                row.recorded_at,
            ),
        )
        sequence = cursor.lastrowid
        if sequence is None:
            raise StoreUnavailable("Agent step append failed")
        return sequence

    def agent_steps_for(
        self, tenant_id: str, workflow_id: str
    ) -> Sequence[AgentStepRow]:
        rows = self._db.execute(
            f"SELECT {_AGENT_COLUMNS} FROM agent_steps "
            "WHERE tenant_id = ? AND workflow_id = ? ORDER BY step_seq",
            (tenant_id, workflow_id),
        ).fetchall()
        return [AgentStepRow(*row) for row in rows]

    def insert_policy_decision(self, row: PolicyDecisionRow) -> None:
        self._db.execute(
            f"INSERT INTO policy_decisions ({_DECISION_COLUMNS}) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                row.decision_id,
                row.tenant_id,
                row.workflow_id,
                row.plan_kind,
                row.plan_hash,
                row.plan_version,
                row.outcome,
                row.reason,
                row.scope_policy_version,
                row.decision_policy_version,
                row.catalog_version,
                row.plan_risk,
                row.required_approvals,
                row.approver_role,
                row.steps_json,
                row.decided_at,
                row.expires_at,
                row.decision_digest,
                row.decision_mac,
                row.mode,
            ),
        )

    def policy_decisions_for(
        self, tenant_id: str, workflow_id: str
    ) -> Sequence[PolicyDecisionRow]:
        rows = self._db.execute(
            f"SELECT {_DECISION_COLUMNS} FROM policy_decisions "
            "WHERE tenant_id = ? AND workflow_id = ? ORDER BY rowid",
            (tenant_id, workflow_id),
        ).fetchall()
        return [PolicyDecisionRow(*row) for row in rows]

    def append_approval(self, row: ApprovalRow) -> int:
        cursor = self._db.execute(
            "INSERT INTO approvals ("
            + _APPROVAL_COLUMNS.removeprefix("approval_seq, ")
            + ") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                row.approval_id,
                row.tenant_id,
                row.workflow_id,
                row.decision_id,
                row.plan_kind,
                row.plan_hash,
                row.plan_version,
                row.steps_json,
                row.approver_id,
                row.decision,
                row.expires_at,
                row.scope_policy_version,
                row.decision_policy_version,
                row.recorded_at,
                row.approval_mac,
                row.mode,
            ),
        )
        sequence = cursor.lastrowid
        if sequence is None:
            raise StoreUnavailable("Approval append failed")
        return sequence

    def approvals_for(self, tenant_id: str, workflow_id: str) -> Sequence[ApprovalRow]:
        rows = self._db.execute(
            f"SELECT {_APPROVAL_COLUMNS} FROM approvals "
            "WHERE tenant_id = ? AND workflow_id = ? ORDER BY approval_seq",
            (tenant_id, workflow_id),
        ).fetchall()
        return [ApprovalRow(*row) for row in rows]


class SqliteWorkflowStore:
    """Durable SQLite implementation of the workflow store port."""

    def __init__(self, path: Path) -> None:
        """Open (and if new, initialize) the database at ``path``.

        A new database is created at version 3. A version-2 database is
        migrated to version 3, and a version-1 database through version 2 to
        version 3, each in one exclusive transaction that either fully applies
        or fully rolls back (existing rows are never rewritten).

        Raises:
            StoreCorrupted: If the schema version is unknown, or the database
                lacks an object its version requires.
            StoreUnavailable: If the database cannot be opened or migrated.
        """
        self._path = Path(path)
        try:
            with self._connect() as db:
                existing = db.execute(
                    "SELECT 1 FROM sqlite_master "
                    "WHERE type = 'table' AND name = 'schema_info'"
                ).fetchone()
                if existing is None:
                    # One transaction; idempotent because every object is
                    # IF NOT EXISTS, so concurrent creators converge.
                    self._script(
                        db,
                        _SCHEMA
                        + _AGENT_STEPS_DDL
                        + _POLICY_DDL
                        + "INSERT OR IGNORE INTO schema_info (singleton, version) "
                        f"VALUES (1, {SCHEMA_VERSION});\n",
                    )
                row = db.execute("SELECT version FROM schema_info").fetchone()
                if row is not None and row[0] == 1:
                    # v1 -> v2 -> v3 in one exclusive transaction. Module
                    # attributes are read at call time (failure simulation).
                    self._script(db, _MIGRATION_V1_TO_V2 + _MIGRATION_V2_TO_V3)
                    row = db.execute("SELECT version FROM schema_info").fetchone()
                elif row is not None and row[0] == 2:
                    if not set(_SCHEMA_V2_OBJECTS) <= self._objects(db):
                        raise StoreCorrupted("Workflow store schema is incomplete")
                    self._script(db, _MIGRATION_V2_TO_V3)
                    row = db.execute("SELECT version FROM schema_info").fetchone()
                present = self._objects(db)
        except sqlite3.Error:
            raise StoreUnavailable("Workflow store unavailable") from None
        if row is None or row[0] != SCHEMA_VERSION:
            raise StoreCorrupted("Unexpected workflow store schema version")
        if not set(_SCHEMA_V2_OBJECTS + _SCHEMA_V3_OBJECTS) <= present:
            raise StoreCorrupted("Workflow store schema is incomplete")

    @staticmethod
    def _objects(db: sqlite3.Connection) -> set[str]:
        """Names of the S07 and S08 schema objects present."""
        return {
            name
            for (name,) in db.execute(
                "SELECT name FROM sqlite_master WHERE name LIKE 'agent_steps%' "
                "OR name LIKE 'policy_decisions%' OR name LIKE 'approvals%'"
            )
        }

    @staticmethod
    def _script(db: sqlite3.Connection, body: str) -> None:
        """Run DDL in one exclusive transaction; roll back on any error."""
        try:
            db.executescript(f"BEGIN IMMEDIATE;\n{body}COMMIT;")
        except BaseException:
            if db.in_transaction:
                db.execute("ROLLBACK")
            raise

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        connection = sqlite3.connect(
            self._path, timeout=BUSY_TIMEOUT_MS / 1000, isolation_level=None
        )
        try:
            connection.execute(f"PRAGMA busy_timeout = {BUSY_TIMEOUT_MS}")
            connection.execute("PRAGMA synchronous = FULL")
            connection.execute("PRAGMA foreign_keys = ON")
            yield connection
        finally:
            connection.close()

    @contextmanager
    def transaction(self) -> Iterator[WorkflowTransaction]:
        """Run the block in one exclusive transaction; roll back on any error."""
        try:
            with self._connect() as db:
                db.execute("BEGIN IMMEDIATE")
                try:
                    yield _Transaction(db)
                except BaseException:
                    db.execute("ROLLBACK")
                    raise
                db.execute("COMMIT")
        except sqlite3.Error:
            raise StoreUnavailable("Workflow store unavailable") from None

    def _read(self, sql: str, params: Sequence[object]) -> list[tuple[object, ...]]:
        try:
            with self._connect() as db:
                return db.execute(sql, tuple(params)).fetchall()
        except sqlite3.Error:
            raise StoreUnavailable("Workflow store unavailable") from None

    def list_workflows(self, tenant_id: str) -> Sequence[WorkflowRow]:
        """Return the tenant's workflows in creation order."""
        rows = self._read(
            _WORKFLOW_WITH_AUDIT
            + "WHERE w.tenant_id = ? ORDER BY w.created_at, w.workflow_id",
            (tenant_id,),
        )
        return [_required_workflow(row) for row in rows]

    def audit_events(
        self, tenant_id: str, workflow_id: str | None = None
    ) -> Sequence[AuditEventRow]:
        """Return the tenant's audit events in durable sequence order."""
        if workflow_id is None:
            rows = self._read(
                f"SELECT {_AUDIT_COLUMNS} FROM audit_events WHERE tenant_id = ? "
                "ORDER BY sequence",
                (tenant_id,),
            )
        else:
            rows = self._read(
                f"SELECT {_AUDIT_COLUMNS} FROM audit_events "
                "WHERE tenant_id = ? AND workflow_id = ? ORDER BY sequence",
                (tenant_id, workflow_id),
            )
        return [AuditEventRow(*row) for row in rows]  # type: ignore[arg-type]

    def agent_steps(self, tenant_id: str, workflow_id: str) -> Sequence[AgentStepRow]:
        """Return the workflow's agent-step records in durable order."""
        rows = self._read(
            f"SELECT {_AGENT_COLUMNS} FROM agent_steps "
            "WHERE tenant_id = ? AND workflow_id = ? ORDER BY step_seq",
            (tenant_id, workflow_id),
        )
        return [AgentStepRow(*row) for row in rows]  # type: ignore[arg-type]

    def approvals(self, tenant_id: str, workflow_id: str) -> Sequence[ApprovalRow]:
        """Return the workflow's approval records in durable order (S08)."""
        rows = self._read(
            f"SELECT {_APPROVAL_COLUMNS} FROM approvals "
            "WHERE tenant_id = ? AND workflow_id = ? ORDER BY approval_seq",
            (tenant_id, workflow_id),
        )
        return [ApprovalRow(*row) for row in rows]  # type: ignore[arg-type]

    def policy_decisions(
        self, tenant_id: str, workflow_id: str
    ) -> Sequence[PolicyDecisionRow]:
        """Return the workflow's policy decision records (S08)."""
        rows = self._read(
            f"SELECT {_DECISION_COLUMNS} FROM policy_decisions "
            "WHERE tenant_id = ? AND workflow_id = ? ORDER BY rowid",
            (tenant_id, workflow_id),
        )
        return [PolicyDecisionRow(*row) for row in rows]  # type: ignore[arg-type]

    def workflows_in_states(self, states: Sequence[str]) -> Sequence[WorkflowRow]:
        """Return workflows of every tenant in the given states (recovery)."""
        if not states:
            return []
        marks = ", ".join("?" for _ in states)
        rows = self._read(
            _WORKFLOW_WITH_AUDIT
            + f"WHERE w.state IN ({marks}) ORDER BY w.created_at, w.workflow_id",
            list(states),
        )
        return [_required_workflow(row) for row in rows]

    def purge_audit(self, cutoff: str, terminal_states: Sequence[str]) -> int:
        """Delete expired duplicate-intake telemetry for terminal workflows only."""
        if not terminal_states:
            return 0
        marks = ", ".join("?" for _ in terminal_states)
        try:
            with self._connect() as db:
                db.execute("BEGIN IMMEDIATE")
                try:
                    db.execute(
                        "INSERT INTO retention_window (singleton, cutoff) VALUES (1, ?)",
                        (cutoff,),
                    )
                    cursor = db.execute(
                        "DELETE FROM audit_events WHERE event_type = 'duplicate_signal' "
                        "AND recorded_at < ? AND EXISTS (SELECT 1 FROM workflows w "
                        "WHERE w.tenant_id = audit_events.tenant_id "
                        "AND w.workflow_id = audit_events.workflow_id "
                        f"AND w.state IN ({marks}))",
                        (cutoff, *terminal_states),
                    )
                    db.execute("DELETE FROM retention_window")
                except BaseException:
                    db.execute("ROLLBACK")
                    raise
                db.execute("COMMIT")
                return cursor.rowcount
        except sqlite3.Error:
            raise StoreUnavailable("Workflow store unavailable") from None
