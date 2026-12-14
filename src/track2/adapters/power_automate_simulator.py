"""Deterministic simulated Power Automate flow (S09, PA-03).

DETERMINISTIC — SIMULATED POWER AUTOMATE — NOT A LIVE PROVIDER.

``SimulatedFlowTransport`` implements the ``FlowTransport`` port and behaves
like the reviewed flow template (``fixtures/power_automate/
flow-definition-template-v1.json``): it checks the flow token header and the
envelope, applies the effect at most once per dispatch reference in a durable
SQLite ledger (a separate file, never in a transaction with the workflow
store), and answers with a ``track2.pa-ack.v1`` acknowledgement.

The ledger binds each dispatch reference to the exact request content (flow,
action, target, parameters). The same reference with different content is
refused (409) and applies nothing. This proves safe replay against an
idempotent receiver only; it proves nothing about a real flow, whose
concurrency-safe deduplication is unproven and deferred (S10, B1 to B3).

Fault plans make every reply class deterministic, including
``apply_then_timeout`` (the caller cannot know whether the action ran) and
``false_success`` (reports success, applies nothing; verification is S11).

S11: an optional target-system hook (``simulated_target_system``) processes
the logical effect in the same ledger transaction as the effect row. A
logical effect need not change physical target state, including when a guard
refuses a stale compensation. Without the hook (S09 and S10), no target state
is changed.
"""

import hashlib
import hmac
import json
import sqlite3
from collections.abc import Iterable, Mapping
from enum import StrEnum
from pathlib import Path
from threading import Lock
from typing import Protocol

from track2.ports import ActionTimeout, FlowRequest, FlowResponse
from track2.power_automate import (
    ACK_SCHEMA,
    CALLBACK_SCHEMA,
    ENVELOPE_FIELDS,
    ENVELOPE_SCHEMA,
    MAX_ENVELOPE_BYTES,
    canonical_bytes,
)


class FlowFault(StrEnum):
    """One scripted outcome of a simulated flow call."""

    OK_SYNC = "ok_sync"
    OK_ASYNC = "ok_async"
    TIMEOUT = "timeout"
    APPLY_THEN_TIMEOUT = "apply_then_timeout"
    TRANSIENT_503 = "transient_503"
    THROTTLED_429 = "throttled_429"
    PERMANENT_400 = "permanent_400"
    AUTH_401 = "auth_401"
    REDIRECT_302 = "redirect_302"
    MALFORMED_RESPONSE = "malformed_response"
    OVERSIZED_RESPONSE = "oversized_response"
    WRONG_DISPATCH_REF = "wrong_dispatch_ref"
    FALSE_SUCCESS = "false_success"


_APPLIES = frozenset(
    {
        FlowFault.OK_SYNC,
        FlowFault.OK_ASYNC,
        FlowFault.APPLY_THEN_TIMEOUT,
        FlowFault.MALFORMED_RESPONSE,
        FlowFault.OVERSIZED_RESPONSE,
        FlowFault.WRONG_DISPATCH_REF,
    }
)
_REJECTS = {
    FlowFault.TRANSIENT_503: 503,
    FlowFault.THROTTLED_429: 429,
    FlowFault.PERMANENT_400: 400,
    FlowFault.AUTH_401: 401,
    FlowFault.REDIRECT_302: 302,
}

_SCHEMA = """
CREATE TABLE IF NOT EXISTS effects (
    dispatch_ref TEXT PRIMARY KEY,
    binding_sha256 TEXT NOT NULL,
    flow_id TEXT NOT NULL,
    action TEXT NOT NULL,
    target TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS calls (
    call_id INTEGER PRIMARY KEY AUTOINCREMENT,
    dispatch_ref TEXT NOT NULL,
    outcome TEXT NOT NULL,
    applied_now INTEGER NOT NULL
);
"""


class TargetEffects(Protocol):
    """Applies one effect to simulated target state inside a ledger transaction."""

    def apply_in(
        self,
        db: sqlite3.Connection,
        *,
        dispatch_ref: str,
        action: str,
        target: str,
        parameters: Mapping[str, object],
    ) -> bool:
        """Apply the effect; return whether physical state changed."""
        ...


def _reply(status: int, payload: Mapping[str, object] | None) -> FlowResponse:
    body = b"" if payload is None else canonical_bytes(payload)
    return FlowResponse(status=status, body=body)


class SimulatedFlowTransport:
    """Idempotent simulated flow receiver with a durable side-effect ledger."""

    def __init__(
        self,
        ledger: Path,
        expected_tokens: Mapping[str, str],
        faults: Iterable[FlowFault | str] = (),
        target_system: TargetEffects | None = None,
    ) -> None:
        """Open the ledger.

        Args:
            ledger: Ledger database file (separate from the workflow store).
            expected_tokens: Flow alias to the token the flow is configured
                with (from the same secrets port as the adapter).
            faults: Scripted outcomes consumed one per call; afterwards
                ``ok_sync``.
            target_system: Optional S11 simulated target state, changed in
                the same transaction as the effect row (default: none).
        """
        self._path = Path(ledger)
        self._target_system = target_system
        self._tokens = dict(expected_tokens)
        self._faults = [FlowFault(f) for f in faults]
        self._lock = Lock()
        self._last_tokens: dict[str, str] = {}
        db = self._connect()
        try:
            db.executescript(f"BEGIN;{_SCHEMA}COMMIT;")
        finally:
            db.close()

    def __repr__(self) -> str:
        return "SimulatedFlowTransport(tokens=<redacted>)"

    def script(self, faults: Iterable[FlowFault | str]) -> None:
        """Append scripted outcomes for the next calls."""
        with self._lock:
            self._faults.extend(FlowFault(f) for f in faults)

    def _connect(self, timeout: float = 5) -> sqlite3.Connection:
        db = sqlite3.connect(self._path, timeout=timeout, isolation_level=None)
        db.execute("PRAGMA synchronous = FULL")
        return db

    def send(self, request: FlowRequest, *, timeout_seconds: float) -> FlowResponse:
        """Act like the reviewed flow for one trigger request.

        Raises:
            ActionTimeout: Scripted timeout (the effect may or may not exist).
        """
        if timeout_seconds <= 0:
            raise ActionTimeout("No time left")
        with self._lock:
            outcome = self._faults.pop(0) if self._faults else FlowFault.OK_SYNC
        headers = {name.lower(): value for name, value in request.headers}
        expected = self._tokens.get(request.flow_id)
        token = headers.get("x-track2-flow-token", "")
        if expected is None or not hmac.compare_digest(
            token.encode("utf-8"), expected.encode("utf-8")
        ):
            return _reply(401, {"error": "unauthorized"})
        envelope = self._envelope(request, headers)
        if envelope is None:
            return _reply(400, {"error": "invalid_request"})
        ref = str(envelope["dispatch_ref"])
        if outcome is FlowFault.TIMEOUT:
            self._record_call(ref, outcome, applied=False)
            raise ActionTimeout("Simulated timeout")
        if outcome in _REJECTS:
            self._record_call(ref, outcome, applied=False)
            return _reply(_REJECTS[outcome], {"error": outcome.value})
        binding = hashlib.sha256(
            canonical_bytes(
                {
                    "flow_id": envelope["flow_id"],
                    "action": envelope["action"],
                    "target": envelope["target"],
                    "parameters": envelope["parameters"],
                }
            )
        ).hexdigest()
        applied, conflict, call_id = self._apply(
            ref, binding, envelope, applies=outcome in _APPLIES, outcome=outcome
        )
        if conflict:
            return _reply(409, {"error": "dispatch_ref_conflict"})
        with self._lock:
            self._last_tokens[ref] = str(envelope["callback_token"])
        run_id = f"simrun-{call_id:06d}"
        if outcome is FlowFault.APPLY_THEN_TIMEOUT:
            raise ActionTimeout("Simulated timeout after apply")
        if outcome is FlowFault.MALFORMED_RESPONSE:
            return FlowResponse(status=200, body=b"<html>not json</html>")
        if outcome is FlowFault.OVERSIZED_RESPONSE:
            return FlowResponse(status=200, body=b"{" + b" " * 5000 + b"}")
        if outcome is FlowFault.WRONG_DISPATCH_REF:
            ref_reply = "dispatch-" + "0" * 64
            return _reply(
                200,
                {
                    "schema": ACK_SCHEMA,
                    "dispatch_ref": ref_reply,
                    "status": "succeeded",
                },
            )
        ack: dict[str, object] = {
            "schema": ACK_SCHEMA,
            "dispatch_ref": ref,
            "provider_run_id": run_id,
            "duplicate": not applied and outcome is not FlowFault.FALSE_SUCCESS,
        }
        if outcome is FlowFault.OK_ASYNC:
            return _reply(202, {**ack, "status": "accepted"})
        return _reply(200, {**ack, "status": "succeeded"})

    def _envelope(
        self, request: FlowRequest, headers: Mapping[str, str]
    ) -> dict[str, object] | None:
        if len(request.body) > MAX_ENVELOPE_BYTES:
            return None
        try:
            envelope = json.loads(request.body.decode("utf-8"))
        except ValueError, UnicodeDecodeError:
            return None
        if (
            not isinstance(envelope, dict)
            or set(envelope) != ENVELOPE_FIELDS
            or envelope["schema"] != ENVELOPE_SCHEMA
            or envelope["flow_id"] != request.flow_id
            or envelope["dispatch_ref"] != headers.get("idempotency-key")
            or not isinstance(envelope["parameters"], dict)
        ):
            return None
        return envelope

    def _apply(
        self,
        ref: str,
        binding: str,
        envelope: Mapping[str, object],
        *,
        applies: bool,
        outcome: FlowFault,
    ) -> tuple[bool, bool, int]:
        db = self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            try:
                previous = db.execute(
                    "SELECT binding_sha256 FROM effects WHERE dispatch_ref = ?", (ref,)
                ).fetchone()
                conflict = previous is not None and previous[0] != binding
                applied = applies and previous is None
                if applied:
                    db.execute(
                        "INSERT INTO effects (dispatch_ref, binding_sha256, flow_id, "
                        "action, target) VALUES (?, ?, ?, ?, ?)",
                        (
                            ref,
                            binding,
                            str(envelope["flow_id"]),
                            str(envelope["action"]),
                            str(envelope["target"]),
                        ),
                    )
                    if self._target_system is not None:
                        parameters = envelope["parameters"]
                        assert isinstance(parameters, dict)
                        self._target_system.apply_in(
                            db,
                            dispatch_ref=ref,
                            action=str(envelope["action"]),
                            target=str(envelope["target"]),
                            parameters=parameters,
                        )
                cursor = db.execute(
                    "INSERT INTO calls (dispatch_ref, outcome, applied_now) "
                    "VALUES (?, ?, ?)",
                    (ref, "conflict" if conflict else outcome.value, int(applied)),
                )
                db.execute("COMMIT")
            except BaseException:
                db.execute("ROLLBACK")
                raise
        finally:
            db.close()
        return applied, conflict, int(cursor.lastrowid or 0)

    def _record_call(self, ref: str, outcome: FlowFault, *, applied: bool) -> None:
        db = self._connect()
        try:
            db.execute(
                "INSERT INTO calls (dispatch_ref, outcome, applied_now) VALUES (?, ?, ?)",
                (ref, outcome.value, int(applied)),
            )
        finally:
            db.close()

    def effect_count(self, dispatch_ref: str | None = None) -> int:
        """Distinct applied effects (optionally for one dispatch reference)."""
        db = self._connect()
        try:
            if dispatch_ref is None:
                row = db.execute("SELECT COUNT(*) FROM effects").fetchone()
            else:
                row = db.execute(
                    "SELECT COUNT(*) FROM effects WHERE dispatch_ref = ?",
                    (dispatch_ref,),
                ).fetchone()
        finally:
            db.close()
        return int(row[0])

    def calls(self, dispatch_ref: str) -> list[tuple[str, bool]]:
        """Ordered (outcome, applied_now) history for one dispatch reference."""
        db = self._connect()
        try:
            rows = db.execute(
                "SELECT outcome, applied_now FROM calls WHERE dispatch_ref = ? "
                "ORDER BY call_id",
                (dispatch_ref,),
            ).fetchall()
        finally:
            db.close()
        return [(str(outcome), bool(applied)) for outcome, applied in rows]

    def last_callback_token(self, dispatch_ref: str) -> str | None:
        """The callback token the flow last received (what a flow would echo)."""
        with self._lock:
            return self._last_tokens.get(dispatch_ref)

    @staticmethod
    def build_callback(
        dispatch_ref: str,
        token: str,
        status: str,
        *,
        timestamp: str,
        nonce: str,
        provider_run_id: str | None = None,
    ) -> dict[str, object]:
        """A ``track2.pa-callback.v1`` body as the flow would send it."""
        body: dict[str, object] = {
            "schema": CALLBACK_SCHEMA,
            "dispatch_ref": dispatch_ref,
            "status": status,
            "timestamp": timestamp,
            "nonce": nonce,
            "callback_token": token,
        }
        if provider_run_id is not None:
            body["provider_run_id"] = provider_run_id
        return body
