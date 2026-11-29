"""S09 deterministic dispatch demonstration (``python -m track2.dispatch_demo``).

DETERMINISTIC — SIMULATED POWER AUTOMATE — NOT A LIVE PROVIDER.

Runs the real S07 orchestrator, the S08 policy stage and approval API, the
S09 dispatcher and callback intake, the shared Power Automate adapter over
the simulated flow transport (its own durable ledger), and the SQLite store
(schema version 4), in fresh databases under ``EVIDENCE/s09-demo-*/``. Every
key is synthetic and held only in memory. Results go to
``EVIDENCE/s09-dispatch-demo.json`` with a normalized digest that is stable
across runs. Negative controls deliberately break one protection each and
show that the oracles detect the break.
"""

import hashlib
import io
import json
import socket
import sqlite3
import sys
import tempfile
from collections.abc import Callable, Iterable, Iterator
from contextlib import contextmanager
from dataclasses import replace
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from track2.action_dispatch import ApprovedDispatcher, compensation_dispatch_key
from track2.composition import (
    DispatchRuntime,
    compose_dispatch_runtime,
    deterministic_now,
    synthetic_dispatch_secrets,
)
from track2.contracts import Mode
from track2.dispatch import DispatchCoordinator, dispatch_key
from track2.orchestration_demo import normalized_digest, submit
from track2.ports import DispatchReceipt, DispatchRequest, SecretsPort
from track2.workflow import InvalidTransition, WorkflowState

BANNER = "DETERMINISTIC — SIMULATED POWER AUTOMATE — NOT A LIVE PROVIDER"
TENANT = "tenant-a"
CALLBACKS = "/v1/integrations/power-automate/callbacks"
LIMITATIONS = [
    "Simulated receiver only: no live Power Automate flow, transport, or E4 run.",
    "PA-04 remains Planned; the flow template is a design artifact, not an export.",
    "The simulator ledger and the workflow store are separate; no atomicity across them.",
    "Residual window between the final inventory re-check and the external call.",
    "Synthetic in-memory MAC key and flow token (live key management is S10/S14).",
]


class _Clock:
    def __init__(self) -> None:
        self.now = deterministic_now()

    def __call__(self) -> datetime:
        return self.now

    def advance(self, **delta: float) -> None:
        self.now = self.now + timedelta(**delta)


class _Crash(Exception):
    """Simulated process interruption."""


class _CountingPort:
    """A legacy S04 action port that only counts calls (it must get none)."""

    def __init__(self) -> None:
        self.calls = 0

    def execute(
        self, request: DispatchRequest, *, timeout_seconds: float
    ) -> DispatchReceipt:
        self.calls += 1
        return DispatchReceipt(request.idempotency_key, True, "legacy")


class _Demo:
    def __init__(self, root: Path) -> None:
        self.root = root
        self.checks: list[dict[str, Any]] = []
        self.controls: list[dict[str, Any]] = []
        self.transcript: list[str] = []
        self._runs = 0
        self.ledgers: list[Path] = []
        self.databases: list[Path] = []

    def say(self, line: str) -> None:
        self.transcript.append(line)
        print(line)

    def check(self, name: str, passed: bool, detail: dict[str, Any]) -> None:
        self.checks.append({"check": name, "passed": bool(passed), "detail": detail})
        self.say(f"  [{'PASS' if passed else 'FAIL'}] {name}")

    def control(self, name: str, detected: bool, detail: dict[str, Any]) -> None:
        self.controls.append(
            {"control": name, "detected": bool(detected), "detail": detail}
        )
        self.say(f"  [{'DETECTED' if detected else 'MISSED'}] negative control: {name}")

    def directory(self) -> Path:
        self._runs += 1
        path = self.root / f"run-{self._runs:02d}"
        path.mkdir(parents=True)
        return path

    @contextmanager
    def runtime(
        self,
        *,
        secrets: SecretsPort | None = None,
        clock: _Clock | None = None,
        path: Path | None = None,
        **kwargs: Any,
    ) -> Iterator[DispatchRuntime]:
        where = path if path is not None else self.directory()
        self.databases.append(where / "workflows.sqlite3")
        self.ledgers.append(where / "simulator-ledger.sqlite3")
        rt = compose_dispatch_runtime(
            where / "workflows.sqlite3",
            where / "simulator-ledger.sqlite3",
            secrets=secrets if secrets is not None else synthetic_dispatch_secrets(),
            clock=clock if clock is not None else _Clock(),
            **kwargs,
        )
        try:
            yield rt
        finally:
            rt.close()


_KEYS = iter(range(10**6))


def _call(
    rt: DispatchRuntime, method: str, path: str, handle: str | None, body: object
) -> tuple[int, dict[str, Any]]:
    data = json.dumps(body).encode()
    environ: dict[str, object] = {
        "REQUEST_METHOD": method,
        "PATH_INFO": path,
        "QUERY_STRING": "",
        "CONTENT_LENGTH": str(len(data)),
        "CONTENT_TYPE": "application/json",
        "wsgi.input": io.BytesIO(data),
        "HTTP_IDEMPOTENCY_KEY": f"s09-demo-{next(_KEYS):08d}",
    }
    if handle is not None:
        environ["HTTP_AUTHORIZATION"] = f"Bearer local-fixture.{handle}"
    captured: list[str] = []

    def start(status: str, headers: list[tuple[str, str]], exc: object = None) -> None:
        captured.append(status)

    chunks: Iterable[bytes] = rt.security.api(environ, start)  # type: ignore[arg-type]
    return int(captured[0].split(" ")[0]), json.loads(b"".join(chunks))


def _approved(rt: DispatchRuntime, scenario_id: str = "s08-restart") -> str:
    orchestration = rt.policy_runtime.orchestration
    scenario = orchestration.scenarios.get(scenario_id)
    workflow_id = submit(orchestration, scenario.tenant_id, dict(scenario.signal))
    orchestration.orchestrator.advance(scenario.tenant_id, workflow_id)
    rt.policy_runtime.policy.evaluate(scenario.tenant_id, workflow_id)
    for handle in ("avery", "ari"):
        if rt.service.get(TENANT, workflow_id).state is WorkflowState.APPROVED:
            break
        _, decision = rt.service.current_decision(TENANT, workflow_id)
        assert decision is not None
        status, _ = _call(
            rt,
            "POST",
            f"/v1/workflows/{workflow_id}/approvals",
            handle,
            {
                "decision": "approve",
                "plan_hash": decision.plan_hash,
                "workflow_version": decision.plan_version,
                "steps": [s.binding().as_record() for s in decision.steps],
            },
        )
        assert status == 200, status
    return workflow_id


def _state(rt: DispatchRuntime, workflow_id: str) -> str:
    return rt.service.get(TENANT, workflow_id).state.value


def _steps(rt: DispatchRuntime, workflow_id: str) -> list[Any]:
    return list(rt.service.store.dispatch_steps(TENANT, workflow_id))


def _reason(rt: DispatchRuntime, workflow_id: str) -> str | None:
    events = [
        e for e in rt.service.audit(TENANT, workflow_id) if e.to_state is not None
    ]
    reason = events[-1].reason
    return reason.value if reason else None


def _callback(
    rt: DispatchRuntime,
    clock: _Clock,
    key: str,
    token: str,
    status: str,
    nonce: str,
    **extra: object,
) -> dict[str, object]:
    body = rt.transport.build_callback(
        key, token, status, timestamp=clock().isoformat(), nonce=nonce
    )
    body.update(extra)
    return body


def _ledger_refs(ledger: Path) -> list[str]:
    if not ledger.exists():
        return []
    db = sqlite3.connect(ledger)
    try:
        return [r for (r,) in db.execute("SELECT dispatch_ref FROM effects")]
    finally:
        db.close()


def _authorized_refs(database: Path) -> set[str]:
    db = sqlite3.connect(database)
    try:
        return {
            k
            for (k,) in db.execute(
                "SELECT s.dispatch_key FROM dispatch_steps s WHERE EXISTS ("
                "SELECT 1 FROM dispatch_records r WHERE r.kind = 'authorized' "
                "AND r.tenant_id = s.tenant_id AND r.workflow_id = s.workflow_id)"
            )
        }
    finally:
        db.close()


@contextmanager
def _network_blocked() -> Iterator[None]:
    original = (socket.socket, socket.create_connection)

    def deny(*args: object, **kwargs: object) -> object:
        raise RuntimeError("network access attempted in deterministic demo")

    socket.socket = deny  # type: ignore[assignment,misc]
    socket.create_connection = deny  # type: ignore[assignment]
    try:
        yield
    finally:
        socket.socket, socket.create_connection = original  # type: ignore[misc]


def _scenarios(demo: _Demo, canary: str) -> None:
    # 1 ---------------------------------------------------------------------------------
    demo.say("\n== 1. Approved restart dispatched through the PA adapter")
    with demo.runtime() as rt:
        wf = _approved(rt)
        outcome = rt.dispatcher.dispatch(TENANT, wf)
        key = dispatch_key(wf, "s1", rt.service.get(TENANT, wf).plan_hash or "")
        first = {"state": outcome.state.value, "effects": rt.transport.effect_count()}
        demo.check(
            "approved step dispatched once, stops at VERIFYING (never VERIFIED)",
            outcome.state is WorkflowState.VERIFYING
            and rt.transport.effect_count(key) == 1,
            {**first, "workflow": wf},
        )
        # 2 -----------------------------------------------------------------------------
        demo.say("\n== 2. Replay of the same dispatch (SCN-05 dispatch half)")
        try:
            rt.dispatcher.dispatch(TENANT, wf)
            replay = "dispatched_again"
        except InvalidTransition:
            replay = "refused_invalid_transition"
        recovered = rt.dispatcher.recover()
        demo.check(
            "replayed dispatch refused; recovery adds nothing; still one effect",
            replay == "refused_invalid_transition"
            and recovered == []
            and rt.transport.effect_count() == 1,
            {"replay": replay, "effects": rt.transport.effect_count()},
        )

    # 3 ---------------------------------------------------------------------------------
    demo.say("\n== 3. Ambiguous timeout after apply, retried with the same key")
    with demo.runtime(faults=["apply_then_timeout"]) as rt:
        wf = _approved(rt)
        outcome = rt.dispatcher.dispatch(TENANT, wf)
        step = _steps(rt, wf)[0]
        demo.check(
            "two attempts, one effect, same key",
            outcome.state is WorkflowState.VERIFYING
            and step.attempts == 2
            and rt.transport.effect_count() == 1
            and rt.transport.calls(step.dispatch_key)
            == [("apply_then_timeout", True), ("ok_sync", False)],
            {"attempts": step.attempts, "effects": rt.transport.effect_count()},
        )

    # 4 ---------------------------------------------------------------------------------
    demo.say("\n== 4. Multi-step plan")
    with demo.runtime() as rt:
        wf = _approved(rt, "s08-multi-step")
        outcome = rt.dispatcher.dispatch(TENANT, wf)
        rows = _steps(rt, wf)
        demo.check(
            "distinct keys per step, plan order, one effect per step",
            outcome.state is WorkflowState.VERIFYING
            and [r.step_id for r in rows] == ["s1", "s2"]
            and len({r.dispatch_key for r in rows}) == 2
            and rt.transport.effect_count() == 2,
            {"steps": [(r.step_index, r.action, r.status) for r in rows]},
        )

    # 5-9 --------------------------------------------------------------------------------
    def refused(
        name: str,
        change: Callable[[DispatchRuntime, _Clock, Path], None],
        expected: str,
    ) -> None:
        clock = _Clock()
        where = demo.directory()
        with demo.runtime(clock=clock, path=where) as rt:
            wf = _approved(rt)
            change(rt, clock, where)
            outcome = rt.dispatcher.dispatch(TENANT, wf)
            demo.check(
                name,
                outcome.state.value == expected and rt.transport.effect_count() == 0,
                {"state": outcome.state.value, "reason": _reason(rt, wf), "effects": 0},
            )

    def tamper(rt: DispatchRuntime, clock: _Clock, where: Path) -> None:
        db = sqlite3.connect(where / "workflows.sqlite3")
        try:
            db.execute("DROP TRIGGER approvals_no_update")
            db.execute("UPDATE approvals SET recorded_at = '2026-11-19T12:00:01+00:00'")
            db.commit()
        finally:
            db.close()

    def rules(rt: DispatchRuntime, clock: _Clock, where: Path) -> None:
        source = rt.policy_runtime.decision_policy
        current = source.load(TENANT)
        assert current is not None
        source.set_rules(  # type: ignore[attr-defined]
            TENANT, replace(current, version="s08-decision-policy-v2")
        )

    demo.say("\n== 5-9. Pre-dispatch re-checks (no external call on any refusal)")
    refused(
        "expired approval before dispatch -> EXPIRED",
        lambda rt, c, w: c.advance(hours=25),
        "EXPIRED",
    )
    refused(
        "target version changed after approval -> ESCALATED",
        lambda rt, c, w: rt.policy_runtime.inventory.bump_version(TENANT, "svc-a-web"),
        "ESCALATED",
    )
    refused(
        "target reassigned to tenant-b after approval -> ESCALATED",
        lambda rt, c, w: rt.policy_runtime.inventory.change_owner(
            TENANT, "svc-a-web", "tenant-b"
        ),
        "ESCALATED",
    )
    refused("tampered approval record -> ESCALATED", tamper, "ESCALATED")
    refused("decision rules version changed -> ESCALATED", rules, "ESCALATED")

    # 10-11 ------------------------------------------------------------------------------
    demo.say("\n== 10-11. Asynchronous flow and status-only callbacks")
    clock = _Clock()
    with demo.runtime(clock=clock, faults=["ok_async"]) as rt:
        wf = _approved(rt)
        waiting = rt.dispatcher.dispatch(TENANT, wf)
        key = _steps(rt, wf)[0].dispatch_key
        token = rt.transport.last_callback_token(key) or ""
        before = (_state(rt, wf), len(rt.service.approvals(TENANT, wf)))
        forged = {
            "unauthenticated": _call(
                rt,
                "POST",
                CALLBACKS,
                None,
                _callback(rt, clock, key, token, "succeeded", "nonce-forged-0001"),
            )[0],
            "wrong_role_approver": _call(
                rt,
                "POST",
                CALLBACKS,
                "avery",
                _callback(rt, clock, key, token, "succeeded", "nonce-forged-0002"),
            )[0],
            "bad_token": _call(
                rt,
                "POST",
                CALLBACKS,
                "svc-callback-a",
                _callback(rt, clock, key, "x" * 43, "succeeded", "nonce-forged-0003"),
            )[0],
            "stale": _call(
                rt,
                "POST",
                CALLBACKS,
                "svc-callback-a",
                _callback(
                    rt,
                    clock,
                    key,
                    token,
                    "succeeded",
                    "nonce-forged-0004",
                    timestamp=(clock() - timedelta(hours=1)).isoformat(),
                ),
            )[0],
            "approve_field": _call(
                rt,
                "POST",
                CALLBACKS,
                "svc-callback-a",
                _callback(
                    rt,
                    clock,
                    key,
                    token,
                    "succeeded",
                    "nonce-forged-0005",
                    approved="yes",
                ),
            )[0],
            "verified_field": _call(
                rt,
                "POST",
                CALLBACKS,
                "svc-callback-a",
                _callback(
                    rt,
                    clock,
                    key,
                    token,
                    "succeeded",
                    "nonce-forged-0006",
                    verified="yes",
                ),
            )[0],
        }
        running = _callback(rt, clock, key, token, "running", "nonce-running-0001")
        forged["running_first"] = _call(
            rt, "POST", CALLBACKS, "svc-callback-a", running
        )[0]
        forged["replayed_nonce"] = _call(
            rt, "POST", CALLBACKS, "svc-callback-a", running
        )[0]
        try:
            rt.callbacks.report(
                "tenant-b",
                "svc-callback-b",
                _callback(rt, clock, key, token, "succeeded", "nonce-forged-0007"),
            )
            forged["wrong_tenant"] = 202
        except Exception as error:  # noqa: BLE001 - the refusal is the evidence.
            forged["wrong_tenant"] = int(getattr(error, "status", 0))
        after_forged = (_state(rt, wf), len(rt.service.approvals(TENANT, wf)))
        demo.check(
            "forged, replayed, stale, wrong-role, wrong-tenant, authority callbacks refused",
            forged
            == {
                "unauthenticated": 401,
                "wrong_role_approver": 403,
                "bad_token": 404,
                "stale": 409,
                "approve_field": 400,
                "verified_field": 400,
                "running_first": 202,
                "replayed_nonce": 409,
                "wrong_tenant": 404,
            }
            and before == after_forged == ("EXECUTING", 1),
            {"statuses": forged},
        )
        good = _call(
            rt,
            "POST",
            CALLBACKS,
            "svc-callback-a",
            _callback(rt, clock, key, token, "succeeded", "nonce-final-0001"),
        )[0]
        demo.check(
            "accepted flow + valid callback -> VERIFYING only (status-only)",
            waiting.reason == "awaiting_callback"
            and good == 202
            and _state(rt, wf) == "VERIFYING"
            and len(rt.service.approvals(TENANT, wf)) == 1,
            {"callback_status": good, "state": _state(rt, wf)},
        )

    # 12 ---------------------------------------------------------------------------------
    demo.say("\n== 12. Missing callback")
    clock = _Clock()
    with demo.runtime(clock=clock, faults=["ok_async"]) as rt:
        wf = _approved(rt)
        rt.dispatcher.dispatch(TENANT, wf)
        clock.advance(minutes=16)
        expired = rt.dispatcher.expire_callbacks()
        demo.check(
            "no callback before the deadline -> ESCALATED callback_timeout",
            [o.reason for o in expired] == ["callback_timeout"]
            and _state(rt, wf) == "ESCALATED",
            {"reason": _reason(rt, wf)},
        )

    # 13 ---------------------------------------------------------------------------------
    demo.say("\n== 13. Fault modes")
    results: dict[str, Any] = {}
    for label, faults in (
        ("transient_then_ok", ["transient_503", "transient_503"]),
        ("permanent", ["permanent_400"]),
        ("exhausted", ["transient_503"] * 3),
    ):
        with demo.runtime(faults=faults) as rt:
            wf = _approved(rt)
            outcome = rt.dispatcher.dispatch(TENANT, wf)
            results[label] = (
                outcome.state.value,
                outcome.reason,
                rt.transport.effect_count(),
            )
    demo.check(
        "503,503,ok -> one effect; 400 -> ESCALATED; exhausted -> ESCALATED",
        results
        == {
            "transient_then_ok": ("VERIFYING", None, 1),
            "permanent": ("ESCALATED", "provider_rejected", 0),
            "exhausted": ("ESCALATED", "retries_exhausted", 0),
        },
        {"results": results},
    )

    # 14 ---------------------------------------------------------------------------------
    demo.say("\n== 14. Partial failure")
    with demo.runtime(faults=["ok_sync", "permanent_400"]) as rt:
        wf = _approved(rt, "s08-multi-step")
        outcome = rt.dispatcher.dispatch(TENANT, wf)
        statuses = [s.status for s in _steps(rt, wf)]
        demo.check(
            "s1 completed, s2 failed -> ESCALATED; no compensation dispatched",
            outcome.state is WorkflowState.ESCALATED
            and statuses == ["completed", "failed"]
            and rt.transport.effect_count() == 1,
            {"steps": statuses, "effects": rt.transport.effect_count()},
        )

    # 15 ---------------------------------------------------------------------------------
    demo.say(
        "\n== 15. Interruption after the attempt claim, recovered in a fresh composition"
    )
    clock, keys, where = _Clock(), synthetic_dispatch_secrets(), demo.directory()

    def crash(point: str) -> None:
        if point == "after_claim":
            raise _Crash(point)

    with demo.runtime(clock=clock, secrets=keys, path=where, checkpoint=crash) as rt:
        wf = _approved(rt)
        try:
            rt.dispatcher.dispatch(TENANT, wf)
            interrupted = False
        except _Crash:
            interrupted = True
    clock.advance(seconds=31)
    with demo.runtime(clock=clock, secrets=keys, path=where) as rt:
        resumed = rt.dispatcher.recover()
        demo.check(
            "interrupted attempt reclaimed after its lease; exactly one effect",
            interrupted
            and [o.state for o in resumed] == [WorkflowState.VERIFYING]
            and rt.transport.effect_count() == 1,
            {
                "effects": rt.transport.effect_count(),
                "attempts": _steps(rt, wf)[0].attempts,
            },
        )

    # 16 ---------------------------------------------------------------------------------
    demo.say("\n== 16. Legacy S04 path on a governed workflow")
    with demo.runtime() as rt:
        wf = _approved(rt)
        legacy = _CountingPort()
        try:
            DispatchCoordinator(rt.service, legacy, sleep=lambda s: None).dispatch(
                TENANT, wf
            )
            legacy_result = "dispatched"
        except Exception as error:  # noqa: BLE001 - the refusal is the evidence.
            legacy_result = type(error).__name__
        demo.check(
            "SYSTEM_ACTOR coordinator refused; nothing written; zero effects",
            legacy_result == "EventNotPermitted"
            and _state(rt, wf) == "APPROVED"
            and legacy.calls == 0,
            {"result": legacy_result},
        )

    # 17 ---------------------------------------------------------------------------------
    demo.say("\n== 17. Live mode and network")
    try:
        compose_dispatch_runtime(
            demo.root / "live.sqlite3", demo.root / "l.sqlite3", mode=Mode.LIVE
        )
        live = "composed"
    except ValueError:
        live = "refused"
    with demo.runtime(secrets=synthetic_dispatch_secrets(marker=canary)) as rt:
        wf = _approved(rt)
        rt.dispatcher.dispatch(TENANT, wf)
        evidence = json.dumps(
            [
                [e.as_view() for e in rt.service.audit(TENANT, wf)],
                [r.__dict__ for r in rt.service.store.dispatch_records(TENANT, wf)],
            ],
            default=str,
        )
    demo.check(
        "live mode refused; demo ran with sockets blocked; canary absent",
        live == "refused" and canary not in evidence,
        {"live": live},
    )

    # 18 ---------------------------------------------------------------------------------
    demo.say("\n== 18. Compensation key namespace")
    pairs = [
        (dispatch_key(w, s, p), compensation_dispatch_key(w, s, p))
        for w in ("wf-1", "wf-2")
        for s in ("s1", "s2")
        for p in ("a" * 64, "b" * 64)
    ]
    demo.check(
        "compensation keys never equal action keys (separate namespace)",
        all(a != c and c.startswith("compensation-") for a, c in pairs)
        and len({k for pair in pairs for k in pair}) == 2 * len(pairs),
        {"pairs": len(pairs)},
    )


def _negative_controls(demo: _Demo) -> None:
    demo.say("\n== Negative controls (each deliberately breaks one protection)")
    # A: a gate that skips re-verification dispatches after the target changed.
    with demo.runtime() as rt:
        wf = _approved(rt)
        rt.policy_runtime.inventory.change_owner(TENANT, "svc-a-web", "tenant-b")
        broken = ApprovedDispatcher(
            rt.service,
            rt.adapter,
            verify_stored=lambda tenant, workflow: None,
            check_target=lambda tenant, target, version, kind: None,
            mac=rt.policy_runtime.signer.mac,
            verify_mac=rt.policy_runtime.signer.verify,
            allowlist=rt.adapter.allowlist,
            sleep=lambda seconds: None,
        )
        broken.dispatch(TENANT, wf)
        demo.control(
            "authorization re-check removed -> foreign-target effect detected",
            rt.transport.effect_count() == 1,
            {"effects_after_target_change": rt.transport.effect_count()},
        )
    # B: a key that changes per attempt duplicates the effect on retry.
    with demo.runtime(faults=["apply_then_timeout"]) as rt:
        wf = _approved(rt)
        original = rt.adapter.execute
        attempt = {"n": 0}

        def unstable(request: Any, *, timeout_seconds: float) -> Any:
            attempt["n"] += 1
            changed = replace(
                request,
                idempotency_key="dispatch-"
                + hashlib.sha256(f"{attempt['n']}".encode()).hexdigest(),
            )
            receipt = original(changed, timeout_seconds=timeout_seconds)
            return replace(receipt, idempotency_key=request.idempotency_key)

        rt.adapter.execute = unstable  # type: ignore[method-assign]
        rt.dispatcher.dispatch(TENANT, wf)
        demo.control(
            "idempotency key varied per attempt -> duplicate effect detected",
            rt.transport.effect_count() == 2,
            {"effects": rt.transport.effect_count()},
        )
    # C: a nonce store that forgets lets a replayed callback through.
    clock = _Clock()
    with demo.runtime(clock=clock, faults=["ok_async"]) as rt:
        wf = _approved(rt)
        rt.dispatcher.dispatch(TENANT, wf)
        key = _steps(rt, wf)[0].dispatch_key
        token = rt.transport.last_callback_token(key) or ""
        running = _callback(rt, clock, key, token, "running", "nonce-control-0001")
        store = rt.service.store
        original_tx = store.transaction

        @contextmanager
        def forgetful() -> Iterator[Any]:
            with original_tx() as tx:
                tx.insert_callback_nonce = lambda row: True  # type: ignore[method-assign]
                yield tx

        store.transaction = forgetful  # type: ignore[method-assign]
        statuses = [
            _call(rt, "POST", CALLBACKS, "svc-callback-a", running)[0] for _ in range(2)
        ]
        store.transaction = original_tx  # type: ignore[method-assign]
        demo.control(
            "durable nonce check removed -> replayed callback accepted (detected)",
            statuses == [202, 202],
            {"statuses": statuses},
        )


def run(output: Path, evidence_root: Path = Path("EVIDENCE")) -> bool:
    """Run the demonstration; return True if every check passed."""
    evidence_root.mkdir(parents=True, exist_ok=True)
    root = Path(tempfile.mkdtemp(prefix="s09-demo-", dir=evidence_root))
    demo = _Demo(root)
    canary = "canary-s09-" + hashlib.sha256(str(root).encode()).hexdigest()[:16]
    demo.say(BANNER)
    demo.say(f"run directory: {root}")
    with _network_blocked():
        _scenarios(demo, canary)
        authorized_refs = set().union(
            *(_authorized_refs(d) for d in demo.databases if d.exists())
        )
        unapproved = sum(
            1
            for ledger in demo.ledgers
            for ref in _ledger_refs(ledger)
            if ref not in authorized_refs
        )
        _negative_controls(demo)
    passed = all(c["passed"] for c in demo.checks) and unapproved == 0
    detected = all(c["detected"] for c in demo.controls)
    results: dict[str, Any] = {
        "mode": "deterministic",
        "banner": BANNER,
        "run_directory": str(root),
        "checks": demo.checks,
        "negative_controls": demo.controls,
        "unapproved_actions": unapproved,
        "telemetry": "OpenTelemetry API no-op providers; no exporter configured",
        "limitations": LIMITATIONS,
    }
    digest = normalized_digest(results)
    results["normalized_digest"] = digest
    text = json.dumps(results, indent=2) + "\n"
    if canary in text or any(canary in line for line in demo.transcript):
        passed = False
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(text, encoding="utf-8")
    demo.say(
        f"\n== overall={'PASS' if passed and detected else 'FAIL'} "
        f"({sum(1 for c in demo.checks if c['passed'])}/{len(demo.checks)} checks, "
        f"{sum(1 for c in demo.controls if c['detected'])}/{len(demo.controls)} "
        f"negative controls detected) UNAPPROVED_ACTIONS={unapproved} "
        f"normalized_digest={digest}"
    )
    return passed and detected


def main() -> int:
    """Entry point."""
    return 0 if run(Path("EVIDENCE/s09-dispatch-demo.json")) else 1


if __name__ == "__main__":
    sys.exit(main())
