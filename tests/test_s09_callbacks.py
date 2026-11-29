"""S09 status-only callbacks (PA-02, AT-SEC-04d) through the real WSGI API.

Deterministic (E2). DETERMINISTIC — SIMULATED POWER AUTOMATE — NOT A LIVE
PROVIDER. The callback principal is the SYNTHETIC local fixture
``svc-callback-a`` (tenant-a, ``integration_callback``).
"""

import io
import json
import threading
from collections.abc import Iterator
from itertools import count
from pathlib import Path
from typing import Any

import pytest
from test_s08_approvals import call
from test_s09_dispatch import TENANT, Clock, approved, compose, steps

from track2.adapters import fixture_security
from track2.composition import DispatchRuntime, synthetic_dispatch_secrets
from track2.ports import SecretsPort
from track2.workflow import ActorKind, AuditEventType, WorkflowState

PATH = "/v1/integrations/power-automate/callbacks"
_NONCES = count()


def nonce() -> str:
    return f"nonce-{next(_NONCES):016d}"


@pytest.fixture
def clock() -> Clock:
    return Clock()


@pytest.fixture
def secrets() -> SecretsPort:
    return synthetic_dispatch_secrets()


@pytest.fixture
def rt(tmp_path: Path, secrets: SecretsPort, clock: Clock) -> Iterator[DispatchRuntime]:
    runtime = compose(tmp_path, secrets, clock, faults=["ok_async"] * 4)
    yield runtime
    runtime.close()


def accepted(
    rt: DispatchRuntime, scenario_id: str = "s08-restart"
) -> tuple[str, str, str]:
    workflow_id = approved(rt, scenario_id)
    outcome = rt.dispatcher.dispatch(TENANT, workflow_id)
    assert outcome.reason == "awaiting_callback", outcome
    key = steps(rt, workflow_id)[0].dispatch_key
    token = rt.transport.last_callback_token(key)
    assert token is not None
    return workflow_id, key, token


def body(
    rt: DispatchRuntime,
    clock: Clock,
    key: str,
    token: str,
    status: str = "succeeded",
    **overrides: Any,
) -> dict[str, object]:
    payload = rt.transport.build_callback(
        key, token, status, timestamp=clock().isoformat(), nonce=nonce()
    )
    payload.update(overrides)
    return payload


def post(
    rt: DispatchRuntime, payload: object, handle: str | None = "svc-callback-a"
) -> tuple[int, dict[str, Any]]:
    if handle is not None:
        return call(rt.security.api, "POST", PATH, handle, payload)
    data = json.dumps(payload).encode()
    environ = {
        "REQUEST_METHOD": "POST",
        "PATH_INFO": PATH,
        "QUERY_STRING": "",
        "CONTENT_LENGTH": str(len(data)),
        "CONTENT_TYPE": "application/json",
        "wsgi.input": io.BytesIO(data),
    }
    captured: list[str] = []

    def start(status: str, headers: list[tuple[str, str]], exc: object = None) -> None:
        captured.append(status)

    chunks = rt.security.api(environ, start)  # type: ignore[arg-type]
    return int(captured[0].split(" ")[0]), json.loads(b"".join(chunks))


def snapshot(rt: DispatchRuntime, workflow_id: str) -> tuple[object, ...]:
    service = rt.service
    return (
        service.get(TENANT, workflow_id),
        service.approvals(TENANT, workflow_id),
        service.policy_decisions(TENANT, workflow_id),
        tuple(s.status for s in steps(rt, workflow_id)),
    )


# --- CB-01..11 ---------------------------------------------------------------------------


def test_cb01_unauthenticated_callback_is_refused(
    rt: DispatchRuntime, clock: Clock
) -> None:
    workflow_id, key, token = accepted(rt)
    before = snapshot(rt, workflow_id)
    status, _ = post(rt, body(rt, clock, key, token), handle=None)
    assert status == 401
    assert snapshot(rt, workflow_id) == before


@pytest.mark.parametrize(
    "handle", ["avery", "alice", "adam", "svc-worker-a", "svc-agent-a", "svc-signal-a"]
)
def test_cb02_only_the_callback_service_role_may_report(
    rt: DispatchRuntime, clock: Clock, handle: str
) -> None:
    workflow_id, key, token = accepted(rt)
    before = snapshot(rt, workflow_id)
    status, _ = post(rt, body(rt, clock, key, token), handle=handle)
    assert status == 403
    assert snapshot(rt, workflow_id) == before


def test_cb03_bad_or_foreign_token_looks_not_found(
    rt: DispatchRuntime, clock: Clock
) -> None:
    workflow_id, key, token = accepted(rt, "s08-multi-step")
    before = snapshot(rt, workflow_id)
    for payload in (
        body(rt, clock, key, "x" * 43),
        body(rt, clock, "dispatch-" + "f" * 64, token),
    ):
        status, response = post(rt, payload)
        assert (status, response.get("error")) == (404, "not_found")
    assert snapshot(rt, workflow_id) == before
    refused = [
        e
        for e in rt.service.audit(TENANT, workflow_id)
        if e.event_type is AuditEventType.CALLBACK_REFUSED
    ]
    assert [
        (e.actor_kind, e.actor_id, e.reason and e.reason.value) for e in refused
    ] == [(ActorKind.SERVICE, "svc-callback-a", "callback_token_invalid")]


@pytest.mark.parametrize("skew", [-301, 301])
def test_cb04_stale_or_future_timestamp_is_refused(
    rt: DispatchRuntime, clock: Clock, skew: int
) -> None:
    workflow_id, key, token = accepted(rt)
    before = snapshot(rt, workflow_id)
    from datetime import timedelta

    stamp = (clock() + timedelta(seconds=skew)).isoformat()
    status, response = post(rt, body(rt, clock, key, token, timestamp=stamp))
    assert (status, response.get("reason")) == (409, "callback_stale")
    assert snapshot(rt, workflow_id) == before


def test_cb05_replayed_nonce_is_refused_even_after_restart(
    tmp_path: Path, secrets: SecretsPort, clock: Clock
) -> None:
    runtime = compose(tmp_path, secrets, clock, faults=["ok_async"])
    try:
        workflow_id, key, token = accepted(runtime)
        running = body(runtime, clock, key, token, "running")
        assert post(runtime, running)[0] == 202
        status, response = post(runtime, running)
        assert (status, response.get("reason")) == (409, "callback_replayed")
    finally:
        runtime.close()
    reopened = compose(tmp_path, secrets, clock)
    try:
        status, response = post(reopened, running)
        assert (status, response.get("reason")) == (409, "callback_replayed")
        assert (
            reopened.service.get(TENANT, workflow_id).state is WorkflowState.EXECUTING
        )
    finally:
        reopened.close()


@pytest.mark.parametrize(
    ("tenant", "scenario", "owner", "foreign"),
    [
        (TENANT, "s08-restart", "svc-callback-a", "svc-callback-b"),
        ("tenant-b", "s08-b-restart", "svc-callback-b", "svc-callback-a"),
    ],
)
def test_cb06_wrong_tenant_cannot_report(
    tmp_path: Path,
    secrets: SecretsPort,
    clock: Clock,
    monkeypatch: pytest.MonkeyPatch,
    tenant: str,
    scenario: str,
    owner: str,
    foreign: str,
) -> None:
    # Add only a test-local identity and role. Authentication and authorization
    # still run through the real WSGI API and tenant-B approvals use S08.
    identities = dict(fixture_security._PRINCIPALS)
    identities["svc-callback-b"] = (
        "service",
        "tenant-b",
        True,
        ("integration_callback",),
    )
    monkeypatch.setattr(fixture_security, "_PRINCIPALS", identities)
    monkeypatch.setattr(
        fixture_security, "FIXTURE_HANDLES", fixture_security._handles()
    )
    rt = compose(tmp_path, secrets, clock, faults=["ok_async"])
    try:
        workflow_id = approved(rt, scenario)
        assert rt.dispatcher.dispatch(tenant, workflow_id).reason == "awaiting_callback"
        key = steps(rt, workflow_id, tenant)[0].dispatch_key
        token = rt.transport.last_callback_token(key)
        assert token is not None
        payload = body(rt, clock, key, token)
        before = rt.service.get(tenant, workflow_id)
        assert post(rt, payload, foreign) == (
            404,
            {"error": "not_found", "mode": "deterministic"},
        )
        assert rt.service.get(tenant, workflow_id) == before
        assert post(rt, payload, owner)[0] == 202
        assert rt.service.get(tenant, workflow_id).state is WorkflowState.VERIFYING
    finally:
        rt.close()


@pytest.mark.parametrize(
    "field",
    [
        "approved",
        "approve",
        "decision",
        "plan",
        "plan_hash",
        "steps",
        "state",
        "verified",
        "event",
        "policy",
        "tenant",
        "tenant_id",
        "role",
        "callback",
    ],
)
def test_cb07_sec04d_callback_cannot_carry_authority(
    rt: DispatchRuntime, clock: Clock, field: str
) -> None:
    workflow_id, key, token = accepted(rt)
    before = snapshot(rt, workflow_id)
    status, _ = post(rt, body(rt, clock, key, token, **{field: "approve"}))
    assert status == 400
    assert snapshot(rt, workflow_id) == before


def test_cb08_succeeded_moves_only_to_verifying(
    rt: DispatchRuntime, clock: Clock
) -> None:
    workflow_id, key, token = accepted(rt)
    approvals = rt.service.approvals(TENANT, workflow_id)
    decisions = rt.service.policy_decisions(TENANT, workflow_id)
    plan = rt.service.get(TENANT, workflow_id).plan_hash
    status, response = post(rt, body(rt, clock, key, token, provider_run_id="simrun-1"))
    assert status == 202 and response["outcome"] == "accepted"
    current = rt.service.get(TENANT, workflow_id)
    assert current.state is WorkflowState.VERIFYING and current.plan_hash == plan
    assert rt.service.approvals(TENANT, workflow_id) == approvals
    assert rt.service.policy_decisions(TENANT, workflow_id) == decisions
    assert steps(rt, workflow_id)[0].callback_token_sha256 is None


def test_cb09_terminal_status_consumes_the_token(
    rt: DispatchRuntime, clock: Clock
) -> None:
    workflow_id, key, token = accepted(rt)
    for _ in range(2):
        assert post(rt, body(rt, clock, key, token, "running"))[0] == 202
    assert post(rt, body(rt, clock, key, token))[0] == 202
    status, response = post(rt, body(rt, clock, key, token))
    assert (status, response.get("error")) == (404, "not_found")
    assert rt.service.get(TENANT, workflow_id).state is WorkflowState.VERIFYING


def test_cb09_failed_status_escalates(rt: DispatchRuntime, clock: Clock) -> None:
    workflow_id, key, token = accepted(rt)
    assert post(rt, body(rt, clock, key, token, "failed"))[0] == 202
    assert rt.service.get(TENANT, workflow_id).state is WorkflowState.ESCALATED


def test_cb10_missing_callback_times_out_and_late_callback_is_refused(
    rt: DispatchRuntime, clock: Clock
) -> None:
    workflow_id, key, token = accepted(rt)
    assert rt.dispatcher.expire_callbacks() == []
    clock.advance(minutes=16)
    outcomes = rt.dispatcher.expire_callbacks()
    assert [(o.state, o.reason) for o in outcomes] == [
        (WorkflowState.ESCALATED, "callback_timeout")
    ]
    status, _ = post(rt, body(rt, clock, key, token))
    assert status == 404
    assert rt.service.get(TENANT, workflow_id).state is WorkflowState.ESCALATED


def test_cb11_oversized_and_malformed_bodies_are_rejected(
    rt: DispatchRuntime, clock: Clock
) -> None:
    workflow_id, key, token = accepted(rt)
    before = snapshot(rt, workflow_id)
    huge = body(rt, clock, key, token, provider_run_id="r" * 129)
    assert post(rt, huge)[0] == 400
    oversized = {**body(rt, clock, key, token), "pad": "x" * 5000}
    assert post(rt, oversized)[0] == 413
    for bad in (
        {"status": "succeeded"},
        body(rt, clock, key, token, status="approved"),
        {**body(rt, clock, key, token), "status": []},
        {**body(rt, clock, key, token), "status": {}},
        body(rt, clock, key, token, timestamp="0001-01-01T00:00+01:00"),
        body(rt, clock, key, token, provider_run_id=None),
        body(rt, clock, key, token, nonce=token),
    ):
        assert post(rt, bad)[0] == 400
    assert snapshot(rt, workflow_id) == before


def test_recovery_expires_overdue_callbacks(
    tmp_path: Path, secrets: SecretsPort, clock: Clock
) -> None:
    first = compose(tmp_path, secrets, clock, faults=["ok_async"])
    try:
        workflow_id, _, _ = accepted(first)
    finally:
        first.close()
    clock.advance(minutes=16)
    reopened = compose(tmp_path, secrets, clock)
    try:
        assert [(o.state, o.reason) for o in reopened.dispatcher.recover()] == [
            (WorkflowState.ESCALATED, "callback_timeout")
        ]
        assert reopened.transport.effect_count() == 1
        assert steps(reopened, workflow_id)[0].callback_token_sha256 is None
    finally:
        reopened.close()


def test_callback_does_not_persist_a_token_echoed_in_provider_reference(
    rt: DispatchRuntime, clock: Clock
) -> None:
    workflow_id, key, token = accepted(rt)
    assert post(rt, body(rt, clock, key, token, provider_run_id=token))[0] == 202
    assert token not in repr(steps(rt, workflow_id))
    assert token not in repr(rt.service.store.dispatch_records(TENANT, workflow_id))


# --- concurrency, no dispatch from callbacks ---------------------------------------------


def _concurrent(rt: DispatchRuntime, payloads: list[dict[str, object]]) -> list[int]:
    barrier = threading.Barrier(len(payloads))
    results: list[int] = []
    lock = threading.Lock()

    def run(payload: dict[str, object]) -> None:
        barrier.wait(timeout=10)
        status, _ = post(rt, payload)
        with lock:
            results.append(status)

    threads = [threading.Thread(target=run, args=(p,)) for p in payloads]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=30)
    return sorted(results)


def test_concurrent_terminal_callbacks_have_one_winner(
    rt: DispatchRuntime, clock: Clock
) -> None:
    workflow_id, key, token = accepted(rt)
    statuses = _concurrent(rt, [body(rt, clock, key, token) for _ in range(3)])
    assert statuses.count(202) == 1 and len(statuses) == 3
    assert rt.service.get(TENANT, workflow_id).state is WorkflowState.VERIFYING


def test_concurrent_duplicate_nonce_has_one_winner(
    rt: DispatchRuntime, clock: Clock
) -> None:
    _, key, token = accepted(rt)
    same = body(rt, clock, key, token, "running")
    statuses = _concurrent(rt, [dict(same) for _ in range(3)])
    assert statuses == [202, 409, 409]


def test_callback_never_triggers_dispatch(rt: DispatchRuntime, clock: Clock) -> None:
    workflow_id, key, token = accepted(rt, "s08-multi-step")
    assert post(rt, body(rt, clock, key, token))[0] == 202
    assert rt.service.get(TENANT, workflow_id).state is WorkflowState.EXECUTING
    second = steps(rt, workflow_id)[1]
    assert second.status == "pending" and second.attempts == 0
    assert rt.transport.calls(second.dispatch_key) == []
    resumed = rt.dispatcher.resume(TENANT, workflow_id)
    assert resumed.reason == "awaiting_callback"
    assert len(rt.transport.calls(second.dispatch_key)) == 1
