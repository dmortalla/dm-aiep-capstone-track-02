"""S04: durable workflow engine, audit, intake, idempotency, concurrency.

Deterministic (E2) tests through the real composition, operation boundary,
WSGI API, and SQLite store. They do not establish acceptance.
"""

import io
import json
import sqlite3
import threading
from contextlib import closing
from datetime import timedelta
from pathlib import Path

import pytest

from track2.adapters import sqlite_store
from track2.adapters.fixture_lifecycle import FIXTURE_ACTOR, TO_APPROVED, TO_NO_ACTION
from track2.adapters.fixture_security import FIXTURE_NOW
from track2.composition import WorkflowRuntime, compose_workflow_runtime
from track2.ports import StoreCorrupted, StoreUnavailable
from track2.workflow import (
    TERMINAL_STATES,
    TRANSITIONS,
    Actor,
    ActorKind,
    EventNotPermitted,
    IdempotencyRequest,
    IntakeSignal,
    InvalidTransition,
    RetentionPolicy,
    SignalInvalid,
    VersionConflict,
    WorkflowEvent,
    WorkflowService,
    WorkflowState,
    next_state,
    request_hash,
)

S, E = WorkflowState, WorkflowEvent

SIGNAL = {
    "kind": "incident",
    "source": "pagerduty-fixture",
    "source_event_id": "INC-2041",
    "title": "Checkout API p95 latency above SLO",
    "severity": "high",
    "service": "svc-a-web",
}

Response = tuple[int, dict[str, object]]


@pytest.fixture
def rt(tmp_path: Path) -> WorkflowRuntime:
    return compose_workflow_runtime(
        tmp_path / "wf.sqlite3", tmp_path / "ledger.sqlite3"
    )


def call(
    rt: WorkflowRuntime,
    method: str,
    path: str,
    handle: str | None = None,
    body: object = None,
    key: str | None = None,
    extra: dict[str, str] | None = None,
) -> Response:
    data = b"" if body is None else json.dumps(body).encode("utf-8")
    environ: dict[str, object] = {
        "REQUEST_METHOD": method,
        "PATH_INFO": path,
        "QUERY_STRING": "",
        "CONTENT_LENGTH": str(len(data)) if data else "",
        "CONTENT_TYPE": "application/json" if data else "",
        "wsgi.input": io.BytesIO(data),
    }
    if handle is not None:
        environ["HTTP_AUTHORIZATION"] = f"Bearer local-fixture.{handle}"
    if key is not None:
        environ["HTTP_IDEMPOTENCY_KEY"] = key
    environ.update(extra or {})
    status: list[int] = []

    def start(line: str, headers: list[tuple[str, str]], exc: object = None) -> None:
        status.append(int(line.split(" ", 1)[0]))

    payload = json.loads(b"".join(rt.security.api(environ, start)))  # type: ignore[arg-type]
    return status[0], payload


def submit(
    rt: WorkflowRuntime,
    handle: str = "svc-signal-a",
    key: str = "intake-key-0001",
    **changes: str,
) -> Response:
    return call(rt, "POST", "/v1/signals", handle, {**SIGNAL, **changes}, key)


def workflow_count(path: Path) -> int:
    db = sqlite3.connect(path)
    try:
        return int(db.execute("SELECT COUNT(*) FROM workflows").fetchone()[0])
    finally:
        db.close()


# --- REL-02: the single authoritative transition table ---------------------

EXPECTED_TRANSITIONS = {
    (S.RECEIVED, E.TRIAGE_COMPLETED): S.TRIAGED,
    (S.TRIAGED, E.CONTEXT_COMPLETED): S.CONTEXTUALIZED,
    (S.CONTEXTUALIZED, E.PLAN_PROPOSED): S.PLANNED,
    (S.PLANNED, E.POLICY_EVALUATED): S.POLICY_EVALUATED,
    (S.POLICY_EVALUATED, E.POLICY_DENIED): S.DENIED,
    (S.POLICY_EVALUATED, E.NO_ACTION_REQUIRED): S.CLOSED_NO_ACTION,
    (S.POLICY_EVALUATED, E.APPROVAL_REQUIRED): S.AWAITING_APPROVAL,
    (S.AWAITING_APPROVAL, E.APPROVAL_GRANTED): S.APPROVED,
    (S.AWAITING_APPROVAL, E.APPROVAL_REJECTED): S.REJECTED,
    (S.AWAITING_APPROVAL, E.APPROVAL_EXPIRED): S.EXPIRED,
    (S.AWAITING_APPROVAL, E.APPROVAL_INVALID): S.ESCALATED,
    (S.APPROVED, E.APPROVAL_EXPIRED): S.EXPIRED,
    (S.APPROVED, E.APPROVAL_INVALID): S.ESCALATED,
    (S.APPROVED, E.DISPATCH_STARTED): S.EXECUTING,
    (S.EXECUTING, E.DISPATCH_COMPLETED): S.VERIFYING,
    (S.EXECUTING, E.DISPATCH_FAILED): S.ESCALATED,
    (S.VERIFYING, E.VERIFICATION_PASSED): S.VERIFIED,
    (S.VERIFYING, E.VERIFICATION_FAILED): S.VERIFICATION_FAILED,
    (S.VERIFICATION_FAILED, E.COMPENSATION_REQUIRED): S.AWAITING_COMPENSATION_APPROVAL,
    (S.AWAITING_COMPENSATION_APPROVAL, E.COMPENSATION_APPROVED): S.COMPENSATING,
    (S.COMPENSATING, E.COMPENSATION_VERIFIED): S.COMPENSATED,
    **{(state, E.ESCALATE): S.ESCALATED for state in S if state not in TERMINAL_STATES},
}
"""ARCHITECTURE.md section 5, transcribed independently of the implementation."""


@pytest.mark.parametrize("state", list(WorkflowState))
@pytest.mark.parametrize("event", list(WorkflowEvent))
def test_rel_02_transition_table_every_state_event_pair(
    state: WorkflowState, event: WorkflowEvent
) -> None:
    assert next_state(state, event) is EXPECTED_TRANSITIONS.get((state, event))


def test_rel_02_state_machine_properties() -> None:
    assert dict(TRANSITIONS) == EXPECTED_TRANSITIONS
    assert TERMINAL_STATES == {
        S.VERIFIED, S.DENIED, S.CLOSED_NO_ACTION, S.REJECTED, S.EXPIRED,
        S.COMPENSATED, S.ESCALATED,
    }  # fmt: skip
    for state in S:
        outgoing = {e for (s, e) in TRANSITIONS if s is state}
        assert bool(outgoing) is (state not in TERMINAL_STATES), state
        if state not in TERMINAL_STATES:
            assert next_state(state, E.ESCALATE) is S.ESCALATED
    assert next_state(S.APPROVED, E.DISPATCH_STARTED) is S.EXECUTING
    assert next_state(S.EXECUTING, E.DISPATCH_COMPLETED) is S.VERIFYING
    assert next_state(S.EXECUTING, E.VERIFICATION_PASSED) is None


def test_rel_02_illegal_and_terminal_transitions_are_refused_and_audited(
    rt: WorkflowRuntime,
) -> None:
    wf = str(submit(rt)[1]["workflow_id"])
    with pytest.raises(InvalidTransition):
        rt.service.apply_event(FIXTURE_ACTOR, "tenant-a", wf, E.APPROVAL_GRANTED, 1)
    assert rt.service.get("tenant-a", wf).state is S.RECEIVED
    rejected = rt.service.audit("tenant-a", wf)[-1]
    assert rejected.event_type.value == "transition_rejected"
    assert rejected.from_state is S.RECEIVED and rejected.to_state is None
    assert rejected.reason is not None and rejected.reason.value == "invalid_transition"
    closed = rt.fixture.advance("tenant-a", wf, TO_NO_ACTION)[-1]
    with pytest.raises(InvalidTransition):
        rt.service.apply_event(
            FIXTURE_ACTOR, "tenant-a", wf, E.ESCALATE, closed.version
        )
    last = rt.service.audit("tenant-a", wf)[-1]
    assert last.reason is not None and last.reason.value == "terminal_state"
    assert rt.service.get("tenant-a", wf).version == closed.version


@pytest.mark.parametrize(
    ("actor", "event"),
    [
        (Actor(ActorKind.HUMAN, "alice"), E.APPROVAL_GRANTED),
        (Actor(ActorKind.SERVICE, "svc-agent-a"), E.TRIAGE_COMPLETED),
        (Actor(ActorKind.SERVICE, "svc-callback-a"), E.ESCALATE),
        (FIXTURE_ACTOR, E.DISPATCH_STARTED),
        (FIXTURE_ACTOR, E.DISPATCH_COMPLETED),
    ],
)
def test_only_trusted_producers_change_state(
    rt: WorkflowRuntime, actor: Actor, event: WorkflowEvent
) -> None:
    wf = str(submit(rt)[1]["workflow_id"])
    with pytest.raises(EventNotPermitted):
        rt.service.apply_event(actor, "tenant-a", wf, event, 1)
    assert rt.service.get("tenant-a", wf).version == 1
    last = rt.service.audit("tenant-a", wf)[-1]
    assert last.reason is not None and last.reason.value == "event_not_permitted"


def test_fixture_events_need_explicit_deterministic_opt_in(
    rt: WorkflowRuntime,
) -> None:
    wf = str(submit(rt)[1]["workflow_id"])
    strict = WorkflowService(rt.store, mode=rt.service._mode, clock=lambda: FIXTURE_NOW)
    with pytest.raises(EventNotPermitted):
        strict.apply_event(FIXTURE_ACTOR, "tenant-a", wf, E.TRIAGE_COMPLETED, 1)
    from track2.contracts import Mode

    with pytest.raises(ValueError, match="deterministic"):
        WorkflowService(
            rt.store,
            mode=Mode.LIVE,
            clock=lambda: FIXTURE_NOW,
            allow_fixture_events=True,
        )


# --- REL-04: optimistic concurrency ------------------------------------------


def test_rel_04_stale_version_is_refused(rt: WorkflowRuntime) -> None:
    wf = str(submit(rt)[1]["workflow_id"])
    rt.service.apply_event(FIXTURE_ACTOR, "tenant-a", wf, E.TRIAGE_COMPLETED, 1)
    with pytest.raises(VersionConflict):
        rt.service.apply_event(FIXTURE_ACTOR, "tenant-a", wf, E.CONTEXT_COMPLETED, 1)
    snapshot = rt.service.get("tenant-a", wf)
    assert (snapshot.state, snapshot.version) == (S.TRIAGED, 2)
    last = rt.service.audit("tenant-a", wf)[-1]
    assert last.reason is not None and last.reason.value == "version_conflict"


def test_rel_04_concurrent_same_version_updates_have_one_winner(
    rt: WorkflowRuntime,
) -> None:
    wf = str(submit(rt)[1]["workflow_id"])
    barrier = threading.Barrier(12)
    results: list[str] = []
    lock = threading.Lock()

    def update() -> None:
        barrier.wait()
        try:
            rt.service.apply_event(FIXTURE_ACTOR, "tenant-a", wf, E.TRIAGE_COMPLETED, 1)
            outcome = "won"
        except VersionConflict:
            outcome = "conflict"
        with lock:
            results.append(outcome)

    threads = [threading.Thread(target=update) for _ in range(12)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert sorted(results) == ["conflict"] * 11 + ["won"]
    assert rt.service.get("tenant-a", wf).version == 2
    applied = [
        e
        for e in rt.service.audit("tenant-a", wf)
        if e.event_type.value == "transition_applied"
    ]
    assert len(applied) == 1


# --- FR-01 and REL-03: intake and idempotency ---------------------------------


def test_fr_01_valid_signal_creates_one_received_workflow(rt: WorkflowRuntime) -> None:
    status, body = submit(rt)
    assert status == 201
    assert body["state"] == "RECEIVED" and body["version"] == 1
    assert (body["tenant_id"], body["submitted_by"]) == ("tenant-a", "svc-signal-a")
    status, detail = call(
        rt, "GET", f"/v1/workflows/{body['workflow_id']}/detail", "vera"
    )
    workflow = detail["workflow"]
    assert isinstance(workflow, dict)
    assert status == 200 and workflow["submitter_kind"] == "service"
    assert workflow["source_event_id"] == "INC-2041"


@pytest.mark.parametrize(
    "change",
    [
        {"kind": "outage"},
        {"severity": "urgent"},
        {"source": "PagerDuty"},
        {"service": "svc a"},
        {"source_event_id": "../INC"},
        {"title": "line\nbreak"},
        {"title": " padded"},
        {"title": "x" * 121},
        {"title": ""},
    ],
)
def test_fr_01_malformed_signal_is_rejected_with_no_workflow(
    rt: WorkflowRuntime, tmp_path: Path, change: dict[str, str]
) -> None:
    status, body = submit(rt, **change)
    assert (status, body["error"]) == (400, "invalid_signal")
    assert workflow_count(tmp_path / "wf.sqlite3") == 0


@pytest.mark.parametrize(
    ("handle", "body", "key", "extra", "status", "error"),
    [
        (None, SIGNAL, "intake-key-0001", None, 401, "unauthenticated"),
        ("vera", SIGNAL, "intake-key-0001", None, 403, "forbidden"),
        ("svc-agent-a", SIGNAL, "intake-key-0001", None, 403, "forbidden"),
        ("alice", {**SIGNAL, "tenant_id": "tenant-b"}, "intake-key-0001", None, 400, "forged_authority_claim"),
        ("alice", SIGNAL, "intake-key-0001", {"HTTP_X_TENANT_ID": "tenant-b"}, 400, "forged_authority_claim"),
        ("alice", {k: v for k, v in SIGNAL.items() if k != "title"}, "intake-key-0001", None, 400, "invalid_signal"),
        ("alice", {**SIGNAL, "extra": "x"}, "intake-key-0001", None, 400, "invalid_signal"),
        ("alice", SIGNAL, None, None, 400, "idempotency_key_required"),
        ("alice", SIGNAL, "short", None, 400, "invalid_idempotency_key"),
        ("alice", SIGNAL, "key with spaces!", None, 400, "invalid_idempotency_key"),
    ],
)  # fmt: skip
def test_fr_01_intake_boundary_refusals(
    rt: WorkflowRuntime,
    tmp_path: Path,
    handle: str | None,
    body: object,
    key: str | None,
    extra: dict[str, str] | None,
    status: int,
    error: str,
) -> None:
    observed, payload = call(rt, "POST", "/v1/signals", handle, body, key, extra)
    assert (observed, payload["error"]) == (status, error)
    assert workflow_count(tmp_path / "wf.sqlite3") == 0


def test_rel_03_duplicates_replays_and_key_conflicts(rt: WorkflowRuntime) -> None:
    first = submit(rt, key="intake-key-0001")
    replay = submit(rt, key="intake-key-0001")
    duplicate = submit(rt, key="intake-key-0002")
    conflict = submit(rt, key="intake-key-0001", title="Different body")
    wf = first[1]["workflow_id"]
    assert first[0] == 201 and replay[0] == 201 and replay[1]["replayed"] is True
    assert replay[1]["workflow_id"] == wf
    assert duplicate[0] == 200 and duplicate[1]["duplicate"] is True
    assert duplicate[1]["workflow_id"] == wf
    assert conflict == (
        409,
        {"mode": "deterministic", "error": "idempotency_key_conflict"},
    )
    other_principal = submit(rt, handle="alice", key="intake-key-0001")
    assert other_principal[0] == 200 and other_principal[1]["workflow_id"] == wf
    other_tenant = submit(rt, handle="bob", key="intake-key-0001")
    assert other_tenant[0] == 201 and other_tenant[1]["workflow_id"] != wf
    events = [e.event_type.value for e in rt.service.audit("tenant-a", str(wf))]
    assert events.count("workflow_created") == 1
    assert events.count("duplicate_signal") == 2  # New key, and alice's submit.


def test_rel_03_concurrent_intake_creates_exactly_one_workflow(
    rt: WorkflowRuntime, tmp_path: Path
) -> None:
    barrier = threading.Barrier(16)
    statuses: list[int] = []
    ids: set[object] = set()
    lock = threading.Lock()

    def worker(index: int) -> None:
        key = f"intake-key-{index % 4:04d}"  # Same keys and new keys interleaved.
        barrier.wait()
        status, body = submit(rt, key=key)
        with lock:
            statuses.append(status)
            ids.add(body.get("workflow_id"))

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(16)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert len(ids) == 1 and workflow_count(tmp_path / "wf.sqlite3") == 1
    assert statuses.count(201) >= 1 and set(statuses) <= {200, 201}
    created = [
        e
        for e in rt.service.audit("tenant-a", str(ids.pop()))
        if e.event_type.value == "workflow_created"
    ]
    assert len(created) == 1


def test_rel_03_dedup_survives_restart_and_fresh_process(tmp_path: Path) -> None:
    db, ledger = tmp_path / "wf.sqlite3", tmp_path / "ledger.sqlite3"
    first = compose_workflow_runtime(db, ledger)
    wf = submit(first)[1]["workflow_id"]
    del first
    reopened = compose_workflow_runtime(db, ledger)
    assert submit(reopened, key="intake-key-0001")[1].get("replayed") is True
    again = submit(reopened, key="intake-key-0009")
    assert again[0] == 200 and again[1]["workflow_id"] == wf
    assert workflow_count(db) == 1
    from track2.workflow_demo import run_child

    result = run_child("inspect", db, ledger, "--workflow", str(wf))
    assert result.returncode == 0, result.stderr
    assert json.loads(result.stdout)["state"] == "RECEIVED"


def test_rel_03_escalation_is_idempotent_and_version_checked(
    rt: WorkflowRuntime,
) -> None:
    wf = str(submit(rt)[1]["workflow_id"])
    path = f"/v1/workflows/{wf}/escalations"
    stale = call(rt, "POST", path, "alice", {"expected_version": 7}, "esc-key-0000001")
    assert stale == (409, {"mode": "deterministic", "error": "version_conflict"})
    barrier = threading.Barrier(8)
    outcomes: list[Response] = []
    lock = threading.Lock()

    def escalate() -> None:
        barrier.wait()
        result = call(
            rt, "POST", path, "alice", {"expected_version": 1}, "esc-key-0000002"
        )
        with lock:
            outcomes.append(result)

    threads = [threading.Thread(target=escalate) for _ in range(8)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert {status for status, _ in outcomes} == {200}
    assert sum(1 for _, body in outcomes if body.get("replayed")) == 7
    snapshot = rt.service.get("tenant-a", wf)
    assert (snapshot.state, snapshot.version) == (S.ESCALATED, 2)
    reused = call(rt, "POST", path, "alice", {"expected_version": 2}, "esc-key-0000002")
    assert reused[0] == 409 and reused[1]["error"] == "idempotency_key_conflict"
    terminal = call(
        rt, "POST", path, "alice", {"expected_version": 2}, "esc-key-0000003"
    )
    assert terminal[1]["error"] == "invalid_transition"
    for handle, status in (("vera", 403), ("svc-signal-a", 403), ("bob", 404)):
        refused = call(
            rt, "POST", path, handle, {"expected_version": 2}, "esc-key-0000004"
        )
        assert refused[0] == status, handle


def test_idempotency_request_contract() -> None:
    good = request_hash("POST", "/v1/signals", SIGNAL)
    assert good == request_hash("POST", "/v1/signals", dict(reversed(SIGNAL.items())))
    assert good != request_hash("POST", "/v1/signals", {**SIGNAL, "title": "x"})
    for key, digest in (("short", good), ("k" * 65, good), ("valid-key-01", "z" * 64)):
        with pytest.raises(Exception, match="invalid_idempotency_key"):
            IdempotencyRequest(key, digest)
    with pytest.raises(SignalInvalid):
        IntakeSignal.parse({**SIGNAL, "severity": 3})


# --- SEC-02: tenant isolation across workflow and audit data ---------------


def test_sec_02_workflow_and_audit_reads_are_tenant_isolated(
    rt: WorkflowRuntime,
) -> None:
    wf_a = str(submit(rt)[1]["workflow_id"])
    wf_b = str(submit(rt, handle="bob", key="intake-key-0002")[1]["workflow_id"])
    for path in (
        f"/v1/workflows/{wf_a}/detail",
        f"/v1/workflows/{wf_a}/audit",
        f"/v1/workflows/{wf_a}",
    ):
        foreign = call(rt, "GET", path, "bob")
        missing = call(rt, "GET", path.replace(wf_a, "wf-00000000000000000000"), "bob")
        assert (
            foreign == missing == (404, {"mode": "deterministic", "error": "not_found"})
        )
    listing = call(rt, "GET", "/v1/workflows", "bob")[1]["workflows"]
    assert listing == [{"workflow_id": wf_b, "status": "RECEIVED"}]
    tenant_b = call(rt, "GET", "/v1/workflow-audit", "beth")
    events_b = tenant_b[1]["events"]
    assert isinstance(events_b, list)
    assert tenant_b[0] == 200 and {e["tenant_id"] for e in events_b} == {"tenant-b"}
    assert wf_a not in json.dumps(events_b)
    for handle, status in (
        ("alice", 403),
        ("vera", 403),
        ("svc-worker-a", 403),
        ("abel", 403),
    ):
        assert call(rt, "GET", "/v1/workflow-audit", handle)[0] == status, handle


def test_s03_approval_independence_uses_durable_submitter(
    rt: WorkflowRuntime,
) -> None:
    wf = str(submit(rt, handle="alice")[1]["workflow_id"])
    assert rt.security.operations.check_approval_authority(
        rt.security.verifier.authenticate("Bearer local-fixture.avery"), wf
    )
    rt.security.operations.assign_role(
        rt.security.verifier.authenticate("Bearer local-fixture.adam"),
        "alice",
        "approver",
    )
    status, body = call(
        rt, "POST", "/v1/approval-eligibility", "alice", {"workflow_id": wf}
    )
    assert (status, body.get("reason")) == (403, "approver_not_independent")


# --- FR-08 and GOV-05: durable, atomic, append-only audit -----------------


def test_fr_08_audit_is_complete_sanitized_and_survives_restart(
    tmp_path: Path,
) -> None:
    db, ledger = tmp_path / "wf.sqlite3", tmp_path / "ledger.sqlite3"
    rt = compose_workflow_runtime(db, ledger)
    wf = str(submit(rt)[1]["workflow_id"])
    rt.fixture.advance("tenant-a", wf, TO_APPROVED)
    before = [e.as_view() for e in rt.service.audit("tenant-a", wf)]
    reopened = compose_workflow_runtime(db, ledger)
    after = [e.as_view() for e in reopened.service.audit("tenant-a", wf)]
    assert before == after and len(after) == 7
    assert [e["to_state"] for e in after] == [
        "RECEIVED", "TRIAGED", "CONTEXTUALIZED", "PLANNED", "POLICY_EVALUATED",
        "AWAITING_APPROVAL", "APPROVED",
    ]  # fmt: skip
    sequences = [int(str(e["sequence"])) for e in after]
    assert sequences == sorted(sequences) and len(set(sequences)) == 7
    assert {e["correlation_id"] for e in after} == {after[0]["correlation_id"]}
    assert {e["mode"] for e in after} == {"deterministic"}
    assert after[0]["actor_kind"] == "service" and after[1]["actor_kind"] == "fixture"
    exported = json.dumps(after)
    assert SIGNAL["title"] not in exported and "local-fixture" not in exported
    status, api_view = call(reopened, "GET", f"/v1/workflows/{wf}/audit", "vera")
    assert status == 200 and api_view["events"] == after


def test_fr_08_audit_is_append_only_at_the_database_level(
    rt: WorkflowRuntime, tmp_path: Path
) -> None:
    submit(rt)
    db = sqlite3.connect(tmp_path / "wf.sqlite3")
    try:
        for statement in (
            "UPDATE audit_events SET reason = 'tampered'",
            "DELETE FROM audit_events",
        ):
            with pytest.raises(sqlite3.DatabaseError, match="append-only"):
                db.execute(statement)
    finally:
        db.close()
    assert len(rt.service.audit("tenant-a")) == 1


@pytest.mark.parametrize("fail_on", ["append_audit", "put_idempotency"])
def test_fr_08_state_and_audit_commit_atomically(
    rt: WorkflowRuntime,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    fail_on: str,
) -> None:
    def broken(*args: object, **kwargs: object) -> None:
        raise sqlite3.OperationalError("injected failure")

    monkeypatch.setattr(sqlite_store._Transaction, fail_on, broken)
    status, body = submit(rt)
    assert (status, body["error"]) == (503, "operation_unavailable")
    monkeypatch.undo()
    assert workflow_count(tmp_path / "wf.sqlite3") == 0
    assert rt.service.audit("tenant-a") == ()
    assert submit(rt)[0] == 201  # The key was not consumed by the failure.


def test_fr_08_failed_transition_leaves_no_partial_state(
    rt: WorkflowRuntime, monkeypatch: pytest.MonkeyPatch
) -> None:
    wf = str(submit(rt)[1]["workflow_id"])
    original = sqlite_store._Transaction.append_audit

    def fail_after_update(self: object, event: object) -> int:
        raise sqlite3.OperationalError("disk full")

    monkeypatch.setattr(sqlite_store._Transaction, "append_audit", fail_after_update)
    with pytest.raises(StoreUnavailable):
        rt.service.apply_event(FIXTURE_ACTOR, "tenant-a", wf, E.TRIAGE_COMPLETED, 1)
    monkeypatch.setattr(sqlite_store._Transaction, "append_audit", original)
    snapshot = rt.service.get("tenant-a", wf)
    assert (snapshot.state, snapshot.version) == (S.RECEIVED, 1)
    assert len(rt.service.audit("tenant-a", wf)) == 1


def test_gov_05_retention_prunes_only_expired_terminal_duplicates(
    rt: WorkflowRuntime,
) -> None:
    open_wf = str(submit(rt)[1]["workflow_id"])
    closed_wf = str(
        submit(rt, key="intake-key-0002", source_event_id="INC-2042")[1]["workflow_id"]
    )
    rt.fixture.advance("tenant-a", closed_wf, TO_NO_ACTION)
    closed_history = rt.service.audit("tenant-a", closed_wf)
    assert len(closed_history) == 6
    assert submit(rt, key="retention-key-open")[0] == 200
    assert submit(rt, key="retention-key-closed", source_event_id="INC-2042")[0] == 200
    assert rt.service.enforce_retention(FIXTURE_NOW + timedelta(days=364)) == 0
    purged = rt.service.enforce_retention(FIXTURE_NOW + timedelta(days=366))
    assert purged == 1
    assert rt.service.audit("tenant-a", closed_wf) == closed_history
    assert len(rt.service.audit("tenant-a", open_wf)) == 2
    assert rt.service.get("tenant-a", closed_wf).state is S.CLOSED_NO_ACTION
    assert rt.service.enforce_retention(FIXTURE_NOW + timedelta(days=366)) == 0
    for days in (0, 3651, True):
        with pytest.raises(ValueError):
            RetentionPolicy(days)
    with pytest.raises(ValueError):
        rt.service.enforce_retention(FIXTURE_NOW.replace(tzinfo=None))


def test_tenant_audit_positions_do_not_reveal_foreign_activity(
    rt: WorkflowRuntime,
) -> None:
    submit(rt, handle="bob")
    wf = str(submit(rt)[1]["workflow_id"])
    for path in (f"/v1/workflows/{wf}/audit", "/v1/workflow-audit"):
        status, body = call(rt, "GET", path, "adam")
        assert status == 200
        events = body["events"]
        assert isinstance(events, list) and len(events) == 1
        assert events[0]["sequence"] == 1


def test_corrupt_replay_response_fails_closed(
    rt: WorkflowRuntime, tmp_path: Path
) -> None:
    assert submit(rt)[0] == 201
    with closing(sqlite3.connect(tmp_path / "wf.sqlite3")) as db, db:
        db.execute(
            "UPDATE idempotency_keys SET response_json = ?",
            (json.dumps({"tenant_id": "tenant-b", "mode": "live"}),),
        )
    status, body = submit(rt)
    assert (status, body) == (
        503,
        {"mode": "deterministic", "error": "operation_unavailable"},
    )


def test_unlogged_sql_state_change_fails_closed(
    rt: WorkflowRuntime, tmp_path: Path
) -> None:
    wf = str(submit(rt)[1]["workflow_id"])
    with closing(sqlite3.connect(tmp_path / "wf.sqlite3")) as db, db:
        db.execute("UPDATE workflows SET state = 'APPROVED', version = 7")
    assert call(rt, "GET", f"/v1/workflows/{wf}/detail", "alice")[0] == 503
    with pytest.raises(StoreCorrupted):
        rt.coordinator.recover()
    assert rt.simulator.effect_count() == 0


def test_internal_transition_helper_enforces_actor_permission(
    rt: WorkflowRuntime,
) -> None:
    wf = str(submit(rt)[1]["workflow_id"])
    current = rt.service.get("tenant-a", wf)
    with pytest.raises(EventNotPermitted), rt.store.transaction() as tx:
        rt.service.transition_in(
            tx,
            current,
            Actor(ActorKind.HUMAN, "alice"),
            E.TRIAGE_COMPLETED,
            now=rt.service.now(),
        )
    assert rt.service.get("tenant-a", wf) == current
    assert len(rt.service.audit("tenant-a", wf)) == 1


# --- Corrupted or missing persistence fails closed ----------------------------


@pytest.mark.parametrize(
    "statement",
    [
        "UPDATE workflows SET state = 'BOGUS'",
        "UPDATE workflows SET tenant_id = 'tenant-b'",
        "UPDATE workflows SET version = 0 WHERE 0",  # Control: no change.
        "UPDATE workflows SET submitted_by = 'Not An Id'",
        "UPDATE workflows SET plan_hash = 'xyz'",
    ],
)
def test_corrupted_workflow_rows_fail_closed(
    rt: WorkflowRuntime, tmp_path: Path, statement: str
) -> None:
    wf = str(submit(rt)[1]["workflow_id"])
    db = sqlite3.connect(tmp_path / "wf.sqlite3")
    try:
        db.execute(statement)
        db.commit()
    finally:
        db.close()
    status, body = call(rt, "GET", f"/v1/workflows/{wf}/detail", "alice")
    if "WHERE 0" in statement:
        assert status == 200
    elif "tenant_id" in statement:
        assert (status, body["error"]) == (404, "not_found")  # Not this tenant's.
        with pytest.raises(StoreCorrupted):
            rt.service.list("tenant-b")
    else:
        assert status == 503 and body["error"] in {
            "authorization_unavailable",
            "operation_unavailable",
        }


def test_unknown_schema_version_refuses_to_open(tmp_path: Path) -> None:
    db_path = tmp_path / "wf.sqlite3"
    compose_workflow_runtime(db_path, tmp_path / "ledger.sqlite3")
    db = sqlite3.connect(db_path)
    try:
        db.execute("UPDATE schema_info SET version = 99")
        db.commit()
    finally:
        db.close()
    with pytest.raises(StoreCorrupted):
        compose_workflow_runtime(db_path, tmp_path / "ledger.sqlite3")


def test_s04_routes_need_the_durable_runtime() -> None:
    from track2.composition import compose_security

    rt = compose_security()
    environ: dict[str, object] = {
        "REQUEST_METHOD": "GET",
        "PATH_INFO": "/v1/workflow-audit",
        "QUERY_STRING": "",
        "wsgi.input": io.BytesIO(b""),
        "HTTP_AUTHORIZATION": "Bearer local-fixture.adam",
    }
    status: list[str] = []
    body = b"".join(rt.api(environ, lambda s, h, e=None: status.append(s)))  # type: ignore[arg-type]
    assert status[0].startswith("503") and b"operation_unavailable" in body
