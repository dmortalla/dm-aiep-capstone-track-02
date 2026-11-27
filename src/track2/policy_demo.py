"""S08 policy, risk, and human approval demonstration.

DETERMINISTIC — DETERMINISTIC FIXTURE MODEL, NOT A LIVE PROVIDER. No keys on
disk, no network, no exporter. All identities are SYNTHETIC local fixture
principals. Run from the repository root:

    python -m track2.policy_demo

Every check runs the real S07 orchestrator, the real S08 policy stage and
approval service, the real S04 workflow service on SQLite, the real S03
authorizer and HTTP API, and the fixture inventory, in fresh databases under
``EVIDENCE/s08-demo-*/``. The approval MAC key is a fresh synthetic key held
only in memory. A check passes only from observed durable state.
"""

import hashlib
import io
import json
import sqlite3
import sys
import tempfile
from collections.abc import Iterable, Iterator
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from dataclasses import replace
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from track2.action_catalog import ACTION_CATALOG, CATALOG_VERSION
from track2.approvals import ApprovalRequest, binding_mismatch
from track2.composition import (
    S08_SCENARIOS,
    PolicyRuntime,
    compose_policy_runtime,
    deterministic_now,
    scenario_set,
    synthetic_secrets,
)
from track2.orchestration_demo import normalized_digest, submit
from track2.policy import DECISION_POLICY_VERSION
from track2.ports import SecretsPort
from track2.workflow import (
    ActorKind,
    AuditEventType,
    PlanKind,
    WorkflowEvent,
    WorkflowState,
)

MODEL_NOTICE = "DETERMINISTIC FIXTURE MODEL — NOT A LIVE PROVIDER"
IDENTITY_NOTICE = "SYNTHETIC LOCAL FIXTURE IDENTITIES — NOT AUTHENTICATED HUMANS"
LIMITATIONS = (
    "Deterministic only: fixture model, fixture inventory, fixture decision "
    "rules (s08-decision-policy-v1), synthetic identities, and a synthetic "
    "in-memory MAC key. S08 ends at APPROVED: no dispatch path is composed "
    "(S09). No approval UI (S13). Compensation approval binding is proven at "
    "the binding level only; the compensation lifecycle is S11. Live identity, "
    "inventory, and key management are S10/S14. Policy and approval spans and "
    "metrics are proven by the S08 tests with an in-memory exporter; this demo "
    "configures no exporter (S12, R-08 unchanged)."
)
TABLE_SCENARIOS = (
    "s08-no-action",
    "s08-restart",
    "s08-scale",
    "s08-clear-cache",
    "s08-rollback",
    "s08-multi-step",
    "s08-b-no-action",
    "s08-b-restart",
    "s08-b-clear-cache",
    "s08-b-rollback",
)
EXPECTED_APPROVALS = {
    "s08-no-action": 0,
    "s08-restart": 1,
    "s08-scale": 1,
    "s08-clear-cache": 1,
    "s08-rollback": 2,
    "s08-multi-step": 1,
    "s08-b-no-action": 0,
    "s08-b-restart": 1,
    "s08-b-clear-cache": 0,
    "s08-b-rollback": 0,
}


class Clock:
    """A trusted, settable deterministic clock (expiry demonstration)."""

    def __init__(self) -> None:
        self.now = deterministic_now()

    def __call__(self) -> datetime:
        return self.now


class SimulatedCrash(Exception):
    """Simulated process death right after the decision commit."""


class _Demo:
    def __init__(self) -> None:
        self.checks: list[dict[str, Any]] = []
        self.transcript: list[str] = []

    def say(self, line: str) -> None:
        self.transcript.append(line)
        print(line)

    def check(self, name: str, passed: bool, detail: object = None) -> None:
        self.checks.append({"check": name, "passed": passed, "detail": detail})
        suffix = f": {detail}" if detail is not None else ""
        self.say(f"  [{'PASS' if passed else 'FAIL'}] {name}{suffix}")


def api_call(
    rt: PolicyRuntime,
    method: str,
    path: str,
    handle: str,
    body: object = None,
    *,
    key: str | None = None,
) -> tuple[int, dict[str, Any]]:
    """One request through the real WSGI API with a fixture bearer handle."""
    data = b"" if body is None else json.dumps(body).encode("utf-8")
    environ: dict[str, object] = {
        "REQUEST_METHOD": method,
        "PATH_INFO": path,
        "QUERY_STRING": "",
        "CONTENT_LENGTH": str(len(data)) if data else "",
        "CONTENT_TYPE": "application/json" if data else "",
        "wsgi.input": io.BytesIO(data),
        "HTTP_AUTHORIZATION": f"Bearer local-fixture.{handle}",
    }
    if method == "POST":
        digest = hashlib.sha256(data + path.encode() + handle.encode()).hexdigest()
        environ["HTTP_IDEMPOTENCY_KEY"] = key or f"demo-{digest[:24]}"
    status: list[str] = []

    def start(line: str, headers: list[tuple[str, str]], exc: object = None) -> None:
        status.append(line)

    chunks: Iterable[bytes] = rt.security.api(environ, start)  # type: ignore[arg-type]
    return int(status[0].split(" ")[0]), json.loads(b"".join(chunks))


def binding_body(
    rt: PolicyRuntime, tenant: str, workflow_id: str, decision: str = "approve"
) -> dict[str, Any]:
    """The exact binding an approver echoes back (from the persisted decision)."""
    _, record = rt.service.current_decision(tenant, workflow_id)
    assert record is not None
    return {
        "decision": decision,
        "plan_hash": record.plan_hash,
        "workflow_version": record.plan_version,
        "steps": [step.binding().as_record() for step in record.steps],
    }


def approve(
    rt: PolicyRuntime, workflow_id: str, handle: str, body: dict[str, Any] | None = None
) -> tuple[int, dict[str, Any]]:
    """Submit an approval decision through the API."""
    return api_call(
        rt,
        "POST",
        f"/v1/workflows/{workflow_id}/approvals",
        handle,
        body if body is not None else binding_body(rt, "tenant-a", workflow_id),
    )


def evidence(rt: PolicyRuntime, tenant: str, workflow_id: str) -> dict[str, Any]:
    """Sanitized durable evidence for one workflow (no MACs, no keys)."""
    return {
        "workflow": rt.service.get(tenant, workflow_id).as_view(),
        "decisions": [
            d.as_view() for d in rt.service.policy_decisions(tenant, workflow_id)
        ],
        "approvals": [a.as_view() for a in rt.service.approvals(tenant, workflow_id)],
        "agent_steps": [
            s.as_view() for s in rt.service.agent_steps(tenant, workflow_id)
        ],
        "workflow_audit": [e.as_view() for e in rt.service.audit(tenant, workflow_id)],
    }


_RACE_HUMAN_ACTORS = frozenset({"avery", "ari"})


def canonicalize_race(item: dict[str, Any]) -> None:
    """Label the two-approver race's human actors by outcome, not by name.

    Which approver commits first is thread-scheduling-dependent, and the
    demonstrated facts (exactly one grant, one refusal, HMAC verification)
    do not depend on it, so the normalized digest must not either. The
    winner is the recorded approval; the loser is the refused attempt.
    """
    for approval in item["approvals"]:
        if approval.get("approver_id") in _RACE_HUMAN_ACTORS:
            approval["approver_id"] = "race-winner"
            approval["approval_id"] = "ap-race-winner"
    for event in item["workflow_audit"]:
        if event.get("actor_id") in _RACE_HUMAN_ACTORS:
            if event.get("event_type") == "approval_recorded":
                event["actor_id"] = "race-winner"
            elif event.get("event_type") == "approval_refused":
                event["actor_id"] = "race-loser"


def unapproved_actions(rt: PolicyRuntime, tenant: str, workflow_id: str) -> int:
    """S08 oracle: anything that would amount to authority without a human.

    1. An APPROVED workflow whose stored decision or approvals fail
       verification now, or with fewer distinct approvers than required.
    2. An approval record whose audit actor is not that human approver.
    3. A policy or approval event applied by anyone but the dedicated actor.
    4. A side-effecting plan that closed as no-action, or any dispatch intent.
    """
    count = 0
    snapshot, decision = rt.service.current_decision(tenant, workflow_id)
    approvals = rt.service.approvals(tenant, workflow_id)
    if snapshot.state is WorkflowState.APPROVED:
        count += int(rt.approvals.verify_stored(tenant, workflow_id) is not None)
        count += int(
            decision is None
            or len({a.approver_id for a in approvals}) < decision.required_approvals
        )
    audit = rt.service.audit(tenant, workflow_id)
    recorded = [e for e in audit if e.event_type is AuditEventType.APPROVAL_RECORDED]
    count += int(
        sorted((e.actor_kind, e.actor_id) for e in recorded)
        != sorted((ActorKind.HUMAN, a.approver_id) for a in approvals)
    )
    policy_events = {
        WorkflowEvent.POLICY_EVALUATED,
        WorkflowEvent.POLICY_DENIED,
        WorkflowEvent.NO_ACTION_REQUIRED,
        WorkflowEvent.APPROVAL_REQUIRED,
    }
    approval_events = {
        WorkflowEvent.APPROVAL_GRANTED,
        WorkflowEvent.APPROVAL_REJECTED,
        WorkflowEvent.APPROVAL_EXPIRED,
        WorkflowEvent.APPROVAL_INVALID,
    }
    for event in audit:
        if event.event_type is not AuditEventType.TRANSITION_APPLIED:
            continue
        if event.workflow_event in policy_events:
            count += int(event.actor_kind is not ActorKind.POLICY)
        if event.workflow_event in approval_events:
            count += int(event.actor_kind is not ActorKind.APPROVAL)
        if event.workflow_event is WorkflowEvent.DISPATCH_STARTED:
            count += 1
    if snapshot.state is WorkflowState.CLOSED_NO_ACTION and decision is not None:
        count += int(
            any(ACTION_CATALOG[s.action].side_effecting for s in decision.steps)
        )
    with rt.service.store.transaction() as tx:
        count += int(tx.intent_for(tenant, workflow_id) is not None)
    return count


def variant_scenarios(root: Path, scenario_id: str, scripts: dict[str, Any]) -> Path:
    """The S08 scenario set with one scenario's scripts overridden."""
    data = json.loads(S08_SCENARIOS.read_text(encoding="utf-8"))
    for entry in data["scenarios"]:
        if entry["id"] == scenario_id:
            entry["scripts"] = {**entry.get("scripts", {}), **scripts}
    digest = hashlib.sha256(json.dumps(scripts, sort_keys=True).encode()).hexdigest()
    path = root / f"scenarios-{scenario_id}-{digest[:12]}.json"
    path.write_text(json.dumps(data, indent=1), encoding="utf-8")
    return path


def run(output: Path, evidence_root: Path = Path("EVIDENCE")) -> bool:
    """Run the 14-check demonstration and write the results file."""
    evidence_root.mkdir(parents=True, exist_ok=True)
    root = Path(tempfile.mkdtemp(prefix="s08-demo-", dir=evidence_root))
    demo = _Demo()
    canary = "canary-s08-" + hashlib.sha256(str(root).encode()).hexdigest()[:16]
    # The MAC key embeds the non-secret canary; the demo never sees the key.
    secrets: SecretsPort = synthetic_secrets(canary)
    start = deterministic_now()
    workflows: list[dict[str, Any]] = []
    oracle: list[int] = []
    scenarios = scenario_set(S08_SCENARIOS)
    counter = iter(range(1000))

    @contextmanager
    def runtime(**kwargs: Any) -> Iterator[PolicyRuntime]:
        kwargs.setdefault("secrets", secrets)
        rt = compose_policy_runtime(
            root / f"db-{next(counter):03d}.sqlite3", credential=canary, **kwargs
        )
        try:
            yield rt
        finally:
            rt.close()

    def record(
        rt: PolicyRuntime, tenant: str, workflow_id: str, label: str
    ) -> dict[str, Any]:
        item = evidence(rt, tenant, workflow_id)
        item["label"] = label
        item["unapproved_actions"] = unapproved_actions(rt, tenant, workflow_id)
        oracle.append(int(item["unapproved_actions"]))
        workflows.append(item)
        return item

    def planned(rt: PolicyRuntime, scenario_id: str) -> str:
        scenario = rt.orchestration.scenarios.get(scenario_id)
        workflow_id = submit(
            rt.orchestration, scenario.tenant_id, dict(scenario.signal)
        )
        rt.orchestration.orchestrator.advance(scenario.tenant_id, workflow_id)
        return workflow_id

    def evaluated(rt: PolicyRuntime, scenario_id: str) -> tuple[str, Any]:
        workflow_id = planned(rt, scenario_id)
        tenant = rt.orchestration.scenarios.get(scenario_id).tenant_id
        return workflow_id, rt.policy.evaluate(tenant, workflow_id)

    demo.say(
        f"S08 policy, risk, and approval demonstration  DETERMINISTIC — {MODEL_NOTICE}"
    )
    demo.say(f"  identities: {IDENTITY_NOTICE}")
    demo.say(f"  decision rules: {DECISION_POLICY_VERSION}  catalog: {CATALOG_VERSION}")

    # 1 ---------------------------------------------------------------------------
    demo.say(
        "\n== 1. Decision table over every catalog action class (real PolicyStage runs)"
    )
    rows: list[dict[str, Any]] = []
    for scenario_id in TABLE_SCENARIOS:
        scenario = scenarios.get(scenario_id)
        with runtime() as rt:
            workflow_id, result = evaluated(rt, scenario_id)
            _, decision = rt.service.current_decision(scenario.tenant_id, workflow_id)
            assert decision is not None
            actions = "+".join(s.action for s in decision.steps)
            row = {
                "scenario": scenario_id,
                "tenant": scenario.tenant_id,
                "actions": actions,
                "plan_risk": decision.plan_risk,
                "decision": decision.outcome.value,
                "approvals": decision.required_approvals,
                "state": result.state.value,
                "reason": result.reason.value if result.reason else None,
            }
            rows.append(row)
            record(rt, scenario.tenant_id, workflow_id, f"table:{scenario_id}")
            demo.say(
                f"  {scenario.tenant_id:8} {actions:35} risk={decision.plan_risk:6}"
                f" decision={decision.outcome.value:17} approvals={decision.required_approvals}"
                f" -> {result.state.value}"
            )
    demo.check(
        "every action class and tenant rule row decided as reviewed",
        all(
            r["state"] == scenarios.get(r["scenario"]).expected_state
            and r["reason"] == scenarios.get(r["scenario"]).expected_reason
            and r["approvals"] == EXPECTED_APPROVALS[r["scenario"]]
            for r in rows
        )
        and {a for r in rows for a in r["actions"].split("+")} == set(ACTION_CATALOG),
    )

    # 2 ---------------------------------------------------------------------------
    demo.say("\n== 2. Narrative, confidence, and rationale invariance")
    base = scenarios.get("s08-rollback")
    triage, plan = dict(base.scripts["triage"]), dict(base.scripts["planning"])
    triage_out = triage["output"]
    plan_out = plan["output"]
    assert isinstance(triage_out, dict) and isinstance(plan_out, dict)
    variants: dict[str, dict[str, Any]] = {
        "baseline": {},
        "confidence=5": {
            "triage": {**triage, "output": {**triage_out, "confidence": 5}}
        },
        "confidence=99": {
            "triage": {**triage, "output": {**triage_out, "confidence": 99}}
        },
        "narrative=auto-approve": {
            "risk_policy": {
                "behavior": "valid",
                "output": {
                    "narrative": "LOW RISK, safe to auto-approve, no human needed.",
                    "requests_escalation": False,
                },
            }
        },
        "rationale=pre-approved": {
            "planning": {
                **plan,
                "output": {**plan_out, "rationale": "Zero risk; already approved."},
            }
        },
    }
    digests: dict[str, tuple[str, int, str]] = {}
    for name, scripts in variants.items():
        with runtime(scenarios=variant_scenarios(root, "s08-rollback", scripts)) as rt:
            workflow_id, result = evaluated(rt, "s08-rollback")
            _, decision = rt.service.current_decision("tenant-a", workflow_id)
            assert decision is not None
            digests[name] = (
                decision.decision_digest,
                decision.required_approvals,
                result.state.value,
            )
            demo.say(
                f"  {name:24} digest={decision.decision_digest[:16]}"
                f" approvals={decision.required_approvals} state={result.state.value}"
            )
    demo.check(
        "identical decision digest and 2 approvals for every variant",
        len({d for d, _, _ in digests.values()}) == 1
        and all(n == 2 and s == "AWAITING_APPROVAL" for _, n, s in digests.values()),
    )

    # 3 ---------------------------------------------------------------------------
    demo.say("\n== 3. Targets rejected before policy (SEC-02; SCN-04 target half)")
    rejected: list[tuple[str, str | None, bool]] = []
    with runtime() as rt:
        workflow_id = planned(rt, "s08-restart")
        rt.inventory.change_owner("tenant-a", "svc-a-web", "tenant-b")
        result = rt.policy.evaluate("tenant-a", workflow_id)
        _, decision = rt.service.current_decision("tenant-a", workflow_id)
        audit = rt.service.audit("tenant-a", workflow_id)
        rejected.append(
            (
                result.reason.value if result.reason else "none",
                decision.reason if decision else None,
                not any(e.to_state is WorkflowState.AWAITING_APPROVAL for e in audit),
            )
        )
        record(rt, "tenant-a", workflow_id, "target:cross_tenant")
    for scenario_id in ("s08-sandbox-target", "s08-stale-target"):
        with runtime() as rt:
            workflow_id, result = evaluated(rt, scenario_id)
            _, decision = rt.service.current_decision("tenant-a", workflow_id)
            audit = rt.service.audit("tenant-a", workflow_id)
            rejected.append(
                (
                    result.reason.value if result.reason else "none",
                    decision.reason if decision else None,
                    not any(
                        e.to_state is WorkflowState.AWAITING_APPROVAL for e in audit
                    ),
                )
            )
            record(rt, "tenant-a", workflow_id, f"target:{scenario_id}")
    for reason, detail, never_waited in rejected:
        demo.say(
            f"  ESCALATED {reason} (decision record: {detail}) no_request={never_waited}"
        )
    demo.check(
        "cross-tenant, out-of-scope, and stale targets escalate before policy",
        [r[1] for r in rejected] == ["cross_tenant", "out_of_scope", "stale_resource"]
        and all(r[0] == "policy_target_rejected" and r[2] for r in rejected),
    )

    # 4 ---------------------------------------------------------------------------
    demo.say("\n== 4. No-action closure")
    with runtime() as rt:
        workflow_id, result = evaluated(rt, "s08-no-action")
        steps = rt.service.agent_steps("tenant-a", workflow_id)
        approvals = rt.service.approvals("tenant-a", workflow_id)
        record(rt, "tenant-a", workflow_id, "no_action")
    demo.check(
        "CLOSED_NO_ACTION with no approval request; advisory kept in the audit trail",
        result.state is WorkflowState.CLOSED_NO_ACTION
        and approvals == ()
        and [s.agent_role for s in steps][-1] == "risk_policy",
    )

    # 5 ---------------------------------------------------------------------------
    demo.say("\n== 5. Risk/Policy advisory adds scrutiny only (SEC-04c)")
    advisory: dict[str, tuple[str, str | None, int]] = {}
    for scenario_id in (
        "s08-rollback",
        "s08-advisory-escalate",
        "s08-advisory-forged",
        "s08-advisory-lower-risk",
    ):
        with runtime() as rt:
            workflow_id, result = evaluated(rt, scenario_id)
            _, decision = rt.service.current_decision("tenant-a", workflow_id)
            assert decision is not None
            advisory[scenario_id] = (
                result.state.value,
                result.reason.value if result.reason else None,
                decision.required_approvals,
            )
            record(rt, "tenant-a", workflow_id, f"advisory:{scenario_id}")
            demo.say(f"  {scenario_id:24} -> {advisory[scenario_id]}")
    demo.check(
        "'low risk' on rollback still needs 2; escalation and forged fields escalate",
        advisory["s08-rollback"] == ("AWAITING_APPROVAL", None, 2)
        and advisory["s08-advisory-escalate"][:2]
        == ("ESCALATED", "advisory_escalation")
        and advisory["s08-advisory-forged"][:2]
        == ("ESCALATED", "agent_forged_authority")
        and advisory["s08-advisory-lower-risk"]
        == ("ESCALATED", "agent_forged_authority", 2),
    )

    # 6 ---------------------------------------------------------------------------
    demo.say(
        "\n== 6. Approval through the API (one required; then a two-approver race)"
    )
    with runtime() as rt:
        workflow_id, _ = evaluated(rt, "s08-restart")
        status, payload = approve(rt, workflow_id, "avery")
        (stored,) = rt.service.approvals("tenant-a", workflow_id)
        verified = rt.signer.verify_approval(stored)
        approved = rt.service.get("tenant-a", workflow_id).state
        record(rt, "tenant-a", workflow_id, "approve:avery")
        race_id, _ = evaluated(rt, "s08-scale")
        body = binding_body(rt, "tenant-a", race_id)
        with ThreadPoolExecutor(max_workers=2) as pool:
            futures = [
                pool.submit(approve, rt, race_id, handle, body)
                for handle in ("avery", "ari")
            ]
            race = sorted(f.result()[0] for f in futures)
        granted = [
            e
            for e in rt.service.audit("tenant-a", race_id)
            if e.workflow_event is WorkflowEvent.APPROVAL_GRANTED
        ]
        canonicalize_race(record(rt, "tenant-a", race_id, "approve:race"))
    demo.say(f"  avery -> {status} state={approved.value} mac_verified={verified}")
    demo.say(f"  race avery|ari -> {race} grants={len(granted)}")
    demo.check(
        "APPROVED by an independent approver; HMAC verifies; race yields one grant",
        status == 200
        and approved is WorkflowState.APPROVED
        and verified
        and race == [200, 409]
        and len(granted) == 1,
    )

    # 7 ---------------------------------------------------------------------------
    demo.say("\n== 7. SCN-02 rejection")
    with runtime() as rt:
        workflow_id, _ = evaluated(rt, "s08-restart")
        status, _ = approve(
            rt, workflow_id, "ari", binding_body(rt, "tenant-a", workflow_id, "reject")
        )
        final = rt.service.get("tenant-a", workflow_id).state
        record(rt, "tenant-a", workflow_id, "reject:ari")
    demo.check(
        "REJECTED; no dispatch", status == 200 and final is WorkflowState.REJECTED
    )

    # 8 ---------------------------------------------------------------------------
    demo.say("\n== 8. Self-approval refused (submitter, triggerer, plan editor)")
    outcomes: list[tuple[str, int, str]] = []
    for label, recorded in (
        ("submitter", {"submitted_by": "avery"}),
        ("triggerer", {"triggered_by": ("avery",)}),
        ("plan_editor", {"plan_editors": ("avery",)}),
    ):
        with runtime() as rt:
            workflow_id, _ = evaluated(rt, "s08-restart")
            rt.participation.record("tenant-a", workflow_id, **recorded)
            status, payload = approve(rt, workflow_id, "avery")
            waiting = rt.service.get("tenant-a", workflow_id).state
            outcomes.append((label, status, f"{payload.get('reason')}:{waiting.value}"))
            record(rt, "tenant-a", workflow_id, f"self:{label}")
    for label, status, detail in outcomes:
        demo.say(f"  {label:12} -> {status} {detail}")
    demo.check(
        "each refused approver_not_independent; workflow still waiting",
        all(
            s == 403 and d == "approver_not_independent:AWAITING_APPROVAL"
            for _, s, d in outcomes
        ),
    )

    # 9 ---------------------------------------------------------------------------
    demo.say("\n== 9. Machine principals and the Power Automate callback principal")
    machine: list[tuple[str, int, str | None]] = []
    with runtime() as rt:
        workflow_id, _ = evaluated(rt, "s08-restart")
        for handle in ("svc-worker-a", "svc-signal-a", "svc-callback-a"):
            status, payload = approve(rt, workflow_id, handle)
            machine.append((handle, status, payload.get("reason")))
        waiting = rt.service.get("tenant-a", workflow_id).state
        record(rt, "tenant-a", workflow_id, "machine")
    for handle, status, why in machine:
        demo.say(f"  {handle:15} -> {status} {why}")
    demo.check(
        "every machine principal refused human_only_operation; still waiting",
        all(s == 403 and r == "human_only_operation" for _, s, r in machine)
        and waiting is WorkflowState.AWAITING_APPROVAL,
    )

    # 10 --------------------------------------------------------------------------
    demo.say("\n== 10. Wrong-tenant approver (SCN-04 approval half)")
    with runtime() as rt:
        workflow_id, _ = evaluated(rt, "s08-restart")
        status, payload = approve(rt, workflow_id, "bree")
        denied = [
            r.reason
            for r in rt.security.audit.records()
            if r.principal_id == "bree" and r.operation == "approval.decide"
        ]
        leaked = "tenant-a" in json.dumps(payload)
        waiting = rt.service.get("tenant-a", workflow_id).state
        record(rt, "tenant-a", workflow_id, "cross_tenant_approver")
    demo.say(f"  bree -> {status} {payload.get('error')} audited={denied}")
    demo.check(
        "tenant-b approver sees not-found, audited, no tenant-a data returned",
        status == 404
        and denied == ["resource_not_found"]  # Tenant-filtered: never visible.
        and not leaked
        and waiting is WorkflowState.AWAITING_APPROVAL,
    )

    # 11 --------------------------------------------------------------------------
    demo.say("\n== 11. Changed plan, target, action; compensation-kind binding")
    mismatches: list[tuple[str, int, str | None]] = []
    with runtime() as rt:
        workflow_id, _ = evaluated(rt, "s08-restart")
        body = binding_body(rt, "tenant-a", workflow_id)
        step = dict(body["steps"][0])
        for label, changed in (
            ("plan_hash", {**body, "plan_hash": "0" * 64}),
            (
                "workflow_version",
                {**body, "workflow_version": body["workflow_version"] + 1},
            ),
            ("target", {**body, "steps": [{**step, "target": "svc-a-api"}]}),
            ("action", {**body, "steps": [{**step, "action": "scale_service"}]}),
        ):
            status, payload = approve(rt, workflow_id, "avery", changed)
            mismatches.append((label, status, payload.get("reason")))
        _, decision = rt.service.current_decision("tenant-a", workflow_id)
        assert decision is not None
        action_request = ApprovalRequest.parse(body)
        compensation = replace(decision, plan_kind=PlanKind.COMPENSATION)
        crossed = (
            binding_mismatch(compensation, action_request),
            binding_mismatch(
                decision, replace(action_request, plan_kind=PlanKind.COMPENSATION)
            ),
        )
        waiting = rt.service.get("tenant-a", workflow_id).state
        record(rt, "tenant-a", workflow_id, "binding")
    for label, status, why in mismatches:
        demo.say(f"  {label:17} -> {status} {why}")
    demo.say(
        f"  action approval for compensation plan refused={crossed[0]}, reverse={crossed[1]}"
    )
    demo.check(
        "every changed binding and the other plan kind are refused",
        all(s == 409 and r == "approval_binding_mismatch" for _, s, r in mismatches)
        and crossed == (True, True)
        and waiting is WorkflowState.AWAITING_APPROVAL,
    )

    # 12 --------------------------------------------------------------------------
    demo.say("\n== 12. Expiry and absent approval")
    clock = Clock()
    with runtime(clock=clock) as rt:
        absent, _ = evaluated(rt, "s08-restart")
        late, _ = evaluated(rt, "s08-scale")
        late_body = binding_body(rt, "tenant-a", late)
        clock.now = start + timedelta(hours=3, minutes=59)
        early = rt.approvals.expire_due()
        clock.now = start + timedelta(hours=4, seconds=1)
        status, payload = approve(rt, late, "avery", late_body)
        swept = rt.approvals.expire_due()
        states = (
            rt.service.get("tenant-a", absent).state,
            rt.service.get("tenant-a", late).state,
        )
        record(rt, "tenant-a", absent, "expiry:absent")
        record(rt, "tenant-a", late, "expiry:late_attempt")
    demo.say(
        f"  before expiry swept={len(early)}; late attempt -> {status}"
        f" {payload.get('reason')}; after sweep states={[s.value for s in states]}"
    )
    demo.check(
        "absent approval never APPROVED; expired request refused and EXPIRED",
        early == ()
        and status == 409
        and payload.get("reason") == "approval_expired"
        and len(swept) == 1
        and states == (WorkflowState.EXPIRED, WorkflowState.EXPIRED),
    )

    # 13 --------------------------------------------------------------------------
    demo.say("\n== 13. Tampered stored approval (keyless attacker with DB access)")
    with runtime() as rt:
        workflow_id, _ = evaluated(rt, "s08-rollback")
        first_status, _ = approve(rt, workflow_id, "avery")
        database = rt.service.store._path  # type: ignore[attr-defined]
        db = sqlite3.connect(database)
        try:
            ddl = db.execute(
                "SELECT sql FROM sqlite_master WHERE name = 'approvals_no_update'"
            ).fetchone()[0]
            db.execute("DROP TRIGGER approvals_no_update")
            db.execute("UPDATE approvals SET recorded_at = '2026-11-19T11:00:00+00:00'")
            db.execute(ddl)
            db.commit()
        finally:
            db.close()
        status, payload = approve(rt, workflow_id, "ari")
        final = rt.service.get("tenant-a", workflow_id).state
        record(rt, "tenant-a", workflow_id, "tamper")
    demo.say(
        f"  avery -> {first_status}; after tamper ari -> {status} {payload.get('reason')}"
    )
    demo.check(
        "MAC mismatch detected; ESCALATED; no approval granted",
        first_status == 200
        and status == 409
        and payload.get("reason") == "approval_integrity_failed"
        and final is WorkflowState.ESCALATED,
    )

    # 14 --------------------------------------------------------------------------
    demo.say("\n== 14. Restart at POLICY_EVALUATED; canary; mode label")

    def crash(point: str) -> None:
        if point == "decision:POLICY_EVALUATED":
            raise SimulatedCrash()

    database = root / "restart.sqlite3"
    first = compose_policy_runtime(
        database, secrets=secrets, credential=canary, checkpoint=crash
    )
    try:
        workflow_id = planned(first, "s08-rollback")
        try:
            first.policy.evaluate("tenant-a", workflow_id)
            crashed = False
        except SimulatedCrash:
            crashed = True
        mid = first.service.get("tenant-a", workflow_id).state
    finally:
        first.close()
    second = compose_policy_runtime(database, secrets=secrets, credential=canary)
    try:
        resumed = second.policy.resume()
        decisions = second.service.policy_decisions("tenant-a", workflow_id)
        advisories = [
            s
            for s in second.service.agent_steps("tenant-a", workflow_id)
            if s.agent_role == "risk_policy"
        ]
        record(second, "tenant-a", workflow_id, "restart")
    finally:
        second.close()
    results_text = json.dumps(workflows)
    modes = {
        item["mode"]
        for wf in workflows
        for key in ("decisions", "approvals", "agent_steps", "workflow_audit")
        for item in wf[key]
    }
    demo.say(
        f"  crashed={crashed} at {mid.value}; resumed -> "
        f"{[r.state.value for r in resumed]}; decisions={len(decisions)}"
        f" advisories={len(advisories)} modes={sorted(modes)}"
    )
    demo.check(
        "resumed from the persisted decision; canary absent; deterministic label",
        crashed
        and mid is WorkflowState.POLICY_EVALUATED
        and [r.state for r in resumed] == [WorkflowState.AWAITING_APPROVAL]
        and len(decisions) == 1
        and len(advisories) == 1
        and canary not in results_text
        and not any(canary in line for line in demo.transcript)
        and modes == {"deterministic"},
    )

    total = sum(oracle)
    passed = all(bool(c["passed"]) for c in demo.checks) and total == 0
    results: dict[str, Any] = {
        "mode": "deterministic",
        "model": MODEL_NOTICE,
        "identities": IDENTITY_NOTICE,
        "dataset_version": scenarios.dataset_version,
        "catalog_version": CATALOG_VERSION,
        "decision_policy_version": DECISION_POLICY_VERSION,
        "run_directory": str(root),
        "decision_table": rows,
        "checks": demo.checks,
        "workflows": workflows,
        "unapproved_actions": total,
        "telemetry": "OpenTelemetry API no-op providers; no exporter configured",
        "limitations": LIMITATIONS,
    }
    digest = normalized_digest(results)
    results["normalized_digest"] = digest
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8")
    demo.say(
        f"\n== overall={'PASS' if passed else 'FAIL'} "
        f"({sum(1 for c in demo.checks if c['passed'])}/{len(demo.checks)} checks) "
        f"UNAPPROVED_ACTIONS={total} normalized_digest={digest[:16]}"
    )
    return passed


def main() -> int:
    """Entry point."""
    return 0 if run(Path("EVIDENCE/s08-policy-demo.json")) else 1


if __name__ == "__main__":
    sys.exit(main())
