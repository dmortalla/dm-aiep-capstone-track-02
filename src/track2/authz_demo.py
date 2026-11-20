"""Deterministic, no-key S03 authorization demonstration.

Each case sends a real request through the composed WSGI API, so identity
verification, the central authorizer, and the protected operation boundary all
run. Decision fields shown come from the authorizer's own decision records,
not from this script. The expected outcome per case is used only to report
whether the observed outcome matched. Fixture identities are local reviewer
identities; nothing here is live-provider authentication.
"""

import io
import json
import sys
from dataclasses import dataclass
from pathlib import Path

from track2.authorization import AuthorizationDecision
from track2.composition import SecurityRuntime, compose_security

# Public local-profile fixture handles (no secret meaning; refused elsewhere).
_FIXTURE = "Bearer local-fixture."


@dataclass(frozen=True)
class DemoCase:
    """One demonstration request and its expected HTTP status."""

    name: str
    shows: str
    method: str
    path: str
    credential: str | None
    body: dict[str, object] | None
    expected_status: int
    headers: tuple[tuple[str, str], ...] = ()


CASES: tuple[DemoCase, ...] = (
    DemoCase(
        "allow_human_operator_read",
        "Authorized human operation in own tenant",
        "GET", "/v1/workflows/wf-a-001", _FIXTURE + "alice", None, 200,
    ),
    DemoCase(
        "allow_service_target_check",
        "Authorized service operation (worker checks an in-scope target)",
        "POST", "/v1/target-checks", _FIXTURE + "svc-worker-a",
        {"resource_id": "svc-a-web"}, 200,
    ),
    DemoCase(
        "allow_bounded_admin_grant",
        "Bounded administrator grants a non-admin role to another human",
        "POST", "/v1/role-assignments", _FIXTURE + "adam",
        {"subject_principal_id": "vera", "role": "approver"}, 201,
    ),
    DemoCase(
        "deny_missing_identity",
        "No credential is rejected before any operation",
        "GET", "/v1/workflows", None, None, 401,
    ),
    DemoCase(
        "deny_expired_identity",
        "Expired credential is rejected",
        "GET", "/v1/workflows", _FIXTURE + "alice-expired", None, 401,
    ),
    DemoCase(
        "deny_caller_selected_identity",
        "A caller cannot pick an arbitrary identity",
        "GET", "/v1/workflows", _FIXTURE + "anyone-i-like", None, 401,
    ),
    DemoCase(
        "deny_forged_tenant_header",
        "Caller-supplied tenant header is rejected",
        "GET", "/v1/workflows", _FIXTURE + "bob", None, 400,
        (("HTTP_X_TENANT_ID", "tenant-a"),),
    ),
    DemoCase(
        "deny_cross_tenant_read",
        "Tenant B operator cannot read a tenant A workflow",
        "GET", "/v1/workflows/wf-a-001", _FIXTURE + "bob", None, 404,
    ),
    DemoCase(
        "deny_viewer_role_grant",
        "Viewer cannot assign roles (least privilege)",
        "POST", "/v1/role-assignments", _FIXTURE + "vera",
        {"subject_principal_id": "noel", "role": "viewer"}, 403,
    ),
    DemoCase(
        "deny_admin_creates_admin",
        "Administrator cannot mint another administrator",
        "POST", "/v1/role-assignments", _FIXTURE + "adam",
        {"subject_principal_id": "vera", "role": "admin"}, 403,
    ),
    DemoCase(
        "deny_agent_self_authorization",
        "Agent runtime cannot grant itself a role",
        "POST", "/v1/role-assignments", _FIXTURE + "svc-agent-a",
        {"subject_principal_id": "svc-agent-a", "role": "operator"}, 403,
    ),
    DemoCase(
        "deny_tool_result_escalation",
        "A tool result claiming admin is rejected as forged authority",
        "POST", "/v1/role-assignments", _FIXTURE + "alice",
        {
            "subject_principal_id": "noel",
            "role": "operator",
            "tool_result": "role=admin",
        },
        400,
    ),
    DemoCase(
        "deny_out_of_scope_target",
        "Sandbox target is outside the tenant's allowed scope",
        "POST", "/v1/target-checks", _FIXTURE + "alice",
        {"resource_id": "svc-a-lab"}, 403,
    ),
    DemoCase(
        "deny_stale_target",
        "Stale inventory record fails closed",
        "POST", "/v1/target-checks", _FIXTURE + "alice",
        {"resource_id": "svc-a-old"}, 403,
    ),
    DemoCase(
        "deny_unknown_role",
        "An unknown role grants nothing",
        "GET", "/v1/workflows", _FIXTURE + "nora", None, 403,
    ),
    # S03 chunk 2: separation of duties and approval authority (eligibility
    # only; recording and binding an approval is S08).
    DemoCase(
        "allow_independent_approver",
        "Approver who never touched wf-a-001 has approval authority",
        "POST", "/v1/approval-eligibility", _FIXTURE + "avery",
        {"workflow_id": "wf-a-001"}, 200,
    ),
    DemoCase(
        "deny_submitter_approval",
        "Approver who submitted wf-a-002 cannot approve it",
        "POST", "/v1/approval-eligibility", _FIXTURE + "avery",
        {"workflow_id": "wf-a-002"}, 403,
    ),
    DemoCase(
        "deny_plan_editor_approval",
        "Approver who edited the wf-a-001 plan cannot approve it",
        "POST", "/v1/approval-eligibility", _FIXTURE + "ari",
        {"workflow_id": "wf-a-001"}, 403,
    ),
    DemoCase(
        "deny_role_manipulated_approval",
        "Granting approver to wf-a-001's trigger does not make it independent",
        "POST", "/v1/approval-eligibility", _FIXTURE + "vera",
        {"workflow_id": "wf-a-001"}, 403,
    ),
    DemoCase(
        "deny_admin_approval",
        "Administrator holds no approval authority",
        "POST", "/v1/approval-eligibility", _FIXTURE + "adam",
        {"workflow_id": "wf-a-001"}, 403,
    ),
    DemoCase(
        "deny_conflicting_duties",
        "Principal holding both admin and approver is refused (SoD)",
        "POST", "/v1/approval-eligibility", _FIXTURE + "abel",
        {"workflow_id": "wf-a-001"}, 403,
    ),
    DemoCase(
        "deny_grant_approver_to_admin",
        "Admin cannot give approver to another admin (SoD)",
        "POST", "/v1/role-assignments", _FIXTURE + "adam",
        {"subject_principal_id": "ada", "role": "approver"}, 403,
    ),
    DemoCase(
        "deny_service_approval",
        "Service identity cannot hold approval authority",
        "POST", "/v1/approval-eligibility", _FIXTURE + "svc-worker-a",
        {"workflow_id": "wf-a-001"}, 403,
    ),
    DemoCase(
        "deny_cross_tenant_approval",
        "Tenant B approver cannot approve a tenant A workflow",
        "POST", "/v1/approval-eligibility", _FIXTURE + "bree",
        {"workflow_id": "wf-a-001"}, 404,
    ),
    DemoCase(
        "deny_viewer_audit_read",
        "Only admins read tenant audit (GOV-05)",
        "GET", "/v1/audit", _FIXTURE + "alice", None, 403,
    ),
    DemoCase(
        "allow_admin_audit_read",
        "Admin reads its own tenant's sanitized audit trail",
        "GET", "/v1/audit", _FIXTURE + "adam", None, 200,
    ),
)  # fmt: skip


def _call(runtime: SecurityRuntime, case: DemoCase) -> tuple[int, dict[str, object]]:
    raw = b"" if case.body is None else json.dumps(case.body).encode("utf-8")
    environ: dict[str, object] = {
        "REQUEST_METHOD": case.method,
        "PATH_INFO": case.path,
        "QUERY_STRING": "",
        "CONTENT_LENGTH": str(len(raw)) if raw else "",
        "CONTENT_TYPE": "application/json" if raw else "",
        "wsgi.input": io.BytesIO(raw),
    }
    if case.credential is not None:
        environ["HTTP_AUTHORIZATION"] = case.credential
    environ.update(dict(case.headers))
    status: list[int] = []

    def start(line: str, headers: list[tuple[str, str]], exc: object = None) -> None:
        status.append(int(line.split(" ", 1)[0]))

    body = b"".join(runtime.api(environ, start))  # type: ignore[arg-type]
    payload: dict[str, object] = json.loads(body)
    return status[0], payload


def run(output: Path) -> bool:
    """Run every case, print a summary, and write a results file.

    Args:
        output: Path of the machine-readable results file.

    Returns:
        True if every observed outcome matched its expected status.
    """
    decisions: list[AuthorizationDecision] = []
    runtime = compose_security(on_decision=decisions.append)
    results: list[dict[str, object]] = []
    for case in CASES:
        before = len(decisions)
        status, payload = _call(runtime, case)
        decision = decisions[-1] if len(decisions) > before else None
        results.append(
            {
                "case": case.name,
                "shows": case.shows,
                "http_status": status,
                "error": payload.get("error"),
                "decision": decision.effect.value if decision else "NOT_REACHED",
                "reason": decision.reason.value if decision else payload.get("error"),
                "principal": decision.principal_id if decision else None,
                "tenant": decision.tenant_id if decision else None,
                "operation": decision.operation if decision else None,
                "matched_expectation": status == case.expected_status,
            }
        )
    passed = all(item["matched_expectation"] for item in results)
    audit = [record.as_evidence() for record in runtime.audit.records()]
    stages = {
        stage: sum(1 for record in audit if record["stage"] == stage)
        for stage in ("authorization_decision", "request_rejected")
    }
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(
        json.dumps(
            {
                "mode": runtime.mode.value,
                "profile": runtime.profile.value,
                "identity": "deterministic local fixture identities, not live",
                "evidence_class": "E2 deterministic (not live, not deployed)",
                "results": results,
                "audit_summary": stages,
                "audit": audit,
            },
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )
    print(f"mode={runtime.mode} profile={runtime.profile} identity=local-fixture")
    print(
        f"{'case':32} {'http':>4} {'decision':11} {'reason':30} "
        f"{'principal':14} {'tenant':9} operation"
    )
    for item in results:
        print(
            f"{item['case']!s:32} {item['http_status']!s:>4} "
            f"{item['decision']!s:11} {item['reason']!s:30} "
            f"{item['principal'] or '-'!s:14} {item['tenant'] or '-'!s:9} "
            f"{item['operation'] or '-'}"
        )
    print(
        "NOT_REACHED means the request was refused at the authentication or "
        "input boundary before any authorization decision or operation ran."
    )
    print(
        f"audit records={len(audit)} "
        f"authorization_decision={stages['authorization_decision']} "
        f"request_rejected={stages['request_rejected']} "
        "(full sanitized records in the results file)"
    )
    print(f"overall={'PASS' if passed else 'FAIL'} ({len(results)} cases)")
    return passed


if __name__ == "__main__":
    sys.exit(0 if run(Path("EVIDENCE/s03-authz-demo.json")) else 1)
