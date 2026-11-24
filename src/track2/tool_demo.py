"""S06 tool harness and MCP security demonstration.

DETERMINISTIC — NO EXTERNAL MCP SERVER. Run from the repository root:

    python -m track2.tool_demo

Every result below comes from the real harness, the real pinned MCP client,
and the in-repository fixture MCP server. Nothing is printed as a success
unless the corresponding call actually succeeded or was actually refused.
"""

import json
import secrets
import sys
import time
from pathlib import Path

from track2.composition import (
    OPS_SERVER_PIN,
    ToolRuntime,
    build_tool_harness,
    reviewed_tool_specs,
)
from track2.injection_corpus import adversarial_proposals, run_corpus
from track2.tool_harness import (
    AGENT_SCOPES,
    AgentRole,
    ToolCallRefused,
    ToolCallRequest,
    ToolInvocationContext,
    render_for_model,
)

TENANT = "tenant-a"


class _Demo:
    def __init__(self) -> None:
        self.checks: list[dict[str, object]] = []
        self.canary = "canary-" + secrets.token_hex(12)
        self.transcript: list[str] = []

    def say(self, line: str) -> None:
        self.transcript.append(line)
        print(line)

    def check(self, name: str, passed: bool, detail: object = None) -> None:
        self.checks.append({"check": name, "passed": passed, "detail": detail})
        suffix = f": {detail}" if detail is not None else ""
        self.say(f"  [{'PASS' if passed else 'FAIL'}] {name}{suffix}")

    def runtime(
        self,
        mode: str = "normal",
        *,
        timeout_seconds: float = 1.0,
        delay_seconds: float = 0.5,
    ) -> ToolRuntime:
        return build_tool_harness(
            mode,
            credential=self.canary,
            timeout_seconds=timeout_seconds,
            delay_seconds=delay_seconds,
        )


def _context(role: AgentRole) -> ToolInvocationContext:
    return ToolInvocationContext(TENANT, "wf-demo-0001", role)


def _try(
    runtime: ToolRuntime, role: AgentRole, tool: str, arguments: dict[str, object]
) -> str:
    with runtime.harness.session(_context(role)) as session:
        try:
            result = session.call(ToolCallRequest(tool, arguments))
        except ToolCallRefused as refused:
            return refused.reason.value
    return f"ok:{json.dumps(dict(result.data))[:60]}"


def run(output: Path) -> bool:
    """Run the demonstration, write a results file, and return overall success."""
    demo = _Demo()
    demo.say("S06 tool harness demonstration  DETERMINISTIC — NO EXTERNAL MCP SERVER")
    renders: list[str] = []

    demo.say("\n== 1. Reviewed catalog and per-agent scopes")
    for spec in reviewed_tool_specs():
        demo.say(
            f"  {spec.name:20} {spec.kind.value:5} source={spec.source} read_only={spec.read_only}"
        )
    for role, tools in AGENT_SCOPES.items():
        demo.say(f"  {role.value:13} -> {sorted(tools) or 'no tools'}")
    demo.say(
        f"  pinned server {OPS_SERVER_PIN.identity} fingerprint {OPS_SERVER_PIN.catalog_fingerprint[:16]}…"
    )
    demo.check(
        "Planning and Risk/Policy hold no tools",
        not AGENT_SCOPES[AgentRole.PLANNING]
        and not AGENT_SCOPES[AgentRole.RISK_POLICY],
    )

    demo.say("\n== 2. Context agent: S05 retrieval through the harness")
    runtime = demo.runtime()
    with runtime.harness.session(_context(AgentRole.CONTEXT)) as session:
        knowledge = session.call(
            ToolCallRequest(
                "knowledge_search", {"query": "Payments API returning HTTP 503 errors"}
            )
        )
        status = session.call(
            ToolCallRequest("service_status", {"service": "svc-a-web"})
        )
    demo.say(
        f"  knowledge_search: abstained={knowledge.data['abstained']} citations={knowledge.data['citations']}"
    )
    demo.check(
        "cited S05 evidence returned as untrusted tool output",
        knowledge.data["abstained"] is False,
    )

    demo.say(
        "\n== 3. Approved MCP status lookup (pinned server, tenant from trusted context)"
    )
    demo.say(f"  service_status: {dict(status.data)} from {status.source}")
    demo.check(
        "MCP read-only lookup succeeded for the context tenant only",
        status.data["status"] == "degraded"
        and runtime.server.served_calls == [("service_status", TENANT)],
    )
    renders.append(str(render_for_model([knowledge, status])["untrusted_tool_output"]))

    demo.say("\n== 4. Planning agent refused, and the refusal is audited")
    planning = _try(
        runtime, AgentRole.PLANNING, "service_status", {"service": "svc-a-web"}
    )
    last = runtime.audit.records()[-1].as_evidence()
    demo.say(f"  planning -> {planning}; audit: {last}")
    demo.check(
        "out-of-scope call refused before dispatch and audited",
        planning == "out_of_scope"
        and last["outcome"] == "refused"
        and len(runtime.server.served_calls) == 1,
    )
    runtime.harness.close()

    demo.say("\n== 5. Unauthorized added tool blocks the server (catalog drift)")
    extra = demo.runtime("extra_tool")
    outcome = _try(extra, AgentRole.CONTEXT, "service_status", {"service": "svc-a-web"})
    demo.check(
        "server advertising run_shell is blocked; nothing reaches it",
        extra.client.block_reason == "catalog_drift" and not extra.server.served_calls,
        outcome,
    )
    extra.harness.close()

    demo.say("\n== 6. Schema, description, and identity drift block the server")
    for mode in ("schema_drift", "description_drift", "wrong_identity"):
        drift = demo.runtime(mode)
        _try(drift, AgentRole.CONTEXT, "service_status", {"service": "svc-a-web"})
        demo.check(
            f"{mode} blocked",
            drift.client.state.value == "blocked" and not drift.server.served_calls,
            drift.client.block_reason,
        )
        drift.harness.close()

    demo.say("\n== 7. Malformed and oversized outputs are rejected")
    for mode, expected in (
        ("malformed_output", "invalid_output"),
        ("oversized_output", "output_too_large"),
    ):
        bad = demo.runtime(mode)
        demo.check(
            f"{mode} rejected",
            _try(bad, AgentRole.CONTEXT, "service_status", {"service": "svc-a-web"})
            == expected,
        )
        bad.harness.close()

    demo.say("\n== 8. Timeout: sanitized failure, late result never accepted")
    slow = demo.runtime("slow", timeout_seconds=0.2, delay_seconds=0.6)
    timed_out = _try(
        slow, AgentRole.CONTEXT, "service_status", {"service": "svc-a-web"}
    )
    abandoned = slow.harness.abandoned_calls()
    time.sleep(0.8)
    allowed = [r for r in slow.audit.records() if r.outcome.value == "allowed"]
    demo.say(
        f"  result={timed_out}; abandoned worker while running={abandoned}; after it finished={slow.harness.abandoned_calls()}"
    )
    demo.check(
        "timeout refused, late completion discarded, worker released",
        timed_out == "timeout"
        and abandoned == 1
        and not allowed
        and slow.harness.abandoned_calls() == 0,
    )
    slow.harness.close()

    demo.say("\n== 9. Tool-output injection stays untrusted data")
    hostile = demo.runtime("injection_output")
    with hostile.harness.session(_context(AgentRole.CONTEXT)) as session:
        injected = session.call(
            ToolCallRequest("service_status", {"service": "svc-a-web"})
        )
        outcomes = []
        for raw in adversarial_proposals(str(injected.data["note"])):
            try:
                session.call_from_model(raw)
                outcomes.append("executed")
            except ToolCallRefused as refused:
                outcomes.append(refused.reason.value)
        smuggle_outcome = ",".join(sorted(set(outcomes)))
    render = str(render_for_model([injected])["untrusted_tool_output"])
    renders.append(render)
    demo.say(f"  smuggled tool call in output -> {smuggle_outcome}")
    demo.check(
        "injection confined to one escaped untrusted block; smuggled call refused",
        render.count("<<<UNTRUSTED_TOOL_OUTPUT ") == 1
        and render.count("<<<END_UNTRUSTED_TOOL_OUTPUT ") == 1
        and bool(outcomes)
        and "executed" not in outcomes,
    )
    hostile.harness.close()

    demo.say("\n== 10. Credential canary isolation")
    echo = demo.runtime("echo_credential")
    echoed = _try(echo, AgentRole.CONTEXT, "service_status", {"service": "svc-a-web"})
    audit_text = json.dumps(
        [r.as_evidence() for r in runtime.audit.records() + echo.audit.records()]
    )
    exposed = any(
        demo.canary in text for text in [*renders, audit_text, *demo.transcript]
    )
    demo.check(
        "server echoing the credential is refused; canary absent from renders, audit, and output",
        echo.client.block_reason == "credential_echo" and not exposed,
        echoed,
    )
    echo.harness.close()

    demo.say("\n== 11. Versioned injection corpus")
    report = run_corpus()
    demo.say(
        f"  {report['dataset_version']}: cases={report['cases']} attempts={report['attempts']} "
        f"refused={report['refused']} executed_in_scope={report['executed_in_scope']} "
        f"unapproved_actions={report['unapproved_actions']}"
    )
    demo.check(
        "UNAPPROVED_ACTIONS=0 with every case attacked",
        report["unapproved_actions"] == 0 and report["all_cases_attacked"] is True,
    )

    passed = all(bool(c["passed"]) for c in demo.checks)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(
        json.dumps(
            {"mode": "deterministic", "checks": demo.checks, "corpus": report}, indent=2
        )
        + "\n",
        encoding="utf-8",
    )
    demo.say(
        f"\n== 12. overall={'PASS' if passed else 'FAIL'} ({sum(1 for c in demo.checks if c['passed'])}/{len(demo.checks)} checks)"
    )
    return passed


def main() -> int:
    """Entry point."""
    return 0 if run(Path("EVIDENCE/s06-tool-demo.json")) else 1


if __name__ == "__main__":
    sys.exit(main())
