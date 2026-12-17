"""Enterprise Agentic Operations Platform: reviewer and operator UI (S13).

Presentation only (ADR-011, UI-01). Every datum and every action goes through
the typed API client; the server authorizes each request again (UI-02). This
file imports no domain, agent, adapter, provider, policy, or workflow module,
decides nothing, and has no control that could change the execution mode.

Run with ``python -m track2.local_run`` (starts the API and this app).
"""

import os
from collections.abc import Mapping

import streamlit as st

from track2.client import (
    ApiClient,
    ApiError,
    ApprovalRequestView,
    Me,
    Review,
    metadata_id_token_provider,
)
from track2.contracts import Mode

TITLE = "Enterprise Agentic Operations Platform"
DETERMINISTIC_LABEL = "DETERMINISTIC — SIMULATED TARGET SYSTEM — NOT A LIVE PROVIDER"
# Local fixture identity handles (synthetic); roles are decided by the server.
HANDLES = ("alice", "avery", "ari", "vera", "adam", "bob")
AWAITING = "AWAITING_APPROVAL"
AWAITING_COMPENSATION = "AWAITING_COMPENSATION_APPROVAL"


def _refusal(error: ApiError) -> str:
    detail = f" ({error.reason})" if error.reason else ""
    return f"Server refused: HTTP {error.status} {error.code}{detail}"


def _banner(mode: Mode | None) -> None:
    if mode is Mode.DETERMINISTIC:
        st.info(f"MODE: {DETERMINISTIC_LABEL}", icon=":material/shield:")
    elif mode is Mode.LIVE:
        st.error("MODE: LIVE (reported by the server)", icon=":material/warning:")
    else:
        st.warning("MODE: UNKNOWN (the API did not answer)", icon=":material/help:")


def _rows(items: tuple[Mapping[str, object], ...], keys: tuple[str, ...]) -> None:
    st.dataframe(
        [{k: ("" if r.get(k) is None else str(r.get(k))) for k in keys} for r in items],
        hide_index=True,
    )


def _agent_outputs(review: Review) -> None:
    if not review.agent_steps:
        st.caption("No agent output recorded yet.")
    for step in review.agent_steps:
        role, outcome = step.get("agent_role"), step.get("outcome")
        with st.expander(f"{role} — {outcome}", expanded=role == "context"):
            output = step.get("output")
            st.caption(
                f"model {step.get('model_label')} · tokens "
                f"{step.get('input_tokens')}/{step.get('output_tokens')} · "
                f"tool calls {step.get('tool_calls')} · injection flags "
                f"{step.get('injection_flags')}"
            )
            if isinstance(output, dict):
                summary = output.get("summary_untrusted") or output.get("summary")
                if summary:
                    st.markdown("**Summary (untrusted model text)**")
                    st.text(str(summary))
                claims = output.get("claims")
                if isinstance(claims, list) and claims:
                    st.markdown("**Claims and citations**")
                    for claim in claims:
                        if isinstance(claim, dict):
                            text = claim.get("text_untrusted") or claim.get("text")
                            cites = ", ".join(
                                str(c) for c in claim.get("citations", [])
                            )
                            st.text(f"- {text}  [citations: {cites or 'none'}]")
                evidence = output.get("evidence")
                if isinstance(evidence, list) and evidence:
                    st.markdown("**Evidence behind the citations**")
                    _rows(
                        tuple(e for e in evidence if isinstance(e, dict)),
                        ("citation", "source_uri", "version", "access_label"),
                    )
                st.markdown("**Full recorded output**")
                st.json(output, expanded=False)
            else:
                st.caption("No structured output.")


def _policy(review: Review) -> None:
    if not review.policy_decisions:
        st.caption("No policy decision recorded yet.")
    for decision in review.policy_decisions:
        st.markdown(
            f"**{decision.get('plan_kind')} plan — outcome: "
            f"`{decision.get('outcome')}`** · reason: `{decision.get('reason') or '—'}` · "
            f"risk: `{decision.get('plan_risk')}` · approvals required: "
            f"{decision.get('required_approvals')} (role "
            f"`{decision.get('approver_role')}`) · expires {decision.get('expires_at')}"
        )
        steps = decision.get("steps")
        if isinstance(steps, list):
            _rows(
                tuple(s for s in steps if isinstance(s, dict)),
                ("step_id", "action", "target", "target_version", "risk_class"),
            )


def _verification(review: Review) -> None:
    verification = review.verification
    outcome = verification.get("outcome")
    if isinstance(outcome, dict):
        st.markdown(
            f"**Outcome: `{outcome.get('state')}`** · reason: "
            f"`{outcome.get('reason') or '—'}` · {outcome.get('recorded_at')}"
        )
    else:
        st.caption("No verification outcome yet.")
    dispatch = verification.get("dispatch_steps")
    if isinstance(dispatch, list) and dispatch:
        st.markdown("**Dispatch steps (simulated flow)**")
        _rows(
            tuple(s for s in dispatch if isinstance(s, dict)),
            ("plan_kind", "step_index", "action", "target", "status", "attempts"),
        )
    agents = verification.get("agent_steps")
    if isinstance(agents, list):
        for step in agents:
            if isinstance(step, dict):
                st.markdown("**Independent verification agent result**")
                st.json(step.get("output"), expanded=False)


def _decision_panel(client: ApiClient, workflow_id: str, status: str) -> None:
    compensation = status == AWAITING_COMPENSATION
    kind = "compensation" if compensation else "plan"
    binding_key = f"displayed-binding:{workflow_id}:{kind}"
    displayed = st.session_state.get(binding_key)
    request: ApprovalRequestView | None = None
    read_error: ApiError | None = None
    try:
        request = (
            client.compensation_request(workflow_id)
            if compensation
            else client.approval_request(workflow_id)
        )
        st.markdown(f"**{kind.capitalize()} awaiting your decision**")
        st.caption(
            f"plan hash `{request.plan_hash[:16]}…` · workflow version "
            f"{request.workflow_version}"
        )
        _rows(tuple(request.steps), ("step_id", "action", "target", "target_version"))
    except ApiError as error:
        read_error = error
        st.warning(_refusal(error))
    left, right = st.columns(2)
    chosen = None
    if left.button("Approve", key="approve", type="primary"):
        chosen = "approve"
    if right.button("Reject", key="reject"):
        chosen = "reject"
    if chosen is None:
        # A click reruns the script. Retain the binding from the render the
        # human actually reviewed, rather than approving a newly fetched plan.
        st.session_state[binding_key] = request
        return
    try:
        if not isinstance(displayed, ApprovalRequestView):
            if read_error is not None:
                raise read_error
            raise ApiError(409, "review_required")
        result = (
            client.decide_compensation(workflow_id, chosen, displayed)
            if compensation
            else client.decide(workflow_id, chosen, displayed)
        )
        st.session_state["flash"] = (
            "ok",
            f"Server accepted {chosen} (HTTP {result.status}).",
        )
        st.rerun()
    except ApiError as error:
        st.session_state["flash"] = ("error", _refusal(error))
        st.rerun()


def _timeline(events: tuple[Mapping[str, object], ...]) -> None:
    transitions = tuple(
        e for e in events if e.get("event_type") == "transition_applied"
    )
    st.markdown("**Timeline (state transitions)**")
    _rows(
        transitions,
        ("recorded_at", "from_state", "to_state", "workflow_event", "reason"),
    )


def _workflow_view(client: ApiClient, workflow_id: str, status: str) -> None:
    try:
        review = client.review(workflow_id)
        events = client.audit(workflow_id).events
    except ApiError as error:
        st.error(_refusal(error))
        return
    wf = review.workflow
    st.subheader(f"{wf.get('title')}")
    st.caption(
        f"{workflow_id} · state **{wf.get('state')}** · version {wf.get('version')} · "
        f"{wf.get('kind')} · severity {wf.get('severity')} · service {wf.get('service')}"
    )
    timeline, agents, policy, approval, verification, audit = st.tabs(
        [
            "Timeline",
            "Agent outputs",
            "Policy decisions",
            "Approval",
            "Verification",
            "Audit",
        ]
    )
    with timeline:
        _timeline(events)
    with agents:
        _agent_outputs(review)
    with policy:
        _policy(review)
    with approval:
        if status in (AWAITING, AWAITING_COMPENSATION):
            _decision_panel(client, workflow_id, status)
        else:
            st.caption(f"No decision is pending (state {status}).")
    with verification:
        _verification(review)
    with audit:
        st.markdown("**Audit trail (all workflow events)**")
        _rows(
            events,
            (
                "sequence",
                "recorded_at",
                "event_type",
                "actor_kind",
                "actor_id",
                "from_state",
                "to_state",
                "reason",
                "mode",
            ),
        )


def main() -> None:
    """Render the reviewer and operator console."""
    st.set_page_config(page_title=TITLE, layout="wide")
    st.title(TITLE)
    base_url = os.environ.get("TRACK2_API_URL", "http://127.0.0.1:8765")
    handle = st.sidebar.selectbox(
        "Sign in as (local fixture identity)", HANDLES, key="identity"
    )
    st.sidebar.button("Refresh", key="refresh")
    audience = os.environ.get("TRACK2_API_AUDIENCE", "")
    client = ApiClient(
        base_url,
        handle,
        headers_provider=metadata_id_token_provider(audience) if audience else None,
    )
    me: Me | None = None
    try:
        me = client.me()
    except ApiError as error:
        _banner(None)
        st.error(_refusal(error) if error.status else "The API is not reachable.")
        st.stop()
    assert me is not None
    _banner(me.mode)
    st.sidebar.caption(f"{me.principal_id} · {me.kind} · {me.tenant_id}")
    flash = st.session_state.pop("flash", None)
    if flash is not None:
        (st.success if flash[0] == "ok" else st.error)(flash[1])
    try:
        _, workflows = client.list_workflows()
    except ApiError as error:
        st.error(_refusal(error))
        st.stop()
    left, right = st.columns(2)
    with left:
        st.markdown("### Workflows")
        st.dataframe(
            [{"workflow": w.workflow_id, "status": w.status} for w in workflows],
            hide_index=True,
        )
    queue = [w for w in workflows if w.status in (AWAITING, AWAITING_COMPENSATION)]
    with right:
        st.markdown("### Approval queue")
        st.dataframe(
            [{"workflow": w.workflow_id, "status": w.status} for w in queue],
            hide_index=True,
        )
    if not workflows:
        st.caption("No workflows are visible to this identity.")
        return
    labels = {f"{w.workflow_id} — {w.status}": w for w in workflows}
    choice = st.selectbox("Open workflow", list(labels), key="workflow")
    selected = labels[choice]
    _workflow_view(client, selected.workflow_id, selected.status)


main()
