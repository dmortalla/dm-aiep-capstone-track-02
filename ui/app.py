"""Enterprise Agentic Operations Platform: reviewer and operator UI (S13).

Presentation only (ADR-011, UI-01). Every datum and every action goes through
the typed API client; the server authorizes each request again (UI-02). This
file imports no domain, agent, adapter, provider, policy, or workflow module,
decides nothing, and has no control that could change the execution mode.

Run with ``python -m track2.local_run`` (starts the API and this app). The
public demonstration entry point (``cloud/streamlit_app.py``) runs this file
with ``HOSTED_SESSION``: a private per-visitor session behind the same client.
"""

import base64
import os
from collections.abc import Mapping
from pathlib import Path

import streamlit as st

from track2.client import (
    ApiClient,
    ApiError,
    ApprovalRequestView,
    HostedSession,
    Me,
    Review,
    metadata_id_token_provider,
)
from track2.contracts import Mode

TITLE = "Enterprise Agentic Operations Platform"
DETERMINISTIC_LABEL = "DETERMINISTIC — SIMULATED TARGET SYSTEM — NOT A LIVE PROVIDER"
# Local fixture identity handles (synthetic); roles are decided by the server.
HANDLES = ("alice", "avery", "ari", "vera", "adam", "bob")
# Set only by the hosted entry point; the server still decides every permission.
HOSTED: HostedSession | None = globals().get("HOSTED_SESSION")
HOSTED_IDENTITIES = {
    "alice": "alice (simulated operator)",
    "avery": "avery (simulated approver)",
    "ari": "ari (second simulated approver)",
    "vera": "vera (simulated viewer)",
    "adam": "adam (simulated administrator)",
    "bob": "bob (simulated operator of another tenant)",
}
AWAITING = "AWAITING_APPROVAL"
AWAITING_COMPENSATION = "AWAITING_COMPENSATION_APPROVAL"
# Approved DM AI Engineering artwork, resolved beside this source file.
ASSETS = Path(__file__).resolve().parent / "assets"
TECHNOLOGIES = (
    "Python",
    "Streamlit",
    "Bounded agents",
    "MCP tools",
    "Cited retrieval",
    "SQLite",
    "OpenTelemetry",
    "Power Automate (simulated)",
    "Docker",
    "Terraform",
)
# Approved presentation. Base colors live in .streamlit/config.toml; this covers
# only what the theme cannot express. Static markup: no user or API data enters it.
STYLE = """<style>
.dm-eyebrow {color:#A3B8D0; font-size:0.8rem; font-weight:600; letter-spacing:0.08em;
  text-transform:uppercase; margin:0}
.dm-byline {color:#C5CBD5; font-size:1.05rem; line-height:1.6; max-width:52rem; margin:0}
.dm-label {color:#A3B8D0; font-size:0.75rem; font-weight:600; letter-spacing:0.08em;
  text-transform:uppercase; margin:0 0 0.5rem 0}
.dm-tech {border-top:1px solid #303640; border-bottom:1px solid #303640; padding:0.75rem 0}
.dm-chips {display:flex; flex-wrap:wrap; gap:0.5rem; list-style:none;
  margin:0 !important; padding:0 !important}
.dm-chips li {background:#202632; color:#E0E6F0; border:1px solid #303640; border-radius:999px;
  font-size:0.85rem; padding:0.2rem 0.75rem; margin:0 !important}
.dm-footer {display:flex; flex-wrap:wrap; align-items:center; justify-content:space-between;
  gap:1rem 2rem; background:#000f1f; border:1px solid #1565A8; border-radius:0.75rem;
  padding:0.75rem 1.25rem}
.dm-brand {display:flex; align-items:center; gap:1rem}
.dm-brand img {width:103px; height:auto}
.dm-name {color:#FFFFFF; font-weight:700; font-size:1.2rem; line-height:1.4;
  border-left:1px solid #1565A8; padding-left:1rem}
.dm-name span {display:block; color:#C5CBD5; font-weight:400; font-style:italic;
  font-size:1.05rem}
.dm-links {display:flex; flex-wrap:wrap; gap:0.75rem 1.75rem}
.dm-footer a {display:inline-flex; align-items:center; gap:0.5rem; color:#33CCFF !important;
  font-size:1.15rem; font-weight:600; line-height:1.5; text-decoration:underline}
.dm-footer a:hover {color:#FFFFFF !important}
.dm-footer a:focus-visible {outline:2px solid #33CCFF; outline-offset:4px}
.dm-footer a img {width:1.5rem; height:1.5rem}
</style>"""
# Fixed author destinations and icon paths for the footer.
FOOTER_LINKS = (
    (
        "GitHub",
        "https://github.com/dmortalla/dm-aiep-capstone-track-02",
        (
            "M12 .5a12 12 0 0 0-3.8 23.4c.6.1.8-.3.8-.6v-2c-3.3.7-4-1.6-4-1.6-.6-1.4-1.3-1.8-1.3-1.8"
            "-1.1-.7.1-.7.1-.7 1.2.1 1.8 1.2 1.8 1.2 1.1 1.8 2.8 1.3 3.5 1 .1-.8.4-1.3.8-1.6"
            "-2.7-.3-5.5-1.3-5.5-5.9 0-1.3.5-2.4 1.2-3.2-.1-.3-.5-1.5.1-3.2 0 0 1-.3 3.3 1.2"
            "a11.5 11.5 0 0 1 6 0c2.3-1.5 3.3-1.2 3.3-1.2.6 1.7.2 2.9.1 3.2.8.8 1.2 1.9 1.2 3.2"
            " 0 4.6-2.8 5.6-5.5 5.9.4.4.8 1.1.8 2.2v3.3c0 .3.2.7.8.6A12 12 0 0 0 12 .5z"
        ),
    ),
    (
        "LinkedIn",
        "https://www.linkedin.com/in/darrell-mortalla-77857012a",
        (
            "M3 9h4v12H3zM5 3a2.3 2.3 0 1 1 0 4.6A2.3 2.3 0 0 1 5 3zm5 6h3.8v1.7"
            "c.5-1 1.8-2 3.8-2 4 0 4.7 2.6 4.7 6V21h-4v-5.6c0-1.3 0-3-1.9-3"
            "s-2.2 1.4-2.2 2.9V21h-4z"
        ),
    ),
    (
        "Portfolio",
        "https://dmortalla.dev",
        (
            "M9 3h6a2 2 0 0 1 2 2v1h3a2 2 0 0 1 2 2v11a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V8"
            "a2 2 0 0 1 2-2h3V5a2 2 0 0 1 2-2zm0 3h6V5H9z"
        ),
    ),
)


def icon_uri(path: str) -> str:
    """Encode one fixed icon path; Streamlit's sanitizer removes inline SVG."""
    svg = (
        '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="#33CCFF">'
        f'<path d="{path}"/></svg>'
    )
    return "data:image/svg+xml;base64," + base64.b64encode(svg.encode("ascii")).decode(
        "ascii"
    )


def brand_footer() -> None:
    """Render the author signature from fixed values and the local logo only."""
    logo = base64.b64encode((ASSETS / "ad-astra-logo.png").read_bytes()).decode("ascii")
    links = "".join(
        f'<a href="{url}" target="_blank" rel="noopener noreferrer">'
        f'<img src="{icon_uri(icon)}" alt="">{label}</a>'
        for label, url, icon in FOOTER_LINKS
    )
    st.html(
        '<footer class="dm-footer"><div class="dm-brand">'
        f'<img src="data:image/png;base64,{logo}" alt="DM Ad Astra logo">'
        '<div class="dm-name">Darrell Mortalla<span>Independent AI Engineering</span></div>'
        f'</div><nav class="dm-links" aria-label="Author links">{links}</nav></footer>'
    )


def _header() -> None:
    """Brand artwork and product identity, from fixed values only."""
    st.html(STYLE)
    st.image(
        str(ASSETS / "brand-header.png"),
        width="stretch",
        output_format="PNG",
        alt="DM AI Engineering. Enterprise AI/ML and Agentic Systems. "
        "Reliability, Safety, Observability.",
    )
    st.html(
        '<p class="dm-eyebrow">AI Operations Automation &middot; '
        "Human-Governed Agents</p>"
    )
    st.title(TITLE)


def _overview() -> None:
    """What the platform does and what it is built with."""
    st.html(
        '<p class="dm-byline">Triage, plan and execute operational incidents with '
        "bounded agents, exact-plan human approval, independent verification and a "
        "complete audit trail.</p>"
    )
    st.html(
        '<div class="dm-tech"><p class="dm-label">Platform technologies</p>'
        '<ul class="dm-chips">'
        + "".join(f"<li>{name}</li>" for name in TECHNOLOGIES)
        + "</ul></div>"
    )


def _footer() -> None:
    """Academic attribution and author signature, outside all tab content."""
    st.divider()
    st.caption(
        "Developed from Techademy AI Engineering program requirements. "
        "Independent implementation, engineering enhancements, and deployment."
    )
    brand_footer()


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
    submitted = False
    try:
        if read_error is not None:
            raise read_error
        if not isinstance(displayed, ApprovalRequestView):
            raise ApiError(409, "review_required")
        submitted = True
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
        # A lost, unreadable or 5xx answer does not say whether the server
        # applied the decision. Never retry it; the human reconciles.
        unknown = (
            not error.status or error.status >= 500 or error.code == "invalid_response"
        )
        if not unknown:
            message = _refusal(error)
        elif submitted:
            message = (
                "Decision outcome is unknown; it may already have been applied. "
                "Use Refresh and review the workflow and audit before deciding again."
            )
        else:
            message = (
                "No decision was submitted: the approval request could not be read. "
                "Use Refresh and review the workflow before deciding."
            )
        st.session_state["flash"] = ("error", message)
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


def _demo_controls(session: HostedSession) -> None:
    """Public demonstration only: disclosure, incident intake, and reset."""
    st.warning(
        "Public demonstration: every incident, identity, tool and target system is "
        "simulated, and the agents use a scripted deterministic model. Choosing an "
        "identity is not sign-in or authentication. Your session is private and "
        "temporary.",
        icon=":material/science:",
    )
    with st.expander("How to try it", expanded=True):
        st.markdown(
            "1. Submit a synthetic incident; agents triage it, add cited context "
            "and plan, then policy requires approval.\n"
            "2. As **vera (simulated viewer)**, open the **Approval** tab and try to "
            "approve: the server refuses.\n"
            "3. Switch to **avery (simulated approver)** and approve the same plan.\n"
            "4. Read the **Verification**, **Timeline** and **Audit** tabs."
        )
    with st.container(border=True):
        choices = {i.scenario_id: i for i in session.incidents()}
        if choices:
            picked = st.selectbox(
                "Synthetic incident",
                list(choices),
                format_func=lambda value: choices[value].title,
                key="incident",
            )
            st.caption(choices[picked].expectation)
        else:
            picked = None
            st.caption("All incidents were submitted. Reset to start again.")
        submit, reset = st.columns(2)
        if submit.button(
            "Submit incident", key="submit", type="primary", disabled=picked is None
        ):
            workflow_id = session.submit(str(picked))
            st.session_state["selected-workflow"] = workflow_id
            # Set the selector's own value: clearing it leaves the browser
            # showing, and then resending, the previously opened workflow.
            st.session_state["workflow"] = workflow_id
            st.session_state["flash"] = (
                "ok",
                "The simulated monitoring source submitted the incident.",
            )
            st.rerun()
        if reset.button("Reset my session", key="reset"):
            session.close()
            st.session_state.clear()
            st.rerun()


def _console() -> None:
    """Session controls, mode banner, workflow lists and the selected workflow."""
    # The mode banner stays directly under the title; it is filled once the
    # server has answered for the identity chosen below.
    banner = st.empty()
    _overview()
    if HOSTED is not None:
        _demo_controls(HOSTED)
    base_url = os.environ.get("TRACK2_API_URL", "http://127.0.0.1:8765")
    controls = st.container(border=True)
    with controls:
        picker, action = st.columns([3, 1], vertical_alignment="bottom")
        handle = picker.selectbox(
            "Sign in as (local fixture identity)"
            if HOSTED is None
            else "Act as (simulated identity, not authentication)",
            HANDLES,
            format_func=lambda value: (
                value if HOSTED is None else HOSTED_IDENTITIES[value]
            ),
            key="identity",
        )
        action.button(
            "Refresh", key="refresh", icon=":material/refresh:", width="stretch"
        )
    audience = os.environ.get("TRACK2_API_AUDIENCE", "")
    client = (
        HOSTED.client(handle)
        if HOSTED is not None
        else ApiClient(
            base_url,
            handle,
            headers_provider=metadata_id_token_provider(audience) if audience else None,
        )
    )
    me: Me | None = None
    try:
        me = client.me()
    except ApiError as error:
        with banner:
            _banner(None)
        if error.status == 429:
            st.info(
                "Rate limit reached for this identity. Wait a minute, then Refresh."
            )
        st.error(_refusal(error) if error.status else "The API is not reachable.")
        return
    assert me is not None
    with banner:
        _banner(me.mode)
    controls.caption(f"{me.principal_id} · {me.kind} · {me.tenant_id}")
    flash = st.session_state.pop("flash", None)
    if flash is not None:
        (st.success if flash[0] == "ok" else st.error)(flash[1])
    try:
        _, workflows = client.list_workflows()
    except ApiError as error:
        st.error(_refusal(error))
        return

    def row(workflow_id: str, status: str) -> dict[str, str]:
        base = {"workflow": workflow_id, "status": status}
        return (
            base if HOSTED is None else {"incident": HOSTED.title(workflow_id), **base}
        )

    def label(workflow_id: str) -> str:
        # No status here: a selector can keep showing an earlier label after the
        # state changes. Status is read fresh in the tables and the detail view.
        title = "" if HOSTED is None else HOSTED.title(workflow_id)
        return f"{title} · {workflow_id}" if title else workflow_id

    left, right = st.columns(2)
    with left:
        st.markdown("### Workflows")
        st.dataframe(
            [row(w.workflow_id, w.status) for w in workflows],
            hide_index=True,
        )
    queue = [w for w in workflows if w.status in (AWAITING, AWAITING_COMPENSATION)]
    with right:
        st.markdown("### Approval queue")
        st.dataframe(
            [row(w.workflow_id, w.status) for w in queue],
            hide_index=True,
        )
    if not workflows:
        st.caption("No workflows are visible to this identity.")
        if HOSTED is not None:
            st.caption("Submit a synthetic incident above to create one.")
        return
    by_id = {w.workflow_id: w for w in workflows}
    workflow_ids = list(by_id)
    # Widget state is discarded when an unreachable-API render omits it.
    # Keep the selection separately, and restore only from this caller's list.
    previous = st.session_state.get("selected-workflow")
    if st.session_state.get("workflow") not in workflow_ids:
        st.session_state["workflow"] = (
            previous if previous in workflow_ids else workflow_ids[0]
        )
    choice = st.selectbox(
        "Open workflow",
        workflow_ids,
        format_func=label,
        key="workflow",
    )
    st.session_state["selected-workflow"] = choice
    selected = by_id[choice]
    _workflow_view(client, selected.workflow_id, selected.status)


def main() -> None:
    """Render the reviewer and operator console."""
    st.set_page_config(
        page_title=TITLE, page_icon=str(ASSETS / "favicon.png"), layout="wide"
    )
    _header()
    _console()
    _footer()


main()
