"""Streamlit Community Cloud entry point for the public demonstration.

DETERMINISTIC — SIMULATED TARGET SYSTEM — NOT A LIVE PROVIDER. NOT PRODUCTION.

Runs the accepted reviewer UI (``ui/app.py``) with a private, in-process
deterministic runtime per visitor session. No secrets, keys, or network
services are used. See ``docs/DEPLOYMENT_GUIDE.md``.
"""

import os
import runpy
import sys
from pathlib import Path

import streamlit as st

ROOT = Path(__file__).resolve().parents[1]
# The host installs cloud/requirements.txt only; the project is not installed.
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))

from track2.hosted_demo import (
    HostingRefused,
    SessionPool,
    default_root,
    require_deterministic,
)

SESSION_KEY = "hosted-session"


@st.cache_resource
def _pool() -> SessionPool:
    # Process-wide on purpose: it only counts and releases sessions.
    return SessionPool(default_root(os.environ))


def main() -> None:
    try:
        require_deterministic(os.environ)
        session = st.session_state.get(SESSION_KEY)
        if session is None or session.closed or session.expired():
            if session is not None:
                session.close()
                st.session_state.clear()
                st.session_state["flash"] = (
                    "error",
                    "Your demonstration session expired; a new one was started.",
                )
            session = _pool().create()
            st.session_state[SESSION_KEY] = session
    except HostingRefused as refused:
        st.error(
            "The demonstration is at capacity. Please try again in a few minutes."
            if refused.reason == "capacity"
            else "Refused: this public demonstration runs in deterministic mode only."
        )
        st.stop()
    session.touch()
    runpy.run_path(
        str(ROOT / "ui" / "app.py"),
        init_globals={"HOSTED_SESSION": session},
        run_name="__main__",
    )


main()
