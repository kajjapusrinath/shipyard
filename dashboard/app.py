"""Shipyard Approval Dashboard & Audit Viewer (Streamlit)."""

from __future__ import annotations

import os
from typing import Any

import httpx
import streamlit as st

API_BASE = os.getenv("SHIPYARD_API_BASE_URL", "http://127.0.0.1:8000").rstrip("/")
API_TOKEN = os.getenv("SHIPYARD_API_AUTH_TOKEN", "")
RAW_USERS = os.getenv("SHIPYARD_DASHBOARD_USERS", "admin:change-me-admin")


def _parse_users(raw: str) -> dict[str, str]:
    users: dict[str, str] = {}
    for entry in raw.split(","):
        if ":" in entry:
            u, p = entry.split(":", 1)
            users[u.strip()] = p.strip()
    return users


def _headers() -> dict[str, str]:
    return {"Authorization": f"Bearer {API_TOKEN}"} if API_TOKEN else {}


def _api_get(path: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
    with httpx.Client(timeout=15.0) as client:
        resp = client.get(f"{API_BASE}{path}", params=params, headers=_headers())
        resp.raise_for_status()
        return resp.json()


def _api_post(path: str, payload: dict[str, Any]) -> dict[str, Any]:
    with httpx.Client(timeout=20.0) as client:
        resp = client.post(f"{API_BASE}{path}", json=payload, headers=_headers())
        resp.raise_for_status()
        return resp.json()


st.set_page_config(page_title="Shipyard Dashboard", layout="wide")

users = _parse_users(RAW_USERS)
if "authenticated_user" not in st.session_state:
    st.session_state.authenticated_user = None

# ------------------------------------------------------------------
# Simple Login Gate (records who approved / rejected)
# ------------------------------------------------------------------
if not st.session_state.authenticated_user:
    st.title("Shipyard Approval Dashboard")
    st.caption("Sign in to inspect traces, review policy decisions, and approve Tier 1 merges.")
    with st.form("login_form"):
        username = st.text_input("Username")
        password = st.text_input("Password", type="password")
        submitted = st.form_submit_button("Sign in")
    if submitted:
        if username in users and users[username] == password:
            st.session_state.authenticated_user = username
            st.rerun()
        else:
            st.error("Invalid username or password.")
    st.stop()

current_user: str = st.session_state.authenticated_user
col_title, col_user = st.columns([5, 1])
with col_title:
    st.title("Shipyard DevOps Dashboard")
    st.caption("Policy-gated multi-agent CI/CD triage & PR review — `LLM proposes, code decides`")
with col_user:
    st.markdown(f"**Signed in:** `{current_user}`")
    if st.button("Sign out"):
        st.session_state.authenticated_user = None
        st.rerun()

tab_approvals, tab_activity, tab_trace, tab_policy = st.tabs(
    ["Approval Queue", "Activity Feed", "PR Trace", "Active Policy (Read-Only)"]
)

# ------------------------------------------------------------------
# Tab 1: Approval Queue
# ------------------------------------------------------------------
with tab_approvals:
    st.subheader("Pending Human Approvals")
    status_filter = st.selectbox("Filter status", ["pending", "all", "approved", "rejected", "refused_stale", "stale"])
    try:
        data = _api_get("/api/approvals", params={"status": status_filter})
        items = data.get("items", [])
        if not items:
            st.info(f"No approvals with status `{status_filter}`.")
        for item in items:
            with st.container(border=True):
                c1, c2 = st.columns([3, 1])
                with c1:
                    st.markdown(
                        f"### PR #{item['pr_number']} — {item.get('title') or '(untitled)'}\n"
                        f"**Repo:** `{item['repo']}` · **SHA:** `{item['head_sha'][:8]}` · "
                        f"**Rule:** `{item['rule_id']}` · **Status:** `{item['status']}`"
                    )
                    st.write(item.get("reason", ""))
                    if item.get("decided_by"):
                        st.caption(
                            f"Decided by `{item['decided_by']}` at `{item.get('decided_at')}`: {item.get('decision_note', '')}"
                        )
                with c2:
                    if item["status"] == "pending":
                        note = st.text_input("Note / reason", key=f"note_{item['id']}")
                        if st.button("Approve & Merge", key=f"approve_{item['id']}", type="primary"):
                            res = _api_post(
                                f"/api/approvals/{item['id']}/approve",
                                {"approver": current_user, "note": note},
                            )
                            if res.get("ok"):
                                st.success(res.get("message", "Approved."))
                            else:
                                st.error(res.get("message", "Approval refused."))
                            st.rerun()
                        if st.button("Reject", key=f"reject_{item['id']}"):
                            res = _api_post(
                                f"/api/approvals/{item['id']}/reject",
                                {"reviewer": current_user, "reason": note or "Rejected in dashboard"},
                            )
                            st.warning(res.get("message", "Rejected."))
                            st.rerun()
    except Exception as exc:
        st.error(f"Could not reach Shipyard API at `{API_BASE}`: {exc}")

# ------------------------------------------------------------------
# Tab 2: Activity Feed
# ------------------------------------------------------------------
with tab_activity:
    st.subheader("Recent Audit Activity")
    limit = st.slider("Events to show", 10, 200, 50)
    try:
        items = _api_get("/api/activity", params={"limit": limit}).get("items", [])
        if not items:
            st.info("No audit events recorded yet.")
        else:
            st.dataframe(
                [
                    {
                        "time": it.get("created_at"),
                        "category": it.get("category"),
                        "pr": it.get("pr_number"),
                        "sha": (it.get("head_sha") or "")[:8],
                        "delivery": it.get("delivery_id"),
                        "message": it.get("message"),
                    }
                    for it in items
                ],
                use_container_width=True,
                hide_index=True,
            )
    except Exception as exc:
        st.error(f"Error loading activity: {exc}")

# ------------------------------------------------------------------
# Tab 3: PR Trace
# ------------------------------------------------------------------
with tab_trace:
    st.subheader("Pull Request Full Trace")
    pr_num = st.number_input("PR Number", min_value=1, step=1, value=1)
    if st.button("Load Trace"):
        try:
            trace = _api_get(f"/api/prs/{int(pr_num)}")
            c1, c2 = st.columns(2)
            with c1:
                st.markdown("#### Deliveries")
                st.json(trace.get("deliveries", []))
                st.markdown("#### Agent Runs (Model / Tokens / Latency)")
                st.json(trace.get("agent_runs", []))
                st.markdown("#### Approvals")
                st.json(trace.get("approvals", []))
            with c2:
                st.markdown("#### Commits (Per-SHA State)")
                st.json(trace.get("commits", []))
                st.markdown("#### Policy Decisions")
                st.json(trace.get("policy_decisions", []))
                st.markdown("#### Executions")
                st.json(trace.get("executions", []))
        except Exception as exc:
            st.error(f"Error loading PR trace: {exc}")

# ------------------------------------------------------------------
# Tab 4: Active Policy (Read-Only)
# ------------------------------------------------------------------
with tab_policy:
    st.subheader("Active Policy (Loaded from Default Branch)")
    try:
        policy_resp = _api_get("/api/policy")
        if policy_resp.get("loaded"):
            st.success(f"Loaded from `{policy_resp['repo']}@{policy_resp['ref']}`")
            st.code(policy_resp.get("raw_yaml", ""), language="yaml")
        else:
            st.warning(policy_resp.get("message") or policy_resp.get("error") or "Policy not loaded.")
    except Exception as exc:
        st.error(f"Error loading policy: {exc}")
