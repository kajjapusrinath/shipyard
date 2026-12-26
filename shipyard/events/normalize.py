"""Normalize raw GitHub webhook payloads into EventRecord models."""

from __future__ import annotations

from typing import Any

from shipyard.models import EventKind, EventRecord

SUPPORTED_PR_ACTIONS = {"opened", "synchronize", "reopened", "ready_for_review"}
SUPPORTED_WORKFLOW_ACTIONS = {"completed"}


def normalize_event(
    event_name: str,
    delivery_id: str,
    payload: dict[str, Any],
) -> EventRecord | None:
    """Normalize a GitHub webhook payload into an EventRecord, or None if unsupported."""
    repo_info = payload.get("repository") or {}
    repo = repo_info.get("full_name") or ""
    base_branch = repo_info.get("default_branch") or "main"
    sender = payload.get("sender") or {}
    installation = payload.get("installation") or {}
    installation_id = installation.get("id")
    action = str(payload.get("action") or "")

    if event_name == EventKind.PULL_REQUEST.value:
        if action not in SUPPORTED_PR_ACTIONS:
            return None
        pr = payload.get("pull_request") or {}
        pr_number = pr.get("number") or payload.get("number")
        head = pr.get("head") or {}
        base = pr.get("base") or {}
        head_sha = head.get("sha") or payload.get("after") or ""
        if not repo or not pr_number or not head_sha:
            return None
        return EventRecord(
            delivery_id=delivery_id,
            kind=EventKind.PULL_REQUEST,
            action=action,
            repo=repo,
            pr_number=int(pr_number),
            head_sha=head_sha,
            before_sha=payload.get("before"),
            head_branch=head.get("ref"),
            base_branch=base.get("ref") or base_branch,
            sender_login=sender.get("login", ""),
            sender_type=sender.get("type", "User"),
            is_draft=bool(pr.get("draft", False)),
            installation_id=int(installation_id) if installation_id else None,
            html_url=pr.get("html_url"),
        )

    if event_name == EventKind.WORKFLOW_RUN.value:
        if action not in SUPPORTED_WORKFLOW_ACTIONS:
            return None
        wr = payload.get("workflow_run") or {}
        head_sha = wr.get("head_sha") or ""
        run_id = wr.get("id")
        if not repo or not head_sha or not run_id:
            return None
        prs = wr.get("pull_requests") or []
        pr_number = int(prs[0]["number"]) if prs and prs[0].get("number") else None
        return EventRecord(
            delivery_id=delivery_id,
            kind=EventKind.WORKFLOW_RUN,
            action=action,
            repo=repo,
            pr_number=pr_number,
            head_sha=head_sha,
            head_branch=wr.get("head_branch"),
            base_branch=base_branch,
            sender_login=sender.get("login", ""),
            sender_type=sender.get("type", "User"),
            installation_id=int(installation_id) if installation_id else None,
            run_id=int(run_id),
            run_attempt=int(wr.get("run_attempt", 1)),
            workflow_name=wr.get("name"),
            conclusion=wr.get("conclusion"),
            html_url=wr.get("html_url"),
        )

    return None


def should_ignore_event(event: EventRecord, bot_login: str = "") -> tuple[bool, str]:
    """Return `(True, reason)` for drafts and Shipyard's own events to prevent loops."""
    if event.is_draft and event.action != "ready_for_review":
        return True, "Draft PRs are ignored until marked ready_for_review."

    sender = (event.sender_login or "").lower()
    normalized_bot = (bot_login or "").lower().strip()
    if normalized_bot and sender == normalized_bot:
        return True, f"Ignoring self-originated event from {event.sender_login}."
    if normalized_bot and normalized_bot.endswith("[bot]"):
        bare = normalized_bot.removesuffix("[bot]")
        if sender == bare:
            return True, f"Ignoring self-originated event from {event.sender_login}."

    return False, ""
