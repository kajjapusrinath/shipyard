"""Shared `handle_event()` pipeline invoked by both FastAPI webhooks and the CLI."""

from __future__ import annotations

import logging
from typing import Any

from shipyard.actions.executor import ActionExecutor
from shipyard.agents.llm import LLMClient
from shipyard.audit.db import AuditDB
from shipyard.config import Settings, load_models_config
from shipyard.events.normalize import normalize_event, should_ignore_event
from shipyard.github.auth import GitHubAuth
from shipyard.github.read_client import GitHubReadClient
from shipyard.github.write_client import GitHubWriteClient
from shipyard.graph.supervisor import build_supervisor_graph

logger = logging.getLogger(__name__)


class ShipyardPipeline:
    """Wires auth, read/write clients, LLM config, audit DB, executor, and LangGraph supervisor."""

    def __init__(self, settings: Settings, *, dry_run: bool | None = None) -> None:
        self.settings = settings
        self.dry_run = settings.shipyard_dry_run if dry_run is None else dry_run
        self.db = AuditDB(settings.shipyard_db_path)
        self.models_config = load_models_config(settings.shipyard_models_config)
        self.llm_client = LLMClient(self.models_config)

        self.auth = GitHubAuth(settings)
        self.read_client = GitHubReadClient(self.auth, api_url=settings.github_api_url)
        # Write client is instantiated ONLY to hand to ActionExecutor
        write_client = None if self.dry_run else GitHubWriteClient(self.auth, api_url=settings.github_api_url)
        self.executor = ActionExecutor(
            write_client=write_client,
            read_client=self.read_client,
            db=self.db,
            dry_run=self.dry_run,
        )
        self.supervisor = build_supervisor_graph(
            read_client=self.read_client,
            executor=self.executor,
            db=self.db,
            llm_client=self.llm_client,
            default_branch=settings.shipyard_default_branch,
            workflow_owner=settings.shipyard_workflow_owner,
        )

    def handle_event(
        self,
        event_name: str,
        delivery_id: str,
        payload: dict[str, Any],
        *,
        skip_dedupe: bool = False,
    ) -> dict[str, Any]:
        """Process a single GitHub event end-to-end (shared webhook + CLI entrypoint)."""
        event = normalize_event(event_name, delivery_id, payload)
        if event is None:
            return {"status": "ignored", "reason": f"Unsupported event/action: {event_name}:{payload.get('action')}"}

        ignore, reason = should_ignore_event(event, bot_login=self.settings.github_bot_login)
        if ignore:
            self.db.log_audit(
                "event_ignored",
                reason,
                delivery_id=delivery_id,
                repo=event.repo,
                pr_number=event.pr_number,
                head_sha=event.head_sha,
            )
            return {"status": "ignored", "reason": reason}

        if not skip_dedupe:
            inserted = self.db.record_delivery(event, status="processing")
            if not inserted:
                self.db.log_audit(
                    "delivery_duplicate",
                    f"Duplicate delivery {delivery_id} skipped.",
                    delivery_id=delivery_id,
                    repo=event.repo,
                    pr_number=event.pr_number,
                    head_sha=event.head_sha,
                )
                return {"status": "duplicate", "delivery_id": delivery_id}

        self.db.log_audit(
            "event_received",
            f"Processing {event.kind.value}.{event.action} for PR#{event.pr_number} ({event.head_sha[:8]})",
            delivery_id=delivery_id,
            repo=event.repo,
            pr_number=event.pr_number,
            head_sha=event.head_sha,
            data={"run_id": event.run_id, "conclusion": event.conclusion, "dry_run": self.dry_run},
        )

        try:
            final_state = self.supervisor.invoke({"event": event})
            self.db.update_delivery_status(delivery_id, "completed")
            return {
                "status": "completed",
                "delivery_id": delivery_id,
                "pr_number": final_state.get("event", event).pr_number,
                "head_sha": event.head_sha,
                "error": final_state.get("error"),
                "decisions": [d.model_dump() for d in final_state.get("policy_decisions") or []],
                "executions": [e.model_dump() for e in final_state.get("executions") or []],
                "summary_comment": final_state.get("summary_comment", ""),
            }
        except Exception as exc:
            self.db.update_delivery_status(delivery_id, "failed")
            self.db.log_audit(
                "event_failed",
                f"Pipeline error: {exc}",
                delivery_id=delivery_id,
                repo=event.repo,
                pr_number=event.pr_number,
                head_sha=event.head_sha,
            )
            logger.exception("Failed handling event %s (%s)", delivery_id, event_name)
            return {"status": "failed", "delivery_id": delivery_id, "error": str(exc)}
