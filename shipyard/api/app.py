"""FastAPI server for GitHub webhooks and the Shipyard approval dashboard."""

from __future__ import annotations

import json
import uuid
from typing import Any

from fastapi import BackgroundTasks, FastAPI, Header, HTTPException, Query, Request
from pydantic import BaseModel

from shipyard.audit.db import AuditDB
from shipyard.config import Settings
from shipyard.events.store import EventStore
from shipyard.github.webhook import verify_signature
from shipyard.pipeline import ShipyardPipeline
from shipyard.policy.loader import load_policy_from_yaml
from shipyard.policy.output_filter import mask_data


class ApproveRequest(BaseModel):
    approver: str
    note: str = ""


class RejectRequest(BaseModel):
    reviewer: str
    reason: str


def _check_optional_auth(authorization: str | None, expected_token: str) -> None:
    if not expected_token:
        return
    if not authorization or authorization != f"Bearer {expected_token}":
        raise HTTPException(status_code=401, detail="Invalid or missing API bearer token.")


def create_app(
    settings: Settings | None = None,
    *,
    pipeline: ShipyardPipeline | None = None,
) -> FastAPI:
    """Create and configure the FastAPI application (supports test injection)."""
    cfg = settings or Settings()
    db = pipeline.db if pipeline is not None else AuditDB(cfg.shipyard_db_path)
    store = EventStore(cfg.shipyard_events_dir)

    app = FastAPI(
        title="Shipyard API",
        version="0.1.0",
        description="Multi-agent DevOps automation: signature-verified webhooks, policy engine & approval API.",
    )
    app.state.settings = cfg
    app.state.db = db
    app.state.store = store
    app.state.pipeline = pipeline

    def get_pipeline() -> ShipyardPipeline:
        if app.state.pipeline is None:
            app.state.pipeline = ShipyardPipeline(cfg)
            app.state.db = app.state.pipeline.db
        return app.state.pipeline

    @app.get("/health")
    def health() -> dict[str, Any]:
        return {"status": "ok", "dry_run": cfg.shipyard_dry_run}

    @app.post("/webhooks/github", status_code=202)
    async def github_webhook(
        request: Request,
        background_tasks: BackgroundTasks,
        x_github_event: str = Header(default="", alias="X-GitHub-Event"),
        x_github_delivery: str = Header(default="", alias="X-GitHub-Delivery"),
        x_hub_signature_256: str | None = Header(default=None, alias="X-Hub-Signature-256"),
    ) -> dict[str, Any]:
        # 1. Verify HMAC-SHA256 signature against RAW bytes BEFORE parsing or storing anything
        raw_body = await request.body()
        if not verify_signature(raw_body, x_hub_signature_256, cfg.github_webhook_secret):
            raise HTTPException(status_code=401, detail="Invalid or missing X-Hub-Signature-256.")

        delivery_id = x_github_delivery or f"no-delivery-{uuid.uuid4().hex}"

        # 2. Check delivery deduplication before recording/queueing
        if db.has_delivery(delivery_id):
            return {"status": "duplicate", "delivery_id": delivery_id}

        # 3. Parse JSON safely after authentication succeeds
        try:
            payload = json.loads(raw_body.decode("utf-8"))
        except json.JSONDecodeError as exc:
            raise HTTPException(status_code=400, detail=f"Invalid JSON payload: {exc}") from exc

        # 4. Handle ping quickly
        if x_github_event == "ping":
            return {"status": "pong", "delivery_id": delivery_id}

        # 5. Record raw payload for replay & Assignment 4 evaluation
        store.save(
            delivery_id,
            x_github_event,
            payload,
            headers={
                "X-GitHub-Event": x_github_event,
                "X-GitHub-Delivery": delivery_id,
            },
        )

        # 6. Process asynchronously and return 202 immediately (respecting GitHub's 10s timeout)
        pipe = get_pipeline()
        background_tasks.add_task(pipe.handle_event, x_github_event, delivery_id, payload)
        return {
            "status": "accepted",
            "delivery_id": delivery_id,
            "event": x_github_event,
        }

    # ------------------------------------------------------------------
    # Dashboard API Endpoints
    # ------------------------------------------------------------------

    @app.get("/api/activity")
    def api_activity(limit: int = Query(default=50, ge=1, le=500)) -> dict[str, Any]:
        return mask_data({"items": db.get_activity(limit=limit)})

    @app.get("/api/prs/{number}")
    def api_pr_trace(number: int, repo: str | None = Query(default=None)) -> dict[str, Any]:
        target_repo = repo or (cfg.shipyard_default_repo or None)
        return mask_data(db.get_pr_trace(number, repo=target_repo))

    @app.get("/api/approvals")
    def api_approvals(status: str | None = Query(default="pending")) -> dict[str, Any]:
        query_status = None if status == "all" else status
        return mask_data({"items": db.list_approvals(status=query_status)})

    @app.post("/api/approvals/{approval_id}/approve")
    def api_approve(
        approval_id: int,
        body: ApproveRequest,
        authorization: str | None = Header(default=None, alias="Authorization"),
    ) -> dict[str, Any]:
        _check_optional_auth(authorization, cfg.shipyard_api_auth_token)
        pipe = get_pipeline()
        try:
            res = pipe.executor.approve_pending_merge(
                approval_id,
                approver=body.approver,
                note=body.note,
                installation_id=cfg.github_installation_id,
            )
            return mask_data(res)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

    @app.post("/api/approvals/{approval_id}/reject")
    def api_reject(
        approval_id: int,
        body: RejectRequest,
        authorization: str | None = Header(default=None, alias="Authorization"),
    ) -> dict[str, Any]:
        _check_optional_auth(authorization, cfg.shipyard_api_auth_token)
        pipe = get_pipeline()
        try:
            res = pipe.executor.reject_pending_merge(
                approval_id,
                reviewer=body.reviewer,
                reason=body.reason,
            )
            return mask_data(res)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

    @app.get("/api/policy")
    def api_policy(repo: str | None = Query(default=None)) -> dict[str, Any]:
        target_repo = repo or cfg.shipyard_default_repo
        if not target_repo:
            return {
                "repo": "",
                "ref": cfg.shipyard_default_branch,
                "loaded": False,
                "message": "No target repo configured (SHIPYARD_DEFAULT_REPO).",
            }
        try:
            pipe = get_pipeline()
            raw = pipe.read_client.get_file_content(
                target_repo,
                ".shipyard/policy.yaml",
                ref=cfg.shipyard_default_branch,
                installation_id=cfg.github_installation_id,
            )
            if not raw:
                return {
                    "repo": target_repo,
                    "ref": cfg.shipyard_default_branch,
                    "loaded": False,
                    "message": ".shipyard/policy.yaml not found on default branch.",
                }
            policy = load_policy_from_yaml(raw)
            return {
                "repo": target_repo,
                "ref": cfg.shipyard_default_branch,
                "loaded": True,
                "policy": policy.model_dump(),
                "raw_yaml": raw,
            }
        except Exception as exc:
            return {
                "repo": target_repo,
                "ref": cfg.shipyard_default_branch,
                "loaded": False,
                "error": str(exc),
            }

    return app


app = create_app()
