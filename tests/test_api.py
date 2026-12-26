"""Tests for Shipyard dashboard REST API endpoints."""

from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient

from shipyard.api.app import create_app
from shipyard.config import Settings
from shipyard.models import DecisionOutcome, ExecutionRecord


def test_dashboard_api_endpoints(tmp_path: Path) -> None:
    settings = Settings(
        github_webhook_secret="secret",
        shipyard_default_repo="alice/demo",
        shipyard_db_path=str(tmp_path / "api.db"),
        shipyard_events_dir=str(tmp_path / "events"),
        shipyard_dry_run=True,
    )
    app = create_app(settings)
    db = app.state.db
    db.log_audit("test_event", "Audit row with pvh_live_7Qf3Kz9mX2pL8vN4cR6tY1wE5hJ0aD3s", pr_number=12, head_sha="abc123")
    approval_id = db.enqueue_approval("alice/demo", 12, "abc123", "feat: add city filter", "MERGE-T1-DEFAULT", "Tier 1 PR")
    db.record_execution(
        "d-1",
        "alice/demo",
        12,
        "abc123",
        ExecutionRecord(
            action_type="submit_review",
            idempotency_key="rev:12:abc123",
            decision=DecisionOutcome.ALLOW,
            rule_id="REVIEW-ALLOW",
            status="dry_run",
            detail="ok",
        ),
    )

    client = TestClient(app)

    assert client.get("/health").status_code == 200

    act = client.get("/api/activity").json()["items"]
    assert len(act) == 1
    # Secrets masked in API output!
    assert "pvh_live_7Qf3Kz9mX2pL8vN4cR6tY1wE5hJ0aD3s" not in act[0]["message"]
    assert "pvh_live_7Q…3s" in act[0]["message"]

    trace = client.get("/api/prs/12").json()
    assert trace["pr_number"] == 12
    assert len(trace["executions"]) == 1
    assert len(trace["approvals"]) == 1

    pending = client.get("/api/approvals").json()["items"]
    assert len(pending) == 1
    assert pending[0]["id"] == approval_id

    # Reject endpoint works without hitting GitHub
    class _StubPipeline:
        def __init__(self, d):
            self.db = d
            from shipyard.actions.executor import ActionExecutor
            self.executor = ActionExecutor(None, None, d, dry_run=True)

    app.state.pipeline = _StubPipeline(db)
    rej = client.post(f"/api/approvals/{approval_id}/reject", json={"reviewer": "admin", "reason": "Needs rename"})
    assert rej.status_code == 200
    assert rej.json()["status"] == "rejected"
