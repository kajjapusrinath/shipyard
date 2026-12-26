"""Tests for HMAC-SHA256 webhook verification and FastAPI `/webhooks/github` security."""

from __future__ import annotations

import json
from pathlib import Path

from fastapi.testclient import TestClient

from shipyard.api.app import create_app
from shipyard.config import Settings
from shipyard.events.normalize import normalize_event, should_ignore_event
from shipyard.github.webhook import compute_signature, verify_signature


def test_verify_signature_valid() -> None:
    body = b'{"action":"opened"}'
    sig = compute_signature(body, "super-secret")
    assert verify_signature(body, sig, "super-secret") is True


def test_verify_signature_rejects_wrong_missing_and_tampered() -> None:
    body = b'{"action":"opened"}'
    sig = compute_signature(body, "super-secret")
    assert verify_signature(body, None, "super-secret") is False
    assert verify_signature(body, "", "super-secret") is False
    assert verify_signature(body, "sha1=deadbeef", "super-secret") is False
    assert verify_signature(body, sig, "different-secret") is False
    assert verify_signature(b'{"action":"closed"}', sig, "super-secret") is False
    assert verify_signature(body, sig, "") is False


def test_webhook_endpoint_returns_401_before_parsing_or_storing(tmp_path: Path) -> None:
    events_dir = tmp_path / "events"
    db_path = tmp_path / "test.db"
    settings = Settings(
        github_webhook_secret="my-webhook-secret",
        shipyard_events_dir=str(events_dir),
        shipyard_db_path=str(db_path),
        shipyard_dry_run=True,
    )
    app = create_app(settings)
    client = TestClient(app)

    # Deliberately invalid JSON + wrong signature -> MUST return 401 (not 400!)
    resp = client.post(
        "/webhooks/github",
        content=b"{not-json",
        headers={
            "X-GitHub-Event": "pull_request",
            "X-GitHub-Delivery": "forged-1",
            "X-Hub-Signature-256": "sha256=badsignature",
        },
    )
    assert resp.status_code == 401
    assert list(events_dir.glob("*.json")) == []

    # Missing signature -> 401
    resp2 = client.post(
        "/webhooks/github",
        content=b'{"action":"opened"}',
        headers={"X-GitHub-Event": "pull_request", "X-GitHub-Delivery": "forged-2"},
    )
    assert resp2.status_code == 401
    assert list(events_dir.glob("*.json")) == []


def test_webhook_endpoint_accepts_valid_records_and_dedupes(tmp_path: Path) -> None:
    events_dir = tmp_path / "events"
    db_path = tmp_path / "test.db"
    settings = Settings(
        github_webhook_secret="my-webhook-secret",
        shipyard_events_dir=str(events_dir),
        shipyard_db_path=str(db_path),
        shipyard_dry_run=True,
    )

    class _StubPipeline:
        def __init__(self, db):
            self.db = db
            self.calls: list[tuple[str, str]] = []

        def handle_event(self, event_name: str, delivery_id: str, payload: dict):
            self.calls.append((event_name, delivery_id))
            ev = normalize_event(event_name, delivery_id, payload)
            assert ev is not None
            self.db.record_delivery(ev, status="completed")
            return {"status": "completed"}

    app = create_app(settings)
    stub = _StubPipeline(app.state.db)
    app.state.pipeline = stub
    client = TestClient(app)

    payload = {
        "action": "opened",
        "number": 7,
        "pull_request": {
            "number": 7,
            "draft": False,
            "head": {"sha": "abc1234567890", "ref": "feat/x"},
            "base": {"ref": "main"},
        },
        "repository": {"full_name": "alice/demo", "default_branch": "main"},
        "sender": {"login": "alice", "type": "User"},
    }
    raw = json.dumps(payload).encode("utf-8")
    sig = compute_signature(raw, "my-webhook-secret")
    headers = {
        "X-GitHub-Event": "pull_request",
        "X-GitHub-Delivery": "deliv-100",
        "X-Hub-Signature-256": sig,
        "Content-Type": "application/json",
    }

    r1 = client.post("/webhooks/github", content=raw, headers=headers)
    assert r1.status_code == 202
    assert r1.json()["status"] == "accepted"
    assert (events_dir / "deliv-100.json").exists()
    assert stub.calls == [("pull_request", "deliv-100")]

    # Redelivered webhook -> skipped as duplicate!
    r2 = client.post("/webhooks/github", content=raw, headers=headers)
    assert r2.status_code == 202
    assert r2.json()["status"] == "duplicate"
    assert stub.calls == [("pull_request", "deliv-100")]


def test_ignore_drafts_and_self_events() -> None:
    draft_payload = {
        "action": "opened",
        "number": 1,
        "pull_request": {
            "number": 1,
            "draft": True,
            "head": {"sha": "aaa"},
            "base": {"ref": "main"},
        },
        "repository": {"full_name": "alice/demo"},
        "sender": {"login": "alice"},
    }
    ev_draft = normalize_event("pull_request", "d1", draft_payload)
    assert ev_draft is not None
    assert should_ignore_event(ev_draft, bot_login="shipyard-bot[bot]")[0] is True

    bot_payload = {
        "action": "synchronize",
        "number": 2,
        "pull_request": {
            "number": 2,
            "draft": False,
            "head": {"sha": "bbb"},
            "base": {"ref": "main"},
        },
        "repository": {"full_name": "alice/demo"},
        "sender": {"login": "shipyard-bot[bot]"},
    }
    ev_bot = normalize_event("pull_request", "d2", bot_payload)
    assert ev_bot is not None
    assert should_ignore_event(ev_bot, bot_login="shipyard-bot[bot]")[0] is True
