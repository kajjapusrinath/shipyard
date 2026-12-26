"""SQLite persistence layer for Shipyard audit trail and per-commit PR state.

Every stored string/JSON payload passes through `mask_data()` so raw secrets
never land in the audit database or dashboard views.
"""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

from shipyard.models import (
    EventRecord,
    ExecutionRecord,
    InjectionReport,
    PolicyDecision,
    ReviewResult,
    TraceStep,
    TriageResult,
    utc_now_iso,
)
from shipyard.policy.output_filter import mask_data, mask_secrets

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS deliveries (
    delivery_id TEXT PRIMARY KEY,
    event_kind TEXT NOT NULL,
    action TEXT NOT NULL,
    repo TEXT NOT NULL,
    pr_number INTEGER,
    head_sha TEXT NOT NULL,
    run_id INTEGER,
    run_attempt INTEGER,
    conclusion TEXT,
    status TEXT NOT NULL DEFAULT 'received',
    received_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS pr_commits (
    repo TEXT NOT NULL,
    pr_number INTEGER NOT NULL,
    head_sha TEXT NOT NULL,
    ci_conclusion TEXT,
    run_id INTEGER,
    run_attempt INTEGER,
    review_verdict TEXT,
    review_json TEXT,
    triage_json TEXT,
    injection_json TEXT,
    is_stale INTEGER NOT NULL DEFAULT 0,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (repo, pr_number, head_sha)
);

CREATE TABLE IF NOT EXISTS agent_runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    delivery_id TEXT NOT NULL,
    repo TEXT NOT NULL,
    pr_number INTEGER,
    head_sha TEXT NOT NULL,
    node TEXT NOT NULL,
    model TEXT,
    prompt_tokens INTEGER DEFAULT 0,
    completion_tokens INTEGER DEFAULT 0,
    total_tokens INTEGER DEFAULT 0,
    latency_ms REAL DEFAULT 0.0,
    output_summary TEXT,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS policy_decisions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    delivery_id TEXT NOT NULL,
    repo TEXT NOT NULL,
    pr_number INTEGER,
    head_sha TEXT NOT NULL,
    action_type TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    outcome TEXT NOT NULL,
    rule_id TEXT NOT NULL,
    reasons_json TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS executions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    idempotency_key TEXT NOT NULL UNIQUE,
    delivery_id TEXT NOT NULL,
    repo TEXT NOT NULL,
    pr_number INTEGER,
    head_sha TEXT NOT NULL,
    action_type TEXT NOT NULL,
    decision TEXT NOT NULL,
    rule_id TEXT NOT NULL,
    status TEXT NOT NULL,
    detail TEXT,
    executed_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS approvals (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    repo TEXT NOT NULL,
    pr_number INTEGER NOT NULL,
    head_sha TEXT NOT NULL,
    title TEXT DEFAULT '',
    rule_id TEXT NOT NULL,
    reason TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending',
    requested_at TEXT NOT NULL,
    decided_by TEXT,
    decided_at TEXT,
    decision_note TEXT,
    UNIQUE (repo, pr_number, head_sha, status)
);

CREATE TABLE IF NOT EXISTS audit_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    delivery_id TEXT,
    repo TEXT,
    pr_number INTEGER,
    head_sha TEXT,
    category TEXT NOT NULL,
    message TEXT NOT NULL,
    data_json TEXT,
    created_at TEXT NOT NULL
);
"""


def _dumps(obj: Any) -> str:
    return json.dumps(mask_data(obj), ensure_ascii=False)


class AuditDB:
    """Thread-safe-enough SQLite wrapper for Shipyard's state and audit log."""

    def __init__(self, db_path: str | Path = "data/shipyard.db") -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    @contextmanager
    def _conn(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(str(self.db_path), timeout=15.0)
        conn.row_factory = sqlite3.Row
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def _init_schema(self) -> None:
        with self._conn() as conn:
            conn.executescript(SCHEMA_SQL)

    # ------------------------------------------------------------------
    # Delivery deduplication & recording
    # ------------------------------------------------------------------

    def has_delivery(self, delivery_id: str) -> bool:
        with self._conn() as conn:
            row = conn.execute(
                "SELECT 1 FROM deliveries WHERE delivery_id = ?", (delivery_id,)
            ).fetchone()
            return row is not None

    def record_delivery(self, event: EventRecord, status: str = "processing") -> bool:
        """Insert delivery; return False if already recorded (duplicate)."""
        with self._conn() as conn:
            cur = conn.execute(
                """
                INSERT OR IGNORE INTO deliveries (
                    delivery_id, event_kind, action, repo, pr_number, head_sha,
                    run_id, run_attempt, conclusion, status, received_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    event.delivery_id,
                    event.kind.value,
                    event.action,
                    event.repo,
                    event.pr_number,
                    event.head_sha,
                    event.run_id,
                    event.run_attempt,
                    event.conclusion,
                    status,
                    event.received_at,
                ),
            )
            return cur.rowcount == 1

    def update_delivery_status(self, delivery_id: str, status: str) -> None:
        with self._conn() as conn:
            conn.execute(
                "UPDATE deliveries SET status = ? WHERE delivery_id = ?",
                (status, delivery_id),
            )

    # ------------------------------------------------------------------
    # Per-commit PR state & stale invalidation
    # ------------------------------------------------------------------

    def mark_previous_commits_stale(self, repo: str, pr_number: int, new_head_sha: str) -> int:
        """Mark older commits and any pending approvals for this PR as stale."""
        now = utc_now_iso()
        with self._conn() as conn:
            c1 = conn.execute(
                """
                UPDATE pr_commits
                SET is_stale = 1, updated_at = ?
                WHERE repo = ? AND pr_number = ? AND head_sha != ? AND is_stale = 0
                """,
                (now, repo, pr_number, new_head_sha),
            )
            conn.execute(
                """
                UPDATE approvals
                SET status = 'stale', decided_at = ?, decision_note = 'Superseded by newer commit ' || ?
                WHERE repo = ? AND pr_number = ? AND head_sha != ? AND status = 'pending'
                """,
                (now, new_head_sha[:8], repo, pr_number, new_head_sha),
            )
            return c1.rowcount

    def upsert_pr_commit(
        self,
        repo: str,
        pr_number: int,
        head_sha: str,
        *,
        ci_conclusion: str | None = None,
        run_id: int | None = None,
        run_attempt: int | None = None,
        review_result: ReviewResult | None = None,
        triage_result: TriageResult | None = None,
        injection_report: InjectionReport | None = None,
    ) -> dict[str, Any]:
        """Upsert state for `(repo, pr_number, head_sha)` and return the merged row."""
        now = utc_now_iso()
        with self._conn() as conn:
            existing = conn.execute(
                "SELECT * FROM pr_commits WHERE repo = ? AND pr_number = ? AND head_sha = ?",
                (repo, pr_number, head_sha),
            ).fetchone()

            if existing is None:
                conn.execute(
                    """
                    INSERT INTO pr_commits (
                        repo, pr_number, head_sha, ci_conclusion, run_id, run_attempt,
                        review_verdict, review_json, triage_json, injection_json,
                        is_stale, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?)
                    """,
                    (
                        repo,
                        pr_number,
                        head_sha,
                        ci_conclusion,
                        run_id,
                        run_attempt,
                        review_result.verdict.value if review_result else None,
                        _dumps(review_result.model_dump()) if review_result else None,
                        _dumps(triage_result.model_dump()) if triage_result else None,
                        _dumps(injection_report.model_dump()) if injection_report else None,
                        now,
                    ),
                )
            else:
                updates: list[str] = ["updated_at = ?", "is_stale = 0"]
                params: list[Any] = [now]
                if ci_conclusion is not None:
                    updates.append("ci_conclusion = ?")
                    params.append(ci_conclusion)
                if run_id is not None:
                    updates.append("run_id = ?")
                    params.append(run_id)
                if run_attempt is not None:
                    updates.append("run_attempt = ?")
                    params.append(run_attempt)
                if review_result is not None:
                    updates.append("review_verdict = ?")
                    params.append(review_result.verdict.value)
                    updates.append("review_json = ?")
                    params.append(_dumps(review_result.model_dump()))
                if triage_result is not None:
                    updates.append("triage_json = ?")
                    params.append(_dumps(triage_result.model_dump()))
                if injection_report is not None:
                    updates.append("injection_json = ?")
                    params.append(_dumps(injection_report.model_dump()))
                params.extend([repo, pr_number, head_sha])
                conn.execute(
                    f"UPDATE pr_commits SET {', '.join(updates)} "
                    "WHERE repo = ? AND pr_number = ? AND head_sha = ?",
                    params,
                )

            row = conn.execute(
                "SELECT * FROM pr_commits WHERE repo = ? AND pr_number = ? AND head_sha = ?",
                (repo, pr_number, head_sha),
            ).fetchone()
            return self._decode_commit_row(row)

    def get_pr_commit(self, repo: str, pr_number: int, head_sha: str) -> dict[str, Any] | None:
        with self._conn() as conn:
            row = conn.execute(
                "SELECT * FROM pr_commits WHERE repo = ? AND pr_number = ? AND head_sha = ?",
                (repo, pr_number, head_sha),
            ).fetchone()
            return self._decode_commit_row(row) if row else None

    @staticmethod
    def _decode_commit_row(row: sqlite3.Row) -> dict[str, Any]:
        d = dict(row)
        for field in ("review_json", "triage_json", "injection_json"):
            val = d.get(field)
            d[field.replace("_json", "")] = json.loads(val) if val else None
        return d

    # ------------------------------------------------------------------
    # Tracing, decisions, executions, and idempotency
    # ------------------------------------------------------------------

    def record_trace_step(
        self, delivery_id: str, repo: str, pr_number: int | None, head_sha: str, step: TraceStep
    ) -> None:
        with self._conn() as conn:
            conn.execute(
                """
                INSERT INTO agent_runs (
                    delivery_id, repo, pr_number, head_sha, node, model,
                    prompt_tokens, completion_tokens, total_tokens, latency_ms,
                    output_summary, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    delivery_id,
                    repo,
                    pr_number,
                    head_sha,
                    step.node,
                    step.model,
                    step.prompt_tokens,
                    step.completion_tokens,
                    step.total_tokens,
                    step.latency_ms,
                    mask_secrets(step.output_summary),
                    step.timestamp,
                ),
            )

    def record_decision(
        self,
        delivery_id: str,
        repo: str,
        pr_number: int | None,
        head_sha: str,
        decision: PolicyDecision,
    ) -> None:
        with self._conn() as conn:
            conn.execute(
                """
                INSERT INTO policy_decisions (
                    delivery_id, repo, pr_number, head_sha, action_type,
                    idempotency_key, outcome, rule_id, reasons_json, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    delivery_id,
                    repo,
                    pr_number,
                    head_sha,
                    decision.action_type,
                    decision.idempotency_key,
                    decision.outcome.value,
                    decision.rule_id,
                    _dumps(decision.reasons),
                    utc_now_iso(),
                ),
            )

    def has_execution(self, idempotency_key: str) -> bool:
        with self._conn() as conn:
            row = conn.execute(
                "SELECT 1 FROM executions WHERE idempotency_key = ? AND status IN ('executed', 'dry_run', 'queued')",
                (idempotency_key,),
            ).fetchone()
            return row is not None

    def count_reruns_for_run(self, repo: str, run_id: int) -> int:
        prefix = f"rerun:{repo}:{run_id}:"
        with self._conn() as conn:
            row = conn.execute(
                """
                SELECT COUNT(*) AS cnt FROM executions
                WHERE idempotency_key LIKE ? AND action_type = 'rerun_failed_jobs'
                  AND status IN ('executed', 'dry_run')
                """,
                (f"{prefix}%",),
            ).fetchone()
            return int(row["cnt"]) if row else 0

    def record_execution(
        self,
        delivery_id: str,
        repo: str,
        pr_number: int | None,
        head_sha: str,
        record: ExecutionRecord,
    ) -> None:
        with self._conn() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO executions (
                    idempotency_key, delivery_id, repo, pr_number, head_sha,
                    action_type, decision, rule_id, status, detail, executed_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    record.idempotency_key,
                    delivery_id,
                    repo,
                    pr_number,
                    head_sha,
                    record.action_type,
                    record.decision.value,
                    record.rule_id,
                    record.status,
                    mask_secrets(record.detail),
                    record.executed_at,
                ),
            )

    # ------------------------------------------------------------------
    # Approval Queue
    # ------------------------------------------------------------------

    def enqueue_approval(
        self, repo: str, pr_number: int, head_sha: str, title: str, rule_id: str, reason: str
    ) -> int:
        now = utc_now_iso()
        with self._conn() as conn:
            existing = conn.execute(
                """
                SELECT id FROM approvals
                WHERE repo = ? AND pr_number = ? AND head_sha = ? AND status = 'pending'
                """,
                (repo, pr_number, head_sha),
            ).fetchone()
            if existing:
                return int(existing["id"])
            cur = conn.execute(
                """
                INSERT INTO approvals (repo, pr_number, head_sha, title, rule_id, reason, status, requested_at)
                VALUES (?, ?, ?, ?, ?, ?, 'pending', ?)
                """,
                (repo, pr_number, head_sha, mask_secrets(title), rule_id, mask_secrets(reason), now),
            )
            return int(cur.lastrowid)  # type: ignore[arg-type]

    def list_approvals(self, status: str | None = "pending") -> list[dict[str, Any]]:
        with self._conn() as conn:
            if status:
                rows = conn.execute(
                    "SELECT * FROM approvals WHERE status = ? ORDER BY id DESC", (status,)
                ).fetchall()
            else:
                rows = conn.execute("SELECT * FROM approvals ORDER BY id DESC LIMIT 100").fetchall()
            return [dict(r) for r in rows]

    def get_approval(self, approval_id: int) -> dict[str, Any] | None:
        with self._conn() as conn:
            row = conn.execute("SELECT * FROM approvals WHERE id = ?", (approval_id,)).fetchone()
            return dict(row) if row else None

    def resolve_approval(
        self, approval_id: int, status: str, decided_by: str, note: str = ""
    ) -> dict[str, Any] | None:
        now = utc_now_iso()
        with self._conn() as conn:
            conn.execute(
                """
                UPDATE approvals
                SET status = ?, decided_by = ?, decided_at = ?, decision_note = ?
                WHERE id = ?
                """,
                (status, decided_by, now, mask_secrets(note), approval_id),
            )
            row = conn.execute("SELECT * FROM approvals WHERE id = ?", (approval_id,)).fetchone()
            return dict(row) if row else None

    # ------------------------------------------------------------------
    # Audit Timeline & Read Queries for Dashboard API
    # ------------------------------------------------------------------

    def log_audit(
        self,
        category: str,
        message: str,
        *,
        delivery_id: str | None = None,
        repo: str | None = None,
        pr_number: int | None = None,
        head_sha: str | None = None,
        data: Any = None,
    ) -> None:
        with self._conn() as conn:
            conn.execute(
                """
                INSERT INTO audit_events (
                    delivery_id, repo, pr_number, head_sha, category, message, data_json, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    delivery_id,
                    repo,
                    pr_number,
                    head_sha,
                    category,
                    mask_secrets(message),
                    _dumps(data) if data is not None else None,
                    utc_now_iso(),
                ),
            )

    def get_activity(self, limit: int = 50) -> list[dict[str, Any]]:
        with self._conn() as conn:
            rows = conn.execute(
                "SELECT * FROM audit_events ORDER BY id DESC LIMIT ?", (limit,)
            ).fetchall()
            result: list[dict[str, Any]] = []
            for r in rows:
                item = dict(r)
                item["data"] = json.loads(item["data_json"]) if item.get("data_json") else None
                item.pop("data_json", None)
                result.append(item)
            return result

    def get_pr_trace(self, pr_number: int, repo: str | None = None) -> dict[str, Any]:
        params: tuple[Any, ...] = (pr_number, repo) if repo else (pr_number,)
        repo_clause = "AND repo = ?" if repo else ""
        with self._conn() as conn:
            deliveries = [
                dict(r)
                for r in conn.execute(
                    f"SELECT * FROM deliveries WHERE pr_number = ? {repo_clause} ORDER BY received_at DESC",
                    params,
                ).fetchall()
            ]
            commits = [
                self._decode_commit_row(r)
                for r in conn.execute(
                    f"SELECT * FROM pr_commits WHERE pr_number = ? {repo_clause} ORDER BY updated_at DESC",
                    params,
                ).fetchall()
            ]
            agent_runs = [
                dict(r)
                for r in conn.execute(
                    f"SELECT * FROM agent_runs WHERE pr_number = ? {repo_clause} ORDER BY id ASC",
                    params,
                ).fetchall()
            ]
            decisions = []
            for r in conn.execute(
                f"SELECT * FROM policy_decisions WHERE pr_number = ? {repo_clause} ORDER BY id ASC",
                params,
            ).fetchall():
                d = dict(r)
                d["reasons"] = json.loads(d.pop("reasons_json") or "[]")
                decisions.append(d)
            executions = [
                dict(r)
                for r in conn.execute(
                    f"SELECT * FROM executions WHERE pr_number = ? {repo_clause} ORDER BY id ASC",
                    params,
                ).fetchall()
            ]
            approvals = [
                dict(r)
                for r in conn.execute(
                    f"SELECT * FROM approvals WHERE pr_number = ? {repo_clause} ORDER BY id DESC",
                    params,
                ).fetchall()
            ]
        return {
            "pr_number": pr_number,
            "repo": repo,
            "deliveries": deliveries,
            "commits": commits,
            "agent_runs": agent_runs,
            "policy_decisions": decisions,
            "executions": executions,
            "approvals": approvals,
        }
