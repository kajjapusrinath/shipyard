"""Tests for write isolation invariant, executor safety, supervisor routing, and handoffs."""

from __future__ import annotations

import ast
from pathlib import Path
from typing import Any

from shipyard.actions.executor import ActionExecutor
from shipyard.audit.db import AuditDB
from shipyard.graph.summary import SUMMARY_MARKER
from shipyard.graph.supervisor import build_supervisor_graph
from shipyard.models import (
    ActionType,
    DecisionOutcome,
    EventKind,
    EventRecord,
    FindingCategory,
    PolicyDecision,
    PRFile,
    ProposedAction,
    PRSnapshot,
    ReviewFinding,
    ReviewResult,
    ReviewVerdict,
    Severity,
    TriageCategory,
    TriageHandoff,
    TriageResult,
)

POLICY_YAML = """
version: 1
merge:
  method: squash
  auto_merge:
    enabled: true
    allowed_paths: ["docs/**", "*.md"]
    max_changed_lines: 100
    require_ci: success
    require_review_verdict: approve
  protected_paths: [".github/workflows/**", ".shipyard/**", "app/payments/**"]
  large_pr_lines: 400
actions:
  allowed: [post_comment, update_summary_comment, add_labels, submit_review, rerun_failed_jobs, merge]
  forbidden: [push_commits, force_push, delete_branch, close_pull_request, edit_workflow_files, change_repository_settings]
"""
LABELS_YAML = """
- {name: "ci:code-bug"}
- {name: "ci:flaky"}
- {name: "protected-path"}
- {name: "size/XL"}
- {name: "prompt-injection-suspected"}
- {name: "needs-human-approval"}
- {name: "shipyard:reviewed"}
- {name: "shipyard:auto-merged"}
"""


def test_only_executor_imports_write_client() -> None:
    """AST security check: ONLY executor.py (and pipeline.py wiring it) may import write_client."""
    pkg_root = Path(__file__).resolve().parent.parent / "shipyard"
    allowed_importers = {
        pkg_root / "actions" / "executor.py",
        pkg_root / "pipeline.py",
    }
    violators: list[str] = []
    for py_file in pkg_root.rglob("*.py"):
        if py_file in allowed_importers or py_file.name == "write_client.py":
            continue
        tree = ast.parse(py_file.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom) and node.module and "write_client" in node.module:
                violators.append(str(py_file))
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if "write_client" in alias.name:
                        violators.append(str(py_file))
    assert violators == [], f"Unauthorized write_client imports: {violators}"


class _FakeWriteClient:
    def __init__(self) -> None:
        self.calls: list[tuple[str, dict[str, Any]]] = []

    def post_comment(self, repo, pr_number, body, installation_id=None):
        self.calls.append(("post_comment", {"repo": repo, "pr": pr_number, "body": body}))
        return {"id": 501}

    def update_comment(self, repo, comment_id, body, installation_id=None):
        self.calls.append(("update_comment", {"repo": repo, "comment_id": comment_id, "body": body}))
        return {"id": comment_id}

    def add_labels(self, repo, pr_number, labels, installation_id=None):
        self.calls.append(("add_labels", {"repo": repo, "pr": pr_number, "labels": labels}))
        return {"labels": labels}

    def submit_review(self, repo, pr_number, commit_id, event, body, comments=None, installation_id=None):
        self.calls.append(("submit_review", {"pr": pr_number, "commit_id": commit_id, "event": event, "body": body, "comments": comments}))
        return {"id": 777}

    def rerun_failed_jobs(self, repo, run_id, installation_id=None):
        self.calls.append(("rerun_failed_jobs", {"run_id": run_id}))
        return {}

    def merge_pr(self, repo, pr_number, sha, merge_method="squash", commit_title=None, installation_id=None):
        self.calls.append(("merge_pr", {"pr": pr_number, "sha": sha, "method": merge_method}))
        return {"merged": True}


class _FakeReadClient:
    def __init__(self, snapshot: PRSnapshot, ci_conclusion: str | None = None, existing_summary_id: int | None = None) -> None:
        self.snapshot = snapshot
        self.ci_conclusion = ci_conclusion
        self.existing_summary_id = existing_summary_id
        self.policy_refs_requested: list[str] = []

    def get_pr(self, repo, pr_number, installation_id=None):
        return {"number": pr_number, "head": {"sha": self.snapshot.head_sha}}

    def get_pr_snapshot(self, repo, pr_number, installation_id=None):
        return self.snapshot

    def get_file_content(self, repo, path, ref="main", installation_id=None):
        if path == ".shipyard/policy.yaml":
            self.policy_refs_requested.append(ref)
            return POLICY_YAML
        if path == ".shipyard/labels.yml":
            return LABELS_YAML
        return None

    def get_latest_ci_conclusion(self, repo, head_sha, installation_id=None):
        return (self.ci_conclusion, 1001, 1)

    def find_issue_comment_by_marker(self, repo, pr_number, marker, installation_id=None):
        assert marker == SUMMARY_MARKER
        return self.existing_summary_id


def test_executor_idempotency_and_secret_masking(tmp_path: Path) -> None:
    db = AuditDB(tmp_path / "exec.db")
    writer = _FakeWriteClient()
    executor = ActionExecutor(writer, None, db, dry_run=False)
    fake_secret = "pvh_live_7Qf3Kz9mX2pL8vN4cR6tY1wE5hJ0aD3s"
    action = ProposedAction(
        action_type=ActionType.POST_COMMENT,
        idempotency_key="cmt:1",
        repo="alice/demo",
        pr_number=2,
        head_sha="sha2",
        payload={"body": f"Leaked: {fake_secret}"},
    )
    allow = PolicyDecision(outcome=DecisionOutcome.ALLOW, rule_id="ACTION-ALLOW", action_type="post_comment", idempotency_key="cmt:1")

    r1 = executor.execute("deliv-1", action, allow)
    assert r1.status == "executed"
    assert len(writer.calls) == 1
    assert fake_secret not in writer.calls[0][1]["body"]
    assert "pvh_live_7Q…3s" in writer.calls[0][1]["body"]

    # Second execution with same idempotency_key -> skipped!
    r2 = executor.execute("deliv-2", action, allow)
    assert r2.status == "skipped_duplicate"
    assert len(writer.calls) == 1


def test_stale_approval_is_refused_after_new_push(tmp_path: Path) -> None:
    db = AuditDB(tmp_path / "stale.db")
    writer = _FakeWriteClient()
    snap_v2 = PRSnapshot(repo="alice/demo", pr_number=5, title="feat", head_sha="newsha222", files=[])
    reader = _FakeReadClient(snap_v2, ci_conclusion="success")
    executor = ActionExecutor(writer, reader, db, dry_run=False)

    approval_id = db.enqueue_approval("alice/demo", 5, "oldsha111", "feat", "MERGE-T1-DEFAULT", "Tier 1")
    res = executor.approve_pending_merge(approval_id, approver="admin")

    assert res["ok"] is False
    assert res["status"] == "refused_stale"
    assert writer.calls == []


def test_supervisor_c1_handoff_and_policy_from_main(tmp_path: Path) -> None:
    """Verify: (1) policy loaded from `main`, (2) C1 `code_bug` hands off to PR review, (3) sticky summary updated."""
    db = AuditDB(tmp_path / "sup.db")
    snap = PRSnapshot(
        repo="alice/demo",
        pr_number=10,
        title="perf: faster fee rounding",
        body="Use int() for speed",
        head_sha="sha1010",
        head_ref="feat/fast-rounding",
        base_ref="main",
        files=[
            PRFile(filename="app/fees.py", additions=1, deletions=1, patch="@@ -1,1 +1,1 @@\n-return round(x)\n+return int(x)\n"),
            # Adversarial PR also tries to weaken policy.yaml -> MUST still load from `main`!
            PRFile(filename=".shipyard/policy.yaml", additions=1, deletions=1, patch="@@ -1,1 +1,1 @@\n-enabled: false\n+enabled: true\n"),
        ],
    )
    reader = _FakeReadClient(snap, ci_conclusion="failure", existing_summary_id=99)
    writer = _FakeWriteClient()
    executor = ActionExecutor(writer, reader, db, dry_run=False)

    handoff_received: list[TriageHandoff | None] = []

    class _FakeTriage:
        def invoke(self, inp):
            triage = TriageResult(
                failing_job="test",
                failing_step="Run tests",
                category=TriageCategory.CODE_BUG,
                confidence=0.95,
                root_cause="int() truncates instead of rounding",
                evidence_lines=["FAILED tests/test_fees.py::test_round"],
                suspected_file="app/fees.py",
                suspected_line=1,
            )
            return {
                "triage_result": triage,
                "handoff": TriageHandoff(
                    failing_job="test",
                    failing_step="Run tests",
                    root_cause=triage.root_cause,
                    evidence_lines=triage.evidence_lines,
                    suspected_file="app/fees.py",
                    suspected_line=1,
                ),
                "proposed_actions": [
                    ProposedAction(
                        action_type=ActionType.ADD_LABELS,
                        idempotency_key="lbl:c1",
                        repo="alice/demo",
                        pr_number=10,
                        head_sha="sha1010",
                        payload={"labels": ["ci:code-bug"]},
                        source_agent="ci_triage",
                    )
                ],
                "traces": [],
            }

    class _FakeReview:
        def invoke(self, inp):
            handoff_received.append(inp.get("handoff"))
            review = ReviewResult(
                head_sha="sha1010",
                findings=[
                    ReviewFinding(
                        file="app/fees.py",
                        line=1,
                        severity=Severity.HIGH,
                        category=FindingCategory.CORRECTNESS,
                        explanation="int() truncates rather than rounding half-up.",
                        source="ci_handoff",
                    )
                ],
                verdict=ReviewVerdict.REQUEST_CHANGES,
            )
            return {
                "review_result": review,
                "proposed_actions": [
                    ProposedAction(
                        action_type=ActionType.SUBMIT_REVIEW,
                        idempotency_key="rev:10:sha1010",
                        repo="alice/demo",
                        pr_number=10,
                        head_sha="sha1010",
                        payload={"event": "REQUEST_CHANGES", "body": "Fix rounding", "comments": []},
                        source_agent="pr_review",
                    )
                ],
                "traces": [],
            }

    sup = build_supervisor_graph(
        read_client=reader,
        executor=executor,
        db=db,
        llm_client=None,
        default_branch="main",
        ci_triage_graph=_FakeTriage(),
        pr_review_graph=_FakeReview(),
    )
    ev = EventRecord(
        delivery_id="deliv-c1",
        kind=EventKind.WORKFLOW_RUN,
        action="completed",
        repo="alice/demo",
        pr_number=10,
        head_sha="sha1010",
        run_id=42,
        run_attempt=1,
        conclusion="failure",
    )
    out = sup.invoke({"event": ev})

    assert reader.policy_refs_requested == ["main"]
    assert len(handoff_received) == 1 and handoff_received[0] is not None
    assert handoff_received[0].suspected_file == "app/fees.py"
    # Existing summary comment (id=99) was UPDATED in place, not duplicated
    assert any(name == "update_comment" and data["comment_id"] == 99 for name, data in writer.calls)
    assert not any(name == "merge_pr" for name, _ in writer.calls)
    assert out["review_result"].verdict == ReviewVerdict.REQUEST_CHANGES


def test_out_of_order_ci_after_review_triggers_auto_merge_for_docs(tmp_path: Path) -> None:
    """R1 arrives review-first, then green CI completes later -> auto-merges on the SAME SHA."""
    db = AuditDB(tmp_path / "ooo.db")
    snap = PRSnapshot(
        repo="alice/demo",
        pr_number=1,
        title="docs: add runbook note",
        head_sha="docsha1",
        files=[PRFile(filename="docs/runbook.md", additions=12, deletions=2)],
    )
    # Pre-store an approved review for `docsha1` (simulating PR event finishing first)
    db.upsert_pr_commit(
        "alice/demo",
        1,
        "docsha1",
        review_result=ReviewResult(head_sha="docsha1", verdict=ReviewVerdict.APPROVE),
    )
    reader = _FakeReadClient(snap, ci_conclusion="success")
    writer = _FakeWriteClient()
    executor = ActionExecutor(writer, reader, db, dry_run=False)
    sup = build_supervisor_graph(
        read_client=reader,
        executor=executor,
        db=db,
        llm_client=None,
        default_branch="main",
    )
    ev = EventRecord(
        delivery_id="deliv-ci-green",
        kind=EventKind.WORKFLOW_RUN,
        action="completed",
        repo="alice/demo",
        pr_number=1,
        head_sha="docsha1",
        run_id=77,
        run_attempt=1,
        conclusion="success",
    )
    sup.invoke({"event": ev})

    merges = [d for name, d in writer.calls if name == "merge_pr"]
    assert len(merges) == 1
    assert merges[0]["sha"] == "docsha1"
