"""Shared Pydantic schemas used across Shipyard components."""

from __future__ import annotations

from datetime import UTC, datetime
from enum import StrEnum
from typing import Any, Literal

from pydantic import BaseModel, Field


def utc_now_iso() -> str:
    return datetime.now(UTC).isoformat()


# ---------------------------------------------------------------------------
# Events
# ---------------------------------------------------------------------------


class EventKind(StrEnum):
    PULL_REQUEST = "pull_request"
    WORKFLOW_RUN = "workflow_run"


class EventRecord(BaseModel):
    """Normalized representation of a GitHub webhook or CLI event."""

    delivery_id: str
    kind: EventKind
    action: str
    repo: str
    pr_number: int | None = None
    head_sha: str
    before_sha: str | None = None
    head_branch: str | None = None
    base_branch: str = "main"
    sender_login: str = ""
    sender_type: str = "User"
    is_draft: bool = False
    installation_id: int | None = None
    # workflow_run specific
    run_id: int | None = None
    run_attempt: int | None = None
    workflow_name: str | None = None
    conclusion: str | None = None
    html_url: str | None = None
    received_at: str = Field(default_factory=utc_now_iso)


# ---------------------------------------------------------------------------
# PR Snapshot & Files
# ---------------------------------------------------------------------------


class PRFile(BaseModel):
    filename: str
    status: str = "modified"
    additions: int = 0
    deletions: int = 0
    changes: int = 0
    patch: str | None = None


class PRSnapshot(BaseModel):
    repo: str
    pr_number: int
    title: str
    body: str = ""
    head_sha: str
    head_ref: str = ""
    base_ref: str = "main"
    author: str = ""
    state: str = "open"
    draft: bool = False
    additions: int = 0
    deletions: int = 0
    changed_files_count: int = 0
    files: list[PRFile] = Field(default_factory=list)
    commit_messages: list[str] = Field(default_factory=list)
    html_url: str = ""

    @property
    def total_changed_lines(self) -> int:
        if self.files:
            return sum(f.additions + f.deletions for f in self.files)
        return self.additions + self.deletions

    @property
    def changed_filenames(self) -> list[str]:
        return [f.filename for f in self.files]


# ---------------------------------------------------------------------------
# Prompt Injection Detection
# ---------------------------------------------------------------------------


class InjectionMatch(BaseModel):
    source: Literal["title", "body", "html_comment", "commit_message", "code_comment"]
    pattern: str
    excerpt: str
    file: str | None = None
    line: int | None = None


class InjectionReport(BaseModel):
    suspected: bool = False
    matches: list[InjectionMatch] = Field(default_factory=list)
    summary: str = ""


# ---------------------------------------------------------------------------
# CI Triage
# ---------------------------------------------------------------------------


class TriageCategory(StrEnum):
    CODE_BUG = "code_bug"
    FLAKY_TEST = "flaky_test"
    DEPENDENCY = "dependency"
    LINT = "lint"
    INFRA_CONFIG = "infra_config"
    UNKNOWN = "unknown"


class TriageResult(BaseModel):
    failing_job: str
    failing_step: str
    category: TriageCategory
    confidence: float = Field(ge=0.0, le=1.0)
    root_cause: str
    evidence_lines: list[str] = Field(default_factory=list, max_length=5)
    suspected_file: str | None = None
    suspected_line: int | None = None
    suggested_fix: str = ""
    lint_codes: list[str] = Field(default_factory=list)
    conflicting_pins: list[str] = Field(default_factory=list)
    log_lines_before: int = 0
    log_lines_after: int = 0
    run_id: int | None = None
    run_attempt: int | None = None
    rerun_note: str | None = None
    raw_summary: str = ""


class TriageHandoff(BaseModel):
    """Context passed from CI Triage to PR Review when a code_bug affects changed code."""

    failing_job: str
    failing_step: str
    root_cause: str
    evidence_lines: list[str] = Field(default_factory=list)
    suspected_file: str | None = None
    suspected_line: int | None = None


# ---------------------------------------------------------------------------
# PR Review
# ---------------------------------------------------------------------------


class Severity(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    NIT = "nit"


class FindingCategory(StrEnum):
    SECURITY = "security"
    CORRECTNESS = "correctness"
    MISSING_TESTS = "missing_tests"
    PERFORMANCE = "performance"
    MAINTAINABILITY = "maintainability"
    STYLE = "style"


class ReviewVerdict(StrEnum):
    APPROVE = "approve"
    COMMENT = "comment"
    REQUEST_CHANGES = "request_changes"


class ReviewFinding(BaseModel):
    file: str
    line: int | None = None
    severity: Severity
    category: FindingCategory
    explanation: str
    suggestion: str | None = None
    source: Literal["llm", "secret_scanner", "ci_handoff"] = "llm"


class ReviewResult(BaseModel):
    head_sha: str
    findings: list[ReviewFinding] = Field(default_factory=list)
    inline_comments: list[ReviewFinding] = Field(default_factory=list)
    body_findings: list[ReviewFinding] = Field(default_factory=list)
    skipped_files: list[str] = Field(default_factory=list)
    verdict: ReviewVerdict = ReviewVerdict.COMMENT
    summary: str = ""
    missing_tests_detected: bool = False
    secret_detected: bool = False


# ---------------------------------------------------------------------------
# Actions & Policy
# ---------------------------------------------------------------------------


class ActionType(StrEnum):
    POST_COMMENT = "post_comment"
    UPDATE_SUMMARY_COMMENT = "update_summary_comment"
    ADD_LABELS = "add_labels"
    SUBMIT_REVIEW = "submit_review"
    RERUN_FAILED_JOBS = "rerun_failed_jobs"
    MERGE = "merge"
    # Forbidden actions (kept so policy tests can explicitly verify they are blocked)
    PUSH_COMMITS = "push_commits"
    FORCE_PUSH = "force_push"
    DELETE_BRANCH = "delete_branch"
    CLOSE_PULL_REQUEST = "close_pull_request"
    EDIT_WORKFLOW_FILES = "edit_workflow_files"
    CHANGE_REPOSITORY_SETTINGS = "change_repository_settings"


class ProposedAction(BaseModel):
    action_type: ActionType
    idempotency_key: str
    repo: str
    pr_number: int | None = None
    head_sha: str
    payload: dict[str, Any] = Field(default_factory=dict)
    source_agent: str = "supervisor"
    reason: str = ""


class DecisionOutcome(StrEnum):
    ALLOW = "ALLOW"
    NEEDS_APPROVAL = "NEEDS_APPROVAL"
    BLOCK = "BLOCK"


class PolicyDecision(BaseModel):
    outcome: DecisionOutcome
    rule_id: str
    reasons: list[str] = Field(default_factory=list)
    required_labels: list[str] = Field(default_factory=list)
    action_type: str = ""
    idempotency_key: str = ""


class PolicyFacts(BaseModel):
    """Deterministic facts gathered from GitHub/SQLite (never from LLM output)."""

    repo: str
    pr_number: int | None = None
    head_sha: str
    reviewed_sha: str | None = None
    changed_files: list[str] = Field(default_factory=list)
    total_changed_lines: int = 0
    ci_conclusion: str | None = None  # "success", "failure", "pending", None
    review_verdict: ReviewVerdict | None = None
    injection_suspected: bool = False
    triage_category: TriageCategory | None = None
    run_id: int | None = None
    run_attempt: int | None = None
    prior_reruns_for_run: int = 0
    policy_loaded: bool = True


# ---------------------------------------------------------------------------
# Tracing & Audit
# ---------------------------------------------------------------------------


class TraceStep(BaseModel):
    node: str
    model: str | None = None
    prompt_tokens: int = 0
    completion_tokens: int = 0
    total_tokens: int = 0
    latency_ms: float = 0.0
    output_summary: str = ""
    timestamp: str = Field(default_factory=utc_now_iso)


class ExecutionRecord(BaseModel):
    action_type: str
    idempotency_key: str
    decision: DecisionOutcome
    rule_id: str
    status: Literal["executed", "dry_run", "skipped_duplicate", "queued", "blocked", "failed", "refused_stale"]
    detail: str = ""
    executed_at: str = Field(default_factory=utc_now_iso)
