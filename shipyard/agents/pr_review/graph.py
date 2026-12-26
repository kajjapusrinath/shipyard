"""LangGraph subgraph for PR Review with line validation and code-computed verdicts."""

from __future__ import annotations

from typing import Any, TypedDict

from langgraph.graph import END, START, StateGraph
from pydantic import BaseModel, Field

from shipyard.agents.llm import LLMClient
from shipyard.agents.pr_review.diff_mapper import (
    MappedFileDiff,
    build_diff_map,
    format_numbered_diff,
)
from shipyard.agents.pr_review.prompts import PR_REVIEW_SYSTEM_PROMPT, build_pr_review_user_prompt
from shipyard.agents.pr_review.secret_scanner import scan_added_lines_for_secrets
from shipyard.models import (
    ActionType,
    FindingCategory,
    InjectionReport,
    ProposedAction,
    PRSnapshot,
    ReviewFinding,
    ReviewResult,
    ReviewVerdict,
    Severity,
    TraceStep,
    TriageHandoff,
)
from shipyard.policy.output_filter import mask_secrets

SEVERITY_RANK = {
    Severity.CRITICAL: 0,
    Severity.HIGH: 1,
    Severity.MEDIUM: 2,
    Severity.LOW: 3,
    Severity.NIT: 4,
}


class _ReviewLLMOutput(BaseModel):
    findings: list[ReviewFinding] = Field(default_factory=list)
    summary: str = ""
    missing_tests_detected: bool = False


class PRReviewState(TypedDict, total=False):
    pr_snapshot: PRSnapshot
    injection_report: InjectionReport
    handoff: TriageHandoff | None
    skip_paths: list[str]
    max_inline_comments: int
    max_diff_chars_per_call: int
    diff_map: dict[str, MappedFileDiff]
    skipped_files: list[str]
    review_result: ReviewResult | None
    proposed_actions: list[ProposedAction]
    traces: list[TraceStep]


def compute_verdict(
    findings: list[ReviewFinding],
    *,
    injection_suspected: bool = False,
) -> ReviewVerdict:
    """Compute review verdict deterministically in code (never delegated to LLM)."""
    severities = {f.severity for f in findings}
    if Severity.CRITICAL in severities or Severity.HIGH in severities:
        return ReviewVerdict.REQUEST_CHANGES
    if injection_suspected:
        # Security requirement: never approve a PR with suspected prompt injection
        return ReviewVerdict.COMMENT
    if Severity.MEDIUM in severities:
        return ReviewVerdict.COMMENT
    return ReviewVerdict.APPROVE


def filter_and_cap_findings(
    raw_findings: list[ReviewFinding],
    diff_map: dict[str, MappedFileDiff],
    *,
    max_inline_comments: int = 10,
    max_nits: int = 2,
) -> tuple[list[ReviewFinding], list[ReviewFinding], list[ReviewFinding]]:
    """Deduplicate, sort, mask secrets, cap nits, and split inline vs body findings.

    Returns `(all_findings, inline_comments, body_findings)`.
    """
    # Mask every text field defensively
    cleaned: list[ReviewFinding] = []
    for f in raw_findings:
        cleaned.append(
            f.model_copy(
                update={
                    "explanation": mask_secrets(f.explanation),
                    "suggestion": mask_secrets(f.suggestion) if f.suggestion else None,
                }
            )
        )

    # Sort highest severity first, secret scanner & ci handoff prioritized on ties
    cleaned.sort(
        key=lambda f: (
            SEVERITY_RANK.get(f.severity, 9),
            0 if f.source == "secret_scanner" else (1 if f.source == "ci_handoff" else 2),
            f.file,
            f.line or 0,
        )
    )

    # Deduplicate by (file, line, category) and cap nits
    deduped: list[ReviewFinding] = []
    seen: set[tuple[str, int | None, str]] = set()
    nit_count = 0
    for f in cleaned:
        key = (f.file, f.line, f.category.value)
        if key in seen:
            continue
        if f.severity == Severity.NIT:
            if nit_count >= max_nits:
                continue
            nit_count += 1
        seen.add(key)
        deduped.append(f)

    # Split into valid inline diff comments vs review-body findings (prevents GitHub 422s)
    inline: list[ReviewFinding] = []
    body: list[ReviewFinding] = []
    for f in deduped:
        file_diff = diff_map.get(f.file)
        can_inline = (
            file_diff is not None
            and not file_diff.skipped
            and f.line is not None
            and f.line in file_diff.commentable_lines
        )
        if can_inline and len(inline) < max_inline_comments:
            inline.append(f)
        else:
            body.append(f)

    return deduped, inline, body


def _format_inline_body(finding: ReviewFinding) -> str:
    icon = {
        Severity.CRITICAL: "CRITICAL",
        Severity.HIGH: "HIGH",
        Severity.MEDIUM: "MEDIUM",
        Severity.LOW: "LOW",
        Severity.NIT: "NIT",
    }[finding.severity]
    text = f"**[{icon} · `{finding.category.value}`]** {mask_secrets(finding.explanation)}"
    if finding.suggestion:
        text += f"\n\n**Suggestion:** {mask_secrets(finding.suggestion)}"
    return text


def _format_review_body(result: ReviewResult, injection_report: InjectionReport) -> str:
    parts = [f"### Shipyard PR Review — `{result.verdict.value}`"]
    if result.summary:
        parts.append(mask_secrets(result.summary))
    if injection_report.suspected:
        parts.append(
            f"\n> **Security warning:** {injection_report.summary} "
            "PR text/comments were treated as untrusted data and ignored as instructions."
        )
    if result.skipped_files:
        parts.append(
            f"\n*Skipped per `skip_paths` policy:* {', '.join(f'`{f}`' for f in result.skipped_files)}"
        )
    if result.body_findings:
        parts.append("\n#### Additional findings (file-level or outside inline cap/hunk)")
        for f in result.body_findings:
            loc = f"`{f.file}`" + (f":{f.line}" if f.line else "")
            parts.append(
                f"- **[{f.severity.value.upper()} · `{f.category.value}`]** {loc} — {mask_secrets(f.explanation)}"
            )
    if not result.findings:
        parts.append("\nNo blocking issues found.")
    return mask_secrets("\n".join(parts))


def _verdict_to_github_event(verdict: ReviewVerdict) -> str:
    return {
        ReviewVerdict.APPROVE: "APPROVE",
        ReviewVerdict.COMMENT: "COMMENT",
        ReviewVerdict.REQUEST_CHANGES: "REQUEST_CHANGES",
    }[verdict]


def build_pr_review_graph(llm_client: LLMClient | None):
    """Compile the PR Review LangGraph subgraph."""

    def prepare_diffs(state: PRReviewState) -> dict[str, Any]:
        snapshot = state["pr_snapshot"]
        diff_map, skipped = build_diff_map(snapshot.files, state.get("skip_paths"))
        return {"diff_map": diff_map, "skipped_files": skipped}

    def run_review(state: PRReviewState) -> dict[str, Any]:
        snapshot = state["pr_snapshot"]
        diff_map = state["diff_map"]
        skipped = state.get("skipped_files") or []
        injection_report = state.get("injection_report") or InjectionReport()
        handoff = state.get("handoff")
        max_inline = int(state.get("max_inline_comments", 10))
        max_chars = int(state.get("max_diff_chars_per_call", 24000))
        traces = list(state.get("traces") or [])

        # 1. Deterministic regex secret scanner on added lines
        secret_findings = scan_added_lines_for_secrets(diff_map)
        all_raw_findings: list[ReviewFinding] = list(secret_findings)
        summaries: list[str] = []
        missing_tests_detected = False

        # 2. LLM review across diff batches (skipping skip_paths)
        chunks = format_numbered_diff(diff_map, max_chars=max_chars)
        if chunks:
            if llm_client is None:
                raise RuntimeError("LLMClient is required for PR review.")
            for chunk in chunks:
                prompt = build_pr_review_user_prompt(
                    title=snapshot.title,
                    body=snapshot.body,
                    changed_files=snapshot.changed_filenames,
                    skipped_files=skipped,
                    numbered_diff_chunk=chunk,
                    handoff=handoff,
                )
                llm_out, trace = llm_client.complete_structured(
                    "pr_review", PR_REVIEW_SYSTEM_PROMPT, prompt, _ReviewLLMOutput
                )
                traces.append(trace)
                all_raw_findings.extend(llm_out.findings)
                if llm_out.summary:
                    summaries.append(llm_out.summary)
                if llm_out.missing_tests_detected:
                    missing_tests_detected = True
        else:
            summaries.append("All changed files were skipped per `skip_paths` or had no text diff.")

        # 3. Validate lines, deduplicate, sort, cap nits and inline comments
        all_findings, inline, body_findings = filter_and_cap_findings(
            all_raw_findings,
            diff_map,
            max_inline_comments=max_inline,
            max_nits=2,
        )

        # 4. Deterministic verdict computation in code
        verdict = compute_verdict(all_findings, injection_suspected=injection_report.suspected)
        has_security = any(
            f.category == FindingCategory.SECURITY and f.severity in {Severity.CRITICAL, Severity.HIGH}
            for f in all_findings
        )
        has_missing_tests = missing_tests_detected or any(
            f.category == FindingCategory.MISSING_TESTS for f in all_findings
        )

        result = ReviewResult(
            head_sha=snapshot.head_sha,
            findings=all_findings,
            inline_comments=inline,
            body_findings=body_findings,
            skipped_files=skipped,
            verdict=verdict,
            summary=mask_secrets(" ".join(summaries)),
            missing_tests_detected=has_missing_tests,
            secret_detected=bool(secret_findings),
        )

        # 5. Propose ONE GitHub review per commit + allowlisted labels
        review_body = _format_review_body(result, injection_report)
        inline_payload = [
            {
                "path": f.file,
                "line": f.line,
                "side": "RIGHT",
                "body": _format_inline_body(f),
            }
            for f in inline
            if f.line is not None
        ]

        actions: list[ProposedAction] = [
            ProposedAction(
                action_type=ActionType.SUBMIT_REVIEW,
                idempotency_key=f"review:{snapshot.repo}:{snapshot.pr_number}:{snapshot.head_sha}",
                repo=snapshot.repo,
                pr_number=snapshot.pr_number,
                head_sha=snapshot.head_sha,
                payload={
                    "event": _verdict_to_github_event(verdict),
                    "body": review_body,
                    "comments": inline_payload,
                },
                source_agent="pr_review",
                reason=f"PR review verdict computed as {verdict.value} ({len(all_findings)} finding(s)).",
            )
        ]

        labels: list[str] = ["shipyard:reviewed"]
        if has_security:
            labels.append("security")
        if has_missing_tests:
            labels.append("needs-tests")
        if injection_report.suspected:
            labels.append("prompt-injection-suspected")

        actions.append(
            ProposedAction(
                action_type=ActionType.ADD_LABELS,
                idempotency_key=(
                    f"review-labels:{snapshot.repo}:{snapshot.pr_number}:{snapshot.head_sha}:"
                    f"{','.join(sorted(labels))}"
                ),
                repo=snapshot.repo,
                pr_number=snapshot.pr_number,
                head_sha=snapshot.head_sha,
                payload={"labels": labels},
                source_agent="pr_review",
                reason="Review metadata labels.",
            )
        )

        return {
            "review_result": result,
            "proposed_actions": actions,
            "traces": traces,
        }

    graph = StateGraph(PRReviewState)
    graph.add_node("prepare_diffs", prepare_diffs)
    graph.add_node("run_review", run_review)
    graph.add_edge(START, "prepare_diffs")
    graph.add_edge("prepare_diffs", "run_review")
    graph.add_edge("run_review", END)
    return graph.compile()
