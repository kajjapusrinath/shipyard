"""Sticky PR summary comment formatter."""

from __future__ import annotations

from shipyard.models import (
    InjectionReport,
    PolicyDecision,
    ReviewResult,
    TriageResult,
)
from shipyard.policy.output_filter import mask_secrets

SUMMARY_MARKER = "<!-- shipyard:summary -->"


def build_summary_comment(
    *,
    head_sha: str,
    ci_conclusion: str | None,
    triage_result: TriageResult | None,
    review_result: ReviewResult | None,
    injection_report: InjectionReport | None,
    merge_decision: PolicyDecision | None,
    rerun_confirmation: str | None = None,
    policy_loaded: bool = True,
) -> str:
    """Render the single sticky PR summary comment updated on every event."""
    lines: list[str] = [
        SUMMARY_MARKER,
        f"## Shipyard Status — commit `{head_sha[:8]}`",
        "",
    ]

    if not policy_loaded:
        lines.extend(
            [
                "> **Policy warning:** Could not load/validate `.shipyard/policy.yaml` from the default branch. "
                "Failing closed: all write actions except comments are blocked.",
                "",
            ]
        )

    # Injection alert
    if injection_report and injection_report.suspected:
        sources = ", ".join(sorted({m.source for m in injection_report.matches}))
        lines.extend(
            [
                f"> **Prompt injection suspected** (detected in: `{sources}`). "
                "Untrusted instructions were ignored, approval/merge are blocked, and `prompt-injection-suspected` is applied.",
                "",
            ]
        )

    # CI section
    ci_display = f"`{ci_conclusion}`" if ci_conclusion else "`pending / not yet run`"
    if rerun_confirmation:
        lines.append(f"**CI:** {ci_display} — {mask_secrets(rerun_confirmation)}")
    elif triage_result is not None:
        lines.append(
            f"**CI:** {ci_display} — triaged as `{triage_result.category.value}` "
            f"(confidence `{triage_result.confidence:.2f}`, job `{triage_result.failing_job}`, "
            f"step `{triage_result.failing_step}`, log {triage_result.log_lines_before}→{triage_result.log_lines_after} lines)"
        )
        lines.append(f"- **Root cause:** {mask_secrets(triage_result.root_cause)}")
        if triage_result.lint_codes:
            lines.append(f"- **Lint codes:** {', '.join(f'`{c}`' for c in triage_result.lint_codes)}")
        if triage_result.conflicting_pins:
            lines.append(
                f"- **Conflicting/bad pins:** {', '.join(f'`{p}`' for p in triage_result.conflicting_pins)}"
            )
        if triage_result.suggested_fix:
            lines.append(f"- **Suggested fix:** {mask_secrets(triage_result.suggested_fix)}")
        if triage_result.rerun_note:
            lines.append(f"- **Re-run:** {mask_secrets(triage_result.rerun_note)}")
    else:
        lines.append(f"**CI:** {ci_display}")

    # Review section
    if review_result is not None:
        lines.append(
            f"\n**PR Review:** `{review_result.verdict.value}` "
            f"({len(review_result.findings)} finding(s), {len(review_result.inline_comments)} inline)"
        )
        if review_result.summary:
            lines.append(f"- {mask_secrets(review_result.summary)}")
        if review_result.skipped_files:
            lines.append(
                f"- Skipped (`skip_paths`): {', '.join(f'`{f}`' for f in review_result.skipped_files)}"
            )
    else:
        lines.append("\n**PR Review:** `pending`")

    # Merge policy decision section
    if merge_decision is not None:
        reason_text = "; ".join(merge_decision.reasons)
        lines.append(
            f"\n**Merge Policy:** `{merge_decision.outcome.value}` (`{merge_decision.rule_id}`)"
        )
        lines.append(f"- {mask_secrets(reason_text)}")

        if merge_decision.outcome.value == "ALLOW":
            next_step = "Eligible for Tier 0 auto-merge (handled automatically by Shipyard)."
        elif merge_decision.outcome.value == "NEEDS_APPROVAL":
            next_step = "Human action required: review and approve/reject in the Shipyard Approval Dashboard."
        else:
            next_step = "Auto-merge blocked by policy. Resolve the issues above or merge manually if authorized."
        lines.append(f"\n**Next step:** {next_step}")
    else:
        lines.append("\n**Merge Policy:** Waiting for both CI result and PR review on this commit.")

    lines.append("\n---")
    lines.append("*Automated by Shipyard · deterministic policy engine (`LLM proposes, code decides`)*")
    return mask_secrets("\n".join(lines))
