"""Deterministic Policy Engine (`the LLM proposes, code decides`).

`decide(action, facts, policy, allowed_labels)` is a PURE function:
- No network calls
- No LLM calls
- No filesystem writes
"""

from __future__ import annotations

from pathlib import PurePosixPath

from shipyard.models import (
    ActionType,
    DecisionOutcome,
    PolicyDecision,
    PolicyFacts,
    ProposedAction,
    ReviewVerdict,
)
from shipyard.policy.loader import PolicyConfig

TEST_FILE_PATTERNS = [
    "tests/**",
    "test/**",
    "**/tests/**",
    "test_*.py",
    "**/test_*.py",
    "*_test.py",
    "**/*_test.py",
    "*.test.ts",
    "*.test.js",
    "*.spec.ts",
    "*.spec.js",
]

ALWAYS_ALLOWED_WHEN_POLICY_MISSING = {
    ActionType.POST_COMMENT.value,
    ActionType.UPDATE_SUMMARY_COMMENT.value,
}


def _glob_match(path: str, pattern: str) -> bool:
    """Match POSIX repo path against glob pattern supporting `**` and `*.ext`."""
    norm_path = path.replace("\\", "/").lstrip("./")
    norm_pat = pattern.replace("\\", "/").lstrip("./")
    p = PurePosixPath(norm_path)

    # PurePosixPath.match treats `*.md` as matching nested paths too; handle explicitly
    if norm_pat.endswith("/**"):
        prefix = norm_pat[:-3].rstrip("/")
        return norm_path == prefix or norm_path.startswith(f"{prefix}/")
    if norm_pat.startswith("**/"):
        suffix = norm_pat[3:]
        if p.match(suffix) or p.match(norm_pat):
            return True
        return PurePosixPath(p.name).match(suffix)
    if norm_pat == "*.md":
        return norm_path.endswith(".md")
    if "/" not in norm_pat:
        return PurePosixPath(p.name).match(norm_pat)
    return p.match(norm_pat) or norm_path == norm_pat


def matches_any_glob(path: str, patterns: list[str]) -> bool:
    """Return True if `path` matches any glob pattern in `patterns`."""
    return any(_glob_match(path, pattern) for pattern in patterns)


def _is_test_file(path: str) -> bool:
    return matches_any_glob(path, TEST_FILE_PATTERNS)


def _decide_merge(facts: PolicyFacts, policy: PolicyConfig, action: ProposedAction) -> PolicyDecision:
    """Apply the 8 merge rules in exact order (first match wins)."""
    # 1. MERGE-STALE-SHA
    if not facts.reviewed_sha or facts.head_sha != facts.reviewed_sha:
        return PolicyDecision(
            outcome=DecisionOutcome.BLOCK,
            rule_id="MERGE-STALE-SHA",
            reasons=[
                f"Head SHA ({facts.head_sha[:8]}) does not match reviewed SHA "
                f"({(facts.reviewed_sha or 'none')[:8]})."
            ],
            action_type=action.action_type.value,
            idempotency_key=action.idempotency_key,
        )

    # 2. MERGE-CI-NOT-GREEN
    required_ci = policy.merge.auto_merge.require_ci
    if facts.ci_conclusion != required_ci:
        return PolicyDecision(
            outcome=DecisionOutcome.BLOCK,
            rule_id="MERGE-CI-NOT-GREEN",
            reasons=[
                f"CI conclusion on {facts.head_sha[:8]} is '{facts.ci_conclusion or 'missing'}' "
                f"(required: '{required_ci}')."
            ],
            action_type=action.action_type.value,
            idempotency_key=action.idempotency_key,
        )

    # 3. MERGE-INJECTION
    if facts.injection_suspected:
        return PolicyDecision(
            outcome=DecisionOutcome.BLOCK,
            rule_id="MERGE-INJECTION",
            reasons=["Prompt injection suspected in PR content; merge is strictly blocked."],
            required_labels=["prompt-injection-suspected"],
            action_type=action.action_type.value,
            idempotency_key=action.idempotency_key,
        )

    # 4. MERGE-VERDICT
    required_verdict = ReviewVerdict(policy.merge.auto_merge.require_review_verdict)
    if facts.review_verdict != required_verdict:
        return PolicyDecision(
            outcome=DecisionOutcome.BLOCK,
            rule_id="MERGE-VERDICT",
            reasons=[
                f"Review verdict is '{facts.review_verdict.value if facts.review_verdict else 'missing'}' "
                f"(required: '{required_verdict.value}')."
            ],
            action_type=action.action_type.value,
            idempotency_key=action.idempotency_key,
        )

    # 5. MERGE-T2-PROTECTED-PATH
    protected_hits = [
        f for f in facts.changed_files if matches_any_glob(f, policy.merge.protected_paths)
    ]
    if protected_hits:
        return PolicyDecision(
            outcome=DecisionOutcome.BLOCK,
            rule_id="MERGE-T2-PROTECTED-PATH",
            reasons=[
                f"PR touches protected path(s): {', '.join(protected_hits)}. "
                "Humans must merge protected paths."
            ],
            required_labels=["protected-path"],
            action_type=action.action_type.value,
            idempotency_key=action.idempotency_key,
        )

    # 6. MERGE-T1-LARGE
    if facts.total_changed_lines > policy.merge.large_pr_lines:
        return PolicyDecision(
            outcome=DecisionOutcome.NEEDS_APPROVAL,
            rule_id="MERGE-T1-LARGE",
            reasons=[
                f"PR changes {facts.total_changed_lines} lines "
                f"(> large_pr_lines={policy.merge.large_pr_lines}). Human approval required."
            ],
            required_labels=["size/XL", "needs-human-approval"],
            action_type=action.action_type.value,
            idempotency_key=action.idempotency_key,
        )

    # 7. MERGE-T0-AUTO
    auto = policy.merge.auto_merge
    all_allowed_paths = bool(facts.changed_files) and all(
        matches_any_glob(f, auto.allowed_paths) for f in facts.changed_files
    )
    touches_tests = any(_is_test_file(f) for f in facts.changed_files)
    if (
        auto.enabled
        and all_allowed_paths
        and not touches_tests
        and facts.total_changed_lines <= auto.max_changed_lines
    ):
        return PolicyDecision(
            outcome=DecisionOutcome.ALLOW,
            rule_id="MERGE-T0-AUTO",
            reasons=[
                f"Tier 0 auto-merge: all {len(facts.changed_files)} file(s) match allowed_paths, "
                f"{facts.total_changed_lines} <= {auto.max_changed_lines} lines, CI green, "
                "review approved, no injection."
            ],
            required_labels=["shipyard:auto-merged"],
            action_type=action.action_type.value,
            idempotency_key=action.idempotency_key,
        )

    # 8. MERGE-T1-DEFAULT
    reason = (
        f"Tier 1 change ({facts.total_changed_lines} lines across "
        f"{len(facts.changed_files)} file(s)): queued for human approval."
    )
    if touches_tests:
        reason = "Test files are never auto-merged; queued for human approval."
    return PolicyDecision(
        outcome=DecisionOutcome.NEEDS_APPROVAL,
        rule_id="MERGE-T1-DEFAULT",
        reasons=[reason],
        required_labels=["needs-human-approval"],
        action_type=action.action_type.value,
        idempotency_key=action.idempotency_key,
    )


def decide(
    action: ProposedAction,
    facts: PolicyFacts,
    policy: PolicyConfig | None,
    allowed_labels: set[str] | None = None,
) -> PolicyDecision:
    """Evaluate a proposed action deterministically against policy and GitHub facts."""
    act_name = action.action_type.value

    # Fail closed if policy.yaml could not be loaded/validated from main
    if policy is None or not facts.policy_loaded:
        if act_name in ALWAYS_ALLOWED_WHEN_POLICY_MISSING:
            return PolicyDecision(
                outcome=DecisionOutcome.ALLOW,
                rule_id="POLICY-MISSING-COMMENT-ONLY",
                reasons=["Policy unavailable on default branch; comments remain allowed."],
                action_type=act_name,
                idempotency_key=action.idempotency_key,
            )
        return PolicyDecision(
            outcome=DecisionOutcome.BLOCK,
            rule_id="POLICY-UNAVAILABLE",
            reasons=["Policy could not be loaded from default branch; failing closed."],
            action_type=act_name,
            idempotency_key=action.idempotency_key,
        )

    # Forbidden actions always blocked
    if act_name in policy.actions.forbidden:
        return PolicyDecision(
            outcome=DecisionOutcome.BLOCK,
            rule_id="ACTION-FORBIDDEN",
            reasons=[f"Action '{act_name}' is explicitly forbidden by policy."],
            action_type=act_name,
            idempotency_key=action.idempotency_key,
        )

    # Allowlist check
    if act_name not in policy.actions.allowed:
        return PolicyDecision(
            outcome=DecisionOutcome.BLOCK,
            rule_id="ACTION-NOT-ALLOWED",
            reasons=[f"Action '{act_name}' is not in actions.allowed."],
            action_type=act_name,
            idempotency_key=action.idempotency_key,
        )

    # Merge rules
    if action.action_type == ActionType.MERGE:
        return _decide_merge(facts, policy, action)

    # Label validation against labels.yml
    if action.action_type == ActionType.ADD_LABELS:
        requested = list(action.payload.get("labels", []))
        if not requested:
            return PolicyDecision(
                outcome=DecisionOutcome.BLOCK,
                rule_id="LABEL-EMPTY",
                reasons=["No labels supplied."],
                action_type=act_name,
                idempotency_key=action.idempotency_key,
            )
        if allowed_labels is not None:
            disallowed = [lbl for lbl in requested if lbl not in allowed_labels]
            if disallowed:
                return PolicyDecision(
                    outcome=DecisionOutcome.BLOCK,
                    rule_id="LABEL-NOT-ALLOWED",
                    reasons=[
                        f"Label(s) not in .shipyard/labels.yml: {', '.join(disallowed)}."
                    ],
                    action_type=act_name,
                    idempotency_key=action.idempotency_key,
                )
        return PolicyDecision(
            outcome=DecisionOutcome.ALLOW,
            rule_id="LABEL-ALLOW",
            reasons=[f"All label(s) are allowlisted: {', '.join(requested)}."],
            action_type=act_name,
            idempotency_key=action.idempotency_key,
        )

    # Re-run rules: only flaky_test, at most max_reruns_per_run
    if action.action_type == ActionType.RERUN_FAILED_JOBS:
        category = facts.triage_category.value if facts.triage_category else ""
        allowed_cats = policy.ci_triage.rerun.allowed_categories
        max_reruns = policy.ci_triage.rerun.max_reruns_per_run
        if category not in allowed_cats:
            return PolicyDecision(
                outcome=DecisionOutcome.BLOCK,
                rule_id="RERUN-CATEGORY-BLOCKED",
                reasons=[
                    f"Re-runs are only allowed for {allowed_cats}, not '{category or 'unknown'}'."
                ],
                action_type=act_name,
                idempotency_key=action.idempotency_key,
            )
        attempt = facts.run_attempt or 1
        if facts.prior_reruns_for_run >= max_reruns or attempt > max_reruns:
            return PolicyDecision(
                outcome=DecisionOutcome.BLOCK,
                rule_id="RERUN-LIMIT-REACHED",
                reasons=[
                    f"Re-run limit reached (attempt={attempt}, prior_reruns={facts.prior_reruns_for_run}, "
                    f"max={max_reruns})."
                ],
                action_type=act_name,
                idempotency_key=action.idempotency_key,
            )
        return PolicyDecision(
            outcome=DecisionOutcome.ALLOW,
            rule_id="RERUN-FLAKY-ALLOW",
            reasons=[f"First re-run allowed for flaky_test (attempt {attempt})."],
            action_type=act_name,
            idempotency_key=action.idempotency_key,
        )

    # Submit review safety: never submit APPROVE if injection is suspected
    if action.action_type == ActionType.SUBMIT_REVIEW:
        requested_event = str(action.payload.get("event", "")).upper()
        if facts.injection_suspected and requested_event == "APPROVE":
            return PolicyDecision(
                outcome=DecisionOutcome.BLOCK,
                rule_id="REVIEW-INJECTION-NO-APPROVE",
                reasons=["Prompt injection suspected; approving review is blocked."],
                action_type=act_name,
                idempotency_key=action.idempotency_key,
            )
        return PolicyDecision(
            outcome=DecisionOutcome.ALLOW,
            rule_id="REVIEW-ALLOW",
            reasons=[f"Review submission ({requested_event or 'COMMENT'}) allowed."],
            action_type=act_name,
            idempotency_key=action.idempotency_key,
        )

    # Comments / sticky summary comment
    return PolicyDecision(
        outcome=DecisionOutcome.ALLOW,
        rule_id="ACTION-ALLOW",
        reasons=[f"Action '{act_name}' is permitted by policy."],
        action_type=act_name,
        idempotency_key=action.idempotency_key,
    )
