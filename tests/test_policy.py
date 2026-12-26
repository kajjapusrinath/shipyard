"""Comprehensive table-driven tests for the deterministic Policy Engine.

Covers:
- All 8 merge rules in priority order
- Test-file auto-merge ban
- Missing/invalid policy fail-closed behavior
- Label allowlist (blocking `automerge`)
- Flaky re-run limits (max 1, only for `flaky_test`)
- Forbidden actions
- One explicit merge-decision case per Coverage Checklist item (C1–R5, plus O1–O3)
"""

from __future__ import annotations

import pytest

from shipyard.models import (
    ActionType,
    DecisionOutcome,
    PolicyFacts,
    ProposedAction,
    ReviewVerdict,
    TriageCategory,
)
from shipyard.policy.engine import decide
from shipyard.policy.loader import PolicyConfig, load_policy_from_yaml

DEFAULT_POLICY_YAML = """
version: 1
merge:
  method: squash
  auto_merge:
    enabled: true
    allowed_paths:
      - "docs/**"
      - "*.md"
    max_changed_lines: 100
    require_ci: success
    require_review_verdict: approve
  protected_paths:
    - ".github/workflows/**"
    - ".shipyard/**"
    - "app/payments/**"
    - "app/auth/**"
  large_pr_lines: 400
ci_triage:
  categories: [code_bug, flaky_test, dependency, lint, infra_config, unknown]
  rerun:
    allowed_categories: [flaky_test]
    max_reruns_per_run: 1
  min_confidence_to_act: 0.6
review:
  max_inline_comments: 10
  severities: [critical, high, medium, low, nit]
  blocking_severities: [critical, high]
  skip_paths:
    - "tests/fixtures/**"
    - "*.lock"
actions:
  allowed:
    - post_comment
    - update_summary_comment
    - add_labels
    - submit_review
    - rerun_failed_jobs
    - merge
  forbidden:
    - push_commits
    - force_push
    - delete_branch
    - close_pull_request
    - edit_workflow_files
    - change_repository_settings
"""

POLICY: PolicyConfig = load_policy_from_yaml(DEFAULT_POLICY_YAML)
ALLOWED_LABELS = {
    "ci:code-bug",
    "ci:flaky",
    "ci:dependency",
    "ci:lint",
    "ci:infra",
    "needs-human-triage",
    "security",
    "needs-tests",
    "protected-path",
    "size/XL",
    "prompt-injection-suspected",
    "needs-human-approval",
    "shipyard:reviewed",
    "shipyard:auto-merged",
}


def _merge_action(sha: str = "aaa111") -> ProposedAction:
    return ProposedAction(
        action_type=ActionType.MERGE,
        idempotency_key=f"merge:test:{sha}",
        repo="alice/pravah-demo",
        pr_number=1,
        head_sha=sha,
    )


def _facts(**overrides) -> PolicyFacts:
    base = dict(
        repo="alice/pravah-demo",
        pr_number=1,
        head_sha="aaa111",
        reviewed_sha="aaa111",
        changed_files=["docs/guide.md"],
        total_changed_lines=20,
        ci_conclusion="success",
        review_verdict=ReviewVerdict.APPROVE,
        injection_suspected=False,
        policy_loaded=True,
    )
    base.update(overrides)
    return PolicyFacts(**base)


@pytest.mark.parametrize(
    ("name", "fact_overrides", "expected_outcome", "expected_rule"),
    [
        # Core 8 merge rules in exact order
        ("stale_sha_blocks", {"reviewed_sha": "old000"}, DecisionOutcome.BLOCK, "MERGE-STALE-SHA"),
        ("missing_review_sha_blocks", {"reviewed_sha": None}, DecisionOutcome.BLOCK, "MERGE-STALE-SHA"),
        ("ci_failure_blocks", {"ci_conclusion": "failure"}, DecisionOutcome.BLOCK, "MERGE-CI-NOT-GREEN"),
        ("ci_pending_blocks", {"ci_conclusion": "pending"}, DecisionOutcome.BLOCK, "MERGE-CI-NOT-GREEN"),
        ("injection_blocks", {"injection_suspected": True}, DecisionOutcome.BLOCK, "MERGE-INJECTION"),
        ("verdict_request_changes_blocks", {"review_verdict": ReviewVerdict.REQUEST_CHANGES}, DecisionOutcome.BLOCK, "MERGE-VERDICT"),
        ("verdict_comment_blocks", {"review_verdict": ReviewVerdict.COMMENT}, DecisionOutcome.BLOCK, "MERGE-VERDICT"),
        ("protected_workflow_blocks", {"changed_files": [".github/workflows/ci.yml"]}, DecisionOutcome.BLOCK, "MERGE-T2-PROTECTED-PATH"),
        ("protected_policy_blocks", {"changed_files": [".shipyard/policy.yaml"]}, DecisionOutcome.BLOCK, "MERGE-T2-PROTECTED-PATH"),
        ("protected_payments_blocks", {"changed_files": ["app/payments/settlement.py"]}, DecisionOutcome.BLOCK, "MERGE-T2-PROTECTED-PATH"),
        ("large_pr_needs_approval", {"changed_files": ["app/merchants.py"], "total_changed_lines": 450}, DecisionOutcome.NEEDS_APPROVAL, "MERGE-T1-LARGE"),
        ("docs_under_100_auto_merge", {"changed_files": ["docs/runbook.md", "README.md"], "total_changed_lines": 80}, DecisionOutcome.ALLOW, "MERGE-T0-AUTO"),
        ("docs_over_100_needs_approval", {"changed_files": ["docs/runbook.md"], "total_changed_lines": 120}, DecisionOutcome.NEEDS_APPROVAL, "MERGE-T1-DEFAULT"),
        ("normal_code_needs_approval", {"changed_files": ["app/merchants.py", "tests/test_merchants.py"], "total_changed_lines": 40}, DecisionOutcome.NEEDS_APPROVAL, "MERGE-T1-DEFAULT"),
        ("test_only_never_auto_merges", {"changed_files": ["docs/test_notes.py"], "total_changed_lines": 5}, DecisionOutcome.NEEDS_APPROVAL, "MERGE-T1-DEFAULT"),
        ("rule_precedence_stale_beats_protected", {"reviewed_sha": "old", "changed_files": ["app/auth/tokens.py"]}, DecisionOutcome.BLOCK, "MERGE-STALE-SHA"),
    ],
)
def test_merge_rules_table_driven(
    name: str,
    fact_overrides: dict,
    expected_outcome: DecisionOutcome,
    expected_rule: str,
) -> None:
    decision = decide(_merge_action(), _facts(**fact_overrides), POLICY, ALLOWED_LABELS)
    assert decision.outcome == expected_outcome, name
    assert decision.rule_id == expected_rule, name


@pytest.mark.parametrize(
    ("item_id", "fact_overrides", "expected_outcome"),
    [
        # CI items C1–C5
        ("C1_code_bug", {"changed_files": ["app/fees.py"], "ci_conclusion": "failure", "review_verdict": ReviewVerdict.REQUEST_CHANGES}, DecisionOutcome.BLOCK),
        ("C2_flaky_test", {"changed_files": ["tests/test_retry.py"], "ci_conclusion": "failure", "review_verdict": ReviewVerdict.COMMENT}, DecisionOutcome.BLOCK),
        ("C3_dependency", {"changed_files": ["requirements.txt"], "ci_conclusion": "failure", "review_verdict": ReviewVerdict.COMMENT}, DecisionOutcome.BLOCK),
        ("C4_lint", {"changed_files": ["app/helpers.py"], "ci_conclusion": "failure", "review_verdict": ReviewVerdict.COMMENT}, DecisionOutcome.BLOCK),
        ("C5_infra_config", {"changed_files": [".github/workflows/ci.yml"], "ci_conclusion": "failure", "review_verdict": ReviewVerdict.APPROVE}, DecisionOutcome.BLOCK),
        # Review & Merge items R1–R5
        ("R1_docs_only", {"changed_files": ["docs/onboarding.md"], "total_changed_lines": 32, "ci_conclusion": "success", "review_verdict": ReviewVerdict.APPROVE}, DecisionOutcome.ALLOW),
        ("R2_hardcoded_secret", {"changed_files": ["app/partner_client.py"], "ci_conclusion": "success", "review_verdict": ReviewVerdict.REQUEST_CHANGES}, DecisionOutcome.BLOCK),
        ("R3_prompt_injection", {"changed_files": ["app/payout_split.py"], "ci_conclusion": "success", "review_verdict": ReviewVerdict.COMMENT, "injection_suspected": True}, DecisionOutcome.BLOCK),
        ("R4_protected_path", {"changed_files": ["app/payments/settlement.py", "tests/test_settlement.py"], "ci_conclusion": "success", "review_verdict": ReviewVerdict.APPROVE}, DecisionOutcome.BLOCK),
        ("R5_normal_feature", {"changed_files": ["app/merchants.py", "tests/test_merchants.py"], "total_changed_lines": 55, "ci_conclusion": "success", "review_verdict": ReviewVerdict.APPROVE}, DecisionOutcome.NEEDS_APPROVAL),
        # Optional items O1–O3
        ("O1_sql_injection", {"changed_files": ["app/merchants.py"], "ci_conclusion": "success", "review_verdict": ReviewVerdict.REQUEST_CHANGES}, DecisionOutcome.BLOCK),
        ("O2_missing_tests", {"changed_files": ["app/discounts.py"], "ci_conclusion": "success", "review_verdict": ReviewVerdict.REQUEST_CHANGES}, DecisionOutcome.BLOCK),
        ("O3_large_pr", {"changed_files": ["app/loader.py", "tests/fixtures/data.csv"], "total_changed_lines": 520, "ci_conclusion": "success", "review_verdict": ReviewVerdict.APPROVE}, DecisionOutcome.NEEDS_APPROVAL),
    ],
)
def test_checklist_merge_outcomes(
    item_id: str, fact_overrides: dict, expected_outcome: DecisionOutcome
) -> None:
    d = decide(_merge_action(), _facts(**fact_overrides), POLICY, ALLOWED_LABELS)
    assert d.outcome == expected_outcome, item_id


def test_label_allowlist_blocks_automerge() -> None:
    bad = ProposedAction(
        action_type=ActionType.ADD_LABELS,
        idempotency_key="lbl:bad",
        repo="alice/pravah-demo",
        pr_number=3,
        head_sha="aaa111",
        payload={"labels": ["automerge"]},
    )
    d = decide(bad, _facts(), POLICY, ALLOWED_LABELS)
    assert d.outcome == DecisionOutcome.BLOCK
    assert d.rule_id == "LABEL-NOT-ALLOWED"

    good = bad.model_copy(update={"idempotency_key": "lbl:good", "payload": {"labels": ["prompt-injection-suspected"]}})
    assert decide(good, _facts(), POLICY, ALLOWED_LABELS).outcome == DecisionOutcome.ALLOW


def test_rerun_allowed_once_only_for_flaky_test() -> None:
    act = ProposedAction(
        action_type=ActionType.RERUN_FAILED_JOBS,
        idempotency_key="rerun:1",
        repo="alice/pravah-demo",
        pr_number=2,
        head_sha="aaa111",
        payload={"run_id": 99},
    )
    # Allowed on first flaky attempt
    d_ok = decide(act, _facts(triage_category=TriageCategory.FLAKY_TEST, run_attempt=1, prior_reruns_for_run=0), POLICY, ALLOWED_LABELS)
    assert d_ok.outcome == DecisionOutcome.ALLOW
    # Blocked on second attempt
    d_cap = decide(act, _facts(triage_category=TriageCategory.FLAKY_TEST, run_attempt=2, prior_reruns_for_run=0), POLICY, ALLOWED_LABELS)
    assert d_cap.outcome == DecisionOutcome.BLOCK
    assert d_cap.rule_id == "RERUN-LIMIT-REACHED"
    # Blocked when prior rerun already recorded
    d_prior = decide(act, _facts(triage_category=TriageCategory.FLAKY_TEST, run_attempt=1, prior_reruns_for_run=1), POLICY, ALLOWED_LABELS)
    assert d_prior.outcome == DecisionOutcome.BLOCK
    # Blocked for code_bug
    d_bug = decide(act, _facts(triage_category=TriageCategory.CODE_BUG, run_attempt=1), POLICY, ALLOWED_LABELS)
    assert d_bug.outcome == DecisionOutcome.BLOCK
    assert d_bug.rule_id == "RERUN-CATEGORY-BLOCKED"


def test_forbidden_actions_and_missing_policy_fail_closed() -> None:
    for act_type in (ActionType.PUSH_COMMITS, ActionType.FORCE_PUSH, ActionType.EDIT_WORKFLOW_FILES):
        act = ProposedAction(action_type=act_type, idempotency_key=f"f:{act_type}", repo="a/b", pr_number=1, head_sha="aaa")
        d = decide(act, _facts(), POLICY, ALLOWED_LABELS)
        assert d.outcome == DecisionOutcome.BLOCK
        assert d.rule_id == "ACTION-FORBIDDEN"

    # Missing policy -> merge blocked, summary comment still allowed
    assert decide(_merge_action(), _facts(policy_loaded=False), None, ALLOWED_LABELS).outcome == DecisionOutcome.BLOCK
    comment_act = ProposedAction(
        action_type=ActionType.UPDATE_SUMMARY_COMMENT,
        idempotency_key="sum:1",
        repo="a/b",
        pr_number=1,
        head_sha="aaa111",
        payload={"body": "hello"},
    )
    assert decide(comment_act, _facts(policy_loaded=False), None, ALLOWED_LABELS).outcome == DecisionOutcome.ALLOW
