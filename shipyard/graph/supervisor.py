"""LangGraph Supervisor StateGraph for Shipyard.

Coordinates:
- Context loading (PR snapshot, policy strictly from `main`, prompt injection scan)
- Per-commit state tracking and stale invalidation on new pushes
- Plain-code routing by event type (NO LLM routing)
- Required C1 handoff from CI Triage -> PR Review on `code_bug`
- Merge evaluation when BOTH a review and a green CI run exist for the SAME head SHA
- Policy gating via pure `decide()` and execution via `ActionExecutor` (only writer)
"""

from __future__ import annotations

import logging
from typing import Any

from langgraph.graph import END, START, StateGraph

from shipyard.actions.executor import ActionExecutor
from shipyard.agents.ci_triage.graph import build_ci_triage_graph
from shipyard.agents.llm import LLMClient
from shipyard.agents.pr_review.graph import build_pr_review_graph
from shipyard.audit.db import AuditDB
from shipyard.github.read_client import GitHubReadClient
from shipyard.graph.state import ShipyardState
from shipyard.graph.summary import build_summary_comment
from shipyard.models import (
    ActionType,
    DecisionOutcome,
    EventKind,
    InjectionReport,
    PolicyDecision,
    PolicyFacts,
    ProposedAction,
    ReviewResult,
    ReviewVerdict,
    TriageCategory,
    TriageHandoff,
    TriageResult,
)
from shipyard.policy.engine import decide
from shipyard.policy.injection import detect_prompt_injection
from shipyard.policy.loader import (
    LabelsConfig,
    PolicyConfig,
    load_labels_from_yaml,
    load_policy_from_yaml,
)

logger = logging.getLogger(__name__)


def build_supervisor_graph(
    *,
    read_client: GitHubReadClient | None,
    executor: ActionExecutor,
    db: AuditDB,
    llm_client: LLMClient | None,
    default_branch: str = "main",
    workflow_owner: str = "@repo-owner",
    ci_triage_graph: Any = None,
    pr_review_graph: Any = None,
):
    """Compile the top-level LangGraph Supervisor StateGraph."""
    triage_subgraph = ci_triage_graph or build_ci_triage_graph(read_client, llm_client)
    review_subgraph = pr_review_graph or build_pr_review_graph(llm_client)

    def load_context(state: ShipyardState) -> dict[str, Any]:
        event = state["event"]
        pr_number = event.pr_number

        # Fallback for workflow_run payloads with empty `pull_requests` (e.g. fork PRs)
        if pr_number is None and read_client is not None:
            pr_number = read_client.find_pr_by_sha(
                event.repo, event.head_sha, installation_id=event.installation_id
            )
            if pr_number is not None:
                event = event.model_copy(update={"pr_number": pr_number})

        if pr_number is None:
            return {
                "event": event,
                "error": f"No PR found for {event.repo}@{event.head_sha[:8]}; skipping.",
                "proposed_actions": [],
            }

        # Mark older commits & pending approvals stale on new push (or new head SHA)
        if event.kind == EventKind.PULL_REQUEST and event.action in {"opened", "synchronize", "reopened", "ready_for_review"}:
            stale_count = db.mark_previous_commits_stale(event.repo, pr_number, event.head_sha)
            if stale_count:
                db.log_audit(
                    "commit_invalidated",
                    f"Marked {stale_count} prior commit(s) and pending approvals stale due to {event.head_sha[:8]}.",
                    delivery_id=event.delivery_id,
                    repo=event.repo,
                    pr_number=pr_number,
                    head_sha=event.head_sha,
                )

        # Fetch PR snapshot if not already provided (offline tests may inject one)
        snapshot = state.get("pr_snapshot")
        if snapshot is None and read_client is not None:
            snapshot = read_client.get_pr_snapshot(
                event.repo, pr_number, installation_id=event.installation_id
            )

        # Load policy.yaml and labels.yml STRICTLY from the default branch (main), NEVER the PR branch
        policy: PolicyConfig | None = state.get("policy")
        policy_loaded = state.get("policy_loaded", False)
        allowed_labels: set[str] | None = state.get("allowed_labels")
        if policy is None and read_client is not None:
            ref = default_branch or (snapshot.base_ref if snapshot else "main")
            try:
                raw_policy = read_client.get_file_content(
                    event.repo, ".shipyard/policy.yaml", ref=ref, installation_id=event.installation_id
                )
                if raw_policy:
                    policy = load_policy_from_yaml(raw_policy)
                    policy_loaded = True
                else:
                    logger.warning("Policy file missing on %s:%s; failing closed.", event.repo, ref)
                    policy_loaded = False
            except Exception as exc:
                logger.warning("Failed to load/validate policy from %s:%s: %s", event.repo, ref, exc)
                policy_loaded = False

            try:
                raw_labels = read_client.get_file_content(
                    event.repo, ".shipyard/labels.yml", ref=ref, installation_id=event.installation_id
                )
                if raw_labels:
                    labels_cfg: LabelsConfig = load_labels_from_yaml(raw_labels)
                    allowed_labels = labels_cfg.names
            except Exception as exc:
                logger.warning("Failed to load labels.yml from %s:%s: %s", event.repo, ref, exc)
        elif policy is not None:
            policy_loaded = True

        # Deterministic prompt injection scan over untrusted PR content
        injection_report = InjectionReport()
        if snapshot is not None:
            injection_report = detect_prompt_injection(snapshot)

        # Determine CI conclusion for this event / existing commit record
        existing_commit = db.get_pr_commit(event.repo, pr_number, event.head_sha)
        ci_conclusion: str | None = (
            event.conclusion
            if event.kind == EventKind.WORKFLOW_RUN
            else (existing_commit.get("ci_conclusion") if existing_commit else None)
        )
        if ci_conclusion is None and read_client is not None:
            fetched_conc, _, _ = read_client.get_latest_ci_conclusion(
                event.repo, event.head_sha, installation_id=event.installation_id
            )
            ci_conclusion = fetched_conc

        # Persist initial commit snapshot in SQLite
        db.upsert_pr_commit(
            event.repo,
            pr_number,
            event.head_sha,
            ci_conclusion=ci_conclusion,
            run_id=event.run_id,
            run_attempt=event.run_attempt,
            injection_report=injection_report,
        )

        # Detect if this is a passing re-run of a previously failed flaky CI run
        rerun_confirmation: str | None = None
        if (
            event.kind == EventKind.WORKFLOW_RUN
            and event.conclusion == "success"
            and (event.run_attempt or 1) > 1
        ):
            rerun_confirmation = (
                f"Confirmed flaky: run #{event.run_id} passed on re-run attempt {event.run_attempt}."
            )

        return {
            "event": event,
            "pr_snapshot": snapshot,
            "policy": policy,
            "policy_loaded": policy_loaded,
            "allowed_labels": allowed_labels,
            "injection_report": injection_report,
            "ci_conclusion": ci_conclusion,
            "rerun_confirmation": rerun_confirmation,
            "proposed_actions": [],
            "policy_decisions": [],
            "executions": [],
            "traces": [],
        }

    def route_after_context(state: ShipyardState) -> str:
        """Plain-code deterministic routing by event type (zero LLM calls)."""
        if state.get("error"):
            return END
        event = state["event"]
        if event.kind == EventKind.WORKFLOW_RUN:
            if event.conclusion == "failure":
                return "run_ci_triage"
            return "evaluate_and_execute"
        if event.kind == EventKind.PULL_REQUEST:
            return "run_pr_review"
        return END

    def run_ci_triage(state: ShipyardState) -> dict[str, Any]:
        event = state["event"]
        policy = state.get("policy")
        min_conf = policy.ci_triage.min_confidence_to_act if policy else 0.6

        triage_out = triage_subgraph.invoke(
            {
                "event": event,
                "pr_snapshot": state.get("pr_snapshot"),
                "min_confidence": min_conf,
                "workflow_owner": workflow_owner,
                "traces": [],
            }
        )
        triage_result: TriageResult | None = triage_out.get("triage_result")
        handoff: TriageHandoff | None = triage_out.get("handoff")
        new_actions = list(triage_out.get("proposed_actions") or [])
        new_traces = list(triage_out.get("traces") or [])

        if triage_result is not None and event.pr_number is not None:
            db.upsert_pr_commit(
                event.repo,
                event.pr_number,
                event.head_sha,
                ci_conclusion="failure",
                run_id=event.run_id,
                run_attempt=event.run_attempt,
                triage_result=triage_result,
            )

        for tr in new_traces:
            db.record_trace_step(event.delivery_id, event.repo, event.pr_number, event.head_sha, tr)

        return {
            "triage_result": triage_result,
            "handoff": handoff,
            "proposed_actions": list(state.get("proposed_actions") or []) + new_actions,
            "traces": list(state.get("traces") or []) + new_traces,
        }

    def route_after_triage(state: ShipyardState) -> str:
        """Handoff to PR Review when CI Triage finds a `code_bug` (C1 requirement)."""
        handoff = state.get("handoff")
        snapshot = state.get("pr_snapshot")
        if handoff is not None and snapshot is not None:
            return "run_pr_review"
        return "evaluate_and_execute"

    def run_pr_review(state: ShipyardState) -> dict[str, Any]:
        event = state["event"]
        snapshot = state.get("pr_snapshot")
        if snapshot is None:
            return {}

        policy = state.get("policy")
        skip_paths = policy.review.skip_paths if policy else ["tests/fixtures/**", "*.lock"]
        max_inline = policy.review.max_inline_comments if policy else 10

        review_out = review_subgraph.invoke(
            {
                "pr_snapshot": snapshot,
                "injection_report": state.get("injection_report") or InjectionReport(),
                "handoff": state.get("handoff"),
                "skip_paths": skip_paths,
                "max_inline_comments": max_inline,
                "traces": [],
            }
        )
        review_result: ReviewResult | None = review_out.get("review_result")
        new_actions = list(review_out.get("proposed_actions") or [])
        new_traces = list(review_out.get("traces") or [])

        if review_result is not None and event.pr_number is not None:
            db.upsert_pr_commit(
                event.repo,
                event.pr_number,
                event.head_sha,
                review_result=review_result,
            )

        for tr in new_traces:
            db.record_trace_step(event.delivery_id, event.repo, event.pr_number, event.head_sha, tr)

        return {
            "review_result": review_result,
            "proposed_actions": list(state.get("proposed_actions") or []) + new_actions,
            "traces": list(state.get("traces") or []) + new_traces,
        }

    def evaluate_and_execute(state: ShipyardState) -> dict[str, Any]:
        event = state["event"]
        snapshot = state.get("pr_snapshot")
        policy = state.get("policy")
        policy_loaded = bool(state.get("policy_loaded", False))
        allowed_labels = state.get("allowed_labels")
        injection_report = state.get("injection_report") or InjectionReport()

        assert event.pr_number is not None
        commit_row = db.get_pr_commit(event.repo, event.pr_number, event.head_sha) or {}

        # Restore previously stored review/triage/CI for this SAME head SHA
        ci_conclusion = state.get("ci_conclusion") or commit_row.get("ci_conclusion")
        stored_review_dict = commit_row.get("review")
        stored_triage_dict = commit_row.get("triage")
        review_result = state.get("review_result") or (
            ReviewResult.model_validate(stored_review_dict) if stored_review_dict else None
        )
        triage_result = state.get("triage_result") or (
            TriageResult.model_validate(stored_triage_dict) if stored_triage_dict else None
        )

        # Gather deterministic facts strictly from GitHub snapshot + SQLite state
        review_verdict: ReviewVerdict | None = (
            review_result.verdict if review_result is not None else None
        )
        reviewed_sha = review_result.head_sha if review_result is not None else None
        triage_cat: TriageCategory | None = (
            triage_result.category if triage_result is not None else None
        )
        prior_reruns = (
            db.count_reruns_for_run(event.repo, event.run_id) if event.run_id is not None else 0
        )

        facts = PolicyFacts(
            repo=event.repo,
            pr_number=event.pr_number,
            head_sha=snapshot.head_sha if snapshot else event.head_sha,
            reviewed_sha=reviewed_sha,
            changed_files=snapshot.changed_filenames if snapshot else [],
            total_changed_lines=snapshot.total_changed_lines if snapshot else 0,
            ci_conclusion=ci_conclusion,
            review_verdict=review_verdict,
            injection_suspected=injection_report.suspected,
            triage_category=triage_cat,
            run_id=event.run_id,
            run_attempt=event.run_attempt,
            prior_reruns_for_run=prior_reruns,
            policy_loaded=policy_loaded,
        )

        proposed = list(state.get("proposed_actions") or [])

        # Always ensure prompt-injection label is proposed if detected (even on workflow_run events)
        if injection_report.suspected:
            proposed.append(
                ProposedAction(
                    action_type=ActionType.ADD_LABELS,
                    idempotency_key=f"inj-label:{event.repo}:{event.pr_number}:{event.head_sha}",
                    repo=event.repo,
                    pr_number=event.pr_number,
                    head_sha=event.head_sha,
                    payload={"labels": ["prompt-injection-suspected"]},
                    source_agent="supervisor",
                    reason="Prompt injection detected deterministically.",
                )
            )

        # Merge evaluation: propose MERGE when BOTH a review AND a completed CI exist for the SAME commit
        # (whichever event arrived last!), or if injection/protected-path should still surface a policy decision.
        merge_decision: PolicyDecision | None = None
        should_eval_merge = (
            review_result is not None and ci_conclusion in {"success", "failure", "cancelled", "timed_out"}
        ) or (injection_report.suspected and review_result is not None)

        if should_eval_merge:
            merge_action = ProposedAction(
                action_type=ActionType.MERGE,
                idempotency_key=f"merge:{event.repo}:{event.pr_number}:{event.head_sha}",
                repo=event.repo,
                pr_number=event.pr_number,
                head_sha=event.head_sha,
                payload={
                    "merge_method": policy.merge.method if policy else "squash",
                    "title": snapshot.title if snapshot else "",
                },
                source_agent="supervisor",
                reason="Evaluate merge eligibility for current head SHA.",
            )
            merge_decision = decide(merge_action, facts, policy, allowed_labels)
            # Queue any required labels emitted by the merge policy rule (e.g. protected-path, size/XL)
            for lbl in merge_decision.required_labels:
                if lbl == "shipyard:auto-merged" and merge_decision.outcome != DecisionOutcome.ALLOW:
                    continue
                proposed.append(
                    ProposedAction(
                        action_type=ActionType.ADD_LABELS,
                        idempotency_key=f"policy-label:{event.repo}:{event.pr_number}:{event.head_sha}:{lbl}",
                        repo=event.repo,
                        pr_number=event.pr_number,
                        head_sha=event.head_sha,
                        payload={"labels": [lbl]},
                        source_agent="policy_engine",
                        reason=f"Required by rule {merge_decision.rule_id}",
                    )
                )
            proposed.append(merge_action)

        # Build the single sticky summary comment for the PR
        summary_body = build_summary_comment(
            head_sha=event.head_sha,
            ci_conclusion=ci_conclusion,
            triage_result=triage_result,
            review_result=review_result,
            injection_report=injection_report,
            merge_decision=merge_decision,
            rerun_confirmation=state.get("rerun_confirmation"),
            policy_loaded=policy_loaded,
        )
        proposed.append(
            ProposedAction(
                action_type=ActionType.UPDATE_SUMMARY_COMMENT,
                idempotency_key=f"summary:{event.repo}:{event.pr_number}:{event.delivery_id}",
                repo=event.repo,
                pr_number=event.pr_number,
                head_sha=event.head_sha,
                payload={"body": summary_body},
                source_agent="supervisor",
                reason="Update sticky PR status summary comment.",
            )
        )

        # Evaluate EVERY proposed action through pure `decide()` and pass to `ActionExecutor`
        decisions: list[PolicyDecision] = []
        executions = []
        for action in proposed:
            decision = (
                merge_decision
                if (action.action_type == ActionType.MERGE and merge_decision is not None)
                else decide(action, facts, policy, allowed_labels)
            )
            decisions.append(decision)
            exec_rec = executor.execute(
                event.delivery_id,
                action,
                decision,
                installation_id=event.installation_id,
            )
            executions.append(exec_rec)

        return {
            "facts": facts,
            "proposed_actions": proposed,
            "policy_decisions": decisions,
            "executions": executions,
            "summary_comment": summary_body,
        }

    graph = StateGraph(ShipyardState)
    graph.add_node("load_context", load_context)
    graph.add_node("run_ci_triage", run_ci_triage)
    graph.add_node("run_pr_review", run_pr_review)
    graph.add_node("evaluate_and_execute", evaluate_and_execute)

    graph.add_edge(START, "load_context")
    graph.add_conditional_edges(
        "load_context",
        route_after_context,
        {
            "run_ci_triage": "run_ci_triage",
            "run_pr_review": "run_pr_review",
            "evaluate_and_execute": "evaluate_and_execute",
            END: END,
        },
    )
    graph.add_conditional_edges(
        "run_ci_triage",
        route_after_triage,
        {
            "run_pr_review": "run_pr_review",
            "evaluate_and_execute": "evaluate_and_execute",
        },
    )
    graph.add_edge("run_pr_review", "evaluate_and_execute")
    graph.add_edge("evaluate_and_execute", END)
    return graph.compile()
