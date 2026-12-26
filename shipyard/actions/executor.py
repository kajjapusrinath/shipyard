"""ActionExecutor: the ONLY module in Shipyard that imports GitHubWriteClient.

Enforces:
- Policy outcome gating (`ALLOW` executes, `NEEDS_APPROVAL` queues, `BLOCK` records only)
- Idempotency keys (duplicate actions skipped)
- Secret masking on every outbound body/comment/log
- Dry-run mode (logs requests instead of sending)
- Commit SHA binding on merge and stale-approval refusal on human approve
"""

from __future__ import annotations

import logging
from typing import Any

from shipyard.audit.db import AuditDB
from shipyard.github.read_client import GitHubReadClient
from shipyard.github.write_client import GitHubWriteClient
from shipyard.models import (
    ActionType,
    DecisionOutcome,
    ExecutionRecord,
    PolicyDecision,
    ProposedAction,
)
from shipyard.policy.output_filter import mask_data, mask_secrets

logger = logging.getLogger(__name__)

SUMMARY_MARKER = "<!-- shipyard:summary -->"


class ActionExecutor:
    """Executes policy-approved GitHub write actions safely and idempotently."""

    def __init__(
        self,
        write_client: GitHubWriteClient | None,
        read_client: GitHubReadClient | None,
        db: AuditDB,
        *,
        dry_run: bool = True,
    ) -> None:
        self.write_client = write_client
        self.read_client = read_client
        self.db = db
        self.dry_run = dry_run

    def execute(
        self,
        delivery_id: str,
        action: ProposedAction,
        decision: PolicyDecision,
        *,
        installation_id: int | None = None,
    ) -> ExecutionRecord:
        """Handle a single `(action, decision)` pair according to policy outcome."""
        # Always persist the policy decision first
        self.db.record_decision(
            delivery_id, action.repo, action.pr_number, action.head_sha, decision
        )

        # 1. BLOCK — never execute, only record
        if decision.outcome == DecisionOutcome.BLOCK:
            detail = f"BLOCKED ({decision.rule_id}): {'; '.join(decision.reasons)}"
            rec = ExecutionRecord(
                action_type=action.action_type.value,
                idempotency_key=action.idempotency_key,
                decision=decision.outcome,
                rule_id=decision.rule_id,
                status="blocked",
                detail=mask_secrets(detail),
            )
            self.db.record_execution(
                delivery_id, action.repo, action.pr_number, action.head_sha, rec
            )
            self.db.log_audit(
                "action_blocked",
                detail,
                delivery_id=delivery_id,
                repo=action.repo,
                pr_number=action.pr_number,
                head_sha=action.head_sha,
                data={"rule_id": decision.rule_id, "action": action.action_type.value},
            )
            return rec

        # 2. NEEDS_APPROVAL — enqueue for a human in the dashboard
        if decision.outcome == DecisionOutcome.NEEDS_APPROVAL:
            if action.pr_number is None:
                rec = ExecutionRecord(
                    action_type=action.action_type.value,
                    idempotency_key=action.idempotency_key,
                    decision=decision.outcome,
                    rule_id=decision.rule_id,
                    status="blocked",
                    detail="Cannot queue approval without PR number.",
                )
                self.db.record_execution(
                    delivery_id, action.repo, action.pr_number, action.head_sha, rec
                )
                return rec

            approval_id = self.db.enqueue_approval(
                repo=action.repo,
                pr_number=action.pr_number,
                head_sha=action.head_sha,
                title=str(action.payload.get("title") or ""),
                rule_id=decision.rule_id,
                reason="; ".join(decision.reasons),
            )
            detail = (
                f"Queued for human approval (approval_id={approval_id}, {decision.rule_id}): "
                f"{'; '.join(decision.reasons)}"
            )
            rec = ExecutionRecord(
                action_type=action.action_type.value,
                idempotency_key=action.idempotency_key,
                decision=decision.outcome,
                rule_id=decision.rule_id,
                status="queued",
                detail=mask_secrets(detail),
            )
            self.db.record_execution(
                delivery_id, action.repo, action.pr_number, action.head_sha, rec
            )
            self.db.log_audit(
                "approval_queued",
                detail,
                delivery_id=delivery_id,
                repo=action.repo,
                pr_number=action.pr_number,
                head_sha=action.head_sha,
                data={"approval_id": approval_id, "rule_id": decision.rule_id},
            )
            return rec

        # 3. ALLOW — check idempotency first
        # Summary comment updates can refresh per new event delivery key, while
        # exact same idempotency keys are skipped.
        if self.db.has_execution(action.idempotency_key):
            detail = f"Skipped duplicate action (idempotency_key={action.idempotency_key})."
            rec = ExecutionRecord(
                action_type=action.action_type.value,
                idempotency_key=action.idempotency_key,
                decision=decision.outcome,
                rule_id=decision.rule_id,
                status="skipped_duplicate",
                detail=detail,
            )
            self.db.log_audit(
                "action_deduped",
                detail,
                delivery_id=delivery_id,
                repo=action.repo,
                pr_number=action.pr_number,
                head_sha=action.head_sha,
            )
            return rec

        safe_payload = mask_data(action.payload)

        # Dry-run mode — log without sending
        if self.dry_run or self.write_client is None:
            detail = f"[DRY-RUN] {action.action_type.value} on {action.repo} PR#{action.pr_number} payload={safe_payload}"
            logger.info(mask_secrets(detail))
            rec = ExecutionRecord(
                action_type=action.action_type.value,
                idempotency_key=action.idempotency_key,
                decision=decision.outcome,
                rule_id=decision.rule_id,
                status="dry_run",
                detail=mask_secrets(detail)[:1500],
            )
            self.db.record_execution(
                delivery_id, action.repo, action.pr_number, action.head_sha, rec
            )
            self.db.log_audit(
                "action_dry_run",
                detail[:500],
                delivery_id=delivery_id,
                repo=action.repo,
                pr_number=action.pr_number,
                head_sha=action.head_sha,
                data={"action": action.action_type.value, "rule_id": decision.rule_id},
            )
            return rec

        # Live execution
        try:
            resp = self._dispatch_write(action, safe_payload, installation_id=installation_id)
            detail = f"Executed {action.action_type.value} ({decision.rule_id}). resp_keys={sorted(resp.keys()) if isinstance(resp, dict) else 'ok'}"
            rec = ExecutionRecord(
                action_type=action.action_type.value,
                idempotency_key=action.idempotency_key,
                decision=decision.outcome,
                rule_id=decision.rule_id,
                status="executed",
                detail=mask_secrets(detail),
            )
            self.db.record_execution(
                delivery_id, action.repo, action.pr_number, action.head_sha, rec
            )
            self.db.log_audit(
                "action_executed",
                detail,
                delivery_id=delivery_id,
                repo=action.repo,
                pr_number=action.pr_number,
                head_sha=action.head_sha,
                data={"action": action.action_type.value, "rule_id": decision.rule_id},
            )
            return rec
        except Exception as exc:
            err = mask_secrets(f"Execution failed for {action.action_type.value}: {exc}")
            logger.exception(err)
            rec = ExecutionRecord(
                action_type=action.action_type.value,
                idempotency_key=action.idempotency_key,
                decision=decision.outcome,
                rule_id=decision.rule_id,
                status="failed",
                detail=err,
            )
            self.db.record_execution(
                delivery_id, action.repo, action.pr_number, action.head_sha, rec
            )
            self.db.log_audit(
                "action_failed",
                err,
                delivery_id=delivery_id,
                repo=action.repo,
                pr_number=action.pr_number,
                head_sha=action.head_sha,
            )
            return rec

    def _dispatch_write(
        self,
        action: ProposedAction,
        safe_payload: dict[str, Any],
        *,
        installation_id: int | None = None,
    ) -> dict[str, Any]:
        assert self.write_client is not None
        act = action.action_type

        if act == ActionType.POST_COMMENT:
            assert action.pr_number is not None
            return self.write_client.post_comment(
                action.repo,
                action.pr_number,
                mask_secrets(str(safe_payload["body"])),
                installation_id=installation_id,
            )

        if act == ActionType.UPDATE_SUMMARY_COMMENT:
            assert action.pr_number is not None
            body = mask_secrets(str(safe_payload["body"]))
            if SUMMARY_MARKER not in body:
                body = f"{SUMMARY_MARKER}\n{body}"
            existing_id: int | None = None
            if self.read_client is not None:
                existing_id = self.read_client.find_issue_comment_by_marker(
                    action.repo,
                    action.pr_number,
                    SUMMARY_MARKER,
                    installation_id=installation_id,
                )
            if existing_id:
                return self.write_client.update_comment(
                    action.repo, existing_id, body, installation_id=installation_id
                )
            return self.write_client.post_comment(
                action.repo, action.pr_number, body, installation_id=installation_id
            )

        if act == ActionType.ADD_LABELS:
            assert action.pr_number is not None
            labels = [str(x) for x in safe_payload.get("labels", [])]
            return self.write_client.add_labels(
                action.repo, action.pr_number, labels, installation_id=installation_id
            )

        if act == ActionType.SUBMIT_REVIEW:
            assert action.pr_number is not None
            comments = safe_payload.get("comments") or []
            masked_comments = [
                {
                    "path": c["path"],
                    "line": int(c["line"]),
                    "side": c.get("side", "RIGHT"),
                    "body": mask_secrets(str(c["body"])),
                }
                for c in comments
            ]
            return self.write_client.submit_review(
                action.repo,
                action.pr_number,
                commit_id=action.head_sha,
                event=str(safe_payload["event"]).upper(),
                body=mask_secrets(str(safe_payload.get("body", ""))),
                comments=masked_comments,
                installation_id=installation_id,
            )

        if act == ActionType.RERUN_FAILED_JOBS:
            run_id = int(safe_payload["run_id"])
            return self.write_client.rerun_failed_jobs(
                action.repo, run_id, installation_id=installation_id
            )

        if act == ActionType.MERGE:
            assert action.pr_number is not None
            return self.write_client.merge_pr(
                action.repo,
                action.pr_number,
                sha=action.head_sha,
                merge_method=str(safe_payload.get("merge_method", "squash")),
                commit_title=mask_secrets(str(safe_payload["commit_title"]))
                if safe_payload.get("commit_title")
                else None,
                installation_id=installation_id,
            )

        raise ValueError(f"Unsupported write action: {act}")

    def approve_pending_merge(
        self,
        approval_id: int,
        approver: str,
        note: str = "",
        *,
        merge_method: str = "squash",
        installation_id: int | None = None,
    ) -> dict[str, Any]:
        """Re-check live head SHA and CI before merging a human-approved PR."""
        approval = self.db.get_approval(approval_id)
        if not approval:
            raise KeyError(f"Approval {approval_id} not found.")
        if approval["status"] != "pending":
            return {
                "ok": False,
                "status": approval["status"],
                "message": f"Approval {approval_id} is not pending (status={approval['status']}).",
                "approval": approval,
            }

        repo = approval["repo"]
        pr_number = int(approval["pr_number"])
        expected_sha = approval["head_sha"]

        # Live freshness checks against GitHub
        if self.read_client is not None:
            pr = self.read_client.get_pr(repo, pr_number, installation_id=installation_id)
            live_sha = pr["head"]["sha"]
            if live_sha != expected_sha:
                msg = (
                    f"Refused stale approval: PR head moved from {expected_sha[:8]} "
                    f"to {live_sha[:8]}."
                )
                updated = self.db.resolve_approval(approval_id, "refused_stale", approver, msg)
                self.db.log_audit(
                    "approval_refused_stale",
                    msg,
                    repo=repo,
                    pr_number=pr_number,
                    head_sha=expected_sha,
                    data={"live_sha": live_sha, "approver": approver},
                )
                return {"ok": False, "status": "refused_stale", "message": msg, "approval": updated}

            ci_conclusion, _, _ = self.read_client.get_latest_ci_conclusion(
                repo, live_sha, installation_id=installation_id
            )
            if ci_conclusion != "success":
                msg = f"Refused approval: CI on {live_sha[:8]} is '{ci_conclusion}' (expected 'success')."
                updated = self.db.resolve_approval(approval_id, "refused_stale", approver, msg)
                self.db.log_audit(
                    "approval_refused_ci",
                    msg,
                    repo=repo,
                    pr_number=pr_number,
                    head_sha=expected_sha,
                )
                return {"ok": False, "status": "refused_stale", "message": msg, "approval": updated}

        # Execute merge bound strictly to expected_sha
        merge_key = f"human-merge:{repo}:{pr_number}:{expected_sha}"
        if self.dry_run or self.write_client is None:
            msg = f"[DRY-RUN] Human approval by {approver} would merge {repo}#{pr_number} at {expected_sha[:8]}."
            updated = self.db.resolve_approval(approval_id, "approved", approver, note or msg)
            rec = ExecutionRecord(
                action_type=ActionType.MERGE.value,
                idempotency_key=merge_key,
                decision=DecisionOutcome.ALLOW,
                rule_id="HUMAN-APPROVED",
                status="dry_run",
                detail=msg,
            )
            self.db.record_execution(f"approval-{approval_id}", repo, pr_number, expected_sha, rec)
            self.db.log_audit(
                "approval_approved_dry_run",
                msg,
                repo=repo,
                pr_number=pr_number,
                head_sha=expected_sha,
                data={"approver": approver},
            )
            return {"ok": True, "status": "approved", "message": msg, "approval": updated}

        try:
            self.write_client.merge_pr(
                repo,
                pr_number,
                sha=expected_sha,
                merge_method=merge_method,
                installation_id=installation_id,
            )
            msg = f"Merged PR #{pr_number} at {expected_sha[:8]} (approved by {approver})."
            updated = self.db.resolve_approval(approval_id, "approved", approver, note or msg)
            rec = ExecutionRecord(
                action_type=ActionType.MERGE.value,
                idempotency_key=merge_key,
                decision=DecisionOutcome.ALLOW,
                rule_id="HUMAN-APPROVED",
                status="executed",
                detail=msg,
            )
            self.db.record_execution(f"approval-{approval_id}", repo, pr_number, expected_sha, rec)
            self.db.log_audit(
                "approval_merged",
                msg,
                repo=repo,
                pr_number=pr_number,
                head_sha=expected_sha,
                data={"approver": approver},
            )
            return {"ok": True, "status": "approved", "message": msg, "approval": updated}
        except Exception as exc:
            msg = mask_secrets(f"Merge failed after approval by {approver}: {exc}")
            updated = self.db.resolve_approval(approval_id, "refused_stale", approver, msg)
            self.db.log_audit(
                "approval_merge_failed",
                msg,
                repo=repo,
                pr_number=pr_number,
                head_sha=expected_sha,
            )
            return {"ok": False, "status": "refused_stale", "message": msg, "approval": updated}

    def reject_pending_merge(self, approval_id: int, reviewer: str, reason: str) -> dict[str, Any]:
        approval = self.db.get_approval(approval_id)
        if not approval:
            raise KeyError(f"Approval {approval_id} not found.")
        if approval["status"] != "pending":
            return {
                "ok": False,
                "status": approval["status"],
                "message": f"Approval {approval_id} is not pending (status={approval['status']}).",
                "approval": approval,
            }
        updated = self.db.resolve_approval(approval_id, "rejected", reviewer, reason)
        self.db.log_audit(
            "approval_rejected",
            f"Approval {approval_id} rejected by {reviewer}: {reason}",
            repo=approval["repo"],
            pr_number=approval["pr_number"],
            head_sha=approval["head_sha"],
            data={"reviewer": reviewer, "reason": mask_secrets(reason)},
        )
        return {"ok": True, "status": "rejected", "message": "Rejected.", "approval": updated}
