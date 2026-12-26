"""LangGraph subgraph for CI/CD Triage."""

from __future__ import annotations

import logging
from typing import Any, TypedDict

from langgraph.graph import END, START, StateGraph
from pydantic import BaseModel, Field

from shipyard.agents.ci_triage.log_reducer import ReducedLog, reduce_job_log
from shipyard.agents.ci_triage.prompts import CI_TRIAGE_SYSTEM_PROMPT, build_ci_triage_user_prompt
from shipyard.agents.ci_triage.tools import ReadOnlyTriageTools
from shipyard.agents.llm import LLMClient
from shipyard.github.read_client import GitHubReadClient
from shipyard.models import (
    ActionType,
    EventRecord,
    ProposedAction,
    PRSnapshot,
    TraceStep,
    TriageCategory,
    TriageHandoff,
    TriageResult,
)
from shipyard.policy.output_filter import mask_secrets

logger = logging.getLogger(__name__)


class _TriageLLMOutput(BaseModel):
    category: TriageCategory
    confidence: float = Field(ge=0.0, le=1.0)
    root_cause: str
    evidence_lines: list[str] = Field(default_factory=list, max_length=5)
    suspected_file: str | None = None
    suspected_line: int | None = None
    suggested_fix: str = ""
    lint_codes: list[str] = Field(default_factory=list)
    conflicting_pins: list[str] = Field(default_factory=list)


class CITriageState(TypedDict, total=False):
    event: EventRecord
    pr_snapshot: PRSnapshot | None
    raw_log: str
    failing_job: str
    failing_step: str
    reduced_log: ReducedLog
    triage_result: TriageResult | None
    handoff: TriageHandoff | None
    proposed_actions: list[ProposedAction]
    traces: list[TraceStep]
    min_confidence: float
    workflow_owner: str


def _find_failed_job_and_step(jobs: list[dict[str, Any]]) -> tuple[int | None, str, str]:
    """Return `(job_id, job_name, first_failed_step_name)` from Actions jobs API list."""
    for job in jobs:
        if job.get("conclusion") == "failure":
            first_step = "unknown-step"
            for step in job.get("steps") or []:
                if step.get("conclusion") == "failure":
                    first_step = str(step.get("name") or "unknown-step")
                    break
            return int(job["id"]), str(job.get("name") or "unknown-job"), first_step
    return None, "unknown-job", "unknown-step"


def _build_triage_comment(result: TriageResult, workflow_owner: str) -> str:
    header = f"### CI Triage — `{result.category.value}` (confidence `{result.confidence:.2f}`)"
    meta = (
        f"- **Job:** `{result.failing_job}`\n"
        f"- **First failed step:** `{result.failing_step}`\n"
        f"- **Log reduced:** {result.log_lines_before} → {result.log_lines_after} lines"
    )
    if result.rerun_note:
        meta += f"\n- **Re-run status:** {result.rerun_note}"
    lines = [header, meta, f"\n**Root cause:** {mask_secrets(result.root_cause)}"]

    if result.suspected_file:
        loc = f"`{result.suspected_file}`" + (f":{result.suspected_line}" if result.suspected_line else "")
        lines.append(f"**Location:** {loc}")
    if result.lint_codes:
        lines.append(f"**Lint codes:** {', '.join(f'`{c}`' for c in result.lint_codes)}")
    if result.conflicting_pins:
        lines.append(f"**Conflicting/bad pins:** {', '.join(f'`{p}`' for p in result.conflicting_pins)}")
    if result.suggested_fix:
        lines.append(f"**Suggested fix:** {mask_secrets(result.suggested_fix)}")
    if result.category == TriageCategory.INFRA_CONFIG and workflow_owner:
        lines.append(f"**Workflow owner:** {workflow_owner}")
    if result.evidence_lines:
        ev = "\n".join(mask_secrets(ln) for ln in result.evidence_lines[:5])
        lines.append(f"\n**Evidence:**\n```text\n{ev}\n```")
    return "\n".join(lines)


def _category_to_label(category: TriageCategory) -> str:
    mapping = {
        TriageCategory.CODE_BUG: "ci:code-bug",
        TriageCategory.FLAKY_TEST: "ci:flaky",
        TriageCategory.DEPENDENCY: "ci:dependency",
        TriageCategory.LINT: "ci:lint",
        TriageCategory.INFRA_CONFIG: "ci:infra",
        TriageCategory.UNKNOWN: "needs-human-triage",
    }
    return mapping[category]


def build_ci_triage_graph(
    read_client: GitHubReadClient | None,
    llm_client: LLMClient | None,
):
    """Compile the CI Triage LangGraph subgraph."""

    def fetch_and_reduce(state: CITriageState) -> dict[str, Any]:
        event = state["event"]
        raw_log = state.get("raw_log") or ""
        failing_job = state.get("failing_job") or "unknown-job"
        failing_step = state.get("failing_step") or "unknown-step"

        if not raw_log and read_client is not None and event.run_id is not None:
            jobs = read_client.list_run_jobs(
                event.repo, event.run_id, installation_id=event.installation_id
            )
            job_id, job_name, step_name = _find_failed_job_and_step(jobs)
            failing_job = job_name
            failing_step = step_name
            if job_id is not None:
                raw_log = read_client.get_job_log(
                    event.repo, job_id, installation_id=event.installation_id
                )

        reduced = reduce_job_log(raw_log, failed_step_hint=failing_step if failing_step != "unknown-step" else None)
        return {
            "raw_log": raw_log,
            "failing_job": failing_job,
            "failing_step": reduced.failed_step if failing_step == "unknown-step" else failing_step,
            "reduced_log": reduced,
        }

    def classify(state: CITriageState) -> dict[str, Any]:
        event = state["event"]
        snapshot = state.get("pr_snapshot")
        reduced = state["reduced_log"]
        min_conf = float(state.get("min_confidence", 0.6))
        workflow_owner = state.get("workflow_owner", "@repo-owner")
        run_attempt = event.run_attempt or 1
        traces = list(state.get("traces") or [])

        changed_files = snapshot.changed_filenames if snapshot else []
        tools = ReadOnlyTriageTools(
            read_client,
            snapshot,
            state.get("raw_log") or "",
            max_calls=8,
            installation_id=event.installation_id,
        )
        patch_summary = tools.read_pr_patch()

        if llm_client is None:
            raise RuntimeError("LLMClient is required for CI triage classification.")

        user_prompt = build_ci_triage_user_prompt(
            failing_job=state["failing_job"],
            failing_step=state["failing_step"],
            changed_files=changed_files,
            pr_patch_summary=patch_summary,
            reduced_log=reduced.text,
            run_attempt=run_attempt,
        )
        llm_out, trace = llm_client.complete_structured(
            "ci_triage", CI_TRIAGE_SYSTEM_PROMPT, user_prompt, _TriageLLMOutput
        )
        traces.append(trace)

        # Low-confidence fallback -> unknown / needs-human-triage
        effective_category = llm_out.category
        if llm_out.confidence < min_conf:
            effective_category = TriageCategory.UNKNOWN

        rerun_note: str | None = None
        if run_attempt > 1:
            rerun_note = (
                f"Failed again on re-run attempt {run_attempt}; Shipyard will not re-run further."
            )

        triage_result = TriageResult(
            failing_job=state["failing_job"],
            failing_step=state["failing_step"],
            category=effective_category,
            confidence=llm_out.confidence,
            root_cause=mask_secrets(llm_out.root_cause),
            evidence_lines=[mask_secrets(x) for x in llm_out.evidence_lines[:5]],
            suspected_file=llm_out.suspected_file,
            suspected_line=llm_out.suspected_line,
            suggested_fix=mask_secrets(llm_out.suggested_fix),
            lint_codes=llm_out.lint_codes,
            conflicting_pins=llm_out.conflicting_pins,
            log_lines_before=reduced.lines_before,
            log_lines_after=reduced.lines_after,
            run_id=event.run_id,
            run_attempt=run_attempt,
            rerun_note=rerun_note,
        )
        triage_result.raw_summary = _build_triage_comment(triage_result, workflow_owner)

        # Build proposed actions (never executed here — gated by PolicyEngine)
        actions: list[ProposedAction] = []
        label = _category_to_label(effective_category)
        if event.pr_number is not None:
            actions.append(
                ProposedAction(
                    action_type=ActionType.ADD_LABELS,
                    idempotency_key=f"label:{event.repo}:{event.pr_number}:{event.head_sha}:{label}",
                    repo=event.repo,
                    pr_number=event.pr_number,
                    head_sha=event.head_sha,
                    payload={"labels": [label]},
                    source_agent="ci_triage",
                    reason=f"CI triage classified failure as {effective_category.value}",
                )
            )

        if effective_category == TriageCategory.FLAKY_TEST and event.run_id is not None and run_attempt == 1:
            actions.append(
                ProposedAction(
                    action_type=ActionType.RERUN_FAILED_JOBS,
                    idempotency_key=f"rerun:{event.repo}:{event.run_id}:{run_attempt}",
                    repo=event.repo,
                    pr_number=event.pr_number,
                    head_sha=event.head_sha,
                    payload={"run_id": event.run_id, "run_attempt": run_attempt},
                    source_agent="ci_triage",
                    reason="Flaky test detected on first attempt; proposing single re-run.",
                )
            )

        # Required C1 handoff: if code_bug involves a file changed by the PR (or any test failure on changed code)
        handoff: TriageHandoff | None = None
        if effective_category == TriageCategory.CODE_BUG and snapshot is not None:
            handoff = TriageHandoff(
                failing_job=triage_result.failing_job,
                failing_step=triage_result.failing_step,
                root_cause=triage_result.root_cause,
                evidence_lines=triage_result.evidence_lines,
                suspected_file=triage_result.suspected_file,
                suspected_line=triage_result.suspected_line,
            )

        return {
            "triage_result": triage_result,
            "handoff": handoff,
            "proposed_actions": actions,
            "traces": traces,
        }

    graph = StateGraph(CITriageState)
    graph.add_node("fetch_and_reduce", fetch_and_reduce)
    graph.add_node("classify", classify)
    graph.add_edge(START, "fetch_and_reduce")
    graph.add_edge("fetch_and_reduce", "classify")
    graph.add_edge("classify", END)
    return graph.compile()
