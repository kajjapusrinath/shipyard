"""Shared LangGraph state for the Shipyard supervisor."""

from __future__ import annotations

from typing import TypedDict

from shipyard.models import (
    EventRecord,
    ExecutionRecord,
    InjectionReport,
    PolicyDecision,
    PolicyFacts,
    ProposedAction,
    PRSnapshot,
    ReviewResult,
    TraceStep,
    TriageHandoff,
    TriageResult,
)
from shipyard.policy.loader import PolicyConfig


class ShipyardState(TypedDict, total=False):
    event: EventRecord
    pr_snapshot: PRSnapshot | None
    policy: PolicyConfig | None
    policy_loaded: bool
    allowed_labels: set[str] | None
    injection_report: InjectionReport
    triage_result: TriageResult | None
    handoff: TriageHandoff | None
    review_result: ReviewResult | None
    ci_conclusion: str | None
    rerun_confirmation: str | None
    facts: PolicyFacts | None
    proposed_actions: list[ProposedAction]
    policy_decisions: list[PolicyDecision]
    executions: list[ExecutionRecord]
    traces: list[TraceStep]
    summary_comment: str
    error: str | None
