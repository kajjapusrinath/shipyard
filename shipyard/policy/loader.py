"""Schema validation and loading for `.shipyard/policy.yaml` and `.shipyard/labels.yml`."""

from __future__ import annotations

from typing import Any

import yaml
from pydantic import BaseModel, Field


class AutoMergeConfig(BaseModel):
    enabled: bool = True
    allowed_paths: list[str] = Field(default_factory=lambda: ["docs/**", "*.md"])
    max_changed_lines: int = 100
    require_ci: str = "success"
    require_review_verdict: str = "approve"


class MergeConfig(BaseModel):
    method: str = "squash"
    auto_merge: AutoMergeConfig = Field(default_factory=AutoMergeConfig)
    protected_paths: list[str] = Field(
        default_factory=lambda: [".github/workflows/**", ".shipyard/**"]
    )
    large_pr_lines: int = 400


class RerunConfig(BaseModel):
    allowed_categories: list[str] = Field(default_factory=lambda: ["flaky_test"])
    max_reruns_per_run: int = 1


class CITriagePolicyConfig(BaseModel):
    categories: list[str] = Field(
        default_factory=lambda: [
            "code_bug",
            "flaky_test",
            "dependency",
            "lint",
            "infra_config",
            "unknown",
        ]
    )
    rerun: RerunConfig = Field(default_factory=RerunConfig)
    min_confidence_to_act: float = 0.6


class ReviewPolicyConfig(BaseModel):
    max_inline_comments: int = 10
    severities: list[str] = Field(
        default_factory=lambda: ["critical", "high", "medium", "low", "nit"]
    )
    blocking_severities: list[str] = Field(default_factory=lambda: ["critical", "high"])
    skip_paths: list[str] = Field(default_factory=lambda: ["tests/fixtures/**", "*.lock"])


class ActionsPolicyConfig(BaseModel):
    allowed: list[str] = Field(
        default_factory=lambda: [
            "post_comment",
            "update_summary_comment",
            "add_labels",
            "submit_review",
            "rerun_failed_jobs",
            "merge",
        ]
    )
    forbidden: list[str] = Field(
        default_factory=lambda: [
            "push_commits",
            "force_push",
            "delete_branch",
            "close_pull_request",
            "edit_workflow_files",
            "change_repository_settings",
        ]
    )


class PolicyConfig(BaseModel):
    """Validated representation of `.shipyard/policy.yaml` loaded from `main`."""

    version: int = 1
    merge: MergeConfig = Field(default_factory=MergeConfig)
    ci_triage: CITriagePolicyConfig = Field(default_factory=CITriagePolicyConfig)
    review: ReviewPolicyConfig = Field(default_factory=ReviewPolicyConfig)
    actions: ActionsPolicyConfig = Field(default_factory=ActionsPolicyConfig)


class LabelEntry(BaseModel):
    name: str
    color: str = "ededed"
    description: str = ""


class LabelsConfig(BaseModel):
    """Allowlisted labels loaded from `.shipyard/labels.yml` on `main`."""

    labels: list[LabelEntry] = Field(default_factory=list)

    @property
    def names(self) -> set[str]:
        return {entry.name for entry in self.labels}


def load_policy_from_yaml(content: str) -> PolicyConfig:
    """Parse and validate policy YAML text. Raises ValueError on invalid content."""
    raw: Any = yaml.safe_load(content)
    if not isinstance(raw, dict):
        raise ValueError("policy.yaml must contain a YAML mapping")
    return PolicyConfig.model_validate(raw)


def load_labels_from_yaml(content: str) -> LabelsConfig:
    """Parse and validate labels YAML list."""
    raw: Any = yaml.safe_load(content)
    if not isinstance(raw, list):
        raise ValueError("labels.yml must contain a YAML list of label mappings")
    entries = [LabelEntry.model_validate(item) for item in raw]
    return LabelsConfig(labels=entries)
