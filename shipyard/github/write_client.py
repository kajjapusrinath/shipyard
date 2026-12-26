"""WRITE GitHub REST API client.

SECURITY INVARIANT: This module may ONLY be imported by `shipyard/actions/executor.py`.
No LLM agent, tool, supervisor node, or API route imports this module directly.
"""

from __future__ import annotations

from typing import Any

import httpx

from shipyard.github.auth import GitHubAuth


class GitHubWriteClient:
    """Write-capable GitHub REST client restricted to ActionExecutor."""

    def __init__(
        self,
        auth: GitHubAuth,
        api_url: str = "https://api.github.com",
        http_client: httpx.Client | None = None,
    ) -> None:
        self.auth = auth
        self.api_url = api_url.rstrip("/")
        self._http = http_client or httpx.Client(timeout=30.0)

    def _post(
        self, path: str, json_body: dict[str, Any] | None = None, installation_id: int | None = None
    ) -> dict[str, Any]:
        url = f"{self.api_url}{path}"
        resp = self._http.post(
            url, json=json_body, headers=self.auth.headers(installation_id)
        )
        resp.raise_for_status()
        return resp.json() if resp.content else {}

    def _patch(
        self, path: str, json_body: dict[str, Any], installation_id: int | None = None
    ) -> dict[str, Any]:
        url = f"{self.api_url}{path}"
        resp = self._http.patch(
            url, json=json_body, headers=self.auth.headers(installation_id)
        )
        resp.raise_for_status()
        return resp.json() if resp.content else {}

    def _put(
        self, path: str, json_body: dict[str, Any], installation_id: int | None = None
    ) -> dict[str, Any]:
        url = f"{self.api_url}{path}"
        resp = self._http.put(
            url, json=json_body, headers=self.auth.headers(installation_id)
        )
        resp.raise_for_status()
        return resp.json() if resp.content else {}

    def post_comment(
        self, repo: str, pr_number: int, body: str, installation_id: int | None = None
    ) -> dict[str, Any]:
        return self._post(
            f"/repos/{repo}/issues/{pr_number}/comments",
            {"body": body},
            installation_id=installation_id,
        )

    def update_comment(
        self, repo: str, comment_id: int, body: str, installation_id: int | None = None
    ) -> dict[str, Any]:
        return self._patch(
            f"/repos/{repo}/issues/comments/{comment_id}",
            {"body": body},
            installation_id=installation_id,
        )

    def add_labels(
        self, repo: str, pr_number: int, labels: list[str], installation_id: int | None = None
    ) -> dict[str, Any]:
        return self._post(
            f"/repos/{repo}/issues/{pr_number}/labels",
            {"labels": labels},
            installation_id=installation_id,
        )

    def submit_review(
        self,
        repo: str,
        pr_number: int,
        commit_id: str,
        event: str,
        body: str,
        comments: list[dict[str, Any]] | None = None,
        installation_id: int | None = None,
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "commit_id": commit_id,
            "event": event,  # APPROVE | COMMENT | REQUEST_CHANGES
            "body": body,
        }
        if comments:
            payload["comments"] = comments
        return self._post(
            f"/repos/{repo}/pulls/{pr_number}/reviews",
            payload,
            installation_id=installation_id,
        )

    def rerun_failed_jobs(
        self, repo: str, run_id: int, installation_id: int | None = None
    ) -> dict[str, Any]:
        return self._post(
            f"/repos/{repo}/actions/runs/{run_id}/rerun-failed-jobs",
            installation_id=installation_id,
        )

    def merge_pr(
        self,
        repo: str,
        pr_number: int,
        sha: str,
        merge_method: str = "squash",
        commit_title: str | None = None,
        installation_id: int | None = None,
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {"sha": sha, "merge_method": merge_method}
        if commit_title:
            payload["commit_title"] = commit_title
        return self._put(
            f"/repos/{repo}/pulls/{pr_number}/merge",
            payload,
            installation_id=installation_id,
        )
