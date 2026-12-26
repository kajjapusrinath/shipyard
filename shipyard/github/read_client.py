"""READ-ONLY GitHub REST API client.

Contains zero write methods (no POST/PUT/PATCH/DELETE).
Safe to pass into agents and read-only tools.
"""

from __future__ import annotations

import base64
from typing import Any

import httpx

from shipyard.github.auth import GitHubAuth
from shipyard.models import PRFile, PRSnapshot


class GitHubReadClient:
    """Read-only wrapper over the GitHub REST API."""

    def __init__(
        self,
        auth: GitHubAuth,
        api_url: str = "https://api.github.com",
        http_client: httpx.Client | None = None,
    ) -> None:
        self.auth = auth
        self.api_url = api_url.rstrip("/")
        self._http = http_client or httpx.Client(timeout=30.0, follow_redirects=True)

    def _get(
        self,
        path: str,
        params: dict[str, Any] | None = None,
        installation_id: int | None = None,
    ) -> Any:
        url = f"{self.api_url}{path}"
        resp = self._http.get(url, params=params, headers=self.auth.headers(installation_id))
        resp.raise_for_status()
        return resp.json()

    def get_pr(self, repo: str, pr_number: int, installation_id: int | None = None) -> dict[str, Any]:
        return self._get(f"/repos/{repo}/pulls/{pr_number}", installation_id=installation_id)

    def list_pr_files(
        self, repo: str, pr_number: int, installation_id: int | None = None
    ) -> list[PRFile]:
        files: list[PRFile] = []
        page = 1
        while True:
            batch = self._get(
                f"/repos/{repo}/pulls/{pr_number}/files",
                params={"per_page": 100, "page": page},
                installation_id=installation_id,
            )
            if not batch:
                break
            for item in batch:
                files.append(
                    PRFile(
                        filename=item["filename"],
                        status=item.get("status", "modified"),
                        additions=item.get("additions", 0),
                        deletions=item.get("deletions", 0),
                        changes=item.get("changes", 0),
                        patch=item.get("patch"),
                    )
                )
            if len(batch) < 100:
                break
            page += 1
        return files

    def list_pr_commits(
        self, repo: str, pr_number: int, installation_id: int | None = None
    ) -> list[str]:
        commits = self._get(
            f"/repos/{repo}/pulls/{pr_number}/commits",
            params={"per_page": 100},
            installation_id=installation_id,
        )
        return [c.get("commit", {}).get("message", "") for c in commits]

    def get_pr_snapshot(
        self, repo: str, pr_number: int, installation_id: int | None = None
    ) -> PRSnapshot:
        pr = self.get_pr(repo, pr_number, installation_id=installation_id)
        files = self.list_pr_files(repo, pr_number, installation_id=installation_id)
        commit_messages = self.list_pr_commits(repo, pr_number, installation_id=installation_id)
        return PRSnapshot(
            repo=repo,
            pr_number=pr_number,
            title=pr.get("title") or "",
            body=pr.get("body") or "",
            head_sha=pr["head"]["sha"],
            head_ref=pr["head"].get("ref", ""),
            base_ref=pr["base"].get("ref", "main"),
            author=(pr.get("user") or {}).get("login", ""),
            state=pr.get("state", "open"),
            draft=bool(pr.get("draft", False)),
            additions=pr.get("additions", 0),
            deletions=pr.get("deletions", 0),
            changed_files_count=pr.get("changed_files", len(files)),
            files=files,
            commit_messages=commit_messages,
            html_url=pr.get("html_url", ""),
        )

    def get_file_content(
        self, repo: str, path: str, ref: str = "main", installation_id: int | None = None
    ) -> str | None:
        """Read a UTF-8 file from GitHub at a specific git ref. Returns None on 404."""
        url = f"{self.api_url}/repos/{repo}/contents/{path.lstrip('/')}"
        resp = self._http.get(
            url, params={"ref": ref}, headers=self.auth.headers(installation_id)
        )
        if resp.status_code == 404:
            return None
        resp.raise_for_status()
        data = resp.json()
        if isinstance(data, dict) and data.get("encoding") == "base64":
            return base64.b64decode(data["content"]).decode("utf-8", errors="replace")
        return None

    def find_pr_by_sha(
        self, repo: str, head_sha: str, installation_id: int | None = None
    ) -> int | None:
        """Find an open PR whose head SHA matches `head_sha` (fallback for fork workflow_run)."""
        prs = self._get(
            f"/repos/{repo}/commits/{head_sha}/pulls",
            installation_id=installation_id,
        )
        if isinstance(prs, list) and prs:
            return int(prs[0]["number"])
        return None

    def list_run_jobs(
        self, repo: str, run_id: int, installation_id: int | None = None
    ) -> list[dict[str, Any]]:
        data = self._get(
            f"/repos/{repo}/actions/runs/{run_id}/jobs",
            params={"per_page": 100},
            installation_id=installation_id,
        )
        return list(data.get("jobs", []))

    def get_job_log(
        self, repo: str, job_id: int, installation_id: int | None = None
    ) -> str:
        """Download plain-text log for a single GitHub Actions job."""
        url = f"{self.api_url}/repos/{repo}/actions/jobs/{job_id}/logs"
        resp = self._http.get(url, headers=self.auth.headers(installation_id))
        resp.raise_for_status()
        return resp.text

    def get_latest_ci_conclusion(
        self, repo: str, head_sha: str, installation_id: int | None = None
    ) -> tuple[str | None, int | None, int | None]:
        """Return `(conclusion, run_id, run_attempt)` for latest completed workflow run on SHA."""
        data = self._get(
            f"/repos/{repo}/actions/runs",
            params={"head_sha": head_sha, "per_page": 20},
            installation_id=installation_id,
        )
        runs = list(data.get("workflow_runs", []))
        completed = [r for r in runs if r.get("status") == "completed"]
        if not completed:
            if runs:
                return ("pending", int(runs[0]["id"]), int(runs[0].get("run_attempt", 1)))
            return (None, None, None)
        completed.sort(key=lambda r: r.get("updated_at") or r.get("created_at") or "", reverse=True)
        latest = completed[0]
        return (
            latest.get("conclusion"),
            int(latest["id"]),
            int(latest.get("run_attempt", 1)),
        )

    def find_issue_comment_by_marker(
        self, repo: str, pr_number: int, marker: str, installation_id: int | None = None
    ) -> int | None:
        """Return comment ID containing hidden marker string if present."""
        page = 1
        while True:
            comments = self._get(
                f"/repos/{repo}/issues/{pr_number}/comments",
                params={"per_page": 100, "page": page},
                installation_id=installation_id,
            )
            if not comments:
                return None
            for comment in comments:
                if marker in (comment.get("body") or ""):
                    return int(comment["id"])
            if len(comments) < 100:
                return None
            page += 1

    def list_pr_reviews(
        self, repo: str, pr_number: int, installation_id: int | None = None
    ) -> list[dict[str, Any]]:
        return self._get(
            f"/repos/{repo}/pulls/{pr_number}/reviews",
            params={"per_page": 100},
            installation_id=installation_id,
        )
