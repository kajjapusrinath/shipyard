"""Read-only tools for the CI Triage subagent with a strict call budget."""

from __future__ import annotations

import re

from shipyard.github.read_client import GitHubReadClient
from shipyard.models import PRSnapshot
from shipyard.policy.output_filter import mask_secrets


class ReadOnlyTriageTools:
    """Bounded read-only toolbelt passed to CI triage (zero write capability)."""

    def __init__(
        self,
        read_client: GitHubReadClient | None,
        snapshot: PRSnapshot | None,
        raw_log: str,
        *,
        max_calls: int = 8,
        installation_id: int | None = None,
    ) -> None:
        self._read_client = read_client
        self._snapshot = snapshot
        self._raw_log = raw_log
        self._max_calls = max_calls
        self._installation_id = installation_id
        self.calls_used = 0

    def _consume_budget(self) -> None:
        if self.calls_used >= self._max_calls:
            raise RuntimeError(f"Tool call budget exhausted ({self._max_calls} calls).")
        self.calls_used += 1

    def read_file(self, path: str) -> str:
        """Read a file from the PR's head commit."""
        self._consume_budget()
        if not self._read_client or not self._snapshot:
            return "[unavailable in offline mode]"
        content = self._read_client.get_file_content(
            self._snapshot.repo,
            path,
            ref=self._snapshot.head_sha,
            installation_id=self._installation_id,
        )
        if content is None:
            return f"[file not found: {path}]"
        return mask_secrets(content[:4000])

    def read_pr_patch(self, path: str | None = None) -> str:
        """Return diff patches for all changed files or a single path."""
        self._consume_budget()
        if not self._snapshot:
            return "[no PR snapshot]"
        chunks: list[str] = []
        for f in self._snapshot.files:
            if path and f.filename != path:
                continue
            chunks.append(f"--- {f.filename} ({f.status}, +{f.additions}/-{f.deletions}) ---\n{f.patch or ''}")
        return mask_secrets("\n\n".join(chunks)[:6000])

    def search_log(self, pattern: str, max_hits: int = 20) -> str:
        """Regex-search the raw job log (masked) returning matching lines with context."""
        self._consume_budget()
        try:
            rx = re.compile(pattern, re.IGNORECASE)
        except re.error as exc:
            return f"[invalid regex: {exc}]"
        hits: list[str] = []
        for idx, line in enumerate(self._raw_log.splitlines(), start=1):
            if rx.search(line):
                hits.append(f"L{idx}: {mask_secrets(line[:300])}")
                if len(hits) >= max_hits:
                    break
        return "\n".join(hits) if hits else "[no matches]"
