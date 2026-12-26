"""GitHub App JWT generation and installation token caching."""

from __future__ import annotations

import time
from typing import Any

import httpx
import jwt

from shipyard.config import Settings


class GitHubAuth:
    """Provides Bearer tokens for GitHub REST API calls using GitHub App credentials."""

    def __init__(self, settings: Settings, http_client: httpx.Client | None = None) -> None:
        self.settings = settings
        self._http = http_client or httpx.Client(timeout=20.0)
        self._cached_token: str | None = None
        self._expires_at: float = 0.0

    def _build_app_jwt(self) -> str:
        if not self.settings.github_app_id:
            raise ValueError("GITHUB_APP_ID is required for GitHub App authentication.")
        private_key = self.settings.load_private_key()
        if not private_key:
            raise ValueError("GitHub App private key not found.")
        now = int(time.time())
        payload = {
            "iat": now - 60,
            "exp": now + 9 * 60,
            "iss": str(self.settings.github_app_id),
        }
        return jwt.encode(payload, private_key, algorithm="RS256")

    def get_token(self, installation_id: int | None = None) -> str:
        """Return a valid installation access token (cached until 60s before expiry)."""
        inst_id = installation_id or self.settings.github_installation_id
        now = time.time()
        if self._cached_token and now < self._expires_at - 60:
            return self._cached_token

        if self.settings.github_app_id and inst_id and self.settings.load_private_key():
            app_jwt = self._build_app_jwt()
            url = f"{self.settings.github_api_url.rstrip('/')}/app/installations/{inst_id}/access_tokens"
            resp = self._http.post(
                url,
                headers={
                    "Authorization": f"Bearer {app_jwt}",
                    "Accept": "application/vnd.github+json",
                    "X-GitHub-Api-Version": "2022-11-28",
                },
            )
            resp.raise_for_status()
            data: dict[str, Any] = resp.json()
            self._cached_token = data["token"]
            # Installation tokens are valid for 1 hour; cache conservatively for 50 minutes
            self._expires_at = now + 50 * 60
            return self._cached_token

        if self.settings.github_token:
            return self.settings.github_token

        raise RuntimeError(
            "No GitHub credentials configured. Set GITHUB_APP_ID + GITHUB_INSTALLATION_ID + "
            "GITHUB_PRIVATE_KEY_PATH (recommended) or GITHUB_TOKEN."
        )

    def headers(self, installation_id: int | None = None) -> dict[str, str]:
        return {
            "Authorization": f"Bearer {self.get_token(installation_id)}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
        }
