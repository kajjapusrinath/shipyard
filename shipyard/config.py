"""Application configuration and per-role model loading."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml
from dotenv import load_dotenv
from pydantic import BaseModel, Field
from pydantic_settings import BaseSettings, SettingsConfigDict

# Ensure provider API keys (GEMINI_API_KEY, GROQ_API_KEY, etc.) in `.env` are
# visible in `os.environ` for LiteLLM without overriding explicit shell env vars.
load_dotenv(override=False)


class RoleModelConfig(BaseModel):
    """LLM configuration for a single agent role."""

    model: str
    fallback_models: list[str] = Field(default_factory=list)
    temperature: float = 0.0
    max_tokens: int = 2048
    timeout_seconds: int = 60
    max_tool_calls: int = 8
    max_diff_chars_per_call: int = 24000


class ModelsConfig(BaseModel):
    """All role model configurations loaded from config/models.yaml."""

    roles: dict[str, RoleModelConfig]

    def get(self, role: str) -> RoleModelConfig:
        if role not in self.roles:
            raise KeyError(f"Role '{role}' is not defined in models.yaml")
        return self.roles[role]


class Settings(BaseSettings):
    """Environment-backed runtime settings for Shipyard."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    github_app_id: int | None = None
    github_installation_id: int | None = None
    github_private_key_path: str | None = None
    github_private_key: str | None = None
    github_bot_login: str = "shipyard-bot[bot]"
    github_token: str | None = None
    github_webhook_secret: str = ""
    github_api_url: str = "https://api.github.com"

    shipyard_default_repo: str = ""
    shipyard_default_branch: str = "main"
    shipyard_models_config: str = "config/models.yaml"
    shipyard_db_path: str = "data/shipyard.db"
    shipyard_events_dir: str = "events/recorded"
    shipyard_dry_run: bool = True
    shipyard_workflow_owner: str = "@repo-owner"

    shipyard_api_base_url: str = "http://127.0.0.1:8000"
    shipyard_dashboard_users: str = "admin:change-me-admin"
    shipyard_api_auth_token: str = ""

    def load_private_key(self) -> str | None:
        """Return inline PEM key or read from configured path."""
        if self.github_private_key:
            return self.github_private_key.replace("\\n", "\n")
        if self.github_private_key_path:
            key_path = Path(self.github_private_key_path)
            if key_path.exists():
                return key_path.read_text(encoding="utf-8")
        return None

    def parse_dashboard_users(self) -> dict[str, str]:
        """Parse comma-separated `user:pass` entries for dashboard login."""
        users: dict[str, str] = {}
        for item in self.shipyard_dashboard_users.split(","):
            entry = item.strip()
            if not entry or ":" not in entry:
                continue
            username, password = entry.split(":", 1)
            users[username.strip()] = password
        return users


def load_models_config(path: str | Path | None = None) -> ModelsConfig:
    """Load and validate per-role model names from YAML."""
    cfg_path = Path(path or "config/models.yaml")
    if not cfg_path.exists():
        # Fall back relative to repository root when invoked from subdirs/tests
        repo_root = Path(__file__).resolve().parent.parent
        candidate = repo_root / cfg_path
        if candidate.exists():
            cfg_path = candidate
        else:
            raise FileNotFoundError(f"models.yaml not found at {cfg_path}")
    raw: dict[str, Any] = yaml.safe_load(cfg_path.read_text(encoding="utf-8")) or {}
    return ModelsConfig.model_validate(raw)


class RuntimeContext(BaseModel):
    """Lightweight helper describing execution options passed into pipeline."""

    dry_run: bool = True
    default_branch: str = "main"
    workflow_owner: str = "@repo-owner"
    extra: dict[str, Any] = Field(default_factory=dict)
