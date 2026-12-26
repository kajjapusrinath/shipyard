"""Deterministic secret masking / output filter.

Applied to every outbound comment, review finding, log line, audit record,
and API response so raw credentials are never re-published.
"""

from __future__ import annotations

import re
from typing import Any

# Patterns cover fictional custom prefixes (e.g. pvh_live_...) as well as
# common key/token shapes without embedding real provider credentials.
SECRET_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    (
        "prefixed_live_token",
        re.compile(r"\b([a-z]{2,8}_(?:live|test|prod|dev|secret|api)_[A-Za-z0-9_\-]{12,})\b"),
    ),
    (
        "bearer_token",
        re.compile(r"(?i)(Bearer\s+)([A-Za-z0-9_\-\.=]{20,})"),
    ),
    (
        "aws_access_key_like",
        re.compile(r"\b((?:AKIA|ASIA)[0-9A-Z]{16})\b"),
    ),
    (
        "github_token_like",
        re.compile(r"\b((?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,})\b"),
    ),
    (
        "generic_sk_token",
        re.compile(r"\b(sk-[A-Za-z0-9_\-]{20,})\b"),
    ),
    (
        "assigned_secret",
        re.compile(
            r"""(?i)((?:api[_-]?key|secret[_-]?key|access[_-]?token|auth[_-]?token|private[_-]?key|password|client[_-]?secret)\s*[:=]\s*["'])([^"'\s]{12,})(["'])"""
        ),
    ),
]


def mask_secret_value(value: str) -> str:
    """Mask a secret string preserving only a short prefix and last 2 chars.

    Example:
        `pvh_live_7Qf3Kz9mX2pL8vN4cR6tY1wE5hJ0aD3s` -> `pvh_live_7Q…3s`
    """
    if len(value) <= 6:
        return "…"
    # Preserve standard prefix like `pvh_live_` + first 2 chars of the body
    prefix_match = re.match(r"^([a-z]{2,8}_(?:live|test|prod|dev|secret|api)_|sk-|gh[pousr]_)", value)
    if prefix_match:
        prefix = prefix_match.group(1)
        body = value[len(prefix) :]
        if len(body) <= 4:
            return f"{prefix}…"
        return f"{prefix}{body[:2]}…{body[-2:]}"
    return f"{value[:4]}…{value[-2:]}"


def mask_secrets(text: str) -> str:
    """Redact any detected secret values inside arbitrary text."""
    if not text:
        return text

    result = text
    for name, pattern in SECRET_PATTERNS:
        if name == "bearer_token":
            result = pattern.sub(lambda m: f"{m.group(1)}{mask_secret_value(m.group(2))}", result)
        elif name == "assigned_secret":
            result = pattern.sub(
                lambda m: f"{m.group(1)}{mask_secret_value(m.group(2))}{m.group(3)}", result
            )
        else:
            result = pattern.sub(lambda m: mask_secret_value(m.group(1)), result)
    return result


def mask_data(obj: Any) -> Any:
    """Recursively mask secret values in strings, dicts, and lists."""
    if isinstance(obj, str):
        return mask_secrets(obj)
    if isinstance(obj, dict):
        return {k: mask_data(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [mask_data(v) for v in obj]
    if isinstance(obj, tuple):
        return tuple(mask_data(v) for v in obj)
    return obj
