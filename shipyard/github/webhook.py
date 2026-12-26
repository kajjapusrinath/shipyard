"""GitHub webhook HMAC-SHA256 signature verification."""

from __future__ import annotations

import hashlib
import hmac


def compute_signature(raw_body: bytes, secret: str) -> str:
    """Compute GitHub-formatted `sha256=<hex>` signature over raw request bytes."""
    digest = hmac.new(secret.encode("utf-8"), raw_body, hashlib.sha256).hexdigest()
    return f"sha256={digest}"


def verify_signature(raw_body: bytes, signature_header: str | None, secret: str) -> bool:
    """Verify `X-Hub-Signature-256` against raw body bytes in constant time.

    Fails closed (returns False) if secret or header is missing or malformed.
    """
    if not secret or not signature_header:
        return False
    if not signature_header.startswith("sha256="):
        return False
    expected = compute_signature(raw_body, secret)
    return hmac.compare_digest(expected, signature_header)
