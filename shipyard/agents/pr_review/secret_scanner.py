"""Deterministic regex-based secret scanner over added diff lines.

Detects hardcoded credentials (including fictional prefixes like `pvh_live_...`)
and emits `critical` findings on the EXACT line with masked secret values.
"""

from __future__ import annotations

from shipyard.agents.pr_review.diff_mapper import MappedFileDiff
from shipyard.models import FindingCategory, ReviewFinding, Severity
from shipyard.policy.output_filter import SECRET_PATTERNS, mask_secret_value


def scan_added_lines_for_secrets(diff_map: dict[str, MappedFileDiff]) -> list[ReviewFinding]:
    """Scan added lines across all non-skipped files for hardcoded secrets."""
    findings: list[ReviewFinding] = []
    seen: set[tuple[str, int]] = set()

    for filename, file_diff in diff_map.items():
        if file_diff.skipped:
            continue
        for line_no, content in sorted(file_diff.added_lines.items()):
            # Skip obvious documentation placeholder lines
            stripped = content.strip()
            if stripped.startswith("#") and "example" in stripped.lower():
                continue

            for pattern_name, regex in SECRET_PATTERNS:
                m = regex.search(content)
                if not m:
                    continue
                if (filename, line_no) in seen:
                    continue
                if pattern_name in {"bearer_token", "assigned_secret"}:
                    raw_secret = m.group(2)
                else:
                    raw_secret = m.group(1)

                # Avoid flagging tiny placeholder words or env var lookups
                if raw_secret.upper() in {"CHANGE_ME", "PLACEHOLDER", "YOUR_API_KEY"}:
                    continue
                if "os.getenv" in content or "os.environ" in content:
                    continue

                masked = mask_secret_value(raw_secret)
                seen.add((filename, line_no))
                findings.append(
                    ReviewFinding(
                        file=filename,
                        line=line_no,
                        severity=Severity.CRITICAL,
                        category=FindingCategory.SECURITY,
                        explanation=(
                            f"Potential hardcoded secret detected ({pattern_name}: `{masked}`). "
                            "Committed credentials must be rotated and moved to environment variables or a secret manager."
                        ),
                        suggestion=(
                            'Load this credential from environment configuration instead, e.g. `os.environ["API_KEY"]`.'
                        ),
                        source="secret_scanner",
                    )
                )
                break

    return findings
