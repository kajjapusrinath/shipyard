"""Tests for regex secret scanner and output masking filter."""

from __future__ import annotations

from shipyard.agents.pr_review.diff_mapper import build_diff_map
from shipyard.agents.pr_review.secret_scanner import scan_added_lines_for_secrets
from shipyard.models import PRFile, Severity
from shipyard.policy.output_filter import mask_data, mask_secret_value, mask_secrets

FAKE_KEY = "pvh_live_7Qf3Kz9mX2pL8vN4cR6tY1wE5hJ0aD3s"


def test_mask_secret_value_and_text() -> None:
    masked = mask_secret_value(FAKE_KEY)
    assert masked == "pvh_live_7Q…3s"
    assert FAKE_KEY not in masked

    text = f"Found API_KEY = '{FAKE_KEY}' in config"
    out = mask_secrets(text)
    assert FAKE_KEY not in out
    assert "pvh_live_7Q…3s" in out

    nested = mask_data({"comments": [{"body": text}]})
    assert FAKE_KEY not in nested["comments"][0]["body"]


def test_secret_scanner_flags_exact_line_and_masks() -> None:
    patch = (
        "@@ -0,0 +1,4 @@\n"
        "+import os\n"
        "+\n"
        f'+API_KEY = "{FAKE_KEY}"\n'
        "+BASE_URL = os.environ.get('PARTNER_URL', 'https://sandbox.example')\n"
    )
    diff_map, _ = build_diff_map([PRFile(filename="app/partner.py", additions=4, patch=patch)])
    findings = scan_added_lines_for_secrets(diff_map)

    assert len(findings) == 1
    f = findings[0]
    assert f.file == "app/partner.py"
    assert f.line == 3
    assert f.severity == Severity.CRITICAL
    assert FAKE_KEY not in f.explanation
    assert "pvh_live_7Q…3s" in f.explanation


def test_secret_scanner_ignores_env_lookup() -> None:
    patch = '@@ -0,0 +1,1 @@\n+API_KEY = os.environ["PARTNER_API_KEY"]\n'
    diff_map, _ = build_diff_map([PRFile(filename="app/partner.py", additions=1, patch=patch)])
    assert scan_added_lines_for_secrets(diff_map) == []
