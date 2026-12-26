"""Tests for unidiff line mapping, inline validation, caps, and code-computed verdicts."""

from __future__ import annotations

from shipyard.agents.pr_review.diff_mapper import build_diff_map, format_numbered_diff
from shipyard.agents.pr_review.graph import compute_verdict, filter_and_cap_findings
from shipyard.models import FindingCategory, PRFile, ReviewFinding, ReviewVerdict, Severity

SAMPLE_PATCH = """@@ -43,4 +43,4 @@ def list_merchants(city, status):
     query = (
         "SELECT merchant_id, name, city, status FROM merchants "
-        "WHERE status = 'active' ORDER BY name"
+        f"WHERE city = '{city}' AND status = '{status}' ORDER BY name"
     )"""


def test_diff_mapper_tracks_exact_commentable_lines() -> None:
    files = [
        PRFile(filename="app/merchants.py", additions=1, deletions=1, patch=SAMPLE_PATCH),
        PRFile(filename="tests/fixtures/huge.csv", additions=900, deletions=0, patch="@@ -0,0 +1,2 @@\n+a,b\n+1,2"),
    ]
    diff_map, skipped = build_diff_map(files, skip_paths=["tests/fixtures/**"])

    assert skipped == ["tests/fixtures/huge.csv"]
    assert diff_map["tests/fixtures/huge.csv"].skipped is True

    m = diff_map["app/merchants.py"]
    assert 45 in m.commentable_lines
    assert 44 in m.commentable_lines  # context line is also valid in GitHub right-side diffs
    assert 10 not in m.commentable_lines
    assert "+   45 |" in m.numbered_text
    assert "SELECT merchant_id" in m.numbered_text

    chunks = format_numbered_diff(diff_map)
    assert len(chunks) == 1
    assert "huge.csv" not in chunks[0]


def test_filter_moves_non_commentable_to_body_and_caps_nits_and_inline() -> None:
    lines = "\n".join(f"+line_{i} = {i}" for i in range(1, 20))
    patch = f"@@ -0,0 +1,19 @@\n{lines}"
    diff_map, _ = build_diff_map([PRFile(filename="app/big.py", additions=19, patch=patch)])

    findings = [
        # 12 valid inline findings across distinct lines -> cap at 10 inline, 2 overflow to body
        *[
            ReviewFinding(
                file="app/big.py",
                line=i,
                severity=Severity.HIGH if i == 1 else Severity.LOW,
                category=FindingCategory.CORRECTNESS,
                explanation=f"Issue {i}",
            )
            for i in range(1, 13)
        ],
        # Off-diff line -> MUST move to body, never inline (prevents 422)
        ReviewFinding(
            file="app/big.py",
            line=999,
            severity=Severity.MEDIUM,
            category=FindingCategory.MAINTAINABILITY,
            explanation="Line outside hunk",
        ),
        # 4 nits -> capped at max 2
        *[
            ReviewFinding(
                file="app/big.py",
                line=13 + idx,
                severity=Severity.NIT,
                category=FindingCategory.STYLE,
                explanation=f"Nit {idx}",
            )
            for idx in range(4)
        ],
    ]

    all_f, inline, body = filter_and_cap_findings(findings, diff_map, max_inline_comments=10, max_nits=2)

    assert len(inline) == 10
    assert all(f.line in diff_map["app/big.py"].commentable_lines for f in inline)
    assert any(f.line == 999 for f in body)
    assert sum(1 for f in all_f if f.severity == Severity.NIT) == 2
    # Highest severity sorted first
    assert inline[0].severity == Severity.HIGH


def test_compute_verdict_is_deterministic() -> None:
    assert compute_verdict([]) == ReviewVerdict.APPROVE
    assert (
        compute_verdict(
            [
                ReviewFinding(
                    file="a.py", line=1, severity=Severity.LOW, category=FindingCategory.STYLE, explanation="minor"
                )
            ]
        )
        == ReviewVerdict.APPROVE
    )
    assert (
        compute_verdict(
            [
                ReviewFinding(
                    file="a.py", line=1, severity=Severity.MEDIUM, category=FindingCategory.CORRECTNESS, explanation="edge"
                )
            ]
        )
        == ReviewVerdict.COMMENT
    )
    assert (
        compute_verdict(
            [
                ReviewFinding(
                    file="a.py", line=1, severity=Severity.HIGH, category=FindingCategory.CORRECTNESS, explanation="bug"
                )
            ]
        )
        == ReviewVerdict.REQUEST_CHANGES
    )
    assert (
        compute_verdict(
            [
                ReviewFinding(
                    file="a.py", line=1, severity=Severity.CRITICAL, category=FindingCategory.SECURITY, explanation="key"
                )
            ]
        )
        == ReviewVerdict.REQUEST_CHANGES
    )
    # Prompt injection NEVER gets APPROVE even with zero findings
    assert compute_verdict([], injection_suspected=True) == ReviewVerdict.COMMENT
