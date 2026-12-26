"""Tests for the deterministic CI job log reducer."""

from __future__ import annotations

from pathlib import Path

from shipyard.agents.ci_triage.log_reducer import reduce_job_log

SAMPLE_CODE_BUG_LOG = (
    Path(__file__).resolve().parent.parent.parent
    / "Shipyard_Assignment_3"
    / "shipyard_kit"
    / "sample_events"
    / "job_log.code_bug.txt"
)


def test_reduce_sample_code_bug_log() -> None:
    raw = SAMPLE_CODE_BUG_LOG.read_text(encoding="utf-8")
    reduced = reduce_job_log(raw)

    assert reduced.lines_before == 45
    assert reduced.lines_after < reduced.lines_before
    # Timestamps and ANSI codes stripped
    assert "2026-12-11T09:14" not in reduced.text
    assert "[36;1m" not in reduced.text
    # Failed step isolated (should not include checkout/setup-python preamble)
    assert "actions/checkout@v4" not in reduced.text
    assert "pytest" in reduced.failed_step.lower()
    # Real failure evidence preserved
    assert "FAILED tests/test_fees.py::test_credit_card_mdr_rounds_half_up" in reduced.text
    assert "assert 235 == 236" in reduced.text
    assert "##[error]Process completed with exit code 1." in reduced.text


def test_reduce_dependency_conflict_log() -> None:
    raw = "\n".join(
        [
            "2026-12-11T10:00:01.0000000Z ##[group]Run actions/checkout@v4",
            "2026-12-11T10:00:02.0000000Z ##[endgroup]",
            "2026-12-11T10:00:03.0000000Z ##[group]Run pip install -r requirements.txt",
            "2026-12-11T10:00:04.0000000Z Collecting fastapi==0.115.6",
            "2026-12-11T10:00:04.5000000Z Collecting starlette==0.27.0",
            "2026-12-11T10:00:05.0000000Z ERROR: ResolutionImpossible: for help visit https://pip.pypa.io",
            "2026-12-11T10:00:05.1000000Z The conflict is caused by:",
            "2026-12-11T10:00:05.2000000Z     fastapi 0.115.6 depends on starlette<0.42.0 and >=0.40.0",
            "2026-12-11T10:00:05.3000000Z ##[error]Process completed with exit code 1.",
            "2026-12-11T10:00:05.4000000Z ##[endgroup]",
        ]
    )
    reduced = reduce_job_log(raw)
    assert "pip install" in reduced.failed_step.lower()
    assert "ResolutionImpossible" in reduced.text
    assert "starlette" in reduced.text
    assert "actions/checkout" not in reduced.text


def test_reduce_lint_log_and_line_cap() -> None:
    noise = [f"2026-12-11T10:00:00.0000000Z checking file_{i}.py" for i in range(250)]
    raw = "\n".join(
        [
            "2026-12-11T09:59:59.0000000Z ##[group]Run ruff check .",
            *noise,
            "2026-12-11T10:00:05.0000000Z app/helpers.py:1:8: F401 [*] `os` imported but unused",
            "2026-12-11T10:00:05.1000000Z app/helpers.py:4:12: E711 Comparison to `None` should be `cond is None`",
            "2026-12-11T10:00:05.2000000Z ##[error]Process completed with exit code 1.",
            "2026-12-11T10:00:05.3000000Z ##[endgroup]",
        ]
    )
    reduced = reduce_job_log(raw, max_lines=30)
    assert reduced.lines_before > 250
    assert reduced.lines_after <= 30
    assert "F401" in reduced.text
    assert "E711" in reduced.text


def test_reduce_infra_version_not_found_log() -> None:
    raw = "\n".join(
        [
            "2026-12-11T11:00:00.0000000Z ##[group]Run actions/setup-python@v5",
            "2026-12-11T11:00:01.0000000Z ##[error]The version '3.1' with architecture 'x64' was not found for Ubuntu 24.04.",
            "2026-12-11T11:00:01.1000000Z ##[endgroup]",
        ]
    )
    reduced = reduce_job_log(raw)
    assert "was not found" in reduced.text
    assert "3.1" in reduced.text
