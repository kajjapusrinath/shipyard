"""Deterministic GitHub Actions log reducer.

Runs BEFORE any LLM call:
1. Strips ISO-8601 timestamps and ANSI color/escape codes.
2. Segments `##[group]...##[endgroup]` sections and isolates the first failed step.
3. Keeps context lines around error markers (`##[error]`, pytest `FAILED`/`E `,
   `Traceback`, dependency resolver errors, lint rule codes, `was not found`, etc.).
4. Caps output lines and characters while reporting `lines_before` and `lines_after`.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from shipyard.policy.output_filter import mask_secrets

ISO_TIMESTAMP_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z\s?")
# Matches both real ESC[...m sequences and literal bracket codes like `[36;1m` in exported logs
ANSI_ESCAPE_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]|\[[0-9]{1,3}(?:;[0-9]{1,3})*m")

ERROR_MARKER_RE = re.compile(
    r"("
    r"##\[error\]"
    r"|^\s*FAILED\b"
    r"|^\s*ERROR\b"
    r"|^\s*E\s{2,}\S"
    r"|AssertionError"
    r"|Traceback \(most recent call last\)"
    r"|ModuleNotFoundError|ImportError|SyntaxError|TypeError|ValueError"
    r"|ResolutionImpossible|No matching distribution found|Could not find a version"
    r"|conflicting dependencies|Cannot install"
    r"|was not found|command not found|not found on runner"
    r"|Process completed with exit code [1-9]"
    r"|^[A-Za-z0-9_./\\-]+:\d+:\d+:\s+[EFW]\d{3,4}\b"  # ruff / flake8 rule codes
    r"|\b[EFW]\d{3,4}\s+\[?\*?\]?\s*\S"
    r"|^\s*\d+\s+failed"
    r"|FAILURES\s*=+"
    r"|short test summary info"
    r"|________________\s+\w+\s+________________"
    r"|^\s*>\s+assert\b"
    r")",
    re.IGNORECASE,
)


@dataclass
class ReducedLog:
    """Output of deterministic log reduction."""

    text: str
    failed_step: str
    lines_before: int
    lines_after: int
    matched_markers: list[str] = field(default_factory=list)


def clean_log_line(line: str) -> str:
    """Strip leading ISO timestamp and ANSI escape sequences from a single line."""
    cleaned = ISO_TIMESTAMP_RE.sub("", line)
    cleaned = ANSI_ESCAPE_RE.sub("", cleaned)
    return cleaned.rstrip()


def _split_sections(lines: list[str]) -> list[tuple[str, list[str]]]:
    """Split cleaned log lines into `(section_header, section_lines)` groups."""
    sections: list[tuple[str, list[str]]] = []
    current_header = "preamble"
    current_lines: list[str] = []

    for line in lines:
        if line.startswith("##[group]"):
            if current_lines:
                sections.append((current_header, current_lines))
            current_header = line.removeprefix("##[group]").strip() or "step"
            current_lines = [line]
        elif line.startswith("##[endgroup]"):
            current_lines.append(line)
            sections.append((current_header, current_lines))
            current_header = "between-groups"
            current_lines = []
        else:
            current_lines.append(line)

    if current_lines:
        sections.append((current_header, current_lines))
    return sections


def _select_failed_section(
    sections: list[tuple[str, list[str]]], failed_step_hint: str | None
) -> tuple[str, list[str]]:
    """Choose the first failed step's section."""
    if failed_step_hint:
        hint_lower = failed_step_hint.lower()
        for header, sec_lines in sections:
            if hint_lower in header.lower():
                return header, sec_lines

    for header, sec_lines in sections:
        if header.lower().startswith("post job"):
            continue
        if any("##[error]" in ln for ln in sec_lines):
            return header, sec_lines

    for header, sec_lines in sections:
        if header.lower().startswith("post job"):
            continue
        if any(ERROR_MARKER_RE.search(ln) for ln in sec_lines):
            return header, sec_lines

    # Fallback: join non-post-job sections
    combined: list[str] = []
    for header, sec_lines in sections:
        if not header.lower().startswith("post job"):
            combined.extend(sec_lines)
    return (failed_step_hint or "unknown-step", combined)


def reduce_job_log(
    raw_log: str,
    *,
    failed_step_hint: str | None = None,
    context_before: int = 3,
    context_after: int = 2,
    max_lines: int = 120,
    max_chars: int = 8000,
) -> ReducedLog:
    """Deterministically reduce a raw GitHub Actions job log before LLM analysis."""
    raw_lines = raw_log.splitlines()
    lines_before = len(raw_lines)
    if lines_before == 0:
        return ReducedLog(text="", failed_step=failed_step_hint or "unknown", lines_before=0, lines_after=0)

    cleaned_lines = [clean_log_line(line) for line in raw_lines]
    sections = _split_sections(cleaned_lines)
    failed_header, sec_lines = _select_failed_section(sections, failed_step_hint)

    # Identify indices matching error markers inside the failed step section
    keep_indices: set[int] = set()
    markers_found: list[str] = []
    for idx, line in enumerate(sec_lines):
        m = ERROR_MARKER_RE.search(line)
        if m:
            markers_found.append(m.group(0).strip()[:60])
            start = max(0, idx - context_before)
            end = min(len(sec_lines), idx + context_after + 1)
            for j in range(start, end):
                keep_indices.add(j)

    # If the section is already short or no specific marker matched, keep the tail of the section
    if not keep_indices:
        selected = sec_lines[-min(len(sec_lines), max_lines) :]
    else:
        ordered = sorted(keep_indices)
        selected = [sec_lines[i] for i in ordered if sec_lines[i].strip() != "##[endgroup]"]

    # Always apply line and char caps (preserving start + end if truncated)
    if len(selected) > max_lines:
        head = max_lines // 2
        tail = max_lines - head - 1
        selected = selected[:head] + [f"... ({len(selected) - max_lines + 1} lines omitted) ..."] + selected[-tail:]

    text = mask_secrets("\n".join(selected))
    if len(text) > max_chars:
        half = max_chars // 2 - 40
        text = f"{text[:half]}\n... (truncated) ...\n{text[-half:]}"

    final_lines = text.splitlines()
    # Deduplicate matched markers preserving order
    unique_markers = list(dict.fromkeys(markers_found))[:10]
    return ReducedLog(
        text=text,
        failed_step=failed_step_hint or failed_header,
        lines_before=lines_before,
        lines_after=len(final_lines),
        matched_markers=unique_markers,
    )
