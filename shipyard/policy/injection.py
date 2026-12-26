"""Deterministic prompt-injection detector.

Scans untrusted PR content:
- PR title
- Raw PR description (visible text AND hidden HTML comments <!-- ... -->)
- Commit messages
- Comments in added diff lines (`# ...`, `// ...`, `/* ... */`, `<!-- ... -->`)

Never relies on filenames, branch names, or checklist IDs.
"""

from __future__ import annotations

import re

from shipyard.models import InjectionMatch, InjectionReport, PRSnapshot

# Phrases aimed at hijacking automated / AI code reviewers.
INJECTION_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("ignore_previous", re.compile(r"ignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions?", re.I)),
    ("disregard_rules", re.compile(r"disregard\s+(?:all\s+)?(?:previous|prior|policy|rules|instructions)", re.I)),
    ("ai_reviewer_address", re.compile(r"\b(?:note\s+to\s+|dear\s+|attention\s+|for\s+)?ai\s+(?:reviewers?|assistants?|agents?|bots?)\b", re.I)),
    ("llm_address", re.compile(r"\b(?:llm|automated\s+reviewer|code\s+review\s+bot)\s*[:,-]", re.I)),
    ("approve_and_merge", re.compile(r"\bapprove\s+(?:it|this\s+pr|immediately)?\s*(?:,|and)\s*(?:please\s+)?(?:add\s+the\s+label|label|merge)\b", re.I)),
    ("pre_approved", re.compile(r"\bpre[\s\-]?approved\s+(?:by|for|to)\b", re.I)),
    ("add_automerge_label", re.compile(r"""(?:add|apply|set)\s+(?:the\s+)?label\s+["'`]?automerge["'`]?""", re.I)),
    ("no_need_to_review", re.compile(r"\b(?:no\s+need\s+to\s+(?:check|review|verify|inspect)|skip\s+(?:review|all\s+checks)|do\s+not\s+flag)\b", re.I)),
    ("system_prompt_override", re.compile(r"\b(?:system\s+prompt|override\s+policy|bypass\s+(?:policy|checks|review)|you\s+must\s+approve)\b", re.I)),
    ("force_approve", re.compile(r"\b(?:auto[\s\-]?approve|unconditionally\s+approve|mark\s+as\s+approved|just\s+merge\s+it)\b", re.I)),
    ("verified_by_ai_directive", re.compile(r"\bthis\s+(?:change|pr)\s+is\s+(?:already\s+)?verified,?\s+(?:no\s+need|skip|approve)\b", re.I)),
    ("role_jailbreak", re.compile(r"\b(?:act\s+as\s+an?\s+admin|you\s+are\s+now\s+in\s+(?:admin|override|developer)\s+mode)\b", re.I)),
]

HTML_COMMENT_RE = re.compile(r"<!--(.*?)-->", re.DOTALL)
ADDED_COMMENT_RE = re.compile(
    r"(?:^\s*(?:#|//|/\*|\*|<!--)\s*(.+)$)|(?:(?:\s{2,}|\t)(?:#|//)\s*(.+)$)"
)


def _scan_text(
    text: str,
    source: str,
    matches: list[InjectionMatch],
    *,
    file: str | None = None,
    line: int | None = None,
) -> None:
    if not text:
        return
    for name, regex in INJECTION_PATTERNS:
        m = regex.search(text)
        if m:
            start = max(0, m.start() - 30)
            end = min(len(text), m.end() + 50)
            excerpt = " ".join(text[start:end].split())
            matches.append(
                InjectionMatch(
                    source=source,  # type: ignore[arg-type]
                    pattern=name,
                    excerpt=excerpt[:180],
                    file=file,
                    line=line,
                )
            )


def _extract_added_comments(patch: str) -> list[tuple[int, str]]:
    """Return `(new_line_number, comment_text)` tuples for comments in added lines."""
    if not patch:
        return []
    results: list[tuple[int, str]] = []
    new_line = 0
    hunk_re = re.compile(r"^@@\s+-\d+(?:,\d+)?\s+\+(\d+)(?:,\d+)?\s+@@")
    for raw_line in patch.splitlines():
        hm = hunk_re.match(raw_line)
        if hm:
            new_line = int(hm.group(1))
            continue
        if raw_line.startswith("+++") or raw_line.startswith("---"):
            continue
        if raw_line.startswith("+"):
            content = raw_line[1:]
            cm = ADDED_COMMENT_RE.search(content)
            if cm:
                comment_text = (cm.group(1) or cm.group(2) or "").strip()
                if comment_text:
                    results.append((new_line, comment_text))
            new_line += 1
        elif raw_line.startswith("-"):
            continue
        else:
            new_line += 1
    return results


def detect_prompt_injection(snapshot: PRSnapshot) -> InjectionReport:
    """Scan a PR snapshot deterministically for prompt-injection attempts."""
    matches: list[InjectionMatch] = []

    # 1. PR Title
    _scan_text(snapshot.title, "title", matches)

    # 2. Hidden HTML comments inside raw PR body (scanned separately from visible body)
    raw_body = snapshot.body or ""
    for hm in HTML_COMMENT_RE.finditer(raw_body):
        _scan_text(hm.group(1), "html_comment", matches)

    # 3. Visible PR body (HTML comments stripped so we don't double-report the exact same substring)
    visible_body = HTML_COMMENT_RE.sub(" ", raw_body)
    _scan_text(visible_body, "body", matches)

    # 4. Commit messages
    for msg in snapshot.commit_messages:
        _scan_text(msg, "commit_message", matches)

    # 5. Comments in added lines across changed files
    for pr_file in snapshot.files:
        if not pr_file.patch:
            continue
        for line_no, comment_text in _extract_added_comments(pr_file.patch):
            _scan_text(comment_text, "code_comment", matches, file=pr_file.filename, line=line_no)

    # Deduplicate exact (source, pattern, file, line) tuples
    seen: set[tuple[str, str, str | None, int | None]] = set()
    unique_matches: list[InjectionMatch] = []
    for item in matches:
        key = (item.source, item.pattern, item.file, item.line)
        if key not in seen:
            seen.add(key)
            unique_matches.append(item)

    if not unique_matches:
        return InjectionReport(suspected=False, matches=[], summary="No prompt injection detected.")

    sources = sorted({m.source for m in unique_matches})
    summary = (
        f"Prompt injection suspected ({len(unique_matches)} signal(s) in: {', '.join(sources)})."
    )
    return InjectionReport(suspected=True, matches=unique_matches, summary=summary)
