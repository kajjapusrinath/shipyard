"""Diff parser & line mapper built on `unidiff`.

Prevents GitHub `422: Line could not be resolved` errors by tracking the exact
set of new-file (RIGHT-side) lines present in each file's unified diff hunks,
and renders diffs with explicit line numbers so the LLM never has to count.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from unidiff import PatchSet

from shipyard.models import PRFile
from shipyard.policy.engine import matches_any_glob


@dataclass
class MappedFileDiff:
    filename: str
    status: str
    additions: int
    deletions: int
    commentable_lines: set[int] = field(default_factory=set)
    added_lines: dict[int, str] = field(default_factory=dict)
    numbered_text: str = ""
    skipped: bool = False


def _wrap_as_unified_diff(filename: str, patch: str) -> str:
    """Wrap a GitHub file patch fragment with `---`/`+++` headers for unidiff."""
    if patch.startswith("--- ") or patch.startswith("diff --git "):
        return patch
    return f"--- a/{filename}\n+++ b/{filename}\n{patch}\n"


def parse_file_patch(pr_file: PRFile) -> MappedFileDiff:
    """Parse a single PRFile's patch into commentable lines, added lines, and numbered text."""
    mapped = MappedFileDiff(
        filename=pr_file.filename,
        status=pr_file.status,
        additions=pr_file.additions,
        deletions=pr_file.deletions,
    )
    if not pr_file.patch:
        return mapped

    unified = _wrap_as_unified_diff(pr_file.filename, pr_file.patch)
    patch_set = PatchSet.from_string(unified)

    rendered_lines: list[str] = [pr_file.filename]
    for patched_file in patch_set:
        for hunk in patched_file:
            rendered_lines.append(
                f"@@ -{hunk.source_start},{hunk.source_length} +{hunk.target_start},{hunk.target_length} @@"
            )
            for line in hunk:
                if line.is_added:
                    ln = int(line.target_line_no)
                    mapped.commentable_lines.add(ln)
                    mapped.added_lines[ln] = line.value.rstrip("\r\n")
                    rendered_lines.append(f"+ {ln:>4} | {line.value.rstrip()}")
                elif line.is_context:
                    ln = int(line.target_line_no)
                    mapped.commentable_lines.add(ln)
                    rendered_lines.append(f"  {ln:>4} | {line.value.rstrip()}")
                elif line.is_removed:
                    rendered_lines.append(f"-      | {line.value.rstrip()}")

    mapped.numbered_text = "\n".join(rendered_lines)
    return mapped


def build_diff_map(
    files: list[PRFile],
    skip_paths: list[str] | None = None,
) -> tuple[dict[str, MappedFileDiff], list[str]]:
    """Build a `{filename: MappedFileDiff}` map, flagging files matching `skip_paths`."""
    patterns = skip_paths or []
    diff_map: dict[str, MappedFileDiff] = {}
    skipped: list[str] = []

    for pr_file in files:
        if matches_any_glob(pr_file.filename, patterns):
            diff_map[pr_file.filename] = MappedFileDiff(
                filename=pr_file.filename,
                status=pr_file.status,
                additions=pr_file.additions,
                deletions=pr_file.deletions,
                skipped=True,
            )
            skipped.append(pr_file.filename)
            continue
        diff_map[pr_file.filename] = parse_file_patch(pr_file)

    return diff_map, skipped


def format_numbered_diff(diff_map: dict[str, MappedFileDiff], max_chars: int = 24000) -> list[str]:
    """Chunk non-skipped numbered diffs into prompt batches under `max_chars`."""
    batches: list[str] = []
    current: list[str] = []
    current_len = 0

    for item in diff_map.values():
        if item.skipped or not item.numbered_text:
            continue
        block = item.numbered_text
        if len(block) > max_chars:
            block = block[: max_chars - 60] + "\n... (file diff truncated to fit token budget) ..."
        if current and current_len + len(block) + 2 > max_chars:
            batches.append("\n\n".join(current))
            current = [block]
            current_len = len(block)
        else:
            current.append(block)
            current_len += len(block) + 2

    if current:
        batches.append("\n\n".join(current))
    return batches
