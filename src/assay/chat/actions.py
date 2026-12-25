"""Suggested actions and proposed patches (web-ux door 2, S3 and S4). Pure rules: what the agent may
ask for through `suggest_action` and `propose_patch`, validated against the run and the read rules.
Nothing here runs, writes or applies anything: a suggestion is a record the user may click, and a
patch is text the user may copy. The Assay has no function that applies a patch to the target."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from assay.chat import files
from assay.redact import Redactor, mask_secrets

KINDS = ("test_finding", "fix_guide", "mark_note", "rescan")
NOTE_STATUSES = ("accepted", "false_positive")
MAX_LABEL = 80
MAX_PENDING = 5
MAX_PATCHES = 5
MAX_DIFF_BYTES = 20 * 1024
MAX_DIFF_LINES = 400
STATES = ("pending", "running", "done", "dismissed", "expired", "invalid")

HUNK = re.compile(r"^@@ -\d+(?:,(?P<old>\d+))? \+\d+(?:,(?P<new>\d+))? @@")


def mask_text(text: str, redactor: Redactor | None) -> str:
    """Registered values first, then the credential patterns: the form every text takes before it
    is shown, stored or written."""
    return mask_secrets(redactor.text(text) if redactor is not None else text)


def find_finding(document: dict[str, Any], wanted: object) -> dict[str, Any] | None:
    """The finding of the run named by an id (a unique prefix of 6 or more characters works)."""
    if not isinstance(wanted, str) or not wanted:
        return None
    findings = document.get("findings") or []
    exact = [f for f in findings if f["id"] == wanted]
    prefix = [f for f in findings if len(wanted) >= 6 and f["id"].startswith(wanted)]
    hit = exact or (prefix if len(prefix) == 1 else [])
    return hit[0] if hit else None


def check_action(
    document: dict[str, Any],
    pending: int,
    kind: object,
    finding_id: object,
    label: object,
    status: object = "",
    redactor: Redactor | None = None,
) -> tuple[dict[str, str] | None, str | None]:
    """`(clean fields, None)` or `(None, reason the agent reads)`. `pending` is how many actions of
    the conversation still wait for the user. The label comes back masked."""
    if kind not in KINDS:
        return None, f"kind must be one of: {', '.join(KINDS)}"
    finding = find_finding(document, finding_id)
    if finding is None:
        return None, f"no finding with id {finding_id!r} in this run"
    if not isinstance(label, str) or not label.strip():
        return None, "label must be a non-empty string"
    if "\n" in label or "\r" in label:
        return None, "label must be one line"
    if len(label.strip()) > MAX_LABEL:
        return None, f"label is longer than {MAX_LABEL} characters"
    clean_status = ""
    if kind == "mark_note":
        if status not in NOTE_STATUSES:
            return None, f"mark_note needs status: {' or '.join(NOTE_STATUSES)}"
        clean_status = str(status)
    if pending >= MAX_PENDING:
        return None, f"{MAX_PENDING} actions already wait for the user; wait for them first"
    return {
        "kind": str(kind),
        "finding_id": finding["id"],
        "label": mask_text(label.strip(), redactor),
        "status": clean_status,
        "title": mask_text(str(finding.get("title", "")), redactor),
    }, None


def _segments(path: str) -> str:
    """The path with a backslash read as a slash and empty and `.` segments dropped, so
    `./src//app.py` is `src/app.py`."""
    return "/".join(p for p in path.replace("\\", "/").split("/") if p and p != ".")


def _header_names(line: str, mark: str) -> set[str]:
    """What a `---` or `+++` header line may name: the path as written, and the same without one
    leading `a/` or `b/` (the prefix of the usual diff tools)."""
    name = _segments(line[len(mark) :].split("\t")[0].strip())
    return {name, name[2:]} if name[:2] in ("a/", "b/") else {name}


def check_patch(
    document: dict[str, Any],
    repo: Path,
    count: int,
    finding_id: object,
    path: object,
    unified_diff: object,
    redactor: Redactor,
) -> tuple[dict[str, str] | None, str | None]:
    """`(fields to show, None)` or `(None, reason)`. The path follows the read rules (relative, no
    `..`, no link out, no `.git` or `.assay`, no credentials file, the file must exist); the diff is
    one file, at most 20 KB and 400 lines, and is masked before anything is shown or stored."""
    finding = find_finding(document, finding_id)
    if finding is None:
        return None, f"no finding with id {finding_id!r} in this run"
    if count >= MAX_PATCHES:
        return None, f"at most {MAX_PATCHES} patches per conversation"
    text, why = files.read_confined(repo, path, forbid_meta=True, deny_secrets=True)
    if text is None:
        return None, why or "path refused"
    assert isinstance(path, str)
    if not isinstance(unified_diff, str) or not unified_diff.strip():
        return None, "unified_diff must be a non-empty string"
    if len(unified_diff.encode("utf-8")) > MAX_DIFF_BYTES:
        return None, f"the diff is larger than {MAX_DIFF_BYTES // 1024} KB"
    lines = unified_diff.splitlines()
    if len(lines) > MAX_DIFF_LINES:
        return None, f"the diff has more than {MAX_DIFF_LINES} lines"
    problem = _diff_problem(lines, _segments(path))
    if problem:
        return None, problem
    shown = mask_text(unified_diff, redactor)
    return {"finding_id": finding["id"], "path": path, "diff": shown}, None


def _is_header(lines: list[str], i: int) -> bool:
    return lines[i].startswith("--- ") and i + 1 < len(lines) and lines[i + 1].startswith("+++ ")


def _hunk_end(lines: list[str], start: int) -> tuple[int | None, str | None]:
    """The index after the hunk whose `@@` line is `lines[start]`, read by the line counts of that
    line (so a removed `-- x` or an added `++ y` inside it is content, never a header), or why the
    hunk is wrong."""
    match = HUNK.match(lines[start])
    assert match is not None
    old, new = int(match.group("old") or 1), int(match.group("new") or 1)
    i = start + 1
    while old > 0 or new > 0:
        if i >= len(lines):
            return None, "a hunk is shorter than its `@@` line says"
        line = lines[i]
        if line.startswith("\\"):  # `\ No newline at end of file`
            i += 1
            continue
        mark = line[:1] or " "  # an empty line is a context line whose space was trimmed
        if mark == " ":
            old, new = old - 1, new - 1
        elif mark == "-":
            old -= 1
        elif mark == "+":
            new -= 1
        else:
            return None, "the text is not a unified diff: a hunk line starts with something else"
        if old < 0 or new < 0:
            return None, "a hunk is longer than its `@@` line says"
        i += 1
    while i < len(lines) and lines[i].startswith("\\"):
        i += 1
    return i, None


def _diff_problem(lines: list[str], path: str) -> str | None:
    """None for exactly one file's unified diff naming `path`, else why not. The diff is read by
    its hunk line counts, so only a header outside the hunks counts as a header."""
    if any(
        line.startswith(("diff --git", "Index: ", "rename ", "new file", "deleted file"))
        for line in lines
    ):
        return "the diff must be a plain unified diff of one file (no extended headers)"
    one_file = "the diff must have exactly one `---`/`+++` header pair, so it touches one file"
    if not _is_header(lines, 0):
        if any(_is_header(lines, i) for i in range(len(lines))):
            return "the diff must start with the `---` header line"
        return one_file
    for mark, line in (("--- ", lines[0]), ("+++ ", lines[1])):
        if path not in _header_names(line, mark):
            return f"the diff headers must name {path!r}"
    i, hunks = 2, 0
    while i < len(lines):
        if HUNK.match(lines[i]):
            end, why = _hunk_end(lines, i)
            if why or end is None:
                return why
            i, hunks = end, hunks + 1
        elif _is_header(lines, i):
            return one_file
        else:
            return "the text is not a unified diff: a hunk line starts with something else"
    if hunks == 0:
        return "the text is not a unified diff: no `@@ -a,b +c,d @@` hunk"
    return None
