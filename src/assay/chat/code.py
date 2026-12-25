"""The code excerpt of a finding (web-ux door 1, criteria 33 to 35): a few lines around the
finding's line, read with the same rules as `read_repo_file` and masked fail-closed. Pure apart
from reading the file and the Gitleaks pass."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from assay.chat import files
from assay.config import UsageError
from assay.redact import Redactor
from assay.runner import Runner

DEFAULT_CONTEXT = 10
MAX_CONTEXT = 20
NO_EXCERPT = "this finding has no file and line to show"


class FileNotAvailable(UsageError):
    """The finding's file cannot be shown for a reason that is not a refusal: it is not in the
    served folder (a scan of another checkout), it is too large, the line is past its end, it
    cannot be read or secret scanning is down. A UsageError, so the route keeps its 422;
    `?soft=1` turns it into an answer `{available: false, reason}` without an error status.
    `reason` is one of not_found, too_large, line_past_end, unreadable, scan_unavailable."""

    def __init__(self, message: str, reason: str = "not_found") -> None:
        super().__init__(message)
        self.reason = reason


def window(line: int, total: int, context: int) -> tuple[int, int]:
    """`(start, end)`, 1-based inclusive: `context` lines around `line`, inside the file."""
    return max(1, line - context), min(total, line + context)


def clamp_context(raw: object) -> int:
    """UsageError for a value that is not a whole number; the range is 0 to 20."""
    if raw is None or raw == "":
        return DEFAULT_CONTEXT
    try:
        value = int(str(raw))
    except ValueError as exc:
        raise UsageError("context must be a whole number of lines") from exc
    return max(0, min(MAX_CONTEXT, value))


def code_excerpt(
    repo: Path,
    finding: dict[str, Any],
    context: int,
    redactor: Redactor,
    runner: Runner,
) -> dict[str, Any]:
    """`{path, start_line, end_line, line, lines}` masked. UsageError (HTTP 422) when the finding
    has no file and line, the path is refused by the read rules, or secret scanning is down."""
    loc = finding.get("location") or {}
    path, line = loc.get("path"), loc.get("line")
    if not isinstance(path, str) or not path or not isinstance(line, int) or line < 1:
        raise UsageError(NO_EXCERPT)
    text, why = files.read_confined(repo, path, forbid_meta=True, deny_secrets=True)
    if text is None:
        if why == files.NOT_A_FILE:
            raise FileNotAvailable(why)
        if why and why.startswith("file is larger than"):
            raise FileNotAvailable(why, "too_large")
        if why and why.startswith("cannot read:"):
            raise FileNotAvailable(why, "unreadable")
        raise UsageError(why or "cannot read the file")
    all_lines = text.splitlines()
    if line > len(all_lines):
        raise FileNotAvailable(f"line {line} is past the end of {path}", "line_past_end")
    start, end = window(line, len(all_lines), context)
    masked, why = files.mask_output("\n".join(all_lines[start - 1 : end]), redactor, runner)
    if masked is None:
        raise FileNotAvailable(why or files.UNAVAILABLE, "scan_unavailable")
    return {
        "path": path,
        "start_line": start,
        "end_line": end,
        "line": line,
        "lines": masked.split("\n"),
    }
