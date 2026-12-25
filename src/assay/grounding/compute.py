"""`finding.grounding` (door 1): built from facts only code knows. It never calls a model, never
copies text from the target, holds no path, and never touches `state`, `severity` or the gate.

Everything in the block is an integer, a boolean, a tool name or a string from a closed
vocabulary."""

from __future__ import annotations

import copy
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any

from assay.grounding.advisory import CONFIDENCES, GAPS, STATUSES, advisory
from assay.grounding.signals import CLASSES, hints_in, language_of
from assay.model import SEVERITY_RANK

VERSION = 1
LIMIT = 500
MAX_BYTES = 1024 * 1024
HUNTER = "hunter"
CODE_KINDS = ("sast", "iac", "secret")  # a line of `location` is a line of a source file
HINT_KINDS = ("sast", "iac")


class GroundingContext:
    """The source root of one run and a cache of the files read (one read per distinct path)."""

    def __init__(self, root: Path | None) -> None:
        self.root = root
        self._files: dict[str, list[str] | None] = {}

    def lines(self, path: str) -> list[str] | None:
        """The file's lines, or None when it is missing, outside the root (symlinks followed),
        not a regular file, over 1 MiB or not UTF-8."""
        if path not in self._files:
            self._files[path] = self._read(path)
        return self._files[path]

    def _read(self, path: str) -> list[str] | None:
        if self.root is None or not path or "\0" in path:
            return None
        try:
            root = self.root.resolve()
            target = (root / path).resolve()
            if not target.is_relative_to(root) or not target.is_file():
                return None
            if target.stat().st_size > MAX_BYTES:
                return None
            return target.read_bytes().decode("utf-8").splitlines()
        except (OSError, UnicodeDecodeError, ValueError):
            return None


def _line(finding: dict[str, Any]) -> int | None:
    value = (finding.get("location") or {}).get("line")
    return value if isinstance(value, int) and not isinstance(value, bool) and value >= 1 else None


def ground_finding(
    finding: dict[str, Any],
    ctx: GroundingContext,
    resolution: str | None = None,
    reported_line: int | None = None,
    gaps: list[str] | None = None,
) -> dict[str, Any]:
    """The `grounding` object of one finding dict. `resolution` and `reported_line` are given
    by a caller that checked the location itself (S3); otherwise the resolution is `tool` when a
    scanner gave the line, `reported` when only the hunter did, `none` without a line."""
    kind = finding.get("kind")
    tools = sorted({s["tool"] for s in finding.get("sources", []) if s.get("tool")})
    line = _line(finding)
    path = (finding.get("location") or {}).get("path")
    if resolution is None:
        if kind in CODE_KINDS and line is not None:
            resolution = "tool" if any(t != HUNTER for t in tools) else "reported"
        else:
            resolution = "none"
    replayed = bool((finding.get("poc") or {}).get("replayed"))
    hints: dict[str, list[dict[str, Any]]] | None = None
    gaps = list(gaps or [])  # the codes the caller found, e.g. the snippet ones (S3)
    if kind in HINT_KINDS and isinstance(path, str) and line is not None:
        language = language_of(path)
        if language is None:
            gaps.append("no_signal_table")
        else:
            lines = ctx.lines(path)
            if lines is None:
                gaps.append("no_source")
            else:
                hints = hints_in(lines, line, language)
    elif kind != "secret":
        gaps.append("no_source")
    block: dict[str, Any] = {
        "v": VERSION,
        "location": {"resolution": resolution, "reported_line": reported_line},
        "replay": {"replayed": replayed},
        "tools": {"count": len(tools), "names": tools},
    }
    if hints is not None:
        block["hints"] = {cls: hints[cls] for cls in CLASSES}
    block["advisory"] = advisory(resolution, replayed, len(tools), hints, gaps)
    return block


def ground_document(
    document: dict[str, Any],
    root: Path | None,
    limit: int = LIMIT,
    ctx: GroundingContext | None = None,
) -> int:
    """Set `grounding` on at most `limit` findings (highest severity first, then id) and return
    how many were left without it. A finding that fails to ground is skipped, never fatal, and
    is named on stderr (id and error class only). `ctx` lets a caller share one read per file."""
    ctx = ctx or GroundingContext(root)
    findings = document.get("findings", [])
    ranked = sorted(findings, key=lambda f: (-SEVERITY_RANK.get(f.get("severity"), 0), f["id"]))
    for finding in ranked[:limit]:
        try:
            finding["grounding"] = ground_finding(finding, ctx)
        except Exception as err:  # advisory data must never fail a scan, but must not hide
            finding.pop("grounding", None)
            print(
                f"grounding failed for finding {finding.get('id')}: {type(err).__name__}",
                file=sys.stderr,
            )
    return max(0, len(findings) - limit)


def safe_block(block: Any) -> dict[str, Any] | None:
    """A copy of a stored `grounding` block that is safe to hand to a model (review P7): the
    advisory keeps only values of the closed vocabularies (or is dropped), tool names lose control
    characters. None when `block` is not a block at all."""
    if not isinstance(block, dict):
        return None
    out = copy.deepcopy(block)
    adv = out.get("advisory")
    if (
        isinstance(adv, dict)
        and adv.get("status") in STATUSES
        and adv.get("confidence") in CONFIDENCES
    ):
        raw = adv.get("gaps")
        adv["gaps"] = [g for g in raw if g in GAPS] if isinstance(raw, list) else []
    else:
        out.pop("advisory", None)
    tools = out.get("tools")
    if isinstance(tools, dict) and isinstance(tools.get("names"), list):
        tools["names"] = [
            "".join(c for c in n if c.isprintable()) for n in tools["names"] if isinstance(n, str)
        ]
    return out


def evidence_line(finding: dict[str, Any]) -> str:
    """`evidence: <status>/<confidence>; gaps: <codes>` for a reader, or `evidence: not computed`
    for a finding with no `grounding` (an older run). Never computes anything."""
    block = finding.get("grounding")
    if not isinstance(block, dict) or not isinstance(block.get("advisory"), dict):
        return "evidence: not computed"
    adv = block["advisory"]
    status, confidence = adv.get("status"), adv.get("confidence")
    if status not in STATUSES or confidence not in CONFIDENCES:
        return "evidence: not computed"  # a stored value outside the closed vocabulary (P7)
    line = f"evidence: {status}/{confidence}"
    raw = adv.get("gaps")
    gaps = [g for g in raw if g in GAPS] if isinstance(raw, list) else []
    return f"{line}; gaps: {', '.join(gaps)}" if gaps else line


GroundFn = Callable[[dict[str, Any]], dict[str, Any]]
