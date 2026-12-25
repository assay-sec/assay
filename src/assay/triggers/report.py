"""What a trigger prints and when it blocks (criteria 11-15, 25). Pure functions: the document of
the run and the baseline in, text and a decision out. Text that comes from the target is masked
by `mask_payload` first, then flattened to one line and cut."""

from __future__ import annotations

import re
from collections.abc import Mapping
from typing import Any

from assay import suppress
from assay.gate import Baseline, introduced
from assay.insight.finding import mask_payload
from assay.insight.overview import count_severities, live_findings, rank_top
from assay.model import SEVERITY_RANK
from assay.runs import SEVERITIES

TOP = 5
CUT = 120
NO_BASELINE = (
    "assay: no full run to compare with; every finding counts as new (run assay scan first)"
)
_SPACE = re.compile(r"\s+")
_UNSAFE = re.compile("[؜‎‏‪-‮⁦-⁩\x00-\x08\x0b-\x1f\x7f]")


def one_line(text: object) -> str:
    flat = _SPACE.sub(" ", _UNSAFE.sub("", str(text if text is not None else ""))).strip()
    return flat if len(flat) <= CUT else flat[: CUT - 3] + "..."


def new_findings(doc: Mapping[str, Any], base: Baseline | None) -> list[Mapping[str, Any]]:
    """Live findings the run introduced against `base`; every live finding without a base."""
    live = suppress.counted(live_findings(doc))  # criterion 42: a suppressed finding is not new
    if base is None:
        return live
    ids = introduced(base.document, doc).ids
    return [f for f in live if f["id"] in ids]


def _split(where: str, line: Any) -> dict[str, Any]:
    """`path` without the `:line` that `where` appends, and the `line` itself (or None)."""
    if isinstance(line, int) and not isinstance(line, bool) and where.endswith(f":{line}"):
        return {"path": where[: -len(f":{line}")], "line": line}
    return {"path": where, "line": None}


def location_text(top: Mapping[str, Any]) -> str:
    """The text form of one `top` entry: `path:line`, as before the fields were split."""
    return f"{top['path']}:{top['line']}" if top.get("line") is not None else str(top["path"])


def summarize(
    doc: Mapping[str, Any], base: Baseline | None, run_id: str | None, files: int
) -> dict[str, Any]:
    """The door 4 fields that come from the run, masked."""
    new = new_findings(doc, base)
    marks = suppress.block(live_findings(doc))
    lines = {f["id"]: (f.get("location") or {}).get("line") for f in new}
    top = [
        {
            "id": b["id"],
            "severity": b["severity"],
            "title": b["title"],
            **_split(b["where"], lines[b["id"]]),
        }
        for b in rank_top(new, TOP)
    ]
    model = {
        "paths": files,
        "baseline": base.id if base else None,
        "run": run_id,
        "new": len(new),
        "by_severity": count_severities(new),
        "top": top,
        "suppressed": marks["count"],
        "expired": marks["expired"],
    }
    masked: dict[str, Any] = mask_payload(model)
    masked["top"] = [
        {**t, "title": one_line(t["title"]), "path": one_line(t["path"])} for t in masked["top"]
    ]
    return masked


def baseline_warning(doc: Mapping[str, Any], base: Baseline | None) -> str | None:
    """The `baseline incomplete` line when the base could not cover a tool this run did."""
    if base is None:
        return None
    tools = introduced(base.document, doc).incomplete
    if not tools:
        return None
    return f"assay: baseline incomplete: {one_line(', '.join(tools))}; their findings count as new"


def render(summary: Mapping[str, Any]) -> list[str]:
    """stderr lines (criterion 12)."""
    files = summary["paths"]
    if summary["new"] == 0:
        lines = [f"assay: no new findings in {files} file(s)"]
    else:
        lines = [
            f"assay: {summary['new']} new finding(s) in {files} file(s) vs {summary['baseline']}"
        ]
        lines += [f"  {t['severity']}  {t['title']}  {location_text(t)}" for t in summary["top"]]
    if summary.get("suppressed") or summary.get("expired"):
        lines.append(
            f"assay: suppressed {summary.get('suppressed', 0)}, "
            f"expired suppressions {summary.get('expired', 0)}"
        )
    return lines


def blocking(event: str, block_on: str | None, summary: Mapping[str, Any]) -> int:
    """How many new findings block: only a pre-push with `block_on` set counts any."""
    if event != "pre-push" or block_on is None:
        return 0
    limit = SEVERITY_RANK[block_on]
    return sum(n for sev, n in summary["by_severity"].items() if SEVERITY_RANK[sev] >= limit)


def blocked_line(n: int, block_on: str) -> str:
    return (
        f"assay: push blocked: {n} new finding(s) at or above {block_on}; "
        "bypass once with: git push --no-verify"
    )


__all__ = [
    "SEVERITIES",
    "baseline_warning",
    "blocked_line",
    "blocking",
    "new_findings",
    "render",
    "summarize",
]
