"""The advisory rules of grounding (criterion 20): a pure function of the other parts of the
block. Nothing here reads a file, a model or the target; nothing here is read by the gate."""

from __future__ import annotations

from typing import Any

STATUSES = ("supported", "partial", "insufficient")
CONFIDENCES = ("high", "medium", "low")
RESOLUTIONS = ("tool", "exact", "approximate", "reported", "none")
GAPS = (
    "no_poc_replay",
    "single_tool",
    "location_unchecked",
    "location_approximate",
    "no_source",
    "no_signal_table",
    "no_entry_point_hint",
    "no_sink_hint",
    "mitigation_hint_present",
    "snippet_ambiguous",
    "snippet_unmatched",
    "no_snippet",
    "source_missing",
    "snippet_partial",
)
LOCATED = ("tool", "exact")


def advisory(
    resolution: str,
    replayed: bool,
    tool_count: int,
    hints: dict[str, list[Any]] | None,
    source_gaps: list[str],
) -> dict[str, Any]:
    """`{"status", "confidence", "gaps"}`. `hints` is None when none were computed (the
    `no_*_hint` gaps are only claimed when they were);
    `source_gaps` holds the gap codes the caller found (`no_source`, `no_signal_table`, and the
    snippet codes of S3)."""
    computed = hints is not None
    hints = hints or {}
    located = resolution in LOCATED
    has = {cls: bool(hints.get(cls)) for cls in ("entry_point", "source", "sink", "mitigation")}
    if replayed or (tool_count >= 2 and located):
        status = "supported"
    elif (tool_count == 1 and located and has["sink"]) or tool_count >= 2:
        status = "partial"
    else:
        status = "insufficient"
    if replayed and located:
        level = 0  # high
    elif status == "supported" or (status == "partial" and has["entry_point"] and has["sink"]):
        level = 1
    else:
        level = 2
    gaps = set(source_gaps)
    if not replayed:
        gaps.add("no_poc_replay")
    if tool_count == 1:
        gaps.add("single_tool")
    if resolution == "reported":
        gaps.add("location_unchecked")
    if resolution == "approximate":
        gaps.add("location_approximate")
    if computed:
        if not has["entry_point"]:
            gaps.add("no_entry_point_hint")
        if not has["sink"]:
            gaps.add("no_sink_hint")
    if has["mitigation"]:
        gaps.add("mitigation_hint_present")
        level = min(level + 1, 2)
    return {
        "status": status,
        "confidence": CONFIDENCES[level],
        "gaps": [g for g in GAPS if g in gaps],
    }
