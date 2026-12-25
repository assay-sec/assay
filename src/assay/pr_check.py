"""The GitHub Check run of a pull request (pr-checks S1, doors 1 and 2): the body a workflow step
posts as a Check, built from a run and an optional baseline. Pure: no network, no clock, no file,
and no configuration of the scanned repository (a pull request cannot choose the conclusion, the
name or what is annotated).

The check is advisory. `conclusion` is `success` only when the gate passed and the scan scope was
not narrowed by the pull request, `neutral` otherwise, and `failure` for any gate that did not pass
(failed, incomplete or unknown) when the caller opted in with `blocking`. Every live finding is
annotated or counted in `left_out`; nothing disappears without a number."""

from __future__ import annotations

import re
from collections.abc import Mapping
from typing import Any

from assay import suppress
from assay.gate import Baseline, introduced
from assay.insight.finding import mask_payload
from assay.insight.overview import count_severities, live_findings
from assay.pr_comment import _BIDI, _CONTROL, _RANK, _SPACE, _scope_notice, span
from assay.runs import GATE_NAMES, SEVERITIES

DEFAULT_NAME = "Assay"
NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9 _./()-]{0,63}", re.ASCII)
DEFAULT_MIN_SEVERITY = "medium"
DEFAULT_MAX_ANNOTATIONS = 200
MAX_ANNOTATIONS = 1_000
TITLE_CHARS = 255
MESSAGE_CHARS = 1_000
SUMMARY_CHARS = 60_000
PATH_CHARS = 512
MAX_LINE = 10_000_000  # the limit post-check/post.sh enforces; a test pins both together
GAP_LIMIT = 20
LEFT_OUT = (
    "not_new",
    "suppressed",
    "noise",
    "below_threshold",
    "no_path",
    "unsafe_path",
    "over_cap",
)
_WORDS = {
    "not_new": "not new (already in the baseline)",
    "suppressed": "suppressed",
    "noise": "likely noise",
    "below_threshold": "below the minimum severity {min}",
    "no_path": "without a file",
    "unsafe_path": "with a path that cannot be annotated",
    "over_cap": "over the cap of {cap}",
}
_LEVEL = {"critical": "failure", "high": "failure", "medium": "warning"}


def check_name(value: str) -> str:
    if not NAME.fullmatch(value):
        raise ValueError("must be 1 to 64 characters of letters, digits and space _ . / ( ) -")
    return value


def check_min_severity(value: str) -> str:
    if value not in SEVERITIES:
        raise ValueError(f"must be one of {', '.join(SEVERITIES)}")
    return value


def check_max_annotations(value: int) -> int:
    if isinstance(value, bool) or not 1 <= value <= MAX_ANNOTATIONS:
        raise ValueError(f"must be between 1 and {MAX_ANNOTATIONS}")
    return value


def conclusion_of(exit_code: object, blocking: bool, scope_narrowed: bool = False) -> str:
    """The advisory translation of the gate: never a decision. Only an integer exit code (not a
    bool, float or anything else) is a gate result; every other value is an unknown gate. A gate
    that did not pass, or a missing or unknown one, is `failure` with `blocking` (a `neutral`
    check can be merged, so a caller that opted in to blocking gets `failure`) and `neutral`
    without it. A passed gate is `success`, except when the pull request narrowed the scan."""
    if type(exit_code) is int and exit_code == 0:
        return "neutral" if scope_narrowed else "success"
    return "failure" if blocking else "neutral"


def safe_path(path: object) -> bool:
    """A repository-relative path a check can annotate: no absolute path, no `.` or `..` or empty
    segment, no backslash, no control character, at most 512 characters."""
    if not isinstance(path, str) or not 0 < len(path) <= PATH_CHARS:
        return False
    if (
        path.startswith("/")
        or "\\" in path
        or _CONTROL.search(path)
        or "\n" in path
        or "\t" in path
    ):
        return False
    return all(seg not in ("", ".", "..") for seg in path.split("/"))


def plain(text: object, limit: int) -> str:
    """One line of plain text: no control or bidi character, whitespace collapsed, cut."""
    raw = _BIDI.sub("", str(text if text is not None else ""))
    flat = _CONTROL.sub("", _SPACE.sub(" ", raw)).strip()
    return flat if len(flat) <= limit else flat[: limit - 3] + "..."


def level_of(severity: object, blocking: bool) -> str:
    level = _LEVEL.get(severity if isinstance(severity, str) else "", "notice")
    return "warning" if level == "failure" and not blocking else level


def classify(f: Mapping[str, Any], new_ids: frozenset[str] | None, minimum: str) -> str | None:
    """The `left_out` key of a finding that is not annotated, or None when it can be."""
    if new_ids is not None and f.get("id") not in new_ids:
        return "not_new"
    if suppress.is_suppressed(f):
        return "suppressed"
    noise = f.get("noise")
    if (
        isinstance(noise, Mapping)
        and noise.get("hint") == "likely_noise"
        and not noise.get("floor")
    ):
        return "noise"
    if _RANK.get(f.get("severity"), len(_RANK)) > _RANK[minimum]:
        return "below_threshold"
    loc = f.get("location")
    path = loc.get("path") if isinstance(loc, Mapping) else None
    if path is None or path == "":
        return "no_path"
    if not safe_path(path):
        return "unsafe_path"
    return None


def _line_of(f: Mapping[str, Any]) -> int | None:
    line = f["location"].get("line")
    return line if type(line) is int and 1 <= line <= MAX_LINE else None


def _order(f: Mapping[str, Any]) -> tuple[Any, ...]:
    return (
        _RANK.get(f.get("severity"), len(_RANK)),
        f["location"]["path"],
        _line_of(f) or 1,
        str(f.get("id")),
    )


def _annotation(f: Mapping[str, Any], blocking: bool) -> dict[str, Any]:
    line = _line_of(f)
    sev = f.get("severity") if f.get("severity") in _RANK else "info"
    head = "(file) " if line is None else ""
    parts = [str(f.get("title") or "finding")]
    if f.get("rule_id"):
        parts.append(f"rule {f['rule_id']}")
    parts.append(f"{f.get('kind')} / {f.get('tool') or 'assay'}")
    if f.get("id"):
        parts.append(f"finding {f['id']}")
    return {
        "path": f["location"]["path"],
        "start_line": line or 1,
        "end_line": line or 1,
        "annotation_level": level_of(sev, blocking),
        "title": plain(f"{head}{sev}: {f.get('title') or 'finding'}", TITLE_CHARS),
        "message": plain(" - ".join(parts), MESSAGE_CHARS),
    }


def _cut(text: str, limit: int = SUMMARY_CHARS) -> str:
    if len(text) <= limit:
        return text
    return text[: limit - 40].rsplit("\n", 1)[0] + "\n\nsummary cut"


def _summary(
    doc: Mapping[str, Any],
    base: Baseline | None,
    gate: str,
    conclusion: str,
    counts: Mapping[str, int],
    shown: int,
    left: Mapping[str, int],
    minimum: str,
    cap: int,
    notice: list[str],
    gaps_listed: list[bool],
) -> str:
    run = doc.get("run") or {}
    lines = [f"## Assay: {gate}", ""]
    reason = run.get("exit_reason")
    lines.append(f"Gate: **{gate}**" + (f" - {span(reason)}" if reason else ""))
    lines.append(
        "Compared with the baseline run: only new findings are annotated."
        if base is not None
        else "no baseline: every live finding is eligible"
    )
    lines.append("Findings (not suppressed): " + ", ".join(f"{s} {counts[s]}" for s in SEVERITIES))
    lines.append(f"Annotated: {shown}")
    out = [
        f"{left[k]} {_WORDS[k].format(min=minimum, cap=cap)}"
        for k in LEFT_OUT
        if left[k] > 0 and k != "over_cap"
    ]
    if out:
        lines.append("Not annotated: " + ", ".join(out))
    if left["over_cap"]:
        lines.append(
            f"{left['over_cap']} more finding(s) are not annotated (over the cap of {cap})"
        )
    gaps = [c for c in doc.get("coverage", []) if c.get("status") in ("failed", "skipped")]
    if gaps:
        lines += ["", "Coverage gaps:"]
        for c in gaps[:GAP_LIMIT]:
            why = f": {span(c.get('reason'))}" if c.get("reason") else ""
            lines.append(f"- {span(c.get('tool'))} {span(c.get('kind'))} {c.get('status')}{why}")
        if len(gaps) > GAP_LIMIT:
            lines.append(f"- +{len(gaps) - GAP_LIMIT} more")
    lines.append("")
    if conclusion == "failure":
        lines.append(
            "Blocking: the gate failed"
            if gate == "failed"
            else f"Blocking: the gate did not pass ({gate})"
        )
    else:
        lines.append("Advisory: this check does not block the merge")
    # The scope notice of the comment (the same lines) is always printed, before everything the size
    # cut can remove: no option and no limit takes it out.
    head, rest = lines[:2], lines[2:]
    if notice:
        head += notice
        if conclusion == "neutral" and gate == "passed":
            head.append("The conclusion is neutral, not success: the scan scope was narrowed.")
        head.append("")
    body = _cut("\n".join(rest), SUMMARY_CHARS - len("\n".join(head)) - 1)
    gaps_listed.append(not gaps or "Coverage gaps:" in body)
    return "\n".join([*head, body])


def build(
    doc: Mapping[str, Any],
    base: Baseline | None = None,
    *,
    name: str = DEFAULT_NAME,
    blocking: bool = False,
    min_severity: str = DEFAULT_MIN_SEVERITY,
    max_annotations: int = DEFAULT_MAX_ANNOTATIONS,
) -> dict[str, Any]:
    """The door 1 model, masked. Every live finding is in `output.annotations` or counted in
    `left_out`, so `total_annotations + sum(left_out.values())` is the number of live findings."""
    run = doc.get("run") or {}
    exit_code = run.get("exit_code")
    if exit_code is not None and type(exit_code) is not int:
        raise ValueError("run.exit_code must be an integer")
    gate = "incomplete" if exit_code is None else GATE_NAMES.get(exit_code, "incomplete")
    notice = _scope_notice(doc)
    conclusion = conclusion_of(exit_code, blocking, bool(notice))
    new_ids = introduced(base.document, doc).ids if base is not None else None
    live = live_findings(doc)
    left = dict.fromkeys(LEFT_OUT, 0)
    eligible: list[Mapping[str, Any]] = []
    for f in live:
        why = classify(f, new_ids, min_severity)
        if why is None:
            eligible.append(f)
        else:
            left[why] += 1
    ordered = sorted(eligible, key=_order)
    kept = ordered[:max_annotations]
    left["over_cap"] = len(ordered) - len(kept)
    annotations = [_annotation(f, blocking) for f in kept]
    counts = count_severities(suppress.counted(live))
    gaps_listed: list[bool] = []
    summary = _summary(
        doc,
        base,
        gate,
        conclusion,
        counts,
        len(annotations),
        left,
        min_severity,
        max_annotations,
        notice,
        gaps_listed,
    )
    if conclusion == "success" and not all(gaps_listed):
        conclusion = "neutral"  # a coverage gap the summary does not list is never success
    model = {
        "v": 1,
        "name": name,
        "status": "completed",
        "conclusion": conclusion,
        "output": {
            "title": f"Assay: {gate} ({len(annotations)} annotation(s))",
            "summary": summary,
            "annotations": annotations,
        },
        "total_annotations": len(annotations),
        "left_out": left,
        "cap": max_annotations,
    }
    return mask_payload(model)
