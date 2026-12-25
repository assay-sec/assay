"""The inline comments of a pull request (pr-inline S2, doors 2 and 4): which NEW findings sit on
lines of the PR diff and what each comment says. Pure: no network, no clock, no file.

A finding is commented only when it is new, live, not suppressed, not likely noise, at or above
`inline_min_severity`, of a kind whose `location` is a line of the scanned target (sast, iac,
secret; never supply-chain, whose file and line are inside the package) and on a line the diff
shows. Every other finding is counted in `left_out`. The text goes through `span` and
`mask_payload`, like the summary."""

from __future__ import annotations

import re
from collections.abc import Mapping
from typing import Any

from assay import suppress
from assay.comment_policy import Policy
from assay.gate import Baseline, introduced
from assay.insight.finding import mask_payload
from assay.insight.overview import live_findings
from assay.pr_comment import _RANK, intel_line, span
from assay.pr_diff import DiffIndex

MARKER = "<!-- assay-review -->"
BODY_CHARS = 1_500
ALSO_LIMIT = 10
ELIGIBLE_KINDS = ("sast", "iac", "secret")
LEFT_OUT = (
    "over_cap",
    "outside_diff",
    "not_new",
    "noise",
    "suppressed",
    "below_threshold",
    "no_line",
    "history",
)
_WORDS = {
    "over_cap": "over the cap of {cap}",
    "outside_diff": "outside the diff",
    "not_new": "not new",
    "noise": "likely noise",
    "suppressed": "suppressed",
    "below_threshold": "below the threshold",
    "no_line": "without a line",
    "history": "from history",
}
_ID = re.compile(r"[0-9a-f]{16}", re.ASCII)


def inline_marker(finding_id: str) -> str:
    return f"<!-- assay-inline:{finding_id} -->"


def is_noise(f: Mapping[str, Any]) -> bool:
    """`finding.noise.hint == likely_noise`; a finding with a `floor` is never noise."""
    noise = f.get("noise")
    return (
        isinstance(noise, Mapping)
        and noise.get("hint") == "likely_noise"
        and not noise.get("floor")
    )


def classify(
    f: Mapping[str, Any], new_ids: frozenset[str], policy: Policy, diff: DiffIndex
) -> str | None:
    """The `left_out` key of a finding that cannot be a comment, or None when it can."""
    loc = f.get("location")
    loc = loc if isinstance(loc, Mapping) else {}
    line = loc.get("line")
    if not isinstance(f.get("id"), str) or not _ID.fullmatch(f["id"]):
        return "no_line"
    if f["id"] not in new_ids:
        return "not_new"
    if suppress.is_suppressed(f):
        return "suppressed"
    if is_noise(f):
        return "noise"
    if _RANK.get(f.get("severity"), len(_RANK)) > _RANK[policy.inline_min_severity]:
        return "below_threshold"
    if loc.get("commit"):
        return "history"
    if (
        f.get("kind") not in ELIGIBLE_KINDS
        or not isinstance(loc.get("path"), str)
        or isinstance(line, bool)
        or not isinstance(line, int)
        or line < 1
    ):
        return "no_line"
    if not diff.accepts(loc["path"], line, policy.inline_scope):
        return "outside_diff"
    return None


def _order(f: Mapping[str, Any]) -> tuple[Any, ...]:
    return (_RANK[f["severity"]], f["location"]["path"], f["location"]["line"], f["id"])


def _groups(eligible: list[Mapping[str, Any]], policy: Policy) -> list[list[Mapping[str, Any]]]:
    if not policy.group_by_rule:
        return [[f] for f in eligible]
    held: dict[tuple[Any, ...], list[Mapping[str, Any]]] = {}
    out: list[list[Mapping[str, Any]]] = []
    for f in sorted(eligible, key=lambda x: (x["location"]["line"], x["id"])):
        rule = f.get("rule_id")
        if not rule:
            out.append([f])
            continue
        key = (f["kind"], rule, f["location"]["path"])
        if key not in held:
            held[key] = []
            out.append(held[key])
        held[key].append(f)
    return out


def _body(group: list[Mapping[str, Any]], policy: Policy) -> str:
    lead = group[0]
    worst = min(group, key=lambda f: _RANK[f["severity"]])["severity"]
    lines = [inline_marker(lead["id"]), f"**{worst}** {span(lead['title'])}"]
    if lead.get("rule_id"):
        lines.append(f"Rule: {span(lead['rule_id'])}")
    note = intel_line(lead) if policy.shows("intel") and lead.get("intel") else None
    if note and policy.links:
        lines.append(f"[{note['id']}]({note['url']}): {note['text']}")
    elif note:
        lines.append(f"{note['id']}: {note['text']}")
    rest = group[1:]
    if rest:
        spots = [span(f"{f['location']['path']}:{f['location']['line']}") for f in rest]
        more = len(spots) - ALSO_LIMIT
        text = ", ".join(spots[:ALSO_LIMIT]) + (f", +{more} more" if more > 0 else "")
        lines.append(f"Also at: {text}")
    body = "\n".join(lines)
    if len(body) > BODY_CHARS:  # cut at a line end so no span is left open
        body = body[:BODY_CHARS].rsplit("\n", 1)[0]
    return body


def summary_line(count: int, cap: int, left_out: Mapping[str, int], unsafe_files: int = 0) -> str:
    parts = [f"{left_out[k]} {_WORDS[k].format(cap=cap)}" for k in LEFT_OUT if left_out[k] > 0]
    line = f"Inline: {count} comment(s) on changed lines"
    line += "; not inline: " + ", ".join(parts) if parts else ""
    if unsafe_files:
        line += f"; {unsafe_files} file(s) of the diff skipped for an unsafe path"
    return line


def skipped_line(reason: str) -> str:
    """The summary line when the diff cannot place any comment (too big): the comment goes on."""
    return f"Inline comments skipped: {reason}"


def empty(policy: Policy, commit_id: str | None, note: str | None = None) -> dict[str, Any]:
    left = dict.fromkeys(LEFT_OUT, 0)
    return {
        "v": 1,
        "marker": MARKER,
        "commit_id": commit_id,
        "cap": policy.max_inline,
        "comments": [],
        "left_out": left,
        "note": note or summary_line(0, policy.max_inline, left),
    }


def build_review(
    doc: Mapping[str, Any],
    base: Baseline | None,
    diff: DiffIndex,
    policy: Policy,
    commit_id: str | None = None,
) -> dict[str, Any]:
    """The door 2 model: `comments` (at most `max_inline`) and `left_out`, masked."""
    new_ids = introduced(base.document, doc).ids if base is not None else frozenset()
    left = dict.fromkeys(LEFT_OUT, 0)
    eligible: list[Mapping[str, Any]] = []
    for f in live_findings(doc):
        why = classify(f, new_ids, policy, diff)
        if why is None:
            eligible.append(f)
        else:
            left[why] += 1
    groups = sorted(_groups(eligible, policy), key=lambda g: min(_order(f) for f in g))
    comments = []
    for group in groups[: policy.max_inline]:
        lead = group[0]
        comments.append(
            {
                "id": lead["id"],
                "path": lead["location"]["path"],
                "line": lead["location"]["line"],
                "side": "RIGHT",
                "severity": min(group, key=lambda f: _RANK[f["severity"]])["severity"],
                "body": _body(group, policy),
                "also": [f["id"] for f in group[1:][:ALSO_LIMIT]],
            }
        )
    left["over_cap"] = sum(len(g) for g in groups[policy.max_inline :])
    model = {
        "v": 1,
        "marker": MARKER,
        "commit_id": commit_id,
        "cap": policy.max_inline,
        "comments": comments,
        "left_out": left,
        "note": summary_line(len(comments), policy.max_inline, left, diff.unsafe_files),
    }
    return mask_payload(model)
