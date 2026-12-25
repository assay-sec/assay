"""A read-only, defensive view of the `controls` block of a stored findings document (S3c).

The report, the PR comment and `assay controls` read the block through this module. A block can
come from an older or newer Assay (extra keys, a missing key, a wrong type) or from a hostile
file, so every text is neutralised (`intel.text.clean`: controls, bidi and format marks removed,
credentials masked, cut) and every shape is checked; nothing here raises and nothing is dropped:
a result with a status Assay does not know is shown as `unknown` with that said in its reason."""

from __future__ import annotations

import re
from collections.abc import Mapping
from datetime import date
from typing import Any

from assay.controls.catalogue import CATALOGUE, IAC, Entry
from assay.controls.probes import judge
from assay.intel.text import clean

ASVS_L1_TOTAL = 70  # ASVS 5.0.0 level 1 requirements (plan criterion 46)
STATUSES = ("passed", "failed", "unknown")
SHOWN = ("passed", "failed", "unknown", "accepted")
METHODS = ("static", "probe", "both")
FLAG = "--tools controls"
CTL_SYMBOL = {"passed": "\u2713", "failed": "\u2717", "unknown": "?", "accepted": "~"}
MAX_ROWS = 500  # rows rendered; counting is never capped
MAX_CONSIDERED = 20_000  # above this the block is refused as a visible state, never read as zeros
MAX_EVIDENCE = 20  # entries kept per result
EVIDENCE_CHARS = 300_000  # text of all kept evidence entries in one view
MAX_GROUPS, MAX_GROUP_IDS = 50, 50
PRIORITY = {"failed": 0, "unknown": 1, "accepted": 2, "passed": 3}
TITLE_CAP, REASON_CAP, PATH_CAP, WORD_CAP = 200, 400, 300, 100


def _s(value: Any, cap: int) -> str:
    return clean(value, cap) or ""


def _int(value: Any) -> int | None:
    return value if type(value) is int else None


def _evidence(raw: Any, budget: list[int]) -> tuple[list[dict[str, Any]], int]:
    """At most `MAX_EVIDENCE` entries, each text cut; `budget[0]` is the characters left for the
    whole view. Returns the entries and how many were cut."""
    out: list[dict[str, Any]] = []
    items = raw if isinstance(raw, list) else []
    for e in items:
        if len(out) >= MAX_EVIDENCE or budget[0] <= 0:
            break
        if not isinstance(e, Mapping):
            continue
        path, line = _s(e.get("path"), PATH_CAP), _int(e.get("line"))
        url = _s(e.get("url_path"), PATH_CAP)
        where = f"{path}:{line}" if path and line else path
        if url:
            where = f"{where} request {url}".strip()
        entry = {
            "where": where,
            "tool": _s(e.get("tool"), WORD_CAP),
            "rule": _s(e.get("rule"), WORD_CAP),
            "finding_id": _s(e.get("finding_id"), WORD_CAP),
            "replay": _s(e.get("replay"), PATH_CAP),
        }
        budget[0] -= sum(len(v) for v in entry.values()) + 1
        out.append(entry)
    return out, sum(1 for e in items if isinstance(e, Mapping)) - len(out)


def _accepted(raw: Any) -> dict[str, str] | None:
    if not isinstance(raw, Mapping):
        return None
    return {
        "reason": _s(raw.get("reason"), REASON_CAP),
        "expires": _s(raw.get("expires"), WORD_CAP),
        "source": _s(raw.get("source"), WORD_CAP),
    }


DAY_RE = re.compile(r"\d{4}-\d{2}-\d{2}")


def _expired(expires: str, today: date) -> bool:
    """True when the accept day is before `today` or is not a readable `YYYY-MM-DD`: a late or
    hostile file never keeps a gap accepted."""
    if not DAY_RE.fullmatch(expires):
        return True
    try:
        return date.fromisoformat(expires) < today
    except ValueError:
        return True


def result_view(
    raw: Any, budget: list[int] | None = None, today: date | None = None
) -> dict[str, Any] | None:
    """One normalised result, or None for something that is not a mapping with an `id`. An accept
    entry past its `expires` day does not count: the result keeps its own status and says
    `accept_expired`."""
    if not isinstance(raw, Mapping) or not isinstance(raw.get("id"), str):
        return None
    status = raw.get("status")
    reason = _s(raw.get("reason"), REASON_CAP)
    if status not in STATUSES:
        reason = f"unrecognised status {_s(status, 30) or 'missing'}" + (
            f": {reason}" if reason else ""
        )
        status = "unknown"
    accepted = _accepted(raw.get("accepted"))
    accept_expired = ""
    if accepted is not None and _expired(accepted["expires"], today or date.today()):
        accept_expired = accepted["expires"] or "no date"
    holds = accepted is not None and not accept_expired
    level = _int(raw.get("level"))
    method = raw.get("method")
    evidence, evidence_more = _evidence(raw.get("evidence"), budget or [EVIDENCE_CHARS])
    return {
        "id": _s(raw["id"], WORD_CAP),
        "asvs": _s(raw.get("asvs"), WORD_CAP),
        "level": level if level in (1, 2, 3) else 1,  # an unreadable level counts in level 1
        "title": _s(raw.get("title"), TITLE_CAP),
        "status": status,
        "shown": "accepted" if holds else status,
        "accepted_failed": holds and status == "failed",
        "accept_expired": accept_expired if status == "failed" else "",
        "reason": reason,
        "evidence": evidence,
        "evidence_more": evidence_more,
        "accepted": accepted,
        "method": method if method in METHODS else "",
    }


def l1_counts(results: list[dict[str, Any]]) -> dict[str, int]:
    """Counts of the level 1 results by shown status (level 2 is never in them)."""
    out = dict.fromkeys(SHOWN, 0)
    for r in results:
        if r["level"] == 1:
            out[r["shown"]] += 1
    return out


def unknown_groups(results: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], int]:
    """Level 1 unknown (not accepted) results grouped by reason, largest first: at most
    `MAX_GROUPS` groups with `MAX_GROUP_IDS` ids each (`count` is the true size). Also returns how
    many groups were cut."""
    by: dict[str, list[str]] = {}
    for r in results:
        if r["level"] == 1 and r["shown"] == "unknown":
            by.setdefault(r["reason"] or "no reason given", []).append(r["id"])
    ordered = sorted(by.items(), key=lambda kv: (-len(kv[1]), kv[0]))
    groups = []
    for k, v in ordered[:MAX_GROUPS]:
        group: dict[str, Any] = {"reason": k, "count": len(v), "ids": v[:MAX_GROUP_IDS]}
        if len(v) > MAX_GROUP_IDS:
            group["more"] = len(v) - MAX_GROUP_IDS
        groups.append(group)
    return groups, max(0, len(ordered) - MAX_GROUPS)


def has_check(entry: Entry) -> bool:
    """A level 1 entry that can reach a verdict: it has a static detector, an engine behind it, or
    a probe implementation (S3b; the probe runs only with a recipe, else the row is `unknown`)."""
    return bool(entry.detectors) or entry.kind == IAC or entry.id in judge.PROBE_IMPLEMENTED


def coverage_numbers() -> dict[str, int]:
    n = sum(1 for e in CATALOGUE if e.level == 1 and has_check(e))
    return {"n": n, "total": ASVS_L1_TOTAL, "rest": ASVS_L1_TOTAL - n}


def coverage_line() -> str:
    """Criterion 46: how many of the 70 level 1 requirements have a check at all."""
    n = coverage_numbers()["n"]
    return (
        f"ASVS level 1: {n} of {ASVS_L1_TOTAL} requirements have a check; the other "
        f"{ASVS_L1_TOTAL - n} are not checked and are unknown, not missing"
    )


def view(block: Any, today: date | None = None) -> dict[str, Any] | None:
    """None when the document has no block (the stage did not run); `{"invalid": True}` when a
    block is there but cannot be read (`too_large` is the result count when it is over
    `MAX_CONSIDERED`); else the normalised block. Every result is counted; only the rows shown are
    cut (`not_shown`), failed first, then unknown, accepted and passed, in the file's order."""
    if block is None:
        return None
    raw = block.get("results") if isinstance(block, Mapping) else None
    if not isinstance(raw, list):
        return {"invalid": True}
    if len(raw) > MAX_CONSIDERED:
        return {"invalid": True, "too_large": len(raw)}
    budget = [EVIDENCE_CHARS]
    rows = [r for r in (result_view(x, budget, today) for x in raw) if r is not None]
    shown_rows = rows
    if len(rows) > MAX_ROWS:  # a cut keeps the worst first, so it never drops a failure
        shown_rows = sorted(rows, key=lambda r: (PRIORITY[r["shown"]], r["level"] != 1))[:MAX_ROWS]
    gate_ids = block.get("gate_ids")
    groups, groups_more = unknown_groups(rows)
    return {
        "invalid": False,
        "standard": _s(block.get("standard"), WORD_CAP) or "ASVS",
        "level": _int(block.get("level")) or 1,
        "counts": l1_counts(rows),
        "unknown_groups": groups,
        "unknown_groups_more": groups_more,
        "l1": [r for r in shown_rows if r["level"] == 1],
        "l2": [r for r in shown_rows if r["level"] != 1],
        "accepted_failed": sum(1 for r in rows if r["level"] == 1 and r["accepted_failed"]),
        "l2_failed": sum(1 for r in rows if r["level"] != 1 and r["shown"] == "failed"),
        "not_shown": len(rows) - len(shown_rows),
        "unreadable": len(raw) - len(rows),
        "coverage": coverage_numbers(),
        "methods": sorted({r["method"] for r in rows if r["method"]}),
        "gate": block.get("gate") is True,
        "gate_ids": [_s(i, WORD_CAP) for i in gate_ids if isinstance(i, str)]
        if isinstance(gate_ids, list)
        else [],
    }
