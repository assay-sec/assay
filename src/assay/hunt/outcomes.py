"""`hunt/outcomes.json` (AD-319): one entry per candidate and one per refusal kind, built from the
replay result and the tools' rejections. Pure builder plus one writer."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from assay.hunt import reasons
from assay.hunt.candidate import Candidate
from assay.redact import Redactor

REPRODUCED, FLAKY, DISCARDED = "reproduced", "flaky", "discarded"

# AD-452: wording only, nothing stored. "Not proven" is what Assay tried and could not show;
# "refused" is what it would not try. Every reason code must pick a group (`proof_state` raises).
NOT_PROVEN, REFUSED = "not_proven", "refused"
_NOT_PROVEN_CODES = frozenset(
    {reasons.NOT_REPRODUCED, reasons.TIMEOUT, reasons.TARGET_NOT_READY, reasons.TIME_LIMIT}
)
_REFUSED_CODES = frozenset(
    {
        reasons.INVALID_CANDIDATE,
        reasons.INVALID_SNIPPET,
        reasons.DUPLICATE,
        reasons.CANDIDATE_LIMIT,
        reasons.PASSES_WITH_TARGET_STOPPED,
        reasons.POC_FAILED_IN_BOX,
    }
)


def proof_state(code: str) -> str:
    """`not_proven` for a candidate that was tried and not shown, `refused` for one that was
    turned away. An unknown code is an error: a new reason code must pick a group."""
    if code in _NOT_PROVEN_CODES:
        return NOT_PROVEN
    if code in _REFUSED_CODES:
        return REFUSED
    raise ValueError(f"reason code {code!r} has no proof state; add it to a group")


def group_counts(*counts: dict[str, int]) -> dict[str, dict[str, int]]:
    """The code counts of the summary (discards, rejections) split by proof state, codes in
    alphabetical order; a state with no code is absent."""
    grouped: dict[str, dict[str, int]] = {}
    for part in counts:
        for code, n in part.items():
            state = grouped.setdefault(proof_state(code), {})
            state[code] = state.get(code, 0) + n
    return {s: dict(sorted(c.items())) for s, c in sorted(grouped.items())}


def proof_line(state: str, *counts: dict[str, int]) -> str | None:
    """`  not proven 2 (not_reproduced 1, timeout 1)` or `  refused 3 (...)`: the summary line of
    one proof state over the discards and rejections, None when it has no code (criterion 34)."""
    codes = group_counts(*counts).get(state)
    if not codes:
        return None
    parts = ", ".join(f"{code} {n}" for code, n in codes.items())
    return f"  {state.replace('_', ' ')} {sum(codes.values())} ({parts})"


def build(
    candidates: list[Candidate],
    reproduced: list[tuple[Candidate, str]],
    discarded: list[tuple[Candidate, str]],
    details: dict[str, str],
    rejections: list[reasons.Reason],
    flaky: set[str] | None = None,
) -> dict[str, Any]:
    """Candidates in report order; a candidate no replay result mentions (the replay never ran)
    is `discarded` with `time_limit`. Rejections are grouped by (code, detail) with a count."""
    flaky = flaky or set()
    kept = {c.id for c, _ in reproduced}
    code_of = {c.id: code for c, code in discarded}
    entries: list[dict[str, Any]] = []
    for c in candidates:
        if c.id in kept:
            outcome, code = (FLAKY if c.id in flaky else REPRODUCED), None
        else:
            outcome, code = DISCARDED, code_of.get(c.id, reasons.TIME_LIMIT)
        entries.append(
            {
                "id": c.id,
                "title": c.title,
                "outcome": outcome,
                "code": code,
                "detail": details.get(c.id, ""),
            }
        )
    grouped: dict[tuple[str, str], int] = {}
    for r in rejections:
        grouped[(r.code, r.detail)] = grouped.get((r.code, r.detail), 0) + 1
    refused = [
        {"code": code, "detail": detail, "count": n}
        for (code, detail), n in sorted(grouped.items())
    ]
    return {"candidates": entries, "rejections": refused}


def write(hunt_dir: Path, document: dict[str, Any], redactor: Redactor) -> None:
    hunt_dir.mkdir(parents=True, exist_ok=True)
    text = json.dumps(redactor.walk(document), indent=2, ensure_ascii=False) + "\n"
    (hunt_dir / "outcomes.json").write_text(text, encoding="utf-8")


def hunt_json(
    status: str,
    reason: str | None,
    cost_usd: float | None,
    commands: int,
    candidates: int,
    reproduced: int,
    flaky: int,
    discarded: list[dict[str, Any]],
    rejected: dict[str, int],
    exit_code: int,
    **more: Any,
) -> dict[str, Any]:
    """The one object `assay hunt --json` prints (criterion 7). `more` carries keys later
    slices add (the coverage summary)."""
    return {
        "status": status,
        "reason": reason,
        "cost_usd": cost_usd,
        "commands": commands,
        "candidates": candidates,
        "reproduced": reproduced,
        "flaky": flaky,
        "discarded": discarded,
        "rejected": rejected,
        "exit": exit_code,
        **more,
    }
