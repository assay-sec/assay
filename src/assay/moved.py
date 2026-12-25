"""The second match key of the baseline (S5, criterion 52): a finding whose id changed because its
line moved is still the base's finding when its path, rule key and `snippet_fp` are the same.
Pure; one to one, so a pasted copy of the same code stays a new finding."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from assay.grounding.fingerprint import rule_key


def _line_of(f: Mapping[str, Any]) -> int:
    line = (f.get("location") or {}).get("line")
    return line if isinstance(line, int) else 0


def moved_findings(
    base: list[Mapping[str, Any]], current: list[Mapping[str, Any]]
) -> dict[str, Mapping[str, Any]]:
    """`{current id: matched base finding}` for a finding whose id is
    not in the base but whose `path`, rule key and `snippet_fp` equal those of a base finding
    that no current id matched. One to one: each base finding is taken by at most one current
    finding (the nearest line, then the id), so a pasted copy stays introduced."""

    def key(f: Mapping[str, Any]) -> tuple[Any, Any, Any]:
        return ((f.get("location") or {}).get("path"), rule_key(f), f.get("snippet_fp"))

    base_ids, current_ids = {f["id"] for f in base}, {f["id"] for f in current}
    spare = sorted(
        (f for f in base if f["id"] not in current_ids and f.get("snippet_fp")),
        key=lambda f: f["id"],
    )
    by_key: dict[tuple[Any, Any, Any], list[Mapping[str, Any]]] = {}
    for f in current:  # indexed by key, so a large scan is not quadratic (review P10)
        if f["id"] not in base_ids and f.get("snippet_fp"):
            by_key.setdefault(key(f), []).append(f)
    out: dict[str, Mapping[str, Any]] = {}
    taken: set[str] = set()
    for old in spare:
        fits = [f for f in by_key.get(key(old), []) if f["id"] not in taken]
        if fits:
            best = min(fits, key=lambda f: (abs(_line_of(f) - _line_of(old)), f["id"]))
            out[best["id"]] = old
            taken.add(best["id"])
    return out


def without_moved(
    diff: dict[str, Any], base: list[Mapping[str, Any]], current: list[Mapping[str, Any]]
) -> int:
    """Review P5: drop a moved pair from a `diff_documents` result in place (the current id from
    `entered`, the base id from `left`) so a moved finding is neither New nor Fixed, the same
    rule as `gate.introduced`. `base` and `current` are the live findings of both documents.
    Returns the number of pairs dropped."""
    moves = moved_findings(base, current)
    if not moves:
        return 0
    gone = {old["id"] for old in moves.values()}
    diff["entered"] = [f for f in diff["entered"] if f["id"] not in moves]
    diff["left"] = [f for f in diff["left"] if f["id"] not in gone]
    return len(moves)
