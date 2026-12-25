"""The history of the findings across the runs of a repository (findings-history): per run, what is
new, fixed and persistent; per finding, when it was first and last seen and its status. Derived
from the `findings.json` files on every call, never stored, and advisory: nothing here feeds the
gate. A finding is never dropped: suppressed, likely-noise and rejected findings are listed and
marked. Pure apart from reading the files; `assay history` and `GET /api/history` call it."""

from __future__ import annotations

import re
import threading
from collections import OrderedDict
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from assay.cli_clean import clean
from assay.config import UsageError
from assay.insight.cache import DOCS
from assay.insight.finding import mask_payload
from assay.insight.trends import MAX_RUNS
from assay.model import SEVERITY_RANK
from assay.moved import moved_findings
from assay.report.groups import where
from assay.retest import store as retest_store
from assay.retest import view as retest_view
from assay.runs import GATE_NAMES, SEVERITIES, is_scoped, resolve_run, run_ids

STATUS_ORDER = {"open": 0, "unverified": 1, "fixed": 2, "rejected": 3}


def _live(doc: Mapping[str, Any]) -> list[dict[str, Any]]:
    return [f for f in doc.get("findings", []) if f.get("state") != "rejected"]


def _rejected(doc: Mapping[str, Any]) -> list[dict[str, Any]]:
    return [f for f in doc.get("findings", []) if f.get("state") == "rejected"]


def _ran(doc: Mapping[str, Any]) -> set[tuple[Any, Any]]:
    """The `(tool, kind)` pairs that ran in the run. A run that dropped unreadable findings
    (`skipped_findings`) re-checks nothing: an absent finding may be one of the dropped, so it is
    never counted as fixed there (review P5)."""
    if doc.get("skipped_findings"):
        return set()
    return {
        (c.get("tool"), c.get("kind")) for c in doc.get("coverage", []) if c.get("status") == "ran"
    }


def _covered(finding: Mapping[str, Any], ran: set[tuple[Any, Any]]) -> bool:
    """A run could have found `finding` again: one of its sources' tools ran for its kind."""
    return any((s.get("tool"), finding.get("kind")) in ran for s in finding.get("sources", []))


def _suppression(f: Mapping[str, Any]) -> dict[str, Any] | None:
    mark = f.get("suppression")
    if not isinstance(mark, dict):
        return None
    return {"status": mark.get("status"), "state": mark.get("state")}


def _noise(f: Mapping[str, Any]) -> str | None:
    block = f.get("noise")
    hint = block.get("hint") if isinstance(block, dict) else None
    return hint if isinstance(hint, str) else None


def _read_window(repo: Path, limit: int) -> tuple[list[tuple[str, dict[str, Any]]], dict[str, Any]]:
    """The `limit` most recent readable, non-scoped runs (oldest first) and what was left out."""
    picked: list[tuple[str, dict[str, Any]]] = []
    info: dict[str, Any] = {"truncated": False, "skipped_scoped": 0, "unreadable": 0}
    for run_id in run_ids(repo):  # newest first
        path = resolve_run(repo, run_id)
        if path is None:
            continue
        try:
            doc = DOCS.read(path)
        except UsageError:
            info["unreadable"] += 1
            continue
        if is_scoped(doc):  # a partial run: absent from it does not mean fixed
            info["skipped_scoped"] += 1
            continue
        if len(picked) == limit:
            info["truncated"] = True
            break
        picked.append((run_id, doc))
    picked.reverse()
    return picked, info


def _run_row(run_id: str, doc: Mapping[str, Any]) -> dict[str, Any]:
    live = _live(doc)
    counts = dict.fromkeys(SEVERITIES, 0)
    for f in live:
        if f["severity"] in counts:
            counts[f["severity"]] += 1
    run = doc.get("run") or {}
    commit = (doc.get("target") or {}).get("commit")
    return {
        "id": run_id,
        "date": run.get("finished_at"),
        "commit": str(commit)[:7] if commit else None,
        "gate": GATE_NAMES.get(run.get("exit_code"), "incomplete"),
        "total": len(live),
        "counts": counts,
        "suppressed": sum(1 for f in live if _suppression(f) is not None),
        "noise": sum(1 for f in live if _noise(f) == "likely_noise"),
        "rejected": len(_rejected(doc)),
        "skipped_findings": int(doc.get("skipped_findings") or 0),
        "delta": None,
    }


_RESULTS: OrderedDict[tuple[Any, ...], dict[str, Any]] = OrderedDict()
_RESULTS_MAX = 8
_LOCK = threading.Lock()


def _signature(repo: Path, limit: int) -> tuple[Any, ...]:
    """What the answer depends on: the files of every run directory (path, mtime, size)."""
    parts: list[Any] = [str(repo), limit]
    for run_id in run_ids(repo):
        path = resolve_run(repo, run_id)
        try:
            stat = path.stat() if path is not None else None
        except OSError:
            stat = None
        parts.append((run_id, stat.st_mtime_ns if stat else 0, stat.st_size if stat else 0))
    return tuple(parts)


def build_history(repo: Path, limit: int = MAX_RUNS) -> dict[str, Any]:
    """`History` (door 1 of findings-history); UsageError when `limit` is outside 1..50.

    The masked answer is memoised per (repo, limit, file stats of the runs), like the document
    cache, so the masking runs once per change of the runs. Callers must not change the result."""
    if not 1 <= limit <= MAX_RUNS:
        raise UsageError(f"limit must be between 1 and {MAX_RUNS}")
    key = _signature(repo, limit)
    with _LOCK:
        hit = _RESULTS.get(key)
        if hit is not None:
            _RESULTS.move_to_end(key)
            return _with_retests(repo, hit)
    result = _mask(_build(repo, limit))
    with _LOCK:
        _RESULTS[key] = result
        while len(_RESULTS) > _RESULTS_MAX:
            _RESULTS.popitem(last=False)
    return _with_retests(repo, result)


def _with_retests(repo: Path, history: dict[str, Any]) -> dict[str, Any]:
    """Criterion 23: the newest retest of a finding row, apart from the memoised answer (a retest
    changes no run, so the cache key does not move). `status` is never touched (AD-392)."""
    if not retest_store.retests_dir(repo).is_dir():
        return history
    rows = []
    for row in history["findings"]:
        newest = next(
            iter(
                retest_view.read_results(repo, row["last_id"], 1)
                or retest_view.read_results(repo, row["id"], 1)
            ),
            None,
        )
        rows.append(
            row
            if newest is None
            else {**row, "retest": {k: newest[k] for k in ("result", "reason", "at")}}
        )
    return {**history, "findings": rows}


_FINDING_ID = re.compile(r"[0-9a-f]{16}")  # Assay's own id hash: never text from a tool


def _mask(value: Any) -> Any:
    """`mask_payload` of the result, applied once per distinct string instead of once per
    occurrence (a 50-run window repeats the same enum, run id and commit thousands of times)."""
    strings: set[str] = set()

    def collect(v: Any) -> None:
        if isinstance(v, str):
            if not _FINDING_ID.fullmatch(v):
                strings.add(v)
        elif isinstance(v, dict):
            for item in v.values():
                collect(item)
        elif isinstance(v, list):
            for item in v:
                collect(item)

    collect(value)
    ordered = sorted(strings)
    table = dict(zip(ordered, mask_payload(ordered), strict=True))

    def apply(v: Any) -> Any:
        if isinstance(v, str):
            return table.get(v, v)
        if isinstance(v, dict):
            return {k: apply(item) for k, item in v.items()}
        if isinstance(v, list):
            return [apply(item) for item in v]
        return v

    return apply(value)


class _Chain:
    """One finding followed across the runs: `first_id` is its id in its first run."""

    def __init__(self, first_id: str) -> None:
        self.first_id = first_id
        self.seen: dict[int, dict[str, Any]] = {}


def _claim(
    chains: list[_Chain],
    canon: dict[str, int],
    taken: set[int],
    i: int,
    f: dict[str, Any],
    idx: int | None,
) -> None:
    """Put finding `f` of run `i` in chain `idx`; a chain already taken in this run (id reuse:
    A, B, then A again) starts a new one, so a live finding never vanishes."""
    if idx is None or idx in taken:
        chains.append(_Chain(f["id"]))
        idx = len(chains) - 1
    taken.add(idx)
    canon[f["id"]] = idx
    chains[idx].seen[i] = f


def _build(repo: Path, limit: int) -> dict[str, Any]:
    window, info = _read_window(repo, limit)
    rows = [_run_row(run_id, doc) for run_id, doc in window]
    n = len(window)
    chains: list[_Chain] = []
    by_id: dict[str, int] = {}  # the latest chain that held a finding with this id
    pending: dict[
        int, dict[str, Any]
    ] = {}  # chains live and not yet fixed or rejected -> last live record
    canon_prev: dict[str, int] = {}
    for i, (_run_id, doc) in enumerate(window):
        live, rejected = _live(doc), _rejected(doc)
        everything = live + rejected
        # a rejected finding whose line moved stays one chain with the live one it was (P4)
        moves = (
            moved_findings(_live(window[i - 1][1]) + _rejected(window[i - 1][1]), everything)
            if i
            else {}
        )
        canon: dict[str, int] = {}
        taken: set[int] = set()

        for f in everything:  # the same id as in the previous run continues its chain first
            if f["id"] in canon_prev:
                _claim(chains, canon, taken, i, f, canon_prev[f["id"]])
        for f in everything:
            if f["id"] in canon:
                continue
            old = moves.get(f["id"])
            if old is not None:
                _claim(chains, canon, taken, i, f, canon_prev.get(old["id"]))
            else:  # absent from the previous run: back after a gap, or a first appearance
                _claim(chains, canon, taken, i, f, by_id.get(f["id"]))
        by_id.update({fid: idx for fid, idx in canon.items()})
        if i:
            rows[i]["delta"] = _delta(doc, live, rejected, canon, pending)
            rows[i]["delta"]["base"] = rows[i - 1]["id"]
        else:
            _delta(doc, live, rejected, canon, pending)
        canon_prev = canon
    findings = [_finding_row(c, window, n, info["truncated"]) for c in chains]
    findings.sort(
        key=lambda r: (
            STATUS_ORDER[r["status"]],
            -SEVERITY_RANK[r["severity"]],
            r["_first"],
            r["id"],
        )
    )
    for r in findings:
        del r["_first"]
    return {"runs": rows, "findings": findings, **info}


def _delta(
    doc: Mapping[str, Any],
    live: list[dict[str, Any]],
    rejected: list[dict[str, Any]],
    canon: dict[str, int],
    pending: dict[int, dict[str, Any]],
) -> dict[str, Any]:
    """The split of one run against the chains still open (`pending`, updated in place).

    A chain is open from the run it is live in until a run where a tool that ran shows it absent
    (`fixed`) or it is rejected. So a finding that vanished in a run whose tool did not re-run
    stays `unverified`, is counted `fixed` in the first run that re-checks it, and is
    `persistent`, not `new`, if it comes back before that (review P3)."""
    now = {canon[f["id"]]: f for f in live}
    gone = {canon[f["id"]] for f in rejected}
    ran = _ran(doc)
    fixed = unverified = up = down = 0
    for key, old in list(pending.items()):
        if key in now:
            continue
        if key in gone:  # rejected: decided by a person, neither fixed nor open
            del pending[key]
        elif _covered(old, ran):
            fixed += 1
            del pending[key]
        else:
            unverified += 1
    persistent = new = 0
    for key, f in now.items():
        old = pending.get(key)
        if old is None:
            new += 1
        else:
            persistent += 1
            a, b = SEVERITY_RANK[old["severity"]], SEVERITY_RANK[f["severity"]]
            up += b > a
            down += b < a
        pending[key] = f
    return {
        "base": None,
        "new": new,
        "fixed": fixed,
        "persistent": persistent,
        "unverified": unverified,
        "severity_up": up,
        "severity_down": down,
    }


def _finding_row(
    chain: _Chain,
    window: list[tuple[str, dict[str, Any]]],
    n: int,
    truncated: bool,
) -> dict[str, Any]:
    seen = chain.seen
    first, last = min(seen), max(seen)
    latest = seen[last]
    presence = "".join("1" if i in seen else "0" for i in range(n))
    if latest.get("state") == "rejected":
        status = "rejected"
    elif last == n - 1:
        status = "open"
    else:
        later_ran = (_ran(window[i][1]) for i in range(last + 1, n))
        status = "fixed" if any(_covered(latest, ran) for ran in later_ran) else "unverified"
    return {
        "id": chain.first_id,
        "last_id": latest["id"],
        "title": latest["title"],
        "kind": latest["kind"],
        "severity": latest["severity"],
        "where": where(latest),
        "first_seen": window[first][0],
        "last_seen": window[last][0],
        "runs_present": len(seen),
        "presence": presence,
        "status": status,
        "reappeared": "0" in presence.strip("0"),
        "suppression": _suppression(latest),
        "noise": _noise(latest),
        "before_window": truncated and first == 0,
        "_first": first,
    }


def render_history(history: Mapping[str, Any]) -> str:
    """One line per run, then one line per finding. Control characters are replaced."""
    lines = []
    for r in history["runs"]:
        split = "/".join(str(r["counts"][s]) for s in SEVERITIES)
        d = r["delta"]
        change = f"+{d['new']} -{d['fixed']} ={d['persistent']}" if d else "-"
        if d and d["unverified"]:
            change += f" ?{d['unverified']}"
        lines.append(
            f"{r['id']}  {r['date'] or '-'}  {r['commit'] or '-'}  {r['total']}  {split}  "
            f"{r['gate']}  {change}"
        )
    if history["findings"]:
        lines.append("")
    n = len(history["runs"])
    for f in history["findings"]:
        marks = [
            m
            for m, on in (
                ("suppressed", f["suppression"]),
                ("noise", f["noise"] == "likely_noise"),
                ("reappeared", f["reappeared"]),
                ("before-window", f["before_window"]),
            )
            if on
        ]
        tail = f" [{', '.join(marks)}]" if marks else ""
        if f.get("retest"):
            tail += f" retest:{f['retest']['result']}"
        lines.append(
            f"{f['status']:<10} {f['first_seen']} {f['last_seen']} {f['runs_present']}/{n} "
            f"{f['severity']:<8} {f['id']}  {f['title']} ({f['where']}){tail}"
        )
    return clean("\n".join(lines))
