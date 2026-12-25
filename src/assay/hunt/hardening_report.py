"""Hardening report helpers of the hunt: wrap-up, egress and quote lines and files for the run."""

from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path
from typing import TYPE_CHECKING, Any

from assay.hunt import quotes as quotes_mod
from assay.hunt.replay import run_label

if TYPE_CHECKING:
    from assay.hunt.run import Outcome
    from assay.redact import Redactor

EGRESS_KEYS = ("self_test", "probes", "blocked", "attempts_blocked")


def egress_summary(egress: dict[str, Any]) -> dict[str, Any]:
    return {k: egress.get(k) for k in EGRESS_KEYS}


def wrapup_block(wrapup: dict[str, Any]) -> dict[str, Any]:
    keys = ("entered", "reserve_usd", "reported_after", "tasks")
    return {k: wrapup.get(k) for k in keys if k != "tasks" or "tasks" in wrapup}


def wrapup_line(outcome: Outcome, max_usd: float | None) -> str | None:
    if outcome.wrapup_unavailable:
        return "  wrap-up reserve: not available for claude-code (the CLI enforces the cap)"
    w = outcome.wrapup
    if w is None or not w.get("entered"):
        return None
    if "tasks" in w:  # tasks mode (AD-406): once, over every task that entered wrap-up
        return f"  wrap-up: {w['tasks']} tasks entered it, {w['reported_after']} reported after"
    return (
        f"  wrap-up: entered at ${w['spent']:.2f} of ${max_usd:.2f}, "
        f"{w['reported_after']} reported after"
    )


def write_egress(hunt_dir: Path, egress: dict[str, Any], redactor: Redactor) -> None:
    """`hunt/egress.json` (criterion 22): the probes and their results, masked like the rest."""
    hunt_dir.mkdir(parents=True, exist_ok=True)
    (hunt_dir / "egress.json").write_text(
        json.dumps(redactor.walk(egress), indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )


def egress_line(egress: dict[str, Any] | None) -> str | None:
    if egress is None:
        return None
    if egress.get("self_test") != "passed":
        reason = str(egress.get("reason", "unknown")).removeprefix("egress self-test failed: ")
        return f"  egress: self-test failed ({reason})"
    head = f"  egress: self-test passed ({egress.get('blocked')} probes blocked)"
    attempts = egress.get("attempts_blocked")
    if attempts is None:
        return head + ", attempts not counted: deny proxy unavailable"
    return head + (
        f", {attempts} attempts blocked at the box proxy (direct socket attempts are not counted)"
    )


def run_quotes(outcome: Outcome, mask: Callable[[str], str]) -> dict[str, dict[str, Any]]:
    """AD-383: `poc.quotes` of each reproduced candidate, from the recorder's exchanges of its
    passing runs only (never the PoC's output). A run whose traffic was not recorded gives None."""
    replay = outcome.replay
    if replay is None:
        return {}
    results: dict[str, dict[str, Any]] = {}
    for candidate, _path in replay.reproduced:
        runs: list[list[dict[str, Any]] | None] = []
        for rec in replay.records.get(candidate.id, []):
            if rec.rc != 0 or rec.timed_out:
                continue
            if outcome.recording is None or not rec.marked:
                runs.append(None)
                continue
            label = run_label(candidate.id, rec.round)
            runs.append([e for e in outcome.recording if e.get("label") == label])
        results[candidate.id] = quotes_mod.check_candidate(candidate.evidence, runs, mask)
    return results


def quote_counts(outcome: Outcome) -> dict[str, int]:
    """Criterion 55: how many reproduced candidates ended in each result."""
    counts = {"found": 0, "not_found": 0, "not_assessed": 0, "none_given": 0}
    for candidate, _path in outcome.replay.reproduced if outcome.replay else []:
        given = outcome.quotes.get(candidate.id)
        counts[given["result"] if given else "none_given"] += 1
    return counts
