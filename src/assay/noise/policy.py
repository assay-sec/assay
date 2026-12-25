"""The opt-in gate policy (false-positive-reduction S7, door 3, AD-131). Pure functions.

Off unless `~/.assay/config.yaml` has `noise: {gate_ignore_below: <severity>}` or the scan got
`--noise-gate-ignore-below <severity>`; a repository's `assay.yaml` can never set it. When it is
set the gate leaves out the findings this module names: a `likely_noise` finding whose severity is
below the chosen one, never `high` or `critical`, never one with a floor, never a real-format or
confirmed secret, never a malicious match. The findings stay in `findings.json` and every reader;
only the count the gate reads is smaller, and the verdict says how many were left out."""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from typing import Any

from assay.model import SEVERITY_RANK

ACCEPTED = ("medium", "low", "info")
MESSAGE = "noise.gate_ignore_below accepts medium, low or info"
REPO_WARNING = (
    "assay.yaml noise.gate_ignore_below ignored: the gate policy is set in "
    "~/.assay/config.yaml or on the command line"
)


def parse(value: Any) -> str:
    """The severity, or ValueError(MESSAGE) for `high`, `critical` or anything else."""
    if not isinstance(value, str) or value not in ACCEPTED:
        raise ValueError(MESSAGE)
    return value


def ignorable(finding: Mapping[str, Any], below: str) -> bool:
    """Is this finding left out of the gate's count under `gate_ignore_below: below`?"""
    block = finding.get("noise")
    if not isinstance(block, Mapping) or block.get("hint") != "likely_noise":
        return False
    if block.get("floor") or finding.get("state") in ("confirmed", "rejected"):
        return False
    if any(s.get("effect") == "real" for s in block.get("signals", []) if isinstance(s, Mapping)):
        return False
    severity = str(finding.get("severity"))
    return severity in SEVERITY_RANK and SEVERITY_RANK[severity] < SEVERITY_RANK[below]


def ignored_ids(
    findings: Iterable[Mapping[str, Any]],
    below: str,
    among: Iterable[str] | None = None,
    fail_on: str = "info",
) -> set[str]:
    """The ids the policy leaves out, restricted to `among` (the ids the gate would count: all
    live ones, or the introduced set under `--baseline`) and to those the gate would otherwise
    have counted (at or above `fail_on`; none under `never`), so the count in the verdict is what
    really left it."""
    if fail_on == "never":
        return set()
    scope = None if among is None else set(among)
    limit = SEVERITY_RANK[fail_on]
    return {
        str(f["id"])
        for f in findings
        if ignorable(f, below)
        and SEVERITY_RANK[str(f["severity"])] >= limit
        and (scope is None or f["id"] in scope)
    }


def suffix(count: int, below: str) -> str:
    return f" ({count} likely_noise ignored below {below})"


def record(document: dict[str, Any], below: str, ids: set[str]) -> None:
    """`run.noise.policy`: what was set, how many findings it left out and which (never silent)."""
    summary = document.setdefault("run", {}).get("noise")
    if isinstance(summary, dict):
        summary["policy"] = {
            "gate_ignore_below": below,
            "ignored": len(ids),
            "ignored_ids": sorted(ids),
        }
