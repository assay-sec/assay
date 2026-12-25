"""Per-(tool, rule) priors learned from the user's own marks (S4, door 4, AD-128).

`~/.assay/noise/priors.json` (read and written by `assay.noise_learn`):
`{"version": 1, "built": "<UTC>", "from": {"suppressions": n, "labels": n}, "rules": [{"tool",
"rule_id", "noise", "real", "marked"}]}`, mode 0600, written atomically. It is computed only by
`assay fp priors rebuild` from the home folder: the suppression files in `~/.assay/suppressions/`
(status `false_positive`) and `~/.assay/noise/labels.json`. No file of a scanned repository is
ever opened here (AD-095, AD-108), and nothing is written by a scan.

A prior adds one WEAK signal (`rule_marked_noise`, 10) or one real signal that only blocks the
collapse (`rule_marked_real`, 25). It is never enough for `likely_noise` (door 2), never applies to
a finding with a floor, and a corrupt, oversized or unknown file gives no priors and a warning.
Pure functions: the file helpers live in `assay.noise_learn`, so the engine reads no file."""

from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from datetime import UTC, datetime
from typing import Any

from assay.noise.signals import Signal, real, weak

VERSION = 1
MIN_MARKS = 5
NOISE_SHARE = 0.8
REAL_SHARE = 0.5
MAX_RULES = 2000
ANY_TOOL = "*"  # a suppression names a rule id only, so its prior holds for every tool


def count_marks(
    suppressions: Iterable[Mapping[str, Any]], labels: Iterable[Mapping[str, Any]]
) -> dict[str, Any]:
    """The prior rows of the marks. A suppression counts when its status is `false_positive` and
    it names a rule (scope `rule`, or a finding scope that recorded its rule); `accepted` is a
    risk decision, not noise. A label counts when it recorded its tool and rule. A rule with fewer
    than 5 marks is not written."""
    tally: dict[tuple[str, str], list[int]] = {}
    used_sup = used_lab = 0
    for entry in suppressions:
        if entry.get("status") != "false_positive":
            continue
        scope = entry.get("scope") or {}
        rule = scope.get("rule") if "rule" in scope else entry.get("rule")
        if not isinstance(rule, str) or not rule:
            continue
        tally.setdefault((ANY_TOOL, rule), [0, 0])[0] += 1
        used_sup += 1
    for label in labels:
        tool, rule, kind = label.get("tool"), label.get("rule_id"), label.get("label")
        if not (isinstance(tool, str) and isinstance(rule, str) and tool and rule):
            continue
        if kind not in ("noise", "real"):
            continue
        tally.setdefault((tool, rule), [0, 0])[0 if kind == "noise" else 1] += 1
        used_lab += 1
    rules = [
        {"tool": tool, "rule_id": rule, "noise": n, "real": r, "marked": n + r}
        for (tool, rule), (n, r) in sorted(tally.items())
        if n + r >= MIN_MARKS
    ][:MAX_RULES]
    return {
        "version": VERSION,
        "built": datetime.now(UTC).isoformat(timespec="seconds"),
        "from": {"suppressions": used_sup, "labels": used_lab},
        "rules": rules,
    }


def clean_rule(raw: Any) -> dict[str, Any] | None:
    if not isinstance(raw, Mapping):
        return None
    tool, rule = raw.get("tool"), raw.get("rule_id")
    counts = [raw.get(k) for k in ("noise", "real", "marked")]
    if not (isinstance(tool, str) and isinstance(rule, str) and tool and rule):
        return None
    if not all(type(c) is int and 0 <= c <= 10_000_000 for c in counts):
        return None
    noise, real_n, marked = counts
    if marked != noise + real_n or marked < MIN_MARKS:
        return None
    return {
        "tool": tool[:64],
        "rule_id": rule[:200],
        "noise": noise,
        "real": real_n,
        "marked": marked,
    }


def prior_signal(finding: Mapping[str, Any], rules: Sequence[Mapping[str, Any]]) -> Signal | None:
    """The one prior signal of a finding (at most one: the cap), or None. It never applies to a
    finding with a floor; the caller passes `rules` already loaded."""
    if not rules:
        return None
    pairs = {
        (s.get("tool"), s.get("rule_id"))
        for s in finding.get("sources") or []
        if isinstance(s, Mapping)
    }
    rule_id = finding.get("rule_id")
    rule_ids = _ids(pairs, rule_id)
    exact = [row for row in rules if (row["tool"], row["rule_id"]) in pairs]
    wildcard = [row for row in rules if row["tool"] == ANY_TOOL and row["rule_id"] in rule_ids]
    for row in (*exact, *wildcard):
        marked, noise, real_n = row["marked"], row["noise"], row["real"]
        if marked < MIN_MARKS:
            continue
        if noise / marked >= NOISE_SHARE:
            return weak(
                "rule_marked_noise",
                f"you marked {noise} of {marked} findings of this rule as noise",
            )
        if real_n / marked >= REAL_SHARE:
            return real(
                "rule_marked_real",
                f"you marked {real_n} of {marked} findings of this rule as real",
            )
    return None


def _ids(pairs: set[tuple[Any, Any]], rule_id: Any) -> set[Any]:
    return {r for _, r in pairs} | ({rule_id} if rule_id else set())
