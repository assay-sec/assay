"""The zero-loss guard (S5, criteria 43-47): no expected benchmark finding and no malicious-package
match may be collapsed as `likely_noise`. Pure functions on findings documents; the benchmark
matcher is passed in, so this layer never imports `assay.bench`.

A finding that carries no `noise` block (a scan recorded before this feature) is classified in
memory; nothing is written. The recorded hint is used, never a user's label, so a benchmark number
is reproducible."""

from __future__ import annotations

import copy
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

from assay.noise.engine import classify_document, classify_findings, has_noise

Matcher = Callable[[Mapping[str, Any]], bool]


def noise_view(document: Mapping[str, Any]) -> list[Mapping[str, Any]]:
    """The live findings of the document with a `noise` block (classified in memory when the
    document has none; the input is not changed)."""
    doc: Mapping[str, Any] = document
    if not has_noise(document):
        work = copy.deepcopy(dict(document))
        classify_document(work)
        doc = work
    return [f for f in doc.get("findings") or [] if f.get("state") != "rejected"]


@dataclass
class Guard:
    total: int = 0  # live findings
    collapsed: int = 0  # live findings that are likely_noise
    expected: int = 0
    found: int = 0  # expected items that a finding matches
    checked: dict[str, list[str]] = field(default_factory=dict)  # item -> hint of each match
    lost: list[str] = field(default_factory=list)  # items whose every match is likely_noise
    partly: list[str] = field(default_factory=list)  # items with a noise match and a shown one

    def to_json(self) -> dict[str, Any]:
        return {
            "total": self.total,
            "collapsed": self.collapsed,
            "expected": self.expected,
            "found": self.found,
            "checked": {k: list(v) for k, v in self.checked.items()},
            "lost": list(self.lost),
            "partly_collapsed": list(self.partly),
        }


def check(items: Sequence[tuple[str, Matcher]], document: Mapping[str, Any]) -> Guard:
    """Per expected item, the hint of every finding it matches. An item is LOST when it is found
    and EVERY finding it matches is `likely_noise`: the reader can no longer see it (criterion 43,
    AD-129). When only some matches are noise (a secret repeated in older commits keeps its first
    hit shown) the item is `partly` collapsed: listed, not a failure."""
    live = noise_view(document)
    guard = Guard(
        total=len(live),
        collapsed=sum(1 for f in live if f["noise"]["hint"] == "likely_noise"),
        expected=len(items),
    )
    for name, matcher in items:
        hints = [f["noise"]["hint"] for f in live if matcher(f)]
        if not hints:
            continue
        guard.found += 1
        guard.checked[name] = hints
        if all(h == "likely_noise" for h in hints):
            guard.lost.append(name)
        elif "likely_noise" in hints:
            guard.partly.append(name)
    return guard


# ---- the synthetic malicious-package canary (criteria 14 and 47) ----------------------------


def canary_findings() -> list[dict[str, Any]]:
    """A dev, transitive, hash-locked dependency under `tests/` with an exact-version MAL- match,
    beside the same package's other-version finding. The benchmark has no supply-chain case, so
    this is its canary: the match must stay `likely_real`, the other-version one may collapse."""
    base = {
        "kind": "supply-chain",
        "title": "canary",
        "location": {
            "path": "tests/package-lock.json",
            "package": "evil-pkg",
            "version": "1.0.0",
            "scope": "development",
            "direct": False,
            "hash_locked": True,
        },
        "sources": [{"tool": "supply-chain", "rule_id": "MAL-2026-1"}],
    }
    match = {
        **base,
        "id": "c0000000000000a1",
        "state": "confirmed",
        "severity": "critical",
        "rule_id": "MAL-2026-1",
        "references": {"advisory": "MAL-2026-1", "cve": None, "cwe": []},
    }
    other = {
        **base,
        "id": "c0000000000000a2",
        "state": "needs_validation",
        "severity": "medium",
        "rule_id": "malicious-version-exists",
        "location": {**base["location"], "package": "debug", "version": "4.4.3"},
        "sources": [{"tool": "supply-chain", "rule_id": "malicious-version-exists"}],
        "references": {"advisory": "MAL-2026-2", "cve": None, "cwe": []},
        "affected_versions": ["4.4.2"],
    }
    return [match, other]


def canary_ok() -> tuple[bool, str]:
    """Classify the canary: the exact match must be `likely_real` with floor `malicious_match`."""
    blocks = classify_findings(canary_findings())
    kept = blocks[0]["hint"] == "likely_real" and blocks[0]["floor"] == "malicious_match"
    line = (
        "supply-chain canary: MAL- exact match "
        + ("kept likely_real (floor malicious_match)" if kept else "COLLAPSED")
        + f", other-version sibling {blocks[1]['hint']}"
    )
    return kept, line
