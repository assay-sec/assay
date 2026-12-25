"""The hint rule (door 2), the floors (criterion 3) and the document walk. Pure functions."""

from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from typing import Any

from assay.noise import common, supply_chain
from assay.noise.priors import prior_signal
from assay.noise.signals import (
    LIFTING,
    NOISE_CODES,
    REAL_CODES,
    STRONG,
    Signal,
    real,
)

NOISE_VERSION = 1
HINTS = ("likely_noise", "needs_review", "likely_real")
FLOORS = (
    "confirmed",
    "verified_credential",
    "real_format_credential",
    "critical",
    "malicious_match",
    "poc_replayed",
)
# the closed order a block lists its signals in, so the same input gives the same bytes
_ORDER = {code: i for i, code in enumerate([*NOISE_CODES, *REAL_CODES])}


def finding_floor(finding: Mapping[str, Any], facts: Mapping[str, Any] | None = None) -> str | None:
    """Why a finding can never be `likely_noise` (criterion 3), or None. A malicious match comes
    first, then a replayed PoC, a verified credential, `confirmed` and `critical`."""
    if supply_chain.is_exact_match(finding):
        return "malicious_match"
    poc = finding.get("poc")
    if isinstance(poc, Mapping) and poc.get("replayed") is True:
        return "poc_replayed"
    if finding.get("state") == "confirmed":
        return "verified_credential" if finding.get("kind") == "secret" else "confirmed"
    if finding.get("severity") == "critical":
        return "critical"
    if (
        finding.get("kind") == "secret"
        and facts
        and facts.get("real_format") is True
        and facts.get("placeholder") is not True
    ):
        # owner decision 2026-11-21 (AD-126): never collapsed. Not verified by a tool, so it does
        # not carry the name `verified_credential` (AD-133)
        return "real_format_credential"
    return None


def _floor_signals(
    finding: Mapping[str, Any], floor: str | None, facts: Mapping[str, Any] | None = None
) -> list[Signal]:
    out: list[Signal] = []
    if floor == "malicious_match":
        out.append(real("exact_advisory_match", "the locked version is in a malware advisory"))
    if floor == "poc_replayed":
        out.append(real("poc_replayed", "the proof of concept replayed"))
    if floor == "verified_credential" and finding.get("state") == "confirmed":
        out.append(real("verified", "the tool verified this credential"))
    if finding.get("severity") == "critical" and floor != "malicious_match":
        out.append(real("critical_severity", "the tool rates it critical"))
    return out


def score_of(signals: Iterable[Signal]) -> int:
    value = 50
    for s in signals:
        value += s.weight if s.effect == "real" else -s.weight
    return max(0, min(100, value))


def hint_of(signals: Sequence[Signal], floor: str | None, blocked: bool) -> str:
    """Door 2. `likely_real`: a floor or a real signal that lifts. `likely_noise`: a strong noise
    signal, no real signal at all (a corroboration only blocks), no floor, not blocked."""
    if floor is not None or any(s.code in LIFTING for s in signals):
        return "likely_real"
    has_real = any(s.effect == "real" for s in signals)
    strong = any(s.effect == "noise" and s.weight >= STRONG for s in signals)
    if strong and not has_real and not blocked:
        return "likely_noise"
    return "needs_review"


def classify_findings(
    findings: Sequence[Mapping[str, Any]],
    facts: Mapping[str, Mapping[str, Any]] | None = None,
    priors: Sequence[Mapping[str, Any]] | None = None,
) -> list[dict[str, Any]]:
    """The `noise` block of each finding, in order. A finding is read with its siblings only.
    `facts` maps a finding id to what a parser read from its value (S2; transient). `priors` are
    the user's rule priors (S4): one weak signal at most, never for a floor finding."""
    extra = supply_chain.sibling_signals(findings)
    facts = facts or {}
    floors = [finding_floor(f, facts.get(f.get("id"))) for f in findings]
    crossed = common.cross(findings, floors, facts)
    blocks = []
    for index, finding in enumerate(findings):
        own = facts.get(finding.get("id"))
        floor = floors[index]
        signals = [*_floor_signals(finding, floor, own)]
        blocked = False
        if finding.get("kind") == "supply-chain":
            found, blocked = supply_chain.signals(finding, index in extra)
            signals.extend(found)
        else:
            signals.extend(common.signals(finding, own, floor is not None))
        signals.extend(crossed.signals.get(index, ()))
        if priors and floor is None:
            prior = prior_signal(finding, priors)
            if prior is not None:
                signals.append(prior)
        signals.sort(key=lambda s: _ORDER[s.code])
        blocks.append(
            {
                "v": NOISE_VERSION,
                "hint": hint_of(signals, floor, blocked),
                "score": score_of(signals),
                "signals": [s.to_json() for s in signals],
                "floor": floor,
                "duplicate_of": crossed.duplicate_of.get(index),
            }
        )
    return blocks


def run_summary(blocks: Iterable[Mapping[str, Any]]) -> dict[str, Any]:
    by_hint = dict.fromkeys(HINTS, 0)
    by_signal: dict[str, int] = {}
    for block in blocks:
        by_hint[block["hint"]] += 1
        for s in block["signals"]:
            by_signal[s["code"]] = by_signal.get(s["code"], 0) + 1
    return {
        "v": NOISE_VERSION,
        **by_hint,
        "by_signal": dict(sorted(by_signal.items())),
        "policy": None,
    }


def classify_document(
    document: dict[str, Any],
    facts: Mapping[str, Mapping[str, Any]] | None = None,
    priors: Sequence[Mapping[str, Any]] | None = None,
) -> None:
    """Add `finding.noise` to every finding and `run.noise` to the document, in place. Nothing
    else of a finding changes, and the order of `findings` is untouched (criterion 1)."""
    findings = document.get("findings") or []
    blocks = classify_findings(findings, facts, priors)
    for finding, block in zip(findings, blocks, strict=True):
        finding["noise"] = block
    document.setdefault("run", {})["noise"] = run_summary(blocks)


def has_noise(document: Mapping[str, Any]) -> bool:
    findings = document.get("findings") or []
    return bool(findings) and all(isinstance(f.get("noise"), Mapping) for f in findings)


def classify_added(
    document: dict[str, Any], priors: Sequence[Mapping[str, Any]] | None = None
) -> None:
    """After the agent run adds findings: give a block to the findings that have none or now
    carry a PoC, and redo `run.noise`. A document that was not classified (an older run) is left
    as it is. The blocks of the other findings are untouched."""
    findings = document.get("findings") or []
    if not isinstance(document.get("run", {}).get("noise"), Mapping):
        return
    fresh = classify_findings(findings, None, priors)
    for finding, block in zip(findings, fresh, strict=True):
        old = finding.get("noise")
        if not isinstance(old, Mapping) or "poc" in finding:
            # a block recomputed without the scan's facts never lowers a floor it had (AD-133)
            if isinstance(old, Mapping) and old.get("floor") and not block.get("floor"):
                continue
            finding["noise"] = block
    kept = {
        k: document["run"]["noise"][k]
        for k in ("policy", "triage")
        if k in document["run"]["noise"]
    }
    document["run"]["noise"] = {**run_summary([f["noise"] for f in findings]), **kept}
