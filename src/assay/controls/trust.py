"""Head-config-trust for `controls.*` (pure, app-controls S3a, criteria 29 and 30).

The scanned repository's own `assay.yaml` may only ENABLE more controls or turn the gate ON. It
can never disable a control, turn a gate off or accept a gap: `controls.accepted` is read only from
the global config, a trusted `--config` file or the base run of a baseline (a PR head must not
accept its own gaps). Every ignored entry is a ledger line like the other clamps."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import date
from typing import Any

from assay.controls.catalogue import BY_ID, CATALOGUE
from assay.controls.verdict import Accept

REPO_ACCEPT = "a repository cannot accept its own gaps (global config or base run only)"
REPO_GATE_OFF = "a repository cannot turn a control gate off"
UNTRUSTED = "--untrusted-repo-config"
DEFAULT_ON = frozenset(e.id for e in CATALOGUE if e.default_on)


@dataclass(frozen=True)
class Layer:
    """One source of `controls` settings as the config models give them (None: not set)."""

    enabled: tuple[str, ...] | None = None
    gate: bool | None = None
    gate_ids: tuple[str, ...] | None = None
    accepted: tuple[Mapping[str, Any], ...] | None = None
    probes: bool | None = None
    access: bool | None = None


REPO_ACCESS_ON = "a repository cannot turn the access probes on over a global false"
REPO_PROBES_OFF = "a repository cannot turn the controls probes off"


@dataclass
class Settings:
    enabled: frozenset[str] = DEFAULT_ON
    gate: bool = False
    gate_ids: frozenset[str] = frozenset()
    accepted: list[Accept] = field(default_factory=list)
    # None: on exactly when the DAST stage runs and `controls` is enabled (S3b, criterion 37)
    probes: bool | None = None
    # access-probes (AD-334): True unless a trusted layer or the repository turned them off
    access: bool = True

    def gated(self, control_id: str) -> bool:
        """True when this control's failed finding counts in the gate: `gate: true` and the id in
        `gate_ids` (true with no ids gates nothing)."""
        return self.gate and control_id in self.gate_ids


def parse_accept(raw: Mapping[str, Any], source: str) -> Accept | None:
    """An accept entry `{id, reason, expires}`, or None when it is not valid (never raises)."""
    cid, reason, expires = raw.get("id"), raw.get("reason"), raw.get("expires")
    if not (isinstance(cid, str) and cid in BY_ID and isinstance(reason, str) and reason.strip()):
        return None
    if isinstance(expires, date):
        day = expires
    elif isinstance(expires, str):
        try:
            day = date.fromisoformat(expires)
        except ValueError:
            return None
    else:
        return None
    return Accept(cid, reason.strip(), day, source)


MAX_BASE_RESULTS = 200
MAX_REASON = 500
BASE_INVALID = (
    "the base run's controls block held accept entries that are not valid "
    "(shape, size, id or date); they were ignored"
)


def base_accepts(base: Mapping[str, Any] | None, dropped: list[int] | None = None) -> list[Accept]:
    """The accept entries the base run recorded in its `controls` block. A `--baseline` file is
    trusted input (the workflow must produce it from the base commit), but it is read defensively:
    only a dict entry with a catalogue id, a string reason of at most 500 characters and a valid
    date is used; anything else, and anything past 200 results, is ignored and counted in
    `dropped[0]` so the caller can say so."""
    block = (base or {}).get("controls")
    results = block.get("results") if isinstance(block, Mapping) else None
    out: list[Accept] = []
    if not isinstance(results, list):
        return out
    bad = max(0, len(results) - MAX_BASE_RESULTS)
    for r in results[:MAX_BASE_RESULTS]:
        acc = r.get("accepted") if isinstance(r, Mapping) else None
        if acc is None:
            continue
        reason = acc.get("reason") if isinstance(acc, Mapping) else None
        entry = None
        if isinstance(acc, Mapping) and isinstance(reason, str) and len(reason) <= MAX_REASON:
            entry = parse_accept({"id": r.get("id"), **acc}, "base")
        if entry is None:
            bad += 1
        else:
            out.append(entry)
    if dropped is not None:
        dropped[:] = [bad]
    return out


def resolve(
    trusted: Layer | None,
    repo: Layer | None,
    repo_accepted: Sequence[Mapping[str, Any]] | None,
    baseline: Mapping[str, Any] | None,
    *,
    untrusted: bool = False,
) -> tuple[Settings, list[dict[str, str]]]:
    """`(settings, ignored)`. `trusted` is the global config (or a trusted `--config` file); `repo`
    is the repository's own block; `repo_accepted` the entries it tried to accept."""
    trusted = trusted or Layer()
    ignored: list[dict[str, str]] = []
    enabled = set(DEFAULT_ON) | set(trusted.enabled or ())
    gate = bool(trusted.gate)
    gate_ids = set(trusted.gate_ids or ())
    accepted = [a for raw in trusted.accepted or () if (a := parse_accept(raw, "global"))]
    probes = trusted.probes
    access = trusted.access is not False
    if repo is not None and repo.access is False:
        access = False  # a repository may only turn the access probes off, never on
    elif repo is not None and repo.access is True and trusted.access is False:
        ignored.append(
            {
                "key": "controls.access",
                "value": "true",
                "effective": "false",
                "reason": REPO_ACCESS_ON,
            }
        )
    if baseline is not None:
        bad: list[int] = [0]
        accepted += [a for a in base_accepts(baseline, bad) if all(a.id != b.id for b in accepted)]
        if bad[0]:
            ignored.append(
                {
                    "key": "controls.accepted",
                    "value": f"{bad[0]} base entry(ies)",
                    "effective": "not accepted",
                    "reason": BASE_INVALID,
                }
            )
    for raw in repo_accepted or ():
        ignored.append(
            {
                "key": "controls.accepted",
                "value": str(raw.get("id", "?")) if isinstance(raw, Mapping) else "?",
                "effective": "not accepted",
                "reason": REPO_ACCEPT,
            }
        )
    if repo is not None:
        if untrusted:
            for key, val in (
                ("controls.enabled", repo.enabled),
                ("controls.gate_ids", repo.gate_ids),
            ):
                for v in val or ():
                    ignored.append(
                        {"key": key, "value": v, "effective": "unchanged", "reason": UNTRUSTED}
                    )
            if repo.gate is not None:
                ignored.append(
                    {
                        "key": "controls.gate",
                        "value": str(repo.gate).lower(),
                        "effective": str(gate).lower(),
                        "reason": UNTRUSTED,
                    }
                )
            if repo.probes is not None:
                ignored.append(
                    {
                        "key": "controls.probes",
                        "value": str(repo.probes).lower(),
                        "effective": "unchanged",
                        "reason": UNTRUSTED,
                    }
                )
        else:
            enabled |= set(repo.enabled or ())
            gate_ids |= set(repo.gate_ids or ())
            if repo.probes is True:
                probes = True
            elif repo.probes is False and probes is not False:
                ignored.append(
                    {
                        "key": "controls.probes",
                        "value": "false",
                        "effective": "on" if probes is None else "true",
                        "reason": REPO_PROBES_OFF,
                    }
                )
            if repo.gate:
                gate = True
            elif repo.gate is False and gate:
                ignored.append(
                    {
                        "key": "controls.gate",
                        "value": "false",
                        "effective": "true",
                        "reason": REPO_GATE_OFF,
                    }
                )
    return (
        Settings(frozenset(enabled), gate, frozenset(gate_ids), accepted, probes, access),
        ignored,
    )
