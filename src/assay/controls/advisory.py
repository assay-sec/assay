"""The one predicate that says whether a controls finding is advisory (pure).

Controls are advisory: a finding of the `controls` stage counts in a gate only when the run was
made with `controls.gate: true` and the control id is in `controls.gate_ids`. The scan, the hunt
re-gate and every reader that gates or counts a stored document use this function; a stored
document carries `gate` and `gate_ids` in its `controls` block, and a document without them is
advisory (the safe default: `gate` is false unless it was set)."""

from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from typing import Any

from assay.controls import NAME
from assay.controls.probes.accesslib import GATED_RULES


def advisory(
    tools: Iterable[str],
    control_id: str,
    gate: bool,
    gate_ids: Iterable[str],
    rule: str | None = None,
    state: str | None = None,
) -> bool:
    """True for a finding of the controls stage that must not count in a gate. AD-332 (supersedes
    AD-303 for these rules only): with `gate: true`, a `confirmed` finding of `controls-bola`,
    `controls-jwt-none-accepted` or `controls-jwt-signature-unchecked` counts without its control
    id being in `gate_ids`; a `needs_validation` one, and any CORS one, follow the id rule."""
    if NAME not in tools:
        return False
    if gate is True and state == "confirmed" and rule in GATED_RULES:
        return False
    return not (gate is True and control_id in set(gate_ids))


def gate_of(block: Mapping[str, Any] | None) -> tuple[bool, frozenset[str]]:
    """`(gate, gate_ids)` recorded in a document's `controls` block, defensively read."""
    if not isinstance(block, Mapping):
        return False, frozenset()
    ids = block.get("gate_ids")
    clean = (
        frozenset(i for i in ids if isinstance(i, str)) if isinstance(ids, list) else frozenset()
    )
    return block.get("gate") is True, clean


def is_advisory(finding: Mapping[str, Any], block: Mapping[str, Any] | None) -> bool:
    """The same predicate for a finding of a stored document and that document's controls block."""
    sources = finding.get("sources")
    tools = (
        [s.get("tool") for s in sources if isinstance(s, Mapping)]
        if isinstance(sources, list)
        else []
    )
    refs = finding.get("references")
    control = refs.get("control", "") if isinstance(refs, Mapping) else ""
    gate, ids = gate_of(block)
    return advisory(tools, str(control), gate, ids, finding.get("rule_id"), finding.get("state"))


def counted(
    findings: Sequence[Mapping[str, Any]], document: Mapping[str, Any]
) -> list[Mapping[str, Any]]:
    """The findings of a stored document that a gate or a count may include."""
    block = document.get("controls")
    return [f for f in findings if not is_advisory(f, block)]
