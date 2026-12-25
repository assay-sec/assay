"""Which grounding gaps can apply to a finding's kind (finding-evidence door 3). One table for the
page, `assay finding`, MCP and report.html; a kind outside a set hides the gap. The stored
`grounding` in findings.json is unchanged. Pure; imports nothing from the project."""

from __future__ import annotations

from collections.abc import Iterable

GAP_APPLIES: dict[str, frozenset[str]] = {
    "no_source": frozenset({"sast", "secret", "sca", "iac", "supply-chain"}),
    "no_poc_replay": frozenset({"dast"}),
}


def applies(code: str, kind: str) -> bool:
    """`single_tool` and every code outside the table apply to every kind."""
    kinds = GAP_APPLIES.get(code)
    return kinds is None or kind in kinds


def applicable(gaps: Iterable[object], kind: str) -> list[str]:
    return [str(g) for g in gaps if applies(str(g), kind)]
