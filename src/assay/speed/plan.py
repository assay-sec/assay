"""Phase order of the static stage (scan-speed door 1). Pure.

Phase A runs the secret tools alone, so what they reveal is registered early. That is not a
guarantee for the cache: `agent_config` and `supply-chain` register values in phase B, so the
result cache writes nothing until every tool has finished and only when the secret scan was
complete (AD-538). Phase B holds the independent
tools, which may overlap. Phase C holds the tools that read earlier runs: `osv` reads the
`supply-chain` inventory and `controls` reads the CodeQL and Semgrep findings, so they start only
when every phase B tool has finished."""

from __future__ import annotations

from collections.abc import Sequence

PHASE_A = frozenset({"gitleaks", "trufflehog"})
PHASE_C = frozenset({"osv", "controls"})
# starts beside phase A: reads no secret, and its output is written after the `Redactor` is
# complete (AD-538, AD-539)
EARLY = frozenset({"supply-chain"})


def phase_of(name: str) -> int:
    """0 for the secret tools, 2 for the readers of earlier runs, 1 for everything else."""
    if name in PHASE_A:
        return 0
    return 2 if name in PHASE_C else 1


def phases(names: Sequence[str]) -> list[list[int]]:
    """The indexes of `names` per phase, each phase in the given (STATIC_TOOLS) order; a phase
    with no tool is dropped."""
    out: list[list[int]] = [[], [], []]
    for index, name in enumerate(names):
        out[phase_of(name)].append(index)
    return [group for group in out if group]
