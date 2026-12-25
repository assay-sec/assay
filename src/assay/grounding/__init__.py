"""Grounding: a code-computed, advisory evidence block on each finding (AD-111). It is read by
people and by model prompts; the gate, SARIF and the PR comment never read it."""

from assay.grounding.advisory import CONFIDENCES, GAPS, RESOLUTIONS, STATUSES
from assay.grounding.compute import (
    LIMIT,
    VERSION,
    GroundingContext,
    evidence_line,
    ground_document,
    ground_finding,
    safe_block,
)
from assay.grounding.locate import Resolution, locate, snippet_state

__all__ = [
    "CONFIDENCES",
    "GAPS",
    "LIMIT",
    "RESOLUTIONS",
    "STATUSES",
    "VERSION",
    "GroundingContext",
    "Resolution",
    "evidence_line",
    "ground_document",
    "ground_finding",
    "locate",
    "safe_block",
    "snippet_state",
]
