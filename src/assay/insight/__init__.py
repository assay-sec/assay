"""What the dashboard and the CLI show about runs, as pure functions (web-redesign door 4 and 5):
the trend series, the overview of one run (gate, deltas, coverage, changes, top items) and the
detail of one finding. The web routes and `assay trends` / `assay overview` / `assay finding`
call the same functions (AD-089)."""

from __future__ import annotations

from assay.insight.cache import DOCS, DocumentCache
from assay.insight.finding import (
    UnknownFinding,
    build_evidence_detail,
    build_finding_detail,
    mask_payload,
    render_finding,
)
from assay.insight.history import build_history, render_history
from assay.insight.overview import build_overview, rank_top, render_overview
from assay.insight.trends import MAX_RUNS, build_trends, render_trends

__all__ = [
    "DOCS",
    "MAX_RUNS",
    "DocumentCache",
    "UnknownFinding",
    "build_evidence_detail",
    "build_finding_detail",
    "build_history",
    "build_overview",
    "build_trends",
    "mask_payload",
    "rank_top",
    "render_finding",
    "render_history",
    "render_overview",
    "render_trends",
]
