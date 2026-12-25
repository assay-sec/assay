"""What the dashboard needs that tests replace: no real tool, model or browser in a test."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from assay.runner import Runner, run_binary


@dataclass
class WebDeps:
    runner: Runner = run_binary
    scan_deps: Any = None  # assay.scan.Deps; None: the real one
    triage_deps: Any = None  # assay.supply_chain.triage.TriageDeps
    guide_deps: Any = None  # assay.report.guide.GuideDeps
    chat_deps: Any = None  # assay.chat.engine.ChatDeps; None: the real one
    extras: dict[str, Any] = field(default_factory=dict)  # seam for the chat (batch 2)
