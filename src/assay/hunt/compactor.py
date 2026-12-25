"""hunt-context: the glue between an agent loop and the pure functions. Before each model turn it
prunes the backend's history over the budget and, when something was pruned, injects the ledger.
Advisory (AD-443): a hook that raises is logged and the history stays as it was."""

from __future__ import annotations

import contextlib
import copy
from typing import Any

from assay.hunt import context, framing, ledger
from assay.hunt.settings import HuntSettings
from assay.hunt.tools import HuntTools


class Compactor:
    def __init__(self, tools: Any, backend: Any, budget: int) -> None:
        self.tools, self.backend, self.budget = tools, backend, budget

    def before_turn(self) -> None:
        try:
            self._run()
        except Exception as exc:
            with contextlib.suppress(Exception):
                self.tools.log.context("warn", f"context hook failed: {type(exc).__name__}", "warn")

    def _run(self) -> None:
        tools, backend = self.tools, self.backend
        before = context.estimate(backend.messages)
        tools.stats.peak_tokens = max(tools.stats.peak_tokens, before)
        if before <= self.budget:
            return
        work = copy.deepcopy(backend.messages)
        done = context.maybe_prune(work, backend.history, self.budget, tools.mask, tools.nonce_gen)
        if done.count == 0:
            return
        text = self._ledger_text()
        if text is not None:
            backend.history.set_ledger(work, text)
        backend.messages[:] = work
        tools.stats.pruned += done.count
        tools.stats.chars_freed += done.chars_freed
        freed = done.tokens_before - done.tokens_after
        tools.log.context(
            "prune",
            f"context: pruned {done.count} outputs, ~{freed} tokens freed",
            pruned=done.count,
        )
        if text is not None:
            tools.stats.ledger += 1
            tools.log.context(
                "ledger", f"context: ledger injected ({self._rows} rows)", rows=self._rows
            )

    _rows = 0

    def _ledger_text(self) -> str | None:
        tools = self.tools
        exchanges = self._exchanges()
        body, self._rows = ledger.render(tools.rows, exchanges, tools.mask)
        if exchanges is None:
            tools.log.context("ledger", "context: recorder: unavailable", "warn")
        framed = framing.frame_fields({"ledger": tools.mask(body)}, tools.nonce_gen)
        if framed is None:
            return None
        return f"{ledger.HEADER}\n{framed['ledger']}"

    def _exchanges(self) -> list[dict[str, Any]] | None:
        try:
            every = self.tools.session.collect_recording()
        except Exception:
            return None
        if every is None:
            return None
        label = self.tools.recording_label
        return [e for e in every if label is None or e.get("label") == label]


def make(tools: Any, backend: Any, settings: HuntSettings) -> Compactor | None:
    """The compactor for a backend that owns its history, when `hunt.context_tokens` is on; it
    also sets the shorter per-output cut (door 1). None for every other case (criteria 18, 34)."""
    budget = settings.context_tokens
    if (
        not budget
        or not getattr(backend, "owns_history", False)
        or not isinstance(tools, HuntTools)
    ):
        return None  # triage, chat and fix-guide have other tool sets and no step history
    tools.stream_limit = context.stream_limit(budget)
    return Compactor(tools, backend, budget)
