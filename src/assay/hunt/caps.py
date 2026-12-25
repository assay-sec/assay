"""The ceilings of a hunt (criteria 25, 26), kept out of every driver: whichever driver runs the
steps, `HuntTools` asks `Caps.refusal()` before it lets a step start, and `run_hunt` asks
`Caps.reached()` while it waits. An API driver only has to report its cost (`cost_from_tokens`); it
gets the budget, time and step caps for free. Criterion 29's three attempts per API call are the
SDK retries of `assay.hunt.agent.RETRIES`.

Pure: the clock and the cost reader are injected."""

from __future__ import annotations

import time
from collections.abc import Callable
from dataclasses import dataclass

from assay.config import Price

BUDGET = "budget reached"
TIME = "time limit reached"
STEPS = "step limit reached"
RESERVE_FRACTION = 0.05  # AD-380: constants of code, no config key
RESERVE_FLOOR_USD = 0.05
RESERVE_CEILING_FRACTION = 0.25
ALLOWED = "no further tool call runs; reply with your summary"  # AD-326: what is still allowed


def cost_from_tokens(input_tokens: int, output_tokens: int, price: Price | None) -> float | None:
    """Tokens times `price` (per million tokens), or None when there is no price (a local model)."""
    if price is None:
        return None
    return (input_tokens * price.input_per_mtok + output_tokens * price.output_per_mtok) / 1_000_000


def reserve_usd(max_usd: float) -> float:
    """The wrap-up reserve (criterion 34): 5% with a floor of $0.05, never above 25%."""
    return min(
        max(RESERVE_FRACTION * max_usd, RESERVE_FLOOR_USD), RESERVE_CEILING_FRACTION * max_usd
    )


def wrapup_refusal(spent: float, max_usd: float) -> str:
    return (
        f"wrap-up: budget reserve reached (${spent:.2f} of ${max_usd:.2f} used): no more "
        "commands; report each finding you can already prove with report_finding, then reply "
        "with your summary"
    )


@dataclass
class Caps:
    max_usd: float | None
    max_minutes: float
    max_steps: int
    started: float
    cost: Callable[[], float | None] = lambda: None
    clock: Callable[[], float] = time.monotonic
    reserve: bool = False  # only the hunt's API drivers ask for a wrap-up phase (S4)
    _last_cost: float | None = None
    _max_step_cost: float = 0.0

    def phase(self) -> str:
        """`run`, `wrapup` or `stop` before a step starts (criteria 35, 39). Learns the biggest
        rise of the cost between two calls, the cost of one step."""
        spent = self.cost()
        if spent is None or self.max_usd is None:
            return "run"
        if self._last_cost is not None:
            self._max_step_cost = max(self._max_step_cost, spent - self._last_cost)
        self._last_cost = spent
        if spent >= self.max_usd:
            return "stop"
        if not self.reserve:
            return "run"
        left = self.max_usd - spent
        step = min(self._max_step_cost, RESERVE_CEILING_FRACTION * self.max_usd)
        if left < reserve_usd(self.max_usd) or left < step:
            return "wrapup"
        return "run"

    def budget_reached(self) -> bool:
        """No step may start at or above the cap (criterion 25); no cost known, no budget stop."""
        spent = self.cost()
        return self.max_usd is not None and spent is not None and spent >= self.max_usd

    def time_reached(self) -> bool:
        return self.clock() >= self.started + self.max_minutes * 60

    def reached(self) -> str | None:
        """The ledger reason of the first ceiling hit, or None. Steps are counted by the tools."""
        if self.budget_reached():
            return BUDGET
        if self.time_reached():
            return TIME
        return None

    def refusal(self, steps_done: int, reporting: bool = False) -> str | None:
        """The message a refused step returns to the agent, or None when the step may start.
        In the wrap-up phase (`reserve` set) only a `reporting` step may start (criteria 36-37)."""
        if self.reserve and self.max_usd is not None:
            phase = self.phase()
            spent = self.cost()
            if phase == "wrapup" and not reporting and spent is not None:
                return wrapup_refusal(spent, self.max_usd)
        if self.budget_reached():
            return f"{BUDGET}: max_usd {self.max_usd:.2f} is spent; {ALLOWED}"
        if self.time_reached():
            return f"{TIME}: max_minutes {self.max_minutes:g} is spent; {ALLOWED}"
        if steps_done >= self.max_steps:
            return f"{STEPS} ({self.max_steps}): {ALLOWED}"
        return None
