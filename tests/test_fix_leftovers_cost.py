"""Leftover fix 1: hunt progress lines carry a running cost estimate for the Claude Code driver
(real-run proofs note, bug 2). Fake driver stream only; no model, no spend."""

from __future__ import annotations

from typing import Any

import pytest

from assay.config import HuntConfig, Price, UsageError
from assay.hunt import driver as driver_mod
from assay.hunt.driver import ClaudeCodeDriver
from assay.hunt.run import _cost_text
from assay.hunt.settings import HuntSettings, resolve_hunt
from tests.test_h1_hunt_session import ENDPOINT, fake_popen, init_event

PRICE = Price(input_per_mtok=3.0, output_per_mtok=15.0)


def assistant(msg_id: str, tokens_in: int, tokens_out: int, cache: int = 0, reads: int = 0):
    usage = {
        "input_tokens": tokens_in,
        "output_tokens": tokens_out,
        "cache_creation_input_tokens": cache,
        "cache_read_input_tokens": reads,
    }
    return {"type": "assistant", "message": {"id": msg_id, "content": [], "usage": usage}}


def started(price: Price | None, lines: list[dict[str, Any]]) -> ClaudeCodeDriver:
    settings = HuntSettings("claude-code", "sonnet", 5, 10, 0.5, price=price)
    drv = ClaudeCodeDriver(
        settings,
        lambda e: None,
        env={},
        popen=fake_popen([init_event(list(driver_mod.ALLOWED_TOOLS)), *lines], {}),
    )
    drv.start("brief", ENDPOINT)
    for thread in drv._threads:
        thread.join(timeout=5)
    return drv


def test_estimate_sums_usage_per_message_and_ignores_repeats_and_cache_reads() -> None:
    drv = started(
        PRICE,
        [
            assistant("m1", 1000, 100, cache=500, reads=90_000),
            assistant("m1", 1000, 200, cache=500, reads=90_000),  # same message, later usage
            assistant("m2", 2000, 300),
        ],
    )
    progress = drv.progress()
    # input 1500 + 2000, output 200 + 300 -> (3500 * 3 + 500 * 15) / 1e6
    assert progress.estimated_usd == pytest.approx(0.018)
    assert progress.cost_usd is None  # nothing real yet: the cap still sees "unknown"


def test_real_cost_arrives_with_the_result_event_and_stays_separate() -> None:
    drv = started(PRICE, [assistant("m1", 1000, 100), {"type": "result", "total_cost_usd": 0.3629}])
    progress = drv.progress()
    assert progress.cost_usd == 0.3629
    assert progress.estimated_usd == pytest.approx(0.0045)
    assert drv.stop().cost_usd == 0.3629  # the ledger keeps the real figure


def test_no_price_no_estimate() -> None:
    drv = started(None, [assistant("m1", 1000, 100)])
    assert drv.progress().estimated_usd is None


def test_progress_line_text() -> None:
    assert _cost_text(None) == "unknown"
    assert _cost_text(None, 0.1234) == "~$0.12 est."
    assert _cost_text(0.3629, 0.12) == "$0.3629"


BASE = {"driver": "claude-code", "model": "m", "max_minutes": 5, "max_steps": 3, "max_usd": 1}
CFG_PRICE = {"input_per_mtok": 3.0, "output_per_mtok": 15.0}


def test_claude_code_accepts_a_price_only_for_the_estimate() -> None:
    got = resolve_hunt(HuntConfig(**BASE, price=CFG_PRICE), env={}, which=lambda b: b)
    assert got.price is not None
    with pytest.raises(UsageError, match=r"base_url"):
        resolve_hunt(HuntConfig(**BASE, base_url="http://x.test"), env={}, which=lambda b: b)
