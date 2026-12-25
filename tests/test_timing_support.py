"""The timing helpers of the tests: a step runs at a poll of the follower, never at a sleep of
another thread."""

from __future__ import annotations

import threading
import time

import pytest

from tests import timing_support


def test_a_sleep_of_another_thread_runs_no_step(monkeypatch: pytest.MonkeyPatch) -> None:
    ran: list[int] = []
    timing_support.on_each_poll(
        monkeypatch, timing_support, lambda: ran.append(threading.get_ident())
    )
    other = threading.Thread(target=lambda: time.sleep(0))
    other.start()
    other.join()
    assert ran == []
    time.sleep(0)
    time.sleep(0)
    assert ran == [threading.get_ident()]
