"""The whole output of a tool is read, however slow the run log is, and a grandchild that holds the
pipe open does not hang the scan."""

from __future__ import annotations

import sys
import time

import pytest

from assay import runner

LINES = 600
WRITES = f"print('\\n'.join('line %d' % i for i in range({LINES})))"


@pytest.mark.parametrize("stream", ["stdout", "stderr"])
def test_a_slow_log_loses_no_line(monkeypatch: pytest.MonkeyPatch, stream: str) -> None:
    monkeypatch.setattr(runner, "READER_IDLE_S", 1.0)  # the log needs longer than this
    code = f"import sys; sys.stdout = sys.{stream}; {WRITES}"
    out = runner.run_binary(
        [sys.executable, "-c", code], timeout=60, on_line=lambda _s, _l: time.sleep(0.005)
    )
    assert out.rc == 0
    assert getattr(out, stream).splitlines() == [f"line {i}" for i in range(LINES)]


def test_one_line_that_takes_long_to_log_loses_no_other(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(runner, "READER_IDLE_S", 0.25)

    def log(_stream: str, line: str) -> None:
        if line == "line 0":
            time.sleep(1.5)

    out = runner.run_binary([sys.executable, "-c", WRITES], timeout=60, on_line=log)
    assert len(out.stdout.splitlines()) == LINES


def test_a_grandchild_that_keeps_the_pipe_open_does_not_hang(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(runner, "READER_IDLE_S", 0.25)
    started = time.monotonic()
    out = runner.run_binary(["/bin/sh", "-c", "sleep 20 & echo done"], on_line=lambda _s, _l: None)
    assert out.stdout == "done\n"
    assert time.monotonic() - started < 15


def test_a_grandchild_that_never_stops_writing_does_not_hang(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(runner, "READER_IDLE_S", 0.25)
    monkeypatch.setattr(runner, "DRAIN_MAX_S", 1.0)
    noisy = "(for i in $(seq 1 100); do echo more; sleep 0.2; done) & echo done"
    started = time.monotonic()
    out = runner.run_binary(["/bin/sh", "-c", noisy], on_line=lambda _s, _l: None)
    assert "done\n" in out.stdout
    assert time.monotonic() - started < 15
