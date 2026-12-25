"""hunt-death: a driver failure keeps its reason, whatever ends a hunt early still writes its
outcome and tears down, and consecutive driver failures stop the queue. Fake Docker and drivers."""

from __future__ import annotations

import json
import signal
from pathlib import Path
from typing import Any

import pytest

from assay import cli
from assay.hunt.driver import DriverFailed
from assay.hunt.tools import HuntTools
from assay.output import run_dir_for
from tests.test_h1_hunt_session import HuntDocker, deps_for, hunt, ledger, torn_down
from tests.test_h1_hunt_session import scan as scan
from tests.test_ht_s1 import Traffic, seed, tasks_json

ONE = [("GET", "/search?q=1")]


def live(scan: Path) -> dict[str, Any]:
    return json.loads((run_dir_for(scan) / "logs" / "live.json").read_text())


def fail_from(deps: Any, first: int, message: str = "llama: 400 bad request") -> None:
    real, calls = deps.driver_factory, {"n": 0}

    def factory(settings: Any, sink: Any) -> Any:
        calls["n"] += 1
        if calls["n"] >= first:
            raise DriverFailed(message)
        return real(settings, sink)

    deps.driver_factory = factory


def test_a_driver_failure_keeps_its_reason_in_tasks_json_and_the_log(scan: Path) -> None:
    seed(scan)
    docker = HuntDocker()
    deps, _ = deps_for(docker, Traffic(docker, [ONE]))
    fail_from(deps, 1, "llama: 400 sk-ant-api03-" + "a" * 30 + " " + "x" * 700)
    hunt(scan, deps, focus=["GET /search"])
    first = tasks_json(scan)["tasks"][0]
    assert first["reason"] == "driver_failed"
    assert first["detail"].startswith("llama: 400") and len(first["detail"]) <= 500
    assert "sk-ant-api03" not in first["detail"]
    lines = (run_dir_for(scan) / "logs" / "hunter.jsonl").read_text()
    assert f"task {first['id']} driver failed: llama: 400" in lines


def test_one_transient_driver_failure_continues_with_the_next_task(scan: Path) -> None:
    seed(scan)
    docker = HuntDocker()
    deps, made = deps_for(docker, Traffic(docker, [ONE]))
    real, calls = deps.driver_factory, {"n": 0}

    def factory(settings: Any, sink: Any) -> Any:
        calls["n"] += 1
        if calls["n"] == 1:
            raise DriverFailed("once")
        return real(settings, sink)

    deps.driver_factory = factory
    hunt(scan, deps, focus=["sqli"])
    rows = tasks_json(scan)["tasks"]
    assert rows[0]["reason"] == "driver_failed" and made
    assert all(r["reason"] != "driver_failed" for r in rows[1:])


def test_three_driver_failures_in_a_row_stop_the_queue(scan: Path) -> None:
    seed(scan, "".join(f"http://web:80/p{i}?q=1\n" for i in range(6)))
    docker = HuntDocker()
    deps, _ = deps_for(docker, Traffic(docker, [ONE]))
    fail_from(deps, 1)
    hunt(scan, deps, focus=["sqli"])
    rows = tasks_json(scan)["tasks"]
    assert [r["reason"] for r in rows[:3]] == ["driver_failed"] * 3
    assert all(r["state"] == "not_tested" for r in rows)
    assert rows[3]["reason"] == "driver_failed" and rows[3]["state"] == "not_tested"
    assert [r.get("detail") for r in rows[:3]] == ["llama: 400 bad request"] * 3
    assert all("detail" not in r for r in rows[3:])
    assert ledger(scan)["status"] == "failed"


@pytest.mark.parametrize("exc", [KeyboardInterrupt, RuntimeError])
def test_whatever_ends_the_hunt_early_still_writes_the_outcome_and_tears_down(
    scan: Path, exc: type[BaseException]
) -> None:
    seed(scan)
    docker = HuntDocker()
    count = {"n": 0}
    traffic = Traffic(docker, [ONE])

    def script(t: HuntTools) -> None:
        count["n"] += 1
        if count["n"] == 2:
            raise exc("boom")
        traffic(t)

    deps, _ = deps_for(docker, script)
    with pytest.raises(exc):
        hunt(scan, deps, focus=["sqli"])
    torn_down(docker)
    entry = ledger(scan)
    assert entry["status"] in ("failed", "interrupted") and entry["reason"]
    rows = tasks_json(scan)["tasks"]
    assert any(r["reason"] == "interrupted" and r["state"] == "not_tested" for r in rows)
    assert live(scan)["state"] == "failed"


def test_sighup_and_sigterm_become_an_interrupt_and_a_second_signal_says_so(
    capsys: pytest.CaptureFixture[str],
) -> None:
    old = {s: signal.getsignal(s) for s in (signal.SIGTERM, signal.SIGHUP, signal.SIGINT)}
    try:
        cli._install_signal_handlers()
        handler = signal.getsignal(signal.SIGHUP)
        assert handler is signal.getsignal(signal.SIGTERM)
        with pytest.raises(KeyboardInterrupt):
            handler(signal.SIGHUP, None)  # type: ignore[operator]
        assert capsys.readouterr().err == ""
        with pytest.raises(KeyboardInterrupt):
            handler(signal.SIGHUP, None)  # type: ignore[operator]
        assert "teardown" in capsys.readouterr().err
    finally:
        for s, h in old.items():
            signal.signal(s, h)
        cli._signals_seen.clear()
