"""Leftover fixes 2 and 3 (triggers review, deferred items): the trigger lock survives pid reuse
and a racing takeover, and `top[].path` is the path with the line in its own field."""

from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
import textwrap
import time
from pathlib import Path
from typing import Any

from assay.triggers import lock, report

# -- lock: pid reuse ------------------------------------------------------------------------------


def write_lock(repo: Path, **body: Any) -> Path:
    path = repo / ".assay" / lock.LOCK_NAME
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({"host": socket.gethostname(), **body}))
    return path


def test_a_live_pid_that_started_at_another_time_is_a_reused_pid_not_a_holder(tmp_path: Path):
    path = write_lock(tmp_path, pid=os.getpid(), start="Thu Jan  1 00:00:00 1970")
    assert lock._holder(path) == (os.getpid(), False)
    with lock.trigger_lock(tmp_path):
        data = json.loads(path.read_text())
        assert data["pid"] == os.getpid() and data["start"] == lock.process_start(os.getpid())


def test_a_live_pid_with_the_recorded_start_still_holds_and_a_lock_without_start_keeps_the_rule(
    tmp_path: Path,
):
    me = os.getpid()
    path = write_lock(tmp_path, pid=me, start=lock.process_start(me))
    assert lock._holder(path) == (me, True)
    path.write_text(json.dumps({"pid": me, "host": socket.gethostname()}))  # an older lock
    assert lock._holder(path) == (me, True)


def test_the_lock_records_the_start_time_of_its_owner(tmp_path: Path):
    start = lock.process_start(os.getpid())
    assert start
    with lock.trigger_lock(tmp_path):
        body = json.loads((tmp_path / ".assay" / lock.LOCK_NAME).read_text())
    assert body["start"] == start


# -- lock: takeover is atomic ---------------------------------------------------------------------


def test_a_lock_created_after_the_stale_judgement_is_not_removed(tmp_path: Path, monkeypatch):
    """Taker B judged the dead holder stale; before B acts, C replaced it with a live lock.
    B must leave C's lock alone and report Busy (it used to unlink it and take it)."""
    path = write_lock(tmp_path, pid=2**22 + 12345)  # not a live pid
    real = lock._holder
    calls = []
    parent = os.getppid()

    def holder(p: Path):
        verdict = real(p)
        calls.append(verdict)
        if len(calls) == 1:  # right after B's first look, C takes the lock over
            p.unlink()
            write_lock(tmp_path, pid=parent, start=lock.process_start(parent))
        return verdict

    monkeypatch.setattr(lock, "_holder", holder)
    try:
        lock_busy = False
        try:
            with lock.trigger_lock(tmp_path):
                pass
        except lock.Busy:
            lock_busy = True
    finally:
        monkeypatch.undo()
    assert lock_busy
    assert json.loads(path.read_text())["pid"] == parent  # C's lock is intact


CHILD = textwrap.dedent(
    """
    import os, sys, time
    from pathlib import Path
    from assay.triggers import lock
    repo, log, go = Path(sys.argv[1]), sys.argv[2], float(sys.argv[3])
    while time.time() < go:
        pass
    try:
        with lock.trigger_lock(repo):
            fd = os.open(log, os.O_WRONLY | os.O_APPEND)
            os.write(fd, f"enter {os.getpid()}\\n".encode())
            time.sleep(0.4)
            os.write(fd, f"exit {os.getpid()}\\n".encode())
    except lock.Busy:
        pass
    """
)


def test_racing_processes_over_a_dead_holders_lock_never_hold_it_together(tmp_path: Path):
    for round_ in range(6):
        repo = tmp_path / f"r{round_}"
        write_lock(repo, pid=2**22 + 777)  # a dead holder
        log = tmp_path / f"log{round_}"
        log.write_text("")
        go = time.time() + 1.5
        procs = [
            subprocess.Popen([sys.executable, "-c", CHILD, str(repo), str(log), str(go)])
            for _ in range(8)
        ]
        for proc in procs:
            assert proc.wait(timeout=60) == 0
        lines = log.read_text().split()
        events = list(zip(lines[::2], lines[1::2], strict=True))
        assert events, "somebody must take a dead holder's lock"
        # never two inside at once
        inside = 0
        for kind, _ in events:
            inside += 1 if kind == "enter" else -1
            assert inside in (0, 1), f"two holders at once in round {round_}: {events}"
        assert not (repo / ".assay" / lock.LOCK_NAME).exists()
        assert not (repo / ".assay" / (lock.LOCK_NAME + ".reap")).exists()


# -- top[].path and top[].line --------------------------------------------------------------------


def doc(*findings: dict[str, Any]) -> dict[str, Any]:
    return {"findings": list(findings)}


def f(fid: str, kind: str, location: dict[str, Any]) -> dict[str, Any]:
    return {
        "id": fid, "state": "needs_validation", "severity": "high", "kind": kind,
        "title": f"t {fid}", "location": location, "sources": [{"tool": "x", "rule_id": "r"}],
    }  # fmt: skip


def test_top_path_is_the_path_and_line_is_its_own_field():
    summary = report.summarize(
        doc(
            f("a", "sast", {"path": "src/a.py", "line": 12}),
            f("b", "sast", {"path": "src/b.py"}),
            f("c", "dast", {"method": "GET", "url": "http://t/x", "param": "q"}),
        ),
        None,
        "run1",
        3,
    )
    top = {t["id"]: t for t in summary["top"]}
    assert (top["a"]["path"], top["a"]["line"]) == ("src/a.py", 12)
    assert (top["b"]["path"], top["b"]["line"]) == ("src/b.py", None)
    assert top["c"]["line"] is None and top["c"]["path"] == "GET http://t/x (q)"


def test_the_text_output_still_shows_path_and_line():
    summary = report.summarize(doc(f("a", "sast", {"path": "src/a.py", "line": 12})), None, "r", 1)
    assert report.render(summary)[1] == "  high  t a  src/a.py:12"
    assert report.location_text({"path": "p", "line": None}) == "p"
