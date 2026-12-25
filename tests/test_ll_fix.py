"""live-logs fix pass (review.md P1-P9): each test fails on the reviewed code and passes now."""

from __future__ import annotations

import json
import os
import socket
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from assay import cli_logs, docker_log, runlog
from assay.cli import app
from assay.output import write_run_dir
from assay.redact import Redactor
from assay.runner import Outcome
from assay.web import routes_logs
from tests.conftest import FakeRunner
from tests.test_ll_s1 import RUN_ID, Tick, build_run, make_log
from tests.test_ll_s3 import RUN_2, RUN_3, new_folder, sse, write_live
from tests.timing_support import on_each_poll
from tests.web_support import make_client

LATE = "latevalue0123456789abcdef"
SEPARATORS = ["\u2028", "\u2029", "\u0085"]


def physical(path: Path) -> list[dict[str, Any]]:
    """The records of a `.jsonl` file, split on the newline only."""
    return [json.loads(x) for x in path.read_bytes().decode("utf-8").split("\n") if x]


def invoke(*args: str):
    return CliRunner().invoke(app, ["logs", *args])


# ---- P1: JSON Lines is split on the newline only ------------------------------------------------


@pytest.mark.parametrize("sep", SEPARATORS)
def test_p1_late_secret_masked_in_a_line_with_a_unicode_separator(tmp_path: Path, sep: str):
    redactor = Redactor()
    log = make_log(tmp_path, redactor)
    log.append("semgrep", "stdout", f"first{sep} leaked {LATE}")
    log.append("semgrep", "stdout", f"plain {LATE}")
    redactor.add(LATE)  # revealed only now, as Gitleaks does at the end of a scan
    assert runlog.rewrite_masked(log.dir, redactor) == 1
    path = log.dir / "semgrep.jsonl"
    assert LATE not in path.read_text(encoding="utf-8")
    assert path.read_bytes().count(b"\n") == 2  # still one physical line per record
    first, second = physical(path)
    assert first["line"] == f"first{sep} leaked [REDACTED]" and first["seq"] == 1
    assert second["line"] == "plain [REDACTED]"


@pytest.mark.parametrize("sep", SEPARATORS)
def test_p1_every_surface_serves_the_swept_line_whole(tmp_path: Path, sep: str):
    folder = build_run(tmp_path)
    logs = runlog.logs_dir_of(folder)
    redactor = Redactor()
    log = runlog.RunLog(folder / "findings.run", "scan", redactor, heartbeat=None, now=Tick())
    log.append("trivy", "stdout", f"a{sep} leaked {LATE}")
    log.append("trivy", "stdout", "after")
    redactor.add(LATE)
    runlog.rewrite_masked(logs, redactor)
    client, _ = make_client(tmp_path)
    base = f"/api/runs/{RUN_ID}/logs"
    page = client.get(f"{base}/trivy").json()
    assert [r["seq"] for r in page["lines"]] == [1, 2] and page["eof"] is True
    assert page["lines"][0]["line"] == f"a{sep} leaked [REDACTED]"
    tail = client.get(f"{base}/trivy?tail=2").json()
    assert [r["seq"] for r in tail["lines"]] == [1, 2]
    events = sse(client, f"{base}/stream?source=trivy")
    streamed = [r for n, d in events if n == "lines" for r in d["lines"]]
    assert [r["seq"] for r in streamed] == [1, 2] and LATE not in json.dumps(events)
    download = client.get(f"{base}/trivy/download").content
    assert LATE.encode() not in download and download.count(b"\n") == 2
    out = invoke(RUN_ID, "--source", "trivy", "--repo", str(tmp_path)).stdout
    assert LATE not in out and "leaked [REDACTED]" in out and "after" in out
    as_json = invoke(RUN_ID, "--source", "trivy", "--json", "--repo", str(tmp_path)).stdout
    assert len(as_json.strip().split("\n")) == 2


def test_p1_tool_output_with_a_separator_is_one_record_per_newline(tmp_path: Path):
    log = make_log(tmp_path)
    runner = runlog.LoggingRunner(
        FakeRunner({"semgrep": lambda a: Outcome(0, "a\u2028b\nc\n", "x\u0085y\n")}), log
    )
    runner(["semgrep", "scan"])
    lines = [r["line"] for r in physical(log.dir / "semgrep.jsonl") if r["stream"] != "event"]
    assert lines == ["a\u2028b", "c", "x\u0085y"]
    log.append_lines("scan", "stdout", "p\u2029q\nr")
    assert [r["line"] for r in physical(log.dir / "scan.jsonl")] == ["p\u2029q", "r"]


# ---- P2: no symlink anywhere on the way ---------------------------------------------------------


def planted_outside(tmp_path: Path) -> Path:
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "semgrep.jsonl").write_text(
        json.dumps({"ts": "", "seq": 1, "source": "semgrep", "stream": "stdout", "line": "HOSTS"})
        + "\n"
    )
    (outside / "live.json").write_text("{}")
    return outside


def test_p2_symlinked_source_file_is_refused(tmp_path: Path):
    folder = build_run(tmp_path)
    secret = tmp_path / "hosts"
    secret.write_text("127.0.0.1 localhost\nPRIVATE-LINE\n")
    logs = runlog.logs_dir_of(folder)
    (logs / "semgrep.jsonl").unlink()
    (logs / "semgrep.jsonl").symlink_to(secret)
    client, _ = make_client(tmp_path)
    base = f"/api/runs/{RUN_ID}/logs"
    assert client.get(f"{base}/semgrep").status_code == 404
    assert client.get(f"{base}/semgrep/download").status_code == 404
    assert [s["source"] for s in client.get(base).json()["sources"]] == ["gitleaks"]
    events = sse(client, f"{base}/stream?source=all")
    assert "PRIVATE-LINE" not in json.dumps(events)
    out = invoke(RUN_ID, "--repo", str(tmp_path))
    assert "PRIVATE-LINE" not in out.output
    assert runlog.rewrite_masked(logs, Redactor()) == 0


def test_p2_symlinked_logs_dir_is_refused(tmp_path: Path):
    folder = build_run(tmp_path)
    outside = planted_outside(tmp_path)
    logs = runlog.logs_dir_of(folder)
    for child in logs.iterdir():
        child.unlink()
    logs.rmdir()
    logs.symlink_to(outside)
    assert runlog.logs_dir_of(folder) == runlog.NO_LOGS
    client, _ = make_client(tmp_path)
    base = f"/api/runs/{RUN_ID}/logs"
    assert client.get(base).json()["sources"] == []
    assert client.get(f"{base}/semgrep").status_code == 404
    assert client.get(f"{base}/semgrep/download").status_code == 404
    assert "HOSTS" not in json.dumps(sse(client, f"{base}/stream?source=all"))
    assert invoke(RUN_ID, "--repo", str(tmp_path)).exit_code == 2


def test_p2_symlinked_findings_run_is_refused(tmp_path: Path):
    folder = build_run(tmp_path)
    outside = tmp_path / "elsewhere"
    outside.mkdir()
    (outside / "logs").mkdir()
    (outside / "logs" / "semgrep.jsonl").write_text(
        (runlog.logs_dir_of(folder) / "semgrep.jsonl").read_text()
    )
    real = folder / "findings.run"
    real.rename(tmp_path / "moved.run")
    real.symlink_to(outside)
    assert runlog.logs_dir_of(folder) == runlog.NO_LOGS
    client, _ = make_client(tmp_path)
    assert client.get(f"/api/runs/{RUN_ID}/logs/semgrep").status_code == 404


def test_p2_symlinked_live_json_is_no_marker(tmp_path: Path):
    folder = build_run(tmp_path)
    logs = runlog.logs_dir_of(folder)
    body = (logs / "live.json").read_text()
    (tmp_path / "elsewhere.json").write_text(body)
    (logs / "live.json").unlink()
    (logs / "live.json").symlink_to(tmp_path / "elsewhere.json")
    assert runlog.live_state(logs) is None


# ---- P3: live.json is untrusted ----------------------------------------------------------------


def forged(folder: Path, **change: Any) -> None:
    stamp = runlog.utc_stamp(datetime.now(UTC) - timedelta(seconds=60))
    body: dict[str, Any] = {
        "v": 1,
        "pid": os.getpid(),
        "host": socket.gethostname(),
        "kind": "scan",
        "started": stamp,
        "updated": stamp,
        "state": "running",
    }
    body.update(change)
    logs = runlog.logs_dir_of(folder)
    logs.mkdir(parents=True, exist_ok=True)
    (logs / "live.json").write_text(json.dumps(body))


FUTURE = runlog.utc_stamp(datetime.now(UTC) + timedelta(days=3650))
FORGERIES = [
    {"pid": "abc"},
    {"pid": 10**30},
    {"pid": -1},
    {"pid": 0},
    {"pid": True},
    {"pid": 2**22},
    {"pid": 1.5},
    {"updated": FUTURE},
    {"updated": "not a date"},
    {"updated": "2026-11-20T10:00:00"},
    {"updated": 7},
    {"started": "garbage"},
    {"kind": "rm -rf"},
    {"state": "exploding"},
    {"host": 5},
    {"v": 2},
]


# the names hold no value: FUTURE changes every second, and test workers must agree on the names
IDS = [f"{next(iter(c))}-{i}" for i, c in enumerate(FORGERIES)]


@pytest.mark.parametrize("change", FORGERIES, ids=IDS)
def test_p3_forged_marker_is_no_marker_and_never_a_500(tmp_path: Path, change: dict[str, Any]):
    hostile = new_folder(tmp_path, RUN_2)
    forged(hostile, **change)
    write_live(new_folder(tmp_path, RUN_3), "running", age=1)
    assert runlog.live_state(runlog.logs_dir_of(hostile)) is None
    client, _ = make_client(tmp_path)
    res = client.get("/api/live")
    assert res.status_code == 200 and res.json()["run"] == RUN_3  # the hostile one is skipped
    listing = client.get(f"/api/runs/{RUN_2}/logs")
    assert listing.status_code == 200 and listing.json()["live"] is None


def test_p3_a_future_marker_is_never_a_permanent_running(tmp_path: Path):
    only = new_folder(tmp_path, RUN_2)
    forged(only, updated=FUTURE, started=FUTURE)
    client, _ = make_client(tmp_path)
    assert client.get("/api/live").json() is None
    assert runlog.in_progress(runlog.logs_dir_of(only)) is None


def test_p3_a_small_clock_skew_is_tolerated(tmp_path: Path):
    folder = new_folder(tmp_path, RUN_2)
    soon = runlog.utc_stamp(datetime.now(UTC) + timedelta(seconds=5))
    forged(folder, updated=soon)
    assert runlog.live_state(runlog.logs_dir_of(folder))["fresh"] is True


def test_p3_follow_skips_a_hostile_folder(tmp_path: Path):
    forged(new_folder(tmp_path, RUN_2), pid="abc")
    assert cli_logs.newest_in_progress(tmp_path) is None


# ---- P4: the end-of-run swap never hides the logs -----------------------------------------------


def test_p4_logs_stay_readable_while_the_run_dir_is_swapped(tmp_path: Path):
    out = tmp_path / "f.json"
    logs = tmp_path / "f.run" / "logs"
    logs.mkdir(parents=True)
    (logs / "semgrep.jsonl").write_bytes(b'{"seq": 1, "line": "a"}\n')
    (logs / "live.json").write_text('{"v": 1}')
    seen: list[tuple[bool, bool]] = []

    def during(directory: Path) -> None:
        seen.append((logs.is_dir(), (logs / "live.json").is_file()))
        (directory / "logs" / "semgrep.jsonl").write_bytes(b'{"seq": 1, "line": "masked"}\n')

    write_run_dir(out, [], None, lambda t: t, during)
    assert seen == [(True, True)]  # nothing vanished while the sweep ran
    assert (logs / "semgrep.jsonl").read_bytes() == b'{"seq": 1, "line": "masked"}\n'
    assert (logs / "live.json").read_text() == '{"v": 1}'
    assert not [p for p in (tmp_path).iterdir() if p.name.startswith(".f.run.")]  # no temp left


def test_p4_follow_survives_a_swap_and_prints_every_line_once(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    monkeypatch.setattr(cli_logs, "POLL_S", 0.02)
    folder = new_folder(tmp_path, RUN_ID)
    log = runlog.RunLog(folder / "findings.run", "scan", heartbeat=None).start()
    for n in range(3):
        log.append("semgrep", "stdout", f"line {n}")
    logs = runlog.logs_dir_of(folder)

    held = logs.with_name("logs.held")

    def away() -> None:
        logs.rename(held)  # the whole folder gone for a moment, as the reviewer saw

    def back() -> None:
        held.rename(logs)
        log.append("semgrep", "stdout", "line 3")

    # one step per follower poll: gone for a few polls, back with a new line, then the run ends
    on_each_poll(
        monkeypatch,
        cli_logs,
        away,
        lambda: None,
        lambda: None,
        back,
        lambda: None,
        lambda: log.close("done"),
    )
    result = invoke(RUN_ID, "--follow", "--repo", str(tmp_path))
    assert result.exit_code == 0, result.output
    got = [x.split(" ", 2)[2] for x in result.stdout.strip().split("\n") if "line " in x]
    assert got == [f"line {n}" for n in range(4)]


def test_p4_follow_resyncs_when_the_file_shrinks(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr(cli_logs, "POLL_S", 0.02)
    folder = new_folder(tmp_path, RUN_ID)
    redactor = Redactor()
    log = runlog.RunLog(folder / "findings.run", "scan", redactor, heartbeat=None).start()
    log.append("semgrep", "stdout", f"keep {LATE}")
    log.append("semgrep", "stdout", "two")
    logs = runlog.logs_dir_of(folder)

    def sweep() -> None:
        redactor.add(LATE)
        runlog.rewrite_masked(logs, redactor)  # the file is shorter than the cursor now
        log.append("semgrep", "stdout", "three")

    on_each_poll(monkeypatch, cli_logs, sweep, lambda: log.close("done"))
    result = invoke(RUN_ID, "--follow", "--repo", str(tmp_path))
    assert result.exit_code == 0, result.output
    assert result.stdout.count("two") == 1 and result.stdout.count("three") == 1


def test_p4_follow_still_ends_with_1_when_the_marker_stays_gone(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    monkeypatch.setattr(cli_logs, "POLL_S", 0.02)
    monkeypatch.setattr(cli_logs, "GRACE_S", 0.3)
    folder = new_folder(tmp_path, RUN_ID)
    log = runlog.RunLog(folder / "findings.run", "scan", heartbeat=None).start()
    log.append("semgrep", "stdout", "x")
    on_each_poll(monkeypatch, cli_logs, (runlog.logs_dir_of(folder) / "live.json").unlink)
    result = invoke(RUN_ID, "--follow", "--repo", str(tmp_path))
    assert result.exit_code == 1 and "live.json is gone" in result.output


def test_p4_stream_does_not_end_while_the_marker_is_missing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    monkeypatch.setattr(routes_logs, "POLL_S", 0.02)
    folder = new_folder(tmp_path, RUN_ID)
    log = runlog.RunLog(folder / "findings.run", "scan", heartbeat=None).start()
    log.append("semgrep", "stdout", "before")
    logs = runlog.logs_dir_of(folder)
    real = runlog.live_state
    calls = {"n": 0}

    def flaky(directory: Path, *args: Any, **kw: Any):
        calls["n"] += 1
        if 2 <= calls["n"] <= 6:  # the swap: no marker for a few polls
            if calls["n"] == 4:
                log.append("semgrep", "stdout", "written during the gap")
            return None
        if calls["n"] == 7:
            log.close("done")
        return real(directory, *args, **kw)

    monkeypatch.setattr(runlog, "live_state", flaky)
    client, _ = make_client(tmp_path)
    events = sse(client, f"/api/runs/{RUN_ID}/logs/stream?source=semgrep")
    seqs = [r["seq"] for n, d in events if n == "lines" for r in d["lines"]]
    assert seqs == list(range(1, len(runlog.read_page(logs, "semgrep")["lines"]) + 1))
    assert "written during the gap" in json.dumps(events)
    assert events[-1] == ("end", {"state": "done"})


# ---- P5: what the target prints never reaches a jsonl --------------------------------------------


def test_p5_target_container_logs_are_withheld(tmp_path: Path):
    log = make_log(tmp_path)
    leaked = "sid=9f8e7d6c5b4a39281706f5e4d3c2b1a0 card 4111111111111111"
    fake = FakeRunner({"docker": lambda a: Outcome(0, f"web | {leaked}\n", f"err | {leaked}\n")})
    runner = runlog.LoggingRunner(fake, log)
    compose = ["docker", "compose", "-p", "p", "-f", "c.yml", "logs", "--no-color", "web"]
    runner(compose)
    runner(["docker", "logs", "container-1"])
    text = (log.dir / "docker.jsonl").read_text()
    assert "9f8e7d6c5b4a" not in text and "4111111111111111" not in text
    assert text.count("output withheld") == 0 and text.count("withheld: 2 lines") == 2
    other = runlog.LoggingRunner(FakeRunner({"docker": lambda a: Outcome(0, "plain\n")}), log)
    other(["docker", "compose", "-p", "p", "ps"])  # the allow-listed calls still stream (AD-414)
    assert "plain" in (log.dir / "docker.jsonl").read_text()


def test_p5_a_path_called_logs_is_not_a_container_log():
    assert docker_log.is_container_log(["docker", "compose", "-p", "x", "logs", "web"])
    assert docker_log.is_container_log(["/usr/bin/docker", "logs", "c"])
    assert not docker_log.is_container_log(["docker", "run", "img", "cat", "/var/logs"])
    assert not docker_log.is_container_log(["semgrep", "logs"])


# ---- P8: from and tail edge cases ----------------------------------------------------------------


def test_p8_stream_from_inside_a_line_is_422(tmp_path: Path):
    build_run(tmp_path)
    client, _ = make_client(tmp_path)
    base = f"/api/runs/{RUN_ID}/logs/stream"
    assert client.get(f"{base}?source=semgrep&from=7").status_code == 422
    assert client.get(f"{base}?source=all&from=semgrep:7").status_code == 422
    first = runlog.read_page(runlog.logs_dir_of(tmp_path / ".assay/runs" / RUN_ID), "semgrep", 0, 1)
    ok = sse(client, f"{base}?source=semgrep&from={first['next']}")
    assert ok[-1][0] == "end"


def test_p8_tail_with_from_zero_is_422(tmp_path: Path):
    build_run(tmp_path)
    client, _ = make_client(tmp_path)
    base = f"/api/runs/{RUN_ID}/logs/semgrep"
    assert client.get(f"{base}?tail=3&from=0").status_code == 422
    assert client.get(f"{base}?tail=3&limit=2").status_code == 422
    assert client.get(f"{base}?tail=3").status_code == 200
    assert client.get(f"{base}?from=0").status_code == 200


def test_a_source_rewritten_past_the_cursor_resets_the_stream_instead_of_crashing(
    tmp_path: Path,
) -> None:
    directory = tmp_path / "logs"
    directory.mkdir()
    path = directory / "hunter.jsonl"
    first = json.dumps({"ts": "2026-12-06T23:00:00Z", "seq": 1, "line": "a"}) + "\n"
    path.write_text(first, encoding="utf-8")
    cursor = len(first.encode())
    second = json.dumps({"ts": "2026-12-06T23:08:34Z", "seq": 1, "line": "hunt started: x"}) + "\n"
    path.write_text(second * 2, encoding="utf-8")  # recreated, longer, the cursor is mid-line
    assert path.read_bytes()[cursor - 1 : cursor] != b"\n"
    assert routes_logs.poll_page(directory, "hunter", cursor) == (None, True)


def test_a_source_removed_between_the_size_check_and_the_read_is_skipped(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    directory = tmp_path / "logs"
    directory.mkdir()
    (directory / "hunter.jsonl").write_text("", encoding="utf-8")

    def gone(*_args: Any, **_kwargs: Any) -> dict[str, Any]:
        raise FileNotFoundError("hunter.jsonl")

    monkeypatch.setattr(runlog, "read_page", gone)
    assert routes_logs.poll_page(directory, "hunter", 0) == (None, False)
