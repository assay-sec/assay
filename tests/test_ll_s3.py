"""live-logs S3: the Live view, the SSE stream, `GET /api/live` and `assay logs --follow`
(criteria 33-48). Values come from the plan's criteria."""

from __future__ import annotations

import json
import os
import socket
import threading
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from starlette.testclient import TestClient
from typer.testing import CliRunner

from assay import cli_logs, runlog
from assay.cli import app
from assay.web import routes_logs
from assay.web.app import STATIC_FILES
from tests.js_support import run_node
from tests.test_ll_s1 import RUN_ID, Tick, build_run
from tests.timing_support import on_each_poll
from tests.web_support import make_client

RUN_2 = "2026-11-19T10-00-00Z"
RUN_3 = "2026-11-20T10-00-00Z"


def write_live(
    folder: Path, state: str, age: float, pid: int | None = None, host: str = ""
) -> None:
    logs = runlog.logs_dir_of(folder)
    logs.mkdir(parents=True, exist_ok=True)
    stamp = runlog.utc_stamp(datetime.now(UTC) - timedelta(seconds=age))
    body = {
        "v": 1,
        "pid": os.getpid() if pid is None else pid,
        "host": host or socket.gethostname(),
        "kind": "scan",
        "started": stamp,
        "updated": stamp,
        "state": state,
    }
    (logs / "live.json").write_text(json.dumps(body))


def new_folder(repo: Path, run_id: str) -> Path:
    folder = repo / ".assay" / "runs" / run_id
    folder.mkdir(parents=True)
    return folder


def sse(client: TestClient, url: str) -> list[tuple[str, Any]]:
    """Every event of a stream that ends by itself: [(event name, decoded data)]."""
    events: list[tuple[str, Any]] = []
    name = ""
    with client.stream("GET", url) as res:
        assert res.status_code == 200
        for raw in res.iter_lines():
            if raw.startswith("event:"):
                name = raw.split(":", 1)[1].strip()
            elif raw.startswith("data:"):
                events.append((name, json.loads(raw.split(":", 1)[1])))
    return events


def lines_of(events: list[tuple[str, Any]], source: str) -> list[dict[str, Any]]:
    return [r for n, d in events if n == "lines" and d["source"] == source for r in d["lines"]]


# ---- criterion 33: GET /api/live ---------------------------------------------------------------


def test_live_is_null_without_a_run_in_progress(tmp_path: Path) -> None:
    build_run(tmp_path)  # finished: state done
    client, _ = make_client(tmp_path)
    assert client.get("/api/live").json() is None


def test_live_returns_the_run_in_progress_without_pid_and_host(tmp_path: Path) -> None:
    folder = new_folder(tmp_path, RUN_ID)
    write_live(folder, "running", age=3)
    client, _ = make_client(tmp_path)
    body = client.get("/api/live").json()
    assert body["run"] == RUN_ID and body["state"] == "running" and body["kind"] == "scan"
    assert set(body) == {"run", "state", "kind", "started", "updated"}


def test_live_ignores_a_dead_stale_run_and_picks_the_newest_of_two(tmp_path: Path) -> None:
    write_live(new_folder(tmp_path, RUN_ID), "running", age=60, pid=2_999_999)
    client, _ = make_client(tmp_path)
    assert client.get("/api/live").json() is None
    write_live(new_folder(tmp_path, RUN_2), "running", age=5)
    write_live(new_folder(tmp_path, RUN_3), "running", age=1)
    assert client.get("/api/live").json()["run"] == RUN_3


# ---- criteria 36, 39, 40, 41, 42: the stream ----


def test_stream_of_a_finished_run_sends_every_line_then_end(tmp_path: Path) -> None:
    build_run(tmp_path)
    client, _ = make_client(tmp_path)
    events = sse(client, f"/api/runs/{RUN_ID}/logs/stream?source=all")
    assert events[-1] == ("end", {"state": "done"})
    assert [r["seq"] for r in lines_of(events, "semgrep")] == [1, 2, 3, 4, 5]
    assert [r["seq"] for r in lines_of(events, "gitleaks")] == [1, 2]
    batch = next(d for n, d in events if n == "lines" and d["source"] == "gitleaks")
    assert batch["from"] == 0 and batch["next"] > 0
    statuses = {d["source"]: d["status"] for n, d in events if n == "status"}
    assert statuses.get("semgrep", "failed") == "failed"


def test_stream_resumes_from_the_offsets_without_repeating_a_line(tmp_path: Path) -> None:
    folder = build_run(tmp_path)
    logs = runlog.logs_dir_of(folder)
    first = runlog.read_page(logs, "semgrep", 0, 3)
    client, _ = make_client(tmp_path)
    url = f"/api/runs/{RUN_ID}/logs/stream?source=all&from=semgrep:{first['next']},gitleaks:0"
    events = sse(client, url)
    assert [r["seq"] for r in lines_of(events, "semgrep")] == [4, 5]
    assert [r["seq"] for r in lines_of(events, "gitleaks")] == [1, 2]
    one = sse(client, f"/api/runs/{RUN_ID}/logs/stream?source=semgrep&from={first['next']}")
    assert [r["seq"] for r in lines_of(one, "semgrep")] == [4, 5]


def test_a_half_written_line_waits_for_its_newline(tmp_path: Path) -> None:
    folder = build_run(tmp_path)
    path = runlog.logs_dir_of(folder) / "gitleaks.jsonl"
    with path.open("a") as handle:
        handle.write(
            '{"ts": "2026-11-18T14:03:23.000Z", "seq": 9, "source": "gitleaks", "line": "x'
        )
    client, _ = make_client(tmp_path)
    events = sse(client, f"/api/runs/{RUN_ID}/logs/stream?source=gitleaks")
    assert [r["seq"] for r in lines_of(events, "gitleaks")] == [1, 2]
    next_byte = max(d["next"] for n, d in events if n == "lines")
    assert next_byte < path.stat().st_size  # the cursor stops before the incomplete line


def test_a_cursor_beyond_the_file_is_a_reset_and_restarts_at_zero(tmp_path: Path) -> None:
    build_run(tmp_path)
    client, _ = make_client(tmp_path)
    events = sse(client, f"/api/runs/{RUN_ID}/logs/stream?source=gitleaks&from=gitleaks:99999")
    names = [n for n, _ in events]
    assert names.index("reset") < names.index("lines")
    assert events[names.index("reset")][1] == {"source": "gitleaks"}
    assert [r["seq"] for r in lines_of(events, "gitleaks")] == [1, 2]


def test_events_carry_at_most_200_lines_and_64_kb(tmp_path: Path) -> None:
    folder = new_folder(tmp_path, RUN_ID)
    log = runlog.RunLog(folder / "findings.run", "scan", heartbeat=None, now=Tick()).start()
    for i in range(450):
        log.append("semgrep", "stdout", f"line {i}")
    for i in range(100):
        log.append("gitleaks", "stdout", "z" * 7000 + str(i))
    log.close("done")
    client, _ = make_client(tmp_path)
    events = sse(client, f"/api/runs/{RUN_ID}/logs/stream?source=all")
    sizes = [(len(d["lines"]), len(json.dumps(d["lines"]))) for n, d in events if n == "lines"]
    assert all(count <= 200 and size <= 65_536 for count, size in sizes)
    assert len(lines_of(events, "semgrep")) == 450
    assert len(lines_of(events, "gitleaks")) == 100
    assert len(lines_of(events, "semgrep")) == len({r["seq"] for r in lines_of(events, "semgrep")})


def test_a_running_run_streams_new_lines_then_ends(tmp_path: Path) -> None:
    folder = new_folder(tmp_path, RUN_ID)
    log = runlog.RunLog(folder / "findings.run", "scan", heartbeat=None).start()
    log.append("semgrep", "stdout", "first")

    def finish() -> None:
        time.sleep(0.8)
        log.append("semgrep", "stdout", "second")
        time.sleep(0.5)
        log.close("done")

    writer = threading.Thread(target=finish)
    writer.start()
    client, _ = make_client(tmp_path)
    events = sse(client, f"/api/runs/{RUN_ID}/logs/stream?source=semgrep")
    writer.join()
    assert [r["line"] for r in lines_of(events, "semgrep")] == ["first", "second"]
    assert events[-1] == ("end", {"state": "done"})
    assert any(n == "live" for n, _ in events)


def test_an_interrupted_run_ends_the_stream(tmp_path: Path) -> None:
    folder = new_folder(tmp_path, RUN_ID)
    log = runlog.RunLog(folder / "findings.run", "scan", heartbeat=None).start()
    log.append("semgrep", "stdout", "only line")
    write_live(folder, "running", age=60, pid=2_999_999)
    client, _ = make_client(tmp_path)
    events = sse(client, f"/api/runs/{RUN_ID}/logs/stream?source=all")
    assert events[-1] == ("end", {"state": "interrupted"})
    assert [r["line"] for r in lines_of(events, "semgrep")] == ["only line"]


def test_stream_status_codes(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    build_run(tmp_path)
    client, _ = make_client(tmp_path)
    base = f"/api/runs/{RUN_ID}/logs/stream"
    assert client.get(f"{base}?from=semgrep").status_code == 422  # bare offset, many sources
    assert client.get(f"{base}?source=semgrep&from=abc").status_code == 422
    assert client.get(f"{base}?source=semgrep&from=semgrep:-1").status_code == 422
    assert client.get(f"{base}?source=nope").status_code == 422
    assert client.get(f"{base}?source=semgrep&from=gitleaks:0").status_code == 422
    assert client.get("/api/runs/2030-01-01T00-00-00Z/logs/stream").status_code == 404
    monkeypatch.setattr(routes_logs, "MAX_STREAMS", 0)
    assert client.get(f"{base}?source=semgrep").status_code == 429


def test_the_server_stopping_ends_the_streams(tmp_path: Path) -> None:
    folder = new_folder(tmp_path, RUN_ID)
    log = runlog.RunLog(folder / "findings.run", "scan", heartbeat=None).start()
    log.append("semgrep", "stdout", "x")
    client, _ = make_client(tmp_path)
    client.app.state.web.tasks.closing = True  # type: ignore[attr-defined]
    events = sse(client, f"/api/runs/{RUN_ID}/logs/stream?source=all")
    assert not any(n == "end" for n, _ in events)  # it closed without waiting for the run
    log.close("done")


def test_the_new_files_are_served() -> None:
    for name in ("live-view.js", "live-model.js", "hunter-lane.js"):
        assert name in STATIC_FILES


@pytest.mark.parametrize(
    "case", ["backoff", "elapsed", "timeline", "touch", "badge", "end", "tail"]
)
def test_node_live_rules(case: str) -> None:
    run_node("live.test.mjs", case)


# ---- criteria 47, 48: assay logs --follow ----


def invoke(*args: str):
    return CliRunner().invoke(app, ["logs", *args])


def test_follow_on_a_finished_run_prints_everything_and_exits_0(tmp_path: Path) -> None:
    build_run(tmp_path)
    result = invoke(RUN_ID, "--follow", "--repo", str(tmp_path))
    assert result.exit_code == 0
    assert " semgrep scanning 3 files" in result.stdout
    assert " gitleaks no leaks" in result.stdout


def test_follow_json_prints_only_records(tmp_path: Path) -> None:
    build_run(tmp_path)
    result = invoke(RUN_ID, "--follow", "--json", "--repo", str(tmp_path))
    assert result.exit_code == 0
    records = [json.loads(line) for line in result.stdout.splitlines()]
    assert len(records) == 7 and {r["source"] for r in records} == {"semgrep", "gitleaks"}


def test_follow_exit_1_for_a_failed_run(tmp_path: Path) -> None:
    folder = build_run(tmp_path)
    write_live(folder, "failed", age=1)
    assert invoke(RUN_ID, "--follow", "--repo", str(tmp_path)).exit_code == 1


def test_follow_exit_1_for_an_interrupted_run(tmp_path: Path) -> None:
    folder = build_run(tmp_path)
    write_live(folder, "running", age=60, pid=2_999_999)
    assert invoke(RUN_ID, "--follow", "--repo", str(tmp_path)).exit_code == 1


def test_follow_prints_new_lines_until_the_run_ends(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(cli_logs, "POLL_S", 0.05)
    folder = new_folder(tmp_path, RUN_ID)
    log = runlog.RunLog(folder / "findings.run", "scan", heartbeat=None).start()
    log.append("semgrep", "stdout", "before")

    # the writer acts between the follower's own polls, so no timer races the machine load
    on_each_poll(
        monkeypatch,
        cli_logs,
        lambda: log.append("semgrep", "stdout", "after"),
        lambda: log.close("done"),
    )
    result = invoke(RUN_ID, "--follow", "--repo", str(tmp_path))
    assert result.exit_code == 0
    lines = result.stdout.splitlines()
    assert lines[0].endswith("semgrep before") and lines[-1].endswith("semgrep after")


def test_follow_without_a_run_waits_then_exits_2(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(cli_logs, "WAIT_S", 0.3)
    monkeypatch.setattr(cli_logs, "POLL_S", 0.05)
    build_run(tmp_path)  # finished, so nothing is in progress
    result = invoke("--follow", "--repo", str(tmp_path))
    assert result.exit_code == 2 and "no run in progress" in result.output


def test_follow_without_a_run_picks_the_one_in_progress(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(cli_logs, "POLL_S", 0.05)
    build_run(tmp_path)
    folder = new_folder(tmp_path, RUN_3)
    log = runlog.RunLog(folder / "findings.run", "scan", heartbeat=None).start()
    log.append("trivy", "stdout", "the new one")
    on_each_poll(monkeypatch, cli_logs, lambda: log.close("done"))  # no timer races the machine
    result = invoke("--follow", "--repo", str(tmp_path))
    assert result.exit_code == 0 and "trivy the new one" in result.stdout


def test_follow_exit_1_when_the_marker_or_a_file_is_gone(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(cli_logs, "POLL_S", 0.05)
    folder = build_run(tmp_path)
    (runlog.logs_dir_of(folder) / "live.json").unlink()
    result = invoke(RUN_ID, "--follow", "--repo", str(tmp_path))
    assert result.exit_code == 1 and "live.json is gone" in result.output
    # a file that vanishes while following
    other = new_folder(tmp_path, RUN_3)
    log = runlog.RunLog(other / "findings.run", "scan", heartbeat=None).start()
    log.append("semgrep", "stdout", "x")
    # the file vanishes after the follower's first poll, whatever the machine load
    on_each_poll(monkeypatch, cli_logs, (runlog.logs_dir_of(other) / "semgrep.jsonl").unlink)
    result = invoke(RUN_3, "--follow", "--repo", str(tmp_path))
    log.close("done")
    assert result.exit_code == 1 and "disappeared" in result.output


def test_follow_exit_130_on_ctrl_c(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    folder = new_folder(tmp_path, RUN_ID)
    log = runlog.RunLog(folder / "findings.run", "scan", heartbeat=None).start()
    log.append("semgrep", "stdout", "x")

    def boom(_: float) -> None:
        raise KeyboardInterrupt

    monkeypatch.setattr(cli_logs.time, "sleep", boom)
    result = invoke(RUN_ID, "--follow", "--repo", str(tmp_path))
    log.close("done")
    assert result.exit_code == 130


def test_follow_unknown_run_is_a_usage_error(tmp_path: Path) -> None:
    assert invoke("2030-01-01T00-00-00Z", "--follow", "--repo", str(tmp_path)).exit_code == 2
