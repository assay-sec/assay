"""hunt-view: the API of the Hunt view (run status, task list, timeline paging, path safety)."""

from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from assay.web import hunt_view
from tests.web_support import RUN_A, document, finding, make_client, make_repo

NOW = datetime(2026, 12, 7, 12, 30, tzinfo=UTC)
T1, T2, T3 = "T-aaaaaaaaaa", "T-bbbbbbbbbb", "T-cccccccccc"


def dead_pid() -> int:
    proc = subprocess.Popen([sys.executable, "-c", "pass"])
    proc.wait()
    return proc.pid


def stamp(minutes_ago: float) -> str:
    return (NOW - timedelta(minutes=minutes_ago)).isoformat().replace("+00:00", "Z")


def hl(seq: int, kind: str, line: str, stream: str = "event") -> dict[str, Any]:
    return {
        "ts": stamp(10),
        "seq": seq,
        "source": "hunter",
        "stream": stream,
        "kind": kind,
        "level": "info",
        "line": line,
    }


def write_hunt(
    repo: Path, run_id: str, *, live: dict[str, Any] | None, ledger: bool = False, big: int = 0
) -> Path:
    folder = repo / ".assay" / "runs" / run_id
    run = folder / "findings.run"
    (run / "hunt").mkdir(parents=True)
    (run / "logs").mkdir()
    tasks = [
        {
            "id": T1,
            "kind": "finding",
            "class": "other",
            "target": {"finding": "f1"},
            "state": "tested",
            "reason": "finding",
            "spent": {"steps": 12, "seconds": 120.0, "usd": None},
            "candidates": [f"{1:016x}"],
        },
        {
            "id": T2,
            "kind": "endpoint",
            "class": "sqli",
            "target": {"method": "GET", "path": "/a"},
            "state": "not_tested",
            "reason": "driver_failed",
            "spent": {"steps": 2, "seconds": 20.0, "usd": None},
            "candidates": [],
        },
        {
            "id": T3,
            "kind": "endpoint",
            "class": "xss_reflected",
            "target": {"method": "GET", "path": "/b"},
            "state": "not_tested",
            "reason": "over_task_cap",
            "candidates": [],
        },
    ]
    (run / "hunt" / "tasks.json").write_text(
        json.dumps({"schema": 1, "mode": "queue", "plan_digest": "x", "tasks": tasks}),
        encoding="utf-8",
    )
    brief = lambda tid: {"type": "user", "text": f"brief\ntask: {tid} (finding, class other)"}  # noqa: E731
    out = "[[ASSAY-DATA nonce=ab12 field=stdout]]\n" + "\n".join(f"l{i}" for i in range(30))
    out += "\n[[END-ASSAY-DATA nonce=ab12]]"
    records = [
        brief(T1),
        {
            "type": "assistant",
            "text": "I will read the file",
            "tool_calls": [
                {"id": "c1", "name": "box_exec", "arguments": {"command": "cat /repo/x"}}
            ],
        },
        {
            "type": "tool_result",
            "name": "box_exec",
            "result": {"stdout": out, "stderr": "", "exit_code": 0},
        },
        {
            "type": "assistant",
            "text": "",
            "tool_calls": [{"id": "c2", "name": "report_finding", "arguments": {"title": "t"}}],
        },
        {"event": "candidate", "number": 1, "id": f"{1:016x}"},
        brief(T2),
        {"type": "assistant", "text": "second task", "tool_calls": []},
    ]
    for i in range(big):
        records.insert(1, {"type": "assistant", "text": f"say {i}", "tool_calls": []})
    (run / "hunt" / "transcript.jsonl").write_text(
        "\n".join(json.dumps(r) for r in records) + "\n", encoding="utf-8"
    )
    lines = [
        hl(
            1,
            "driver",
            "hunt started: driver openai, model qwen3-coder, max_steps 200, max_minutes 300",
        ),
        hl(2, "driver", f"task {T1} started"),
        hl(3, "box_cmd", '2026-12-07T12:01:08+00:00 exit=0 duration=0.34s command="cat /repo/x"'),
        hl(4, "replay", f"replay {1:016x} confirmed", "event"),
        hl(5, "driver", f"task {T2} started"),
    ]
    (run / "logs" / "hunter.jsonl").write_text(
        "\n".join(json.dumps(r) for r in lines) + "\n", encoding="utf-8"
    )
    if live is not None:
        (run / "logs" / "live.json").write_text(json.dumps(live), encoding="utf-8")
    cov = (
        [
            {
                "tool": "hunter",
                "kind": "hunt",
                "status": "ok",
                "reason": None,
                "driver": "openai",
                "model": "qwen3-coder",
                "cost_usd": 0.5,
            }
        ]
        if ledger
        else []
    )
    doc = document([finding(1, "high")])
    doc["coverage"] = cov
    (folder / "findings.json").write_text(json.dumps(doc), encoding="utf-8")
    return folder


def live_doc(pid: int, state: str = "running", host: str | None = None, ago: float = 0.0):
    return {
        "v": 1,
        "pid": pid,
        "host": host or socket.gethostname(),
        "kind": "hunt",
        "started": stamp(20),
        "updated": stamp(ago),
        "state": state,
    }


def test_dead_pid_is_interrupted_and_tasks_are_told_apart(tmp_path: Path) -> None:
    repo = make_repo(tmp_path)
    folder = write_hunt(repo, "2026-12-07T11-39-35Z", live=live_doc(dead_pid(), ago=5))
    data = hunt_view.build_run(folder, json.loads((folder / "findings.json").read_text()), now=NOW)
    assert data is not None
    assert data["status"] == "interrupted"
    by = {t["id"]: t for t in data["tasks"]}
    assert by[T1]["status"] == "ended" and by[T1]["outcome"] == "finding"
    assert by[T1]["findings"] == [f"{1:016x}"]
    assert by[T1]["detail"] is None
    assert by[T2]["status"] == "interrupted"
    assert by[T3]["status"] == "not_reached" and by[T3]["outcome"] == "over_task_cap"
    assert data["counts"] == {
        "planned": 0,
        "running": 0,
        "ended": 1,
        "interrupted": 1,
        "not_reached": 1,
    }
    head = data["header"]
    assert (head["driver"], head["model"], head["max_steps"], head["max_minutes"]) == (
        "openai",
        "qwen3-coder",
        200,
        300.0,
    )
    assert (head["steps"], head["minutes"], head["cost_usd"]) == (14, 2.3, None)


def test_running_other_host_and_finished(tmp_path: Path) -> None:
    repo = make_repo(tmp_path)
    mine = write_hunt(repo, "2026-12-07T11-39-35Z", live=live_doc(os.getpid(), ago=1))
    doc = json.loads((mine / "findings.json").read_text())
    assert hunt_view.build_run(mine, doc, now=datetime.now(UTC))["status"] == "running"
    assert (
        hunt_view.run_status(
            {"state": "running", "host": "elsewhere", "updated": stamp(11)},
            None,
            NOW,
        )
        == "interrupted"
    )
    assert (
        hunt_view.run_status(
            {"state": "running", "host": "elsewhere", "updated": stamp(2)}, None, NOW
        )
        == "running"
    )
    done = write_hunt(repo, "2026-12-07T11-41-35Z", live=live_doc(1, "done"), ledger=True)
    got = hunt_view.build_run(done, json.loads((done / "findings.json").read_text()), now=NOW)
    assert got["status"] == "finished" and got["header"]["cost_usd"] == 0.5
    assert hunt_view.run_status(live_doc(1, "done"), None) == "interrupted"  # no outcome written


def test_api_runs_run_and_timeline(tmp_path: Path) -> None:
    repo = make_repo(tmp_path)
    write_hunt(repo, "2026-12-07T11-39-35Z", live=live_doc(dead_pid(), ago=5))
    client, _ = make_client(repo)
    runs = client.get("/api/hunt/runs").json()
    assert runs == {"runs": [{"id": "2026-12-07T11-39-35Z"}], "default": "2026-12-07T11-39-35Z"}
    run = client.get("/api/runs/2026-12-07T11-39-35Z/hunt").json()
    assert run["status"] == "interrupted" and len(run["tasks"]) == 3
    tl = client.get(f"/api/runs/2026-12-07T11-39-35Z/hunt/tasks/{T1}/timeline").json()
    kinds = [e["kind"] for e in tl["events"]]
    assert kinds == ["say", "exec", "call", "candidate"]
    ex = tl["events"][1]
    assert (ex["exit"], ex["duration"], ex["command"]) == (0, 0.34, "cat /repo/x")
    assert ex["stdout"].startswith("l0") and "ASSAY-DATA" not in ex["stdout"]
    assert len(ex["stdout"].split("\n")) == 30  # the full output, not collapsed by the server
    cand = tl["events"][3]
    assert cand["verdict"] == "confirmed" and cand["finding"]["id"] == f"{1:016x}"
    assert tl["total"] == 4 and tl["next"] is None


def test_timeline_pages(tmp_path: Path) -> None:
    repo = make_repo(tmp_path)
    write_hunt(repo, "2026-12-07T11-39-35Z", live=None, big=450)
    client, _ = make_client(repo)
    base = f"/api/runs/2026-12-07T11-39-35Z/hunt/tasks/{T1}/timeline"
    first = client.get(base).json()
    assert len(first["events"]) == 200 and first["next"] == 200 and first["total"] == 454
    last = client.get(base + "?from=400&limit=200").json()
    assert len(last["events"]) == 54 and last["next"] is None
    assert client.get(base + "?from=x").status_code == 422


def test_path_safety(tmp_path: Path) -> None:
    repo = make_repo(tmp_path)
    folder = write_hunt(repo, "2026-12-07T11-39-35Z", live=None)
    client, _ = make_client(repo)
    assert client.get("/api/runs/..%2f..%2fetc/hunt").status_code == 404
    assert (
        client.get("/api/runs/2026-12-07T11-39-35Z/hunt/tasks/..%2fx/timeline").status_code == 404
    )
    assert client.get(f"/api/runs/{RUN_A}/hunt").status_code == 404  # no hunt in that run
    assert client.get("/api/runs/2026-01-01T00-00-00Z/hunt").status_code == 404
    # a transcript that is a symlink to a file outside the run is not read
    secret = tmp_path / "outside.jsonl"
    secret.write_text(json.dumps({"type": "assistant", "text": "LEAK", "tool_calls": []}) + "\n")
    t = folder / "findings.run" / "hunt" / "transcript.jsonl"
    t.unlink()
    t.symlink_to(secret)
    body = client.get(f"/api/runs/2026-12-07T11-39-35Z/hunt/tasks/{T1}/timeline").text
    assert "LEAK" not in body


def test_served_text_is_masked(tmp_path: Path) -> None:
    repo = make_repo(tmp_path)
    folder = write_hunt(repo, "2026-12-07T11-39-35Z", live=None)
    path = folder / "findings.run" / "hunt" / "transcript.jsonl"
    rec = {"type": "assistant", "text": "key AKIAIOSFODNN7EXAMPLE here", "tool_calls": []}
    path.write_text(
        json.dumps({"type": "user", "text": f"task: {T1}"}) + "\n" + json.dumps(rec) + "\n"
    )
    client, _ = make_client(repo)
    body = client.get(f"/api/runs/2026-12-07T11-39-35Z/hunt/tasks/{T1}/timeline").text
    assert "AKIAIOSFODNN7EXAMPLE" not in body


def test_legacy_run_has_one_implicit_task(tmp_path: Path) -> None:
    repo = make_repo(tmp_path)
    folder = write_hunt(repo, "2026-12-07T11-39-35Z", live=None, ledger=True)
    (folder / "findings.run" / "hunt" / "tasks.json").unlink()
    data = hunt_view.build_run(folder, None, now=NOW)
    assert data["implicit_task"] and [t["id"] for t in data["tasks"]] == ["T-free"]


def test_a_driver_failure_detail_reaches_the_task_json(tmp_path: Path) -> None:
    repo = make_repo(tmp_path)
    folder = write_hunt(repo, "2026-12-07T11-39-35Z", live=live_doc(dead_pid(), ago=5))
    path = folder / "findings.run" / "hunt" / "tasks.json"
    doc = json.loads(path.read_text())
    doc["tasks"][0]["reason"] = "driver_failed"
    doc["tasks"][0]["detail"] = "llama: 400 bad request"
    path.write_text(json.dumps(doc), encoding="utf-8")
    data = hunt_view.build_run(folder, json.loads((folder / "findings.json").read_text()), now=NOW)
    assert data is not None and data["tasks"][0]["detail"] == "llama: 400 bad request"
