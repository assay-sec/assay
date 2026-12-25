"""hunt-tasks S4 (criteria 53-61): the per-task ledger, matrix cells, `--json`, the report and the
commands log. Fake Docker and drivers; no model, no network."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from assay.hunt import coverage, taskrun, tasks, taskview
from assay.output import run_dir_for
from assay.report.data import build_report_data
from assay.report.i18n import UI
from tests.test_h1_hunt_session import HuntDocker, deps_for, hunt, ledger
from tests.test_h1_hunt_session import scan as scan
from tests.test_ht_s1 import Traffic, seed, tasks_json

PLAN = [[("GET", "/search?q=1")] * 3 + [("GET", "/other")] * 3]


def run(scan: Path, plan: list[list[tuple[str, str]]] = PLAN, **flags: Any) -> tuple[str, Path]:
    seed(scan)
    docker = HuntDocker()
    deps, _ = deps_for(docker, Traffic(docker, plan))
    flags = {"focus": ["sqli"], **flags}
    code, out, _ = hunt(scan, deps, **flags)
    assert code == 0, out
    return out, run_dir_for(scan) / "hunt"


def row(state: str = "clean", path: str = "/search", cls: str = "sqli", tid: str = "T-1") -> dict:
    return {
        "id": tid,
        "kind": "endpoint",
        "class": cls,
        "target": {"method": "GET", "path": path, "param": "q", "finding": None},
        "state": state,
        "reason": None if state == "clean" else "too_few_requests",
        "evidence": ["task:T-1#1"] if state == "clean" else [],
        "spent": {"usd": 0.1, "seconds": 1.0, "steps": 2, "requests": 3},
        "budget": {"usd": 1, "minutes": 1, "steps": 5},
    }


def test_c53_cells_per_path_and_absent_without_a_task() -> None:
    rows = [row("clean", tid="T-1"), row("tested", cls="xss_reflected", tid="T-2")]
    matrix = coverage.build(
        "http://web/search?q=1\nhttp://web/b\n", ["/search"], [], taskview.cells(rows)
    )
    by = {r["path"]: r for r in matrix["rows"]}
    assert [(c["class"], c["task"], c["state"], c["reason"]) for c in by["/search"]["cells"]] == [
        ("sqli", "T-1", "clean", None),
        ("xss_reflected", "T-2", "tested", "too_few_requests"),
    ]
    assert by["/search"]["cells"][0]["evidence"] == ["task:T-1#1"]
    assert "cells" not in by["/b"]
    assert (by["/search"]["status"], by["/search"]["requests"], by["/search"]["classes"]) == (
        "attempted",
        1,
        [],
    )


def test_c53_a_run_writes_cells_next_to_the_unchanged_status(scan: Path) -> None:
    _, hunt_dir = run(scan)
    matrix = json.loads((hunt_dir / "coverage.json").read_text())
    by = {r["path"]: r for r in matrix["rows"]}
    cell = by["/search"]["cells"][0]
    assert (cell["class"], cell["state"]) == ("sqli", "clean") and len(cell["evidence"]) == 3
    assert by["/search"]["status"] == "attempted" and by["/search"]["requests"] >= 3
    assert "cells" not in by.get("/zzz", {})


def test_c54_live_paths_count_task_labels_and_never_setup() -> None:
    rec = [
        {"label": "task:T-a", "path": "/a"},
        {"label": "task:T-b", "path": "/b"},
        {"label": "task:T-c", "path": "/c"},
        {"label": "task:T-free", "path": "/d"},
        {"label": "setup", "path": "/e"},
    ]
    live = taskview.live_paths(rec)
    assert live == ["/a", "/b", "/c", "/d"]
    m = coverage.build("http://x/a\nhttp://x/b\nhttp://x/c\nhttp://x/d\nhttp://x/e\n", live, [])
    status = {r["path"]: r["status"] for r in m["rows"]}
    assert [status[p] for p in ["/a", "/b", "/c", "/d"]] == ["attempted"] * 4
    assert status["/e"] == "not_attempted"
    assert taskview.live_paths(None) is None


def test_c55_json_has_tasks_with_counts_reasons_digest_and_50_items(scan: Path) -> None:
    out, _ = run(scan, json_out=True)
    data = json.loads(out)
    block = data["tasks"]
    final = tasks_json(scan)
    assert block["mode"] == "focus" and block["plan_digest"] == final["plan_digest"]
    assert block["planned"] == len(final["tasks"]) and block["ran"] == block["planned"]
    assert block["clean"] == 1 and block["tested"] + block["not_tested"] == block["planned"] - 1
    assert set(block["items"][0]) == {"id", "kind", "class", "state", "reason", "spent"}
    assert "coverage" in data and "exit" in data and "status" in data


def test_c55_items_are_capped_at_50() -> None:
    doc = {
        "mode": "queue",
        "plan_digest": "d",
        "tasks": [row(tid=f"T-{n}") for n in range(60)],
    }
    block = taskview.json_block(doc)
    assert len(block["items"]) == 50 and block["planned"] == 60


def test_c56_the_ledger_entry_gets_tasks_and_keeps_the_rest(scan: Path) -> None:
    run(scan)
    entry = ledger(scan)
    t = entry["tasks"]
    assert set(t) == {"mode", "planned", "tested", "clean", "not_tested", "reasons"}
    assert t["clean"] == 1 and t["mode"] == "focus"
    assert {"candidates", "reproduced", "discarded", "cost_usd"} <= set(entry)
    rows = tasks_json(scan)["tasks"]
    spent = [r["spent"]["usd"] for r in rows if r["spent"]["usd"] is not None]
    assert abs(entry["cost_usd"] - sum(spent)) < 1e-3


def test_c57_the_report_shows_the_tasks_table_in_both_languages(scan: Path) -> None:
    run(scan)
    data = build_report_data(json.loads(scan.read_text()), scan)
    ht = data["hunt_tasks"]
    assert ht["clean"] == 1 and len(ht["rows"]) == ht["planned"]
    clean = next(r for r in ht["rows"] if r["state"] == "clean")
    assert clean["requests"] == 3 and len(clean["evidence"]) == 3
    assert data["ui"]["htask_title"] == "Hunter tasks"
    assert "not a proof of absence" in data["ui"]["htask_clean"]
    keys = [k for k in UI["en"] if k.startswith("htask_")]
    assert keys and all(k in UI["pt-BR"] for k in keys)
    assert UI["pt-BR"]["htask_title"] != UI["en"]["htask_title"]
    js = (Path(__file__).parents[1] / "src/assay/report/assets/report.js").read_text()
    assert "D.hunt_tasks" in js and "U.htask_title" in js


def test_c57_the_table_is_capped_at_200_rows_with_the_number_cut(
    scan: Path, tmp_path: Path
) -> None:
    run(scan)
    hunt_dir = run_dir_for(scan) / "hunt"
    doc = tasks_json(scan)
    doc["tasks"] = [{**doc["tasks"][0], "id": f"T-{n}"} for n in range(230)]
    (hunt_dir / "tasks.json").write_text(json.dumps(doc))
    ht = build_report_data(json.loads(scan.read_text()), scan)["hunt_tasks"]
    assert len(ht["rows"]) == 200 and ht["cut"] == 30


def test_c58_a_missing_malformed_or_other_schema_file_is_absent(scan: Path) -> None:
    run(scan)
    hunt_dir = run_dir_for(scan) / "hunt"
    good = (hunt_dir / "tasks.json").read_text()
    assert taskview.read(hunt_dir) is not None
    for text in ("{not json", json.dumps({**json.loads(good), "schema": 2}), "[]", '{"schema":1}'):
        (hunt_dir / "tasks.json").write_text(text)
        assert taskview.read(hunt_dir) is None
        assert "hunt_tasks" not in build_report_data(json.loads(scan.read_text()), scan)
    (hunt_dir / "tasks.json").unlink()
    assert taskview.read(hunt_dir) is None


def test_c59_an_older_hunt_without_tasks_reads_as_before(scan: Path) -> None:
    seed(scan)
    docker = HuntDocker()
    deps, _ = deps_for(docker, Traffic(docker, PLAN))
    code, _, _ = hunt(scan, deps, open=True)
    assert code == 0
    assert "tasks" not in ledger(scan)
    assert "hunt_tasks" not in build_report_data(json.loads(scan.read_text()), scan)


def test_c60_commands_log_has_a_header_before_each_task(scan: Path) -> None:
    _, hunt_dir = run(scan)
    heads = [
        ln for ln in (hunt_dir / "commands.log").read_text().splitlines() if ln.startswith("# task")
    ]
    rows = tasks_json(scan)["tasks"]
    assert [h.split()[2] for h in heads] == [r["id"] for r in rows]
    assert heads[0].startswith(f"# task {rows[0]['id']} sqli GET /")
    t = tasks.free_task()
    assert taskview.header(t) == "# task T-free"


def test_c61_each_task_has_its_masked_recording(scan: Path) -> None:
    _, hunt_dir = run(scan)
    for r in tasks_json(scan)["tasks"]:
        assert (hunt_dir / "recordings" / f"task_{r['id']}.jsonl").is_file()


def test_c57_summary_row_roundtrip_matches_record_document() -> None:
    r = taskrun.Record(tasks.free_task())
    assert taskview.counts(taskrun.document("queue", "x", [r]))["planned"] == 0
