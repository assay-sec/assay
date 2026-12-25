"""finding-evidence S2 (criteria 11-13): how the model found the finding, apart from the proof."""

from __future__ import annotations

import json
from pathlib import Path

from typer.testing import CliRunner

from assay.cli import app
from tests.evidence_support import (
    RUN,
    SQLI,
    hunt_dir,
    hunter_finding,
    make_hunt_repo,
)
from tests.web_support import make_client

URL = f"/api/runs/{RUN}/findings/{SQLI}/evidence"


def trajectory(repo: Path, finding: str = SQLI) -> dict:
    client, _ = make_client(repo)
    res = client.get(f"/api/runs/{RUN}/findings/{finding}/evidence")
    assert res.status_code == 200, res.text
    return res.json()["evidence"]["trajectory"]


def test_steps_of_the_task_that_holds_the_finding(tmp_path: Path) -> None:  # criterion 11
    t = trajectory(make_hunt_repo(tmp_path))
    assert t["task"] == "T-271a25058e"
    assert t["hypothesis"].startswith("GET /rest/products/search may pass the parameter q")
    steps = t["steps"]
    cmds = [s["command"] for s in steps if s["command"]]
    assert cmds[0] == 'curl -s -i "$TARGET_URL/rest/products/search?q="'
    assert "echo poc; exit 1" in cmds[2]
    second = steps[1]
    assert second["reasoning"] == "A single quote may break the LIKE pattern; try it."
    assert second["exit_code"] == 0 and second["duration_s"] == 0.19
    assert "SQLITE_ERROR" in second["stdout"] and "ASSAY-DATA" not in second["stdout"]
    third = steps[2]
    assert third["exit_code"] == 1 and third["duration_s"] == 0.24
    assert steps[-1]["reasoning"] == "Reported; nothing more to try."
    assert steps[-1]["command"] is None
    assert [s["n"] for s in steps] == list(range(1, len(steps) + 1))
    assert all("task: T-78779c74be" not in s["command"] for s in steps if s["command"])


def test_finding_without_a_task_says_so(tmp_path: Path) -> None:  # criterion 11, same_problem
    merged = "aaaaaaaaaaaaaaaa"
    poc = {**hunter_finding()["poc"], "path": f"findings.run/hunt/pocs/{merged}.sh"}
    repo = make_hunt_repo(tmp_path, [hunter_finding(id=merged, poc=poc)])
    t = trajectory(repo, merged)
    assert t["task"] is None and t["steps"] == [] and t["reason"] == "no_task"
    out = CliRunner().invoke(app, ["finding", merged, "--repo", str(repo)])
    assert "no task recorded for this finding id" in out.output


def test_a_merged_finding_reaches_its_task_through_the_candidate_id(tmp_path: Path) -> None:
    merged = "aaaaaaaaaaaaaaaa"  # the scanner's id; the task recorded the hunter's
    poc = {**hunter_finding()["poc"], "candidate_id": SQLI}
    repo = make_hunt_repo(tmp_path, [hunter_finding(id=merged, poc=poc)])
    assert trajectory(repo, merged)["task"] == "T-271a25058e"


def test_long_outputs_are_cut_at_20000(tmp_path: Path) -> None:  # criterion 11
    repo = make_hunt_repo(tmp_path)
    path = hunt_dir(repo) / "transcript.jsonl"
    rows = [json.loads(x) for x in path.read_text().splitlines()]
    rows[2]["result"]["stdout"] = "[[ASSAY-DATA nonce=aa11 field=stdout]]\n" + "z" * 30_000
    path.write_text("\n".join(json.dumps(r) for r in rows) + "\n")
    first = trajectory(repo)["steps"][0]
    assert len(first["stdout"]) == 20_000 and first["truncated"] is True


def many_steps(repo: Path, count: int) -> None:
    path = hunt_dir(repo) / "transcript.jsonl"
    rows = [json.loads(x) for x in path.read_text().splitlines()]
    extra = []
    for i in range(count):
        call = {"name": "box_exec", "arguments": {"command": f"echo extra-{i}"}}
        extra.append({"type": "assistant", "text": "", "tool_calls": [call]})
        stdout = f"[[ASSAY-DATA nonce=aa11 field=stdout]]\nout-{i}"
        extra.append({"type": "tool_result", "name": "box_exec", "result": {"stdout": stdout}})
    path.write_text("\n".join(json.dumps(r) for r in rows[:1] + extra + rows[1:]) + "\n")


def test_every_step_is_served_and_cli_prints_the_last_ten(tmp_path: Path) -> None:  # criterion 12
    repo = make_hunt_repo(tmp_path)
    many_steps(repo, 60)
    default = trajectory(repo)  # the route sends the last 50 steps and says how many exist
    assert len(default["steps"]) == 50 and default["total"] > 60
    assert default["steps"][-1]["n"] == default["total"]
    client, _ = make_client(repo)
    every = client.get(URL + "?steps=all").json()["evidence"]["trajectory"]
    assert len(every["steps"]) == every["total"] == default["total"] > 60
    run = CliRunner()
    short = run.invoke(app, ["finding", SQLI, "--repo", str(repo)]).output
    assert "echo extra-0" not in short and "earlier steps; --full prints every step" in short
    assert short.count("\n  step ") == 10
    full = run.invoke(app, ["finding", SQLI, "--repo", str(repo), "--full"]).output
    assert "echo extra-0" in full and "echo extra-59" in full and "echo poc" in full


def test_hunt_without_files_is_not_a_500(tmp_path: Path) -> None:  # criterion 9 for the timeline
    repo = make_hunt_repo(tmp_path)
    (hunt_dir(repo) / "tasks.json").unlink()
    t = trajectory(repo)
    assert t["task"] is None and t["steps"] == []
