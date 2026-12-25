"""findings-history S1 (criteria 1-13): the pure history, `assay history` and `GET /api/history`.
Written from the plan's criteria and values."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from assay.cli import app
from assay.config import UsageError
from assay.insight.history import build_history
from tests.web_support import document, fid, finding, make_client, write_run

R1, R2, R3, R4 = (f"2026-11-1{d}T10-00-00Z" for d in (1, 2, 3, 4))
SEMGREP_RAN = [{"tool": "semgrep", "kind": "sast", "status": "ran", "reason": None}]
SEMGREP_FAILED = [{"tool": "semgrep", "kind": "sast", "status": "failed", "reason": "boom"}]


def run(repo: Path, run_id: str, findings: list[dict[str, Any]], **kw: Any) -> None:
    doc = document(findings)
    doc["coverage"] = kw.pop("coverage", SEMGREP_RAN)
    doc["run"].update(kw)
    write_run(repo, run_id, doc)


def rows(history: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {f["id"]: f for f in history["findings"]}


def test_window_is_newest_limit_oldest_first(tmp_path: Path) -> None:
    for r in (R1, R2, R3, R4):
        run(tmp_path, r, [finding(1)])
    h = build_history(tmp_path, 3)
    assert [r["id"] for r in h["runs"]] == [R2, R3, R4] and h["truncated"] is True
    h = build_history(tmp_path, 4)
    assert len(h["runs"]) == 4 and h["truncated"] is False
    assert set(h["runs"][0]) >= {"id", "date", "commit", "gate", "total", "counts"}
    assert h["runs"][0]["counts"]["high"] == 1 and h["runs"][0]["total"] == 1


@pytest.mark.parametrize("limit", [0, 51])
def test_limit_out_of_range_is_usage_error(tmp_path: Path, limit: int) -> None:
    with pytest.raises(UsageError):
        build_history(tmp_path, limit)


def test_delta_new_fixed_persistent(tmp_path: Path) -> None:
    run(tmp_path, R1, [finding(1), finding(2)])
    run(tmp_path, R2, [finding(2), finding(3)])
    h = build_history(tmp_path)
    assert h["runs"][0]["delta"] is None
    d = h["runs"][1]["delta"]
    assert (d["new"], d["fixed"], d["persistent"], d["base"]) == (1, 1, 1, R1)
    assert rows(h)[fid(1)]["status"] == "fixed" and rows(h)[fid(3)]["first_seen"] == R2


def test_moved_finding_is_persistent_with_one_row(tmp_path: Path) -> None:
    old = finding(1, snippet_fp="abc123", location={"path": "src/a.py", "line": 10})
    new = finding(9, snippet_fp="abc123", location={"path": "src/a.py", "line": 14})
    run(tmp_path, R1, [old])
    run(tmp_path, R2, [new])
    h = build_history(tmp_path)
    d = h["runs"][1]["delta"]
    assert (d["new"], d["fixed"], d["persistent"]) == (0, 0, 1)
    assert len(h["findings"]) == 1
    row = h["findings"][0]
    assert row["first_seen"] == R1 and row["last_seen"] == R2 and row["status"] == "open"


def test_absent_with_tool_not_run_is_unverified(tmp_path: Path) -> None:
    run(tmp_path, R1, [finding(1)])
    run(tmp_path, R2, [], coverage=SEMGREP_FAILED)
    h = build_history(tmp_path)
    d = h["runs"][1]["delta"]
    assert (d["fixed"], d["unverified"]) == (0, 1)
    assert h["findings"][0]["status"] == "unverified"
    run(tmp_path, R2, [], coverage=SEMGREP_RAN)
    h = build_history(tmp_path)
    assert h["runs"][1]["delta"]["fixed"] == 1 and h["findings"][0]["status"] == "fixed"


def test_unverified_becomes_fixed_when_a_later_run_reran(tmp_path: Path) -> None:
    run(tmp_path, R1, [finding(1)])
    run(tmp_path, R2, [], coverage=SEMGREP_FAILED)
    run(tmp_path, R3, [], coverage=SEMGREP_RAN)
    assert build_history(tmp_path)["findings"][0]["status"] == "fixed"


def test_no_coverage_means_unverified(tmp_path: Path) -> None:
    run(tmp_path, R1, [finding(1)])
    run(tmp_path, R2, [], coverage=[])
    assert build_history(tmp_path)["runs"][1]["delta"]["unverified"] == 1


def test_severity_up_and_down(tmp_path: Path) -> None:
    run(tmp_path, R1, [finding(1, "low"), finding(2, "high")])
    run(tmp_path, R2, [finding(1, "critical"), finding(2, "medium")])
    d = build_history(tmp_path)["runs"][1]["delta"]
    assert (d["severity_up"], d["severity_down"]) == (1, 1)
    assert rows(build_history(tmp_path))[fid(1)]["severity"] == "critical"


def test_scoped_and_unreadable_runs_are_counted(tmp_path: Path) -> None:
    run(tmp_path, R1, [finding(1)])
    run(tmp_path, R2, [], trigger={"kind": "push", "scoped": True})
    bad = tmp_path / ".assay" / "runs" / R3
    bad.mkdir(parents=True)
    (bad / "findings.json").write_text("{not json", encoding="utf-8")
    run(tmp_path, R4, [finding(1)])
    h = build_history(tmp_path)
    assert [r["id"] for r in h["runs"]] == [R1, R4]
    assert (h["skipped_scoped"], h["unreadable"]) == (1, 1)
    assert h["runs"][1]["delta"]["fixed"] == 0


def test_rejected_is_listed_not_counted(tmp_path: Path) -> None:
    run(tmp_path, R1, [finding(1), finding(2, state="rejected")])
    run(tmp_path, R2, [finding(1), finding(2, state="rejected")])
    h = build_history(tmp_path)
    assert h["runs"][1]["total"] == 1 and h["runs"][1]["rejected"] == 1
    assert sum(h["runs"][1]["counts"].values()) == 1
    assert h["runs"][1]["delta"]["new"] == 0 and h["runs"][1]["delta"]["fixed"] == 0
    assert rows(h)[fid(2)]["status"] == "rejected"


def test_live_finding_later_rejected_is_not_fixed(tmp_path: Path) -> None:
    run(tmp_path, R1, [finding(1)])
    run(tmp_path, R2, [finding(1, state="rejected")])
    h = build_history(tmp_path)
    assert h["runs"][1]["delta"]["fixed"] == 0
    assert h["findings"][0]["status"] == "rejected"


def test_suppressed_and_noise_stay_counted_and_listed(tmp_path: Path) -> None:
    mark = {"id": "s1", "status": "accepted", "state": "active", "reason": "x", "owner": "o"}
    run(
        tmp_path,
        R1,
        [
            finding(1, suppression=mark),
            finding(2, noise={"hint": "likely_noise"}),
            finding(3),
        ],
    )
    h = build_history(tmp_path)
    r = h["runs"][0]
    assert (r["total"], r["suppressed"], r["noise"]) == (3, 1, 1)
    by = rows(h)
    assert len(by) == 3
    assert by[fid(1)]["suppression"] == {"status": "accepted", "state": "active"}
    assert by[fid(2)]["noise"] == "likely_noise" and by[fid(3)]["noise"] is None
    assert "reason" not in json.dumps(by[fid(1)])


def test_presence_reappeared_before_window(tmp_path: Path) -> None:
    run(tmp_path, R1, [finding(1)])
    run(tmp_path, R2, [finding(1)])
    run(tmp_path, R3, [])
    run(tmp_path, R4, [finding(1)])
    h = build_history(tmp_path)
    row = h["findings"][0]
    assert (row["presence"], row["runs_present"], row["reappeared"]) == ("1101", 3, True)
    assert row["last_seen"] == R4 and row["before_window"] is False
    short = build_history(tmp_path, 2)
    assert short["findings"][0]["presence"] == "01" and short["findings"][0]["reappeared"] is False
    # the oldest run of a truncated window (R2) holds it: before_window
    full = build_history(tmp_path, 3)
    assert full["truncated"] is True and full["findings"][0]["before_window"] is True
    one = build_history(tmp_path, 4)
    assert one["findings"][0]["before_window"] is False


def tree_hash(root: Path) -> str:
    h = hashlib.sha256()
    for p in sorted((root / ".assay").rglob("*")):
        h.update(str(p).encode())
        if p.is_file():
            h.update(p.read_bytes())
    return h.hexdigest()


def test_read_only_and_every_id_listed_once(tmp_path: Path) -> None:
    run(tmp_path, R1, [finding(1), finding(2), finding(5, state="rejected")])
    run(tmp_path, R2, [finding(2), finding(3)])
    run(tmp_path, R3, [finding(3), finding(4, "info")])
    before = tree_hash(tmp_path)
    h = build_history(tmp_path)
    assert tree_hash(tmp_path) == before
    ids = [f["id"] for f in h["findings"]]
    assert sorted(ids) == sorted(fid(n) for n in (1, 2, 3, 4, 5)) and len(ids) == len(set(ids))


def test_order_open_first_then_severity(tmp_path: Path) -> None:
    run(tmp_path, R1, [finding(1, "critical"), finding(2, "low"), finding(3, "high")])
    run(tmp_path, R2, [finding(2, "low"), finding(3, "high")])
    order = [f["id"] for f in build_history(tmp_path)["findings"]]
    assert order == [fid(3), fid(2), fid(1)]


def test_markup_is_data_in_the_json(tmp_path: Path) -> None:
    evil = "<img src=x onerror=alert(1)>"
    run(tmp_path, R1, [finding(1, title=evil, location={"path": "<b>.py", "line": 1})])
    row = build_history(tmp_path)["findings"][0]
    assert row["title"] == evil and "<b>.py" in row["where"]


# -- the command (criterion 11) -------------------------------------------------------------


def test_cli_text_and_json(tmp_path: Path) -> None:
    run(tmp_path, R1, [finding(1), finding(2)])
    run(tmp_path, R2, [finding(2), finding(3, title="bad\x1b[31mtitle")])
    runner = CliRunner()
    out = runner.invoke(app, ["history", "--repo", str(tmp_path)])
    assert out.exit_code == 0
    lines = out.stdout.splitlines()
    assert lines[0].startswith(R1) and lines[0].endswith("-")
    assert lines[1].startswith(R2) and lines[1].endswith("+1 -1 =1")
    assert "\x1b" not in out.stdout and "open" in out.stdout and "fixed" in out.stdout
    data = json.loads(runner.invoke(app, ["history", "--repo", str(tmp_path), "--json"]).stdout)
    assert [r["id"] for r in data["runs"]] == [R1, R2]


def test_cli_no_run_exit_0_and_bad_limit_exit_2(tmp_path: Path) -> None:
    runner = CliRunner()
    assert runner.invoke(app, ["history", "--repo", str(tmp_path)]).exit_code == 0
    assert runner.invoke(app, ["history", "--repo", str(tmp_path), "--limit", "0"]).exit_code == 2
    assert runner.invoke(app, ["history", "--repo", str(tmp_path), "--limit", "51"]).exit_code == 2


# -- the route (criterion 12) ---------------------------------------------------------------


def test_route_ok_422_and_401(tmp_path: Path) -> None:
    run(tmp_path, R1, [finding(1)])
    run(tmp_path, R2, [finding(1)])
    client, _ = make_client(tmp_path)
    ok = client.get("/api/history?limit=1")
    assert ok.status_code == 200 and len(ok.json()["runs"]) == 1 and ok.json()["truncated"]
    assert client.get("/api/history").json()["runs"][1]["id"] == R2
    for bad in ("0", "x", "51"):
        assert client.get(f"/api/history?limit={bad}").status_code == 422
    anon, _ = make_client(tmp_path, authed=False)
    assert anon.get("/api/history").status_code == 401
