"""web-redesign S2 (criteria 22-37): the Overview rules in `assay.insight`, the two routes, the
cache, the CLI and the static files of the charts. Written from the plan's criteria and values.
Geometry and the model are proved in Node (`tests/js/charts.test.mjs`). No browser, no model."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from assay.cli import app
from assay.insight import DOCS, build_overview, build_trends, rank_top
from assay.web.app import STATIC
from tests.js_support import run_node
from tests.web_support import RUN_A, document, finding, make_client, write_run

runner = CliRunner()


def run_id(day: int, hour: int = 10) -> str:
    return f"2026-11-{day:02d}T{hour:02d}-00-00Z"


def repo_with(tmp_path: Path, runs: dict[str, dict[str, Any]]) -> Path:
    repo = tmp_path / "repo"
    repo.mkdir()
    for rid, doc in runs.items():
        write_run(repo, rid, doc)
    return repo


def findings_path(repo: Path, rid: str) -> Path:
    return repo / ".assay" / "runs" / rid / "findings.json"


# -- C22: the delta against the previous run -----------------------------------------------------


def test_delta_values_and_first_run(tmp_path: Path) -> None:
    before = [finding(1, "high"), finding(2, "high")]  # 2 high now: 1 before -> +1
    repo = repo_with(
        tmp_path,
        {
            run_id(1): document(
                [finding(1, "high"), finding(9, "low")]
                + [finding(20 + i, "medium") for i in range(5)]
            ),
            run_id(2): document(
                before + [finding(30 + i, "medium") for i in range(2)] + [finding(9, "low")]
            ),
        },
    )
    ov = build_overview(repo, findings_path(repo, run_id(2)))
    assert ov["delta"]["high"] == 1  # "+1"
    assert ov["delta"]["medium"] == -3  # "-3"
    assert ov["delta"]["low"] == 0  # "0"
    assert ov["previous"]["id"] == run_id(1)
    first = build_overview(repo, findings_path(repo, run_id(1)))
    assert first["previous"] is None and first["delta"] is None  # criterion 27


def test_rejected_findings_are_not_counted(tmp_path: Path) -> None:
    findings = [finding(n) for n in range(1, 11)]
    findings[0]["state"] = findings[1]["state"] = "rejected"
    repo = repo_with(tmp_path, {run_id(1): document(findings)})
    ov = build_overview(repo, findings_path(repo, run_id(1)))
    assert sum(ov["counts"].values()) == 8
    client, _ = make_client(repo)
    assert client.get("/api/runs").json()["runs"][0]["counts"]["high"] == 8
    assert build_trends(repo)["runs"][0]["total"] == 8


# -- C23: the gate -------------------------------------------------------------------------------


def test_gate_status_reason_and_fail_on(tmp_path: Path) -> None:
    failed = document([finding(1)], exit_code=1)
    failed["run"]["exit_reason"] = "gate failed: 3 finding(s) at or above high"
    failed["run"]["fail_on"] = "high"
    incomplete = document([finding(1)], exit_code=3)
    incomplete["run"]["exit_reason"] = "scan incomplete: trivy failed"
    repo = repo_with(tmp_path, {run_id(1): failed, run_id(2): incomplete})
    one = build_overview(repo, findings_path(repo, run_id(1)))["run"]
    assert (one["gate"], one["reason"], one["fail_on"]) == (
        "failed",
        "gate failed: 3 finding(s) at or above high",
        "high",
    )
    two = build_overview(repo, findings_path(repo, run_id(2)))["run"]
    assert two["gate"] == "incomplete" and two["fail_on"] is None  # "fail on: not recorded"
    assert two["reason"] == "scan incomplete: trivy failed"


# -- C24, C25: coverage and changes ---------------------------------------------------------------


def test_coverage_and_changes_lists(tmp_path: Path) -> None:
    old = document([finding(n) for n in range(1, 4)])
    new_findings = [finding(1, "critical")] + [finding(n) for n in range(10, 25)]
    new = document(new_findings)
    new["coverage"].append(
        {"tool": "trivy", "kind": "image", "status": "skipped", "reason": "docker not found"}
    )
    repo = repo_with(tmp_path, {run_id(1): old, run_id(2): new})
    ov = build_overview(repo, findings_path(repo, run_id(2)))
    assert ov["coverage"][-1] == {
        "tool": "trivy",
        "kind": "image",
        "status": "skipped",
        "reason": "docker not found",
    }
    ch = ov["changes"]
    assert (ch["entered"], ch["left"], ch["changed"]) == (15, 2, 1)
    assert len(ch["items"]["entered"]) == 10  # at most 10 per list
    assert (
        ch["items"]["changed"][0]["from"] == "high"
        and ch["items"]["changed"][0]["to"] == "critical"
    )
    assert len(ch["items"]["left"]) == 2


# -- C26: the top risky items ----------------------------------------------------------------------


def test_rank_top_rules() -> None:
    a = finding(1, "high", state="confirmed", title="a")
    b = finding(2, "critical", state="needs_validation", title="b")
    assert [f["id"] for f in rank_top([a, b])] == [b["id"], a["id"]]
    c = finding(3, "high", state="confirmed", title="same")
    d = finding(4, "high", state="confirmed", title="same", recent=True)
    assert [f["id"] for f in rank_top([c, d])] == [d["id"], c["id"]]
    rejected = finding(5, "critical", state="rejected")
    assert rejected["id"] not in [f["id"] for f in rank_top([rejected, a])]
    many = [finding(n, "low", title=f"t{n:02d}") for n in range(20)]
    top = rank_top(many)
    assert len(top) == 5 and [f["title"] for f in top] == ["t00", "t01", "t02", "t03", "t04"]
    confirmed_first = [
        finding(1, "high", state="needs_validation", title="a"),
        finding(2, "high", state="confirmed", title="z"),
    ]
    assert rank_top(confirmed_first)[0]["title"] == "z"
    ties = [finding(2, "low", title="x"), finding(1, "low", title="x")]
    assert [f["id"] for f in rank_top(ties)] == [finding(1)["id"], finding(2)["id"]]


# -- C27: the overview route ----------------------------------------------------------------------


def test_overview_route(tmp_path: Path) -> None:
    repo = repo_with(tmp_path, {run_id(1): document([finding(1)]), run_id(2): document([])})
    client, _ = make_client(repo)
    res = client.get(f"/api/runs/{run_id(2)}/overview")
    assert res.status_code == 200
    body = res.json()
    assert set(body) == {"run", "counts", "previous", "delta", "coverage", "changes", "top"}
    assert client.get(f"/api/runs/{run_id(1)}/overview").json()["previous"] is None
    unknown = client.get("/api/runs/2026-12-01T10-00-00Z/overview")
    assert unknown.status_code == 404 and unknown.json() == {"error": "unknown run"}
    findings_path(repo, run_id(2)).write_text("{not json", encoding="utf-8")
    assert client.get(f"/api/runs/{run_id(2)}/overview").status_code == 422
    anon, _ = make_client(repo, authed=False)
    assert anon.get(f"/api/runs/{run_id(1)}/overview").status_code == 401


# -- C28: trends -----------------------------------------------------------------------------------


def many_runs(tmp_path: Path, n: int) -> Path:
    repo = tmp_path / "repo"
    repo.mkdir()
    for i in range(n):
        day, rest = divmod(i, 24)
        write_run(
            repo,
            f"2026-{1 + day // 28:02d}-{1 + day % 28:02d}T{rest:02d}-00-00Z",
            document([finding(1)]),
        )
    return repo


def test_trends_limit_truncated_and_order(tmp_path: Path) -> None:
    repo = many_runs(tmp_path, 120)
    client, _ = make_client(repo)
    body = client.get("/api/trends").json()
    assert len(body["runs"]) == 50 and body["truncated"] is True
    ids = [r["id"] for r in body["runs"]]
    assert ids == sorted(ids)  # oldest first
    assert client.get("/api/trends?limit=5").json()["runs"][-1]["id"] == ids[-1]
    assert len(client.get("/api/trends?limit=5").json()["runs"]) == 5
    for bad in ("0", "51", "x"):
        assert client.get(f"/api/trends?limit={bad}").status_code == 422
    empty_repo = tmp_path / "empty"
    empty_repo.mkdir()
    empty, _ = make_client(empty_repo)
    assert empty.get("/api/trends").json() == {"runs": [], "truncated": False}


def test_trends_shape_and_unreadable_run_skipped(tmp_path: Path) -> None:
    doc = document([finding(1, "high"), finding(2, "low", kind="secret")], exit_code=1)
    repo = repo_with(tmp_path, {run_id(1): doc, run_id(2): document([])})
    findings_path(repo, run_id(2)).write_text("nope", encoding="utf-8")
    point = build_trends(repo)["runs"][0]
    assert [r["id"] for r in build_trends(repo)["runs"]] == [run_id(1)]
    assert point["commit"] == "abc1234" and point["total"] == 2 and point["gate"] == "failed"
    assert point["counts"] == {"critical": 0, "high": 1, "medium": 0, "low": 1, "info": 0}
    assert point["kinds"]["sast"] == 1 and point["kinds"]["secret"] == 1
    assert set(point["kinds"]) == {
        "sca",
        "secret",
        "sast",
        "iac",
        "image",
        "dast",
        "supply-chain",
        "agent-config",
        "license",  # added by F6: licences are their own kind
    }


def test_trends_cache_reads_nothing_the_second_time(tmp_path: Path) -> None:
    repo = many_runs(tmp_path, 6)
    client, _ = make_client(repo)
    client.get("/api/trends")
    before = DOCS.reads
    client.get("/api/trends")
    client.get(
        f"/api/runs/{sorted(p.name for p in (repo / '.assay' / 'runs').iterdir())[-1]}/overview"
    )
    assert DOCS.reads == before  # same path, mtime and size: no findings.json is read
    target = next(iter((repo / ".assay" / "runs").iterdir())) / "findings.json"
    target.write_text(target.read_text(encoding="utf-8") + " ", encoding="utf-8")
    client.get("/api/trends")
    assert DOCS.reads == before + 1  # only the changed file is read again


# -- C35-C37: the CLI ------------------------------------------------------------------------------


def test_cli_trends(tmp_path: Path) -> None:
    repo = many_runs(tmp_path, 3)
    res = runner.invoke(app, ["trends", "--repo", str(repo)])
    assert res.exit_code == 0
    lines = res.stdout.strip().splitlines()
    assert len(lines) == 3
    assert re.fullmatch(r"\S+  \S+  abc1234  1  0/1/0/0/0  failed", lines[0]) is not None
    data = json.loads(runner.invoke(app, ["trends", "--repo", str(repo), "--json"]).stdout)
    assert data == build_trends(repo)
    assert (
        json.loads(
            runner.invoke(app, ["trends", "--repo", str(repo), "--limit", "2", "--json"]).stdout
        )["truncated"]
        is True
    )
    empty = tmp_path / "none"
    empty.mkdir()
    res = runner.invoke(app, ["trends", "--repo", str(empty), "--json"])
    assert res.exit_code == 0 and json.loads(res.stdout) == {"runs": [], "truncated": False}
    for bad in ("0", "51"):
        res = runner.invoke(app, ["trends", "--repo", str(repo), "--limit", bad])
        assert res.exit_code == 2
        assert "assay: error: --limit must be between 1 and 50" in res.output


def test_cli_overview(tmp_path: Path) -> None:
    repo = repo_with(
        tmp_path,
        {run_id(1): document([finding(1)]), run_id(2): document([finding(1), finding(2)], 0)},
    )
    res = runner.invoke(app, ["overview", "--repo", str(repo)])
    assert res.exit_code == 0
    assert "gate: passed" in res.stdout and "fail on: not recorded" in res.stdout
    assert "2 high (+1)" in res.stdout and "coverage:" in res.stdout
    js = json.loads(
        runner.invoke(app, ["overview", run_id(1), "--repo", str(repo), "--json"]).stdout
    )
    assert js["run"]["id"] == run_id(1) and js["delta"] is None
    assert runner.invoke(app, ["overview", "nope", "--repo", str(repo)]).exit_code == 2
    empty = tmp_path / "none"
    empty.mkdir()
    assert runner.invoke(app, ["overview", "--repo", str(empty)]).exit_code == 2


def test_cli_text_replaces_control_characters(tmp_path: Path) -> None:
    evil = finding(1, title="bad\x1b[31m title‮", location={"path": "a\x07b.py", "line": 1})
    doc = document([evil])
    doc["run"]["exit_reason"] = "reason\x1b[2J"
    repo = repo_with(tmp_path, {run_id(1): doc})
    out = runner.invoke(app, ["overview", "--repo", str(repo)]).stdout
    assert "\x1b" not in out and "\x07" not in out and "‮" not in out
    assert "�" in out


# -- C29-C34: the static files ---------------------------------------------------------------------


def test_charts_js_uses_only_safe_dom() -> None:
    src = (STATIC / "charts.js").read_text(encoding="utf-8")
    assert "innerHTML" not in src and "foreignObject" not in src
    assert re.search(r"\.style\s*[.=\[]|cssText|setAttribute\(\s*['\"]style", src) is None
    assert "createElementNS" in src
    allowed = re.search(r"new Set\(\[(.*?)\]\)", src).group(1)  # type: ignore[union-attr]
    assert set(re.findall(r"'(\w+)'", allowed)) == {
        "svg",
        "g",
        "path",
        "line",
        "rect",
        "circle",
        "text",
        "title",
        "desc",
    }
    assert "role: 'img'" in src and "'aria-pressed'" in src and "chart_view_table" in src


def test_overview_view_hooks() -> None:
    js = (STATIC / "overview.js").read_text(encoding="utf-8")
    panels = (STATIC / "overview-panels.js").read_text(encoding="utf-8")
    dashboard = (STATIC / "dashboard.js").read_text(encoding="utf-8")
    assert "trends_need_two" in panels and "'/api/trends'" in dashboard and "first_run" in panels
    assert "ctx.go('findings', { sev })" in panels and "{ change }" in js
    assert "'not_recorded'" in panels  # the gate limit missing (enterprise-ui: the header says so)
    css = (STATIC / "views.css").read_text(encoding="utf-8")
    assert "series-critical" in css and "kind-dast" in css


@pytest.mark.parametrize(
    "pattern",
    ["layout", "nice", "model", "chart"],
)
def test_node_charts_and_overview_model(pattern: str) -> None:
    run_node("charts.test.mjs", pattern)


def test_runs_helper_constant() -> None:
    assert RUN_A  # the shared helpers import cleanly
