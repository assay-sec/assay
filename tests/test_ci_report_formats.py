"""ci-ready: the report as text and JSON, the files GitLab and Bitbucket read, and how the Action
and the templates hand them over. The bash of the templates runs against fakes, no server."""

from __future__ import annotations

import io
import json
import os
import subprocess
from pathlib import Path
from typing import Any

import pytest
import yaml
from typer.testing import CliRunner

from assay.cli import app
from assay.report.data import build_report_data
from assay.report.formats import (
    FORMATS,
    as_json,
    bitbucket_annotations,
    bitbucket_report,
    gitlab,
    text,
)
from assay.report.run import run_report
from tests.js_support import run_node
from tests.test_ci_base_missed import repo, scan  # noqa: F401
from tests.test_report_s1 import doc, fid, finding, write

ROOT = Path(__file__).resolve().parent.parent


def compared(findings: list[dict[str, Any]], new: list[int]) -> dict[str, Any]:
    document = doc(findings)
    ids = [fid(n) for n in new]
    document["run"]["baseline"] = {
        "id": "base",
        "commit": "a" * 40,
        "introduced": len(ids),
        "new_ids": ids,
        "moved": 0,
    }
    return document


def three() -> list[dict[str, Any]]:
    return [
        finding(1, rule_id="one"),
        finding(2, rule_id="two"),
        finding(3, severity="low", rule_id="three"),
    ]


def one_package() -> list[dict[str, Any]]:
    """Three advisories of one package version, so one problem with three severities."""
    where = {"path": "p.json", "package": "x", "installed_version": "1", "fixed_version": None}
    rows = [(1, "critical", "worst"), (2, "medium", "middle"), (3, "low", "leak")]
    return [finding(n, "sca", severity=sev, title=t, location=where) for n, sev, t in rows]


def noisy(n: int, severity: str = "high") -> dict[str, Any]:
    return finding(n, severity=severity, noise={"hint": "likely_noise", "signals": []})


# -- text and JSON -------------------------------------------------------------------------------


def test_the_text_says_the_result_the_problems_and_what_ran(tmp_path: Path) -> None:
    coverage = [
        {"tool": "semgrep", "kind": "sast", "status": "ran", "reason": None},
        {"tool": "trivy", "kind": "sca", "status": "failed", "reason": "no database"},
    ]
    document = compared(three(), [2])
    document["coverage"] = coverage
    shown = text(build_report_data(document, tmp_path / "f.json"))
    assert "Result FAILED (exit 1)" in shown
    assert "Reason gate failed: 2 finding(s) at or above high" in shown
    assert "New    1 introduced by this change" in shown
    assert "Critical 0   High 2   Medium 0   Low 1   Info 0" in shown
    assert "  1. [HIGH] title 2" in shown  # what the change introduces comes first
    assert "src/f2.py:2 (new)" in shown and "src/f1.py:1\n" in shown
    assert "failed  trivy (sca): no database" in shown


def test_the_text_cannot_move_the_cursor_and_counts_what_it_cuts(tmp_path: Path) -> None:
    many = [finding(n, title="bad\x1b[2J\x1b]0;x\x07 title\r\nPASSED") for n in range(1, 15)]
    shown = text(build_report_data(doc(many), tmp_path / "f.json"))
    assert "\x1b" not in shown and "\x07" not in shown and "\r" not in shown
    assert "\nPASSED" not in shown
    assert "and 4 more" in shown


def test_the_text_never_hides_what_the_change_introduces(tmp_path: Path) -> None:
    many = [finding(n, title="same") for n in range(1, 61)]
    shown = text(build_report_data(compared(many, [60]), tmp_path / "f.json"))
    assert "Where  src/f60.py:60 (new)" in shown and "and 50 more" in shown
    shown = text(build_report_data(compared(one_package(), [3]), tmp_path / "f.json"))
    assert "x 1 (p.json) [LOW] leak (new)" in shown


def test_likely_noise_keeps_its_place_because_the_gate_counts_it(tmp_path: Path) -> None:
    shown = text(build_report_data(compared([noisy(5)], [5]), tmp_path / "f.json"))
    assert "LIKELY NOISE (1)" in shown and "src/f5.py:5 (new)" in shown


def test_introduced_counts_only_what_the_report_lists(tmp_path: Path) -> None:
    held = {"state": "active", "status": "accepted", "reason": "x", "until": None, "id": "s"}
    hidden = finding(1, suppression=held)
    rejected = finding(2, state="rejected")
    document = compared([hidden, rejected, finding(3)], [1, 2, 3, 99])  # 99: left out by a view
    assert build_report_data(document, tmp_path / "f.json")["introduced"] == 1


def test_the_json_has_every_place_of_every_problem(tmp_path: Path) -> None:
    many = [finding(n) for n in range(1, 61)]  # the page keeps 50 per problem open
    out = as_json(build_report_data(compared(many, [7]), tmp_path / "f.json"))
    assert (out["schema"], out["version"], out["result"]) == ("assay-report", 1, "failed")
    assert out["introduced"] == 1 and out["counts"]["total"] == 60
    [problem] = out["problems"]
    assert len(problem["places"]) == 60
    assert [p["finding_id"] for p in problem["places"] if p["new"]] == [fid(7)]
    assert problem["fix"]["text"]


# -- GitLab and Bitbucket --------------------------------------------------------------------------


def test_gitlab_gets_every_finding_also_when_the_run_had_a_base() -> None:
    """GitLab compares the branches itself: a finding missing here would show as fixed."""
    image = finding(4, "image", location={"image": "x", "package": "p"})
    severities = ("critical", "high", "medium", "low", "info")
    found = [finding(10 + i, severity=s) for i, s in enumerate(severities)]
    issues, left = gitlab(compared([*found, image], []))
    assert [i["severity"] for i in issues] == ["blocker", "critical", "major", "minor", "info"]
    assert issues[0] == {
        "description": "title 10",
        "check_name": "rule.x",
        "fingerprint": fid(10),
        "severity": "blocker",
        "location": {"path": "src/f10.py", "lines": {"begin": 10}},
    }
    assert left == {"no_path": 1}


def test_bitbucket_gets_what_the_change_introduces() -> None:
    document = compared(three(), [2, 3])
    body = bitbucket_report(document)
    assert body["report_type"] == "SECURITY" and body["result"] == "FAILED"
    assert {d["title"]: d["value"] for d in body["data"]}["High"] == 1
    assert "2 findings introduced by this change" in body["details"]
    items, left = bitbucket_annotations(document)
    assert [i["external_id"] for i in items] == [f"assay-{fid(2)}", f"assay-{fid(3)}"]
    assert items[0]["path"] == "src/f2.py" and items[0]["line"] == 2
    assert left == {"not_new": 1}
    document["run"]["exit_code"] = 0
    assert bitbucket_report(document)["result"] == "PASSED"


def test_bitbucket_annotations_fit_one_request_with_the_worst_first() -> None:
    found = [finding(n, severity="low") for n in range(1, 121)] + [finding(500, severity="high")]
    items, left = bitbucket_annotations(doc(found))
    assert len(items) == 100 and items[0]["external_id"] == f"assay-{fid(500)}"
    assert left == {"over_limit": 21}


def test_a_critical_is_annotated_even_when_it_looks_like_noise() -> None:
    found = [finding(n, severity="low") for n in range(1, 121)] + [noisy(500, "critical")]
    items, _left = bitbucket_annotations(doc(found))
    assert items[0]["external_id"] == f"assay-{fid(500)}"


# -- the commands ----------------------------------------------------------------------------------


def test_a_dash_writes_only_the_report_to_stdout(tmp_path: Path) -> None:
    path = write(tmp_path, doc(three()))
    result = CliRunner().invoke(app, ["report", str(path), "--format", "json", "--out", "-"])
    assert result.exit_code == 0
    assert json.loads(result.stdout)["counts"]["total"] == 3
    assert sorted(p.name for p in tmp_path.iterdir()) == ["findings.json"]


@pytest.mark.parametrize(
    "args",
    [
        ("--format", "pdf"),
        ("--format", "txt", "--lang", "pt-BR"),
        ("--format", "txt", "--fix-guide"),
    ],
)
def test_a_wrong_format_is_a_usage_error(tmp_path: Path, args: tuple[str, ...]) -> None:
    path = write(tmp_path, doc(three()))
    assert CliRunner().invoke(app, ["report", str(path), *args]).exit_code == 2
    assert [p.name for p in tmp_path.iterdir()] == ["findings.json"]


@pytest.mark.parametrize("fmt", FORMATS)
def test_no_format_shows_a_known_secret(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, fmt: str
) -> None:
    secret = "sk-ant-test-0123456789abcdef"
    monkeypatch.setenv("ANTHROPIC_API_KEY", secret)
    path = write(tmp_path, doc([finding(1, title=f"leaked {secret}", evidence=secret)]))
    out = io.StringIO()
    assert run_report(path, Path("-"), stdout=out, stderr=io.StringIO(), fmt=fmt) == 0
    assert "leaked" in out.getvalue() or fmt == "bitbucket"
    assert secret not in out.getvalue()


def test_scan_writes_the_reports_and_keeps_its_exit_code(
    repo: Path,  # noqa: F811
    scan,  # noqa: F811
    tmp_path: Path,
) -> None:
    (repo / "new.py").write_text("eval(x)\n")
    code, _doc, output = scan(repo, "--report", "html,txt,gitlab")
    assert code == 1, output
    names = {p.name for p in tmp_path.iterdir()}
    assert {"report.html", "report.txt", "gl-code-quality-report.json"} <= names
    assert "report.json" not in names
    assert "FAILED (exit 1)" in (tmp_path / "report.txt").read_text()


def test_scan_does_not_write_a_report_through_a_link(
    repo: Path,  # noqa: F811
    scan,  # noqa: F811
    tmp_path: Path,
) -> None:
    outside = tmp_path / "outside"
    outside.write_text("mine")
    for name in ("report.html", "report.txt"):
        (tmp_path / name).symlink_to(outside)
    scan(repo, "--report", "html,txt")
    assert outside.read_text() == "mine"
    assert not (tmp_path / "report.html").is_symlink()


def test_scan_refuses_an_unknown_report_before_it_reads_the_code(tmp_path: Path) -> None:
    out = tmp_path / "f.json"
    result = CliRunner().invoke(
        app, ["scan", str(tmp_path), "--out", str(out), "--report", "txt,x"]
    )
    assert result.exit_code == 2 and not out.exists()


# -- the page --------------------------------------------------------------------------------------


def test_the_page_in_node(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    runs = {"all": doc(three()), "new": compared(three(), [2]), "none": compared(three(), [])}
    runs |= {"mixed": doc(one_package()), "mixed-new": compared(one_package(), [3])}
    cases = {k: build_report_data(d, tmp_path / "f.json") for k, d in runs.items()}
    (tmp_path / "cases.json").write_text(json.dumps(cases), encoding="utf-8")
    monkeypatch.setenv("ASSAY_REPORT_CASES", str(tmp_path / "cases.json"))
    run_node("report_page.test.mjs", "page:")


# -- the Action and the templates ------------------------------------------------------------------


def shell(script: str, cwd: Path, fakes: dict[str, str], **env: str) -> subprocess.CompletedProcess:
    """Run `script` as a runner does, with `fakes` first in PATH."""
    folder = cwd.parent / "bin"
    folder.mkdir(exist_ok=True)
    for name, body in fakes.items():
        (folder / name).write_text(f"#!/bin/sh\n{body}\n")
        (folder / name).chmod(0o755)
    path = f"{folder}:{os.environ['PATH']}"
    return subprocess.run(
        ["bash", "-eo", "pipefail", "-c", script],
        cwd=cwd,
        env={"PATH": path, "HOME": str(cwd.parent), **env},
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )


@pytest.fixture
def work(tmp_path: Path) -> Path:
    folder = tmp_path / "work"
    folder.mkdir()
    return folder


def action_report(work: Path) -> subprocess.CompletedProcess:
    steps = yaml.safe_load((ROOT / "action.yml").read_text(encoding="utf-8"))["runs"]["steps"]
    [step] = [s for s in steps if s.get("id") == "report"]
    # the last argument is /src/assay-report/report.<format>
    docker = 'for a; do last=$a; done; printf "a <b> & \\140c\\140\\n" > "$WORK/${last#/src/}"'
    return shell(
        step["run"],
        work,
        {"docker": docker},
        GITHUB_WORKSPACE=str(work),
        GITHUB_OUTPUT=str(work.parent / "output"),
        GITHUB_STEP_SUMMARY=str(work.parent / "summary"),
        ASSAY_IMAGE="image",
        WORK=str(work),
    )


def test_the_action_writes_the_three_files_and_an_escaped_summary(work: Path) -> None:
    (work / "assay-report").mkdir()
    (work / "assay-report" / "planted.html").write_text("from the pull request")
    done = action_report(work)
    assert done.returncode == 0, done.stderr
    names = sorted(p.name for p in (work / "assay-report").iterdir())
    assert names == ["report.html", "report.json", "report.txt"]
    assert (work.parent / "output").read_text() == f"report={work}/assay-report\n"
    assert (work.parent / "summary").read_text() == "<pre>\na &lt;b&gt; &amp; `c`\n</pre>\n"


def test_the_action_does_not_write_through_a_link(work: Path) -> None:
    (work.parent / "outside").mkdir()
    (work / "assay-report").symlink_to(work.parent / "outside")
    assert action_report(work).returncode == 1
    assert list((work.parent / "outside").iterdir()) == []


FAKE_ASSAY = """
printf '%s\\n' "$@" > "$ARGS"
for f in findings.json findings.sarif report.txt report.html gl-code-quality-report.json \\
  bitbucket-report.json; do echo "$f" > "assay-report/$f"; done
echo "$NOTES" > assay-report/bitbucket-annotations.json
exit "$CODE"
"""


def template(name: str) -> tuple[list[str], list[str]]:
    data = yaml.safe_load((ROOT / "examples" / "ci" / name).read_text(encoding="utf-8"))
    if name.startswith("gitlab"):
        jobs = [data["assay"]["script"], data["assay-gate"]["script"]]
    else:
        jobs = [s["step"]["script"] for s in data["definitions"]["steps"]]
    for job in jobs:
        assert all(isinstance(line, str) for line in job), job
    return jobs[0], jobs[1]


@pytest.mark.parametrize("name", ["gitlab-ci.yml", "bitbucket-pipelines.yml"])
@pytest.mark.parametrize("code", [0, 1, 2, 3])
def test_a_failed_gate_still_leaves_the_result_and_fails_the_pipeline(
    work: Path, name: str, code: int
) -> None:
    scan_job, gate_job = template(name)
    env = {
        "CODE": str(code),
        "ARGS": str(work.parent / "args"),
        "NOTES": '[{"path": "a"}]',
        "CALLS": str(work.parent / "calls"),
        "ASSAY_FAIL_ON": "high",
        "CI_PROJECT_DIR": str(work),
        "CI_MERGE_REQUEST_DIFF_BASE_SHA": "b" * 40,
        "BITBUCKET_CLONE_DIR": str(work),
        "BITBUCKET_PR_DESTINATION_COMMIT": "b" * 40,
        "BITBUCKET_WORKSPACE": "team",
        "BITBUCKET_REPO_SLUG": "app",
        "BITBUCKET_COMMIT": "c" * 40,
    }
    fakes = {"assay": FAKE_ASSAY, "curl": 'echo "$*" >> "$CALLS"'}
    done = shell("\n".join(scan_job), work, fakes, **env)
    argv = (work.parent / "args").read_text().splitlines()
    assert argv[argv.index("--baseline-ref") + 1] == "b" * 40
    # an error of the scan itself has no result to show, so that job is the one that fails
    assert done.returncode == (2 if code == 2 else 0), done.stderr
    if code == 2:
        return
    gate = shell("\n".join(gate_job), work, fakes, **env)
    assert gate.returncode == code, gate.stderr
    assert "report.txt" in gate.stdout
    if name.startswith("bitbucket"):
        calls = (work.parent / "calls").read_text().splitlines()
        assert [c.split("-X ")[1].split()[0] for c in calls] == ["DELETE", "PUT", "POST"]
        assert f"/repositories/team/app/commit/{'c' * 40}/reports/assay" in calls[1]


def test_a_branch_pipeline_has_no_base(work: Path) -> None:
    scan_job, _gate = template("gitlab-ci.yml")
    env = {"CODE": "0", "ARGS": str(work.parent / "args"), "NOTES": "[]", "ASSAY_FAIL_ON": "high"}
    done = shell("\n".join(scan_job), work, {"assay": FAKE_ASSAY}, CI_PROJECT_DIR=str(work), **env)
    assert done.returncode == 0, done.stderr
    assert "--baseline-ref" not in (work.parent / "args").read_text()
