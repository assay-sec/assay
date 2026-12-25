"""pr-feedback S1 (criteria 1-12): `assay scan --baseline <run>` fails the run only for what it
introduces. Fake tools through `Deps.static_tools`; no network, no Docker, no model."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from assay.cli import app
from assay.config import ScanOptions
from assay.gate import Baseline, introduced
from assay.hunt.run import HuntFlags, gate_verdict
from assay.model import Finding, Source
from assay.output import validate
from assay.runs import diff_documents, load_baseline, read_document
from assay.tools.base import ToolRun
from tests.conftest import FakeRunner, run_cli
from tests.test_h1_hunt_session import deps_for
from tests.test_h2_hunt_replay import PocDocker, args, poc_when_up, report_all
from tests.test_h4_scan_hunt import make_target, options
from tests.test_h4_scan_hunt import run as run_hunt_scan


def fid(n: str) -> str:
    return f"{ord(n):x}".rjust(2, "0") * 8


def finding(
    n: str,
    severity: str = "high",
    state: str = "needs_validation",
    kind: str = "sast",
    tool: str = "semgrep",
) -> Finding:
    return Finding(
        fid(n), kind, severity, state, f"title {n}", "r1", [Source(tool, "r1")],
        {"path": f"{n}.js", "line": 1},
    )  # fmt: skip


def jf(n: str, severity: str = "high", state: str = "needs_validation", kind: str = "sast",
       tool: str = "semgrep") -> dict[str, Any]:  # fmt: skip
    return finding(n, severity, state, kind, tool).to_json()


def doc(findings: list[dict[str, Any]], coverage: list[dict[str, Any]] | None = None) -> dict:
    cov = coverage if coverage is not None else [
        {"tool": "semgrep", "kind": "sast", "status": "ran", "reason": None}
    ]  # fmt: skip
    return {"findings": findings, "coverage": cov, "run": {}, "target": {"commit": "abc"}}


def scan_with(
    tmp: Path,
    name: str,
    findings: list[Finding],
    baseline: Baseline | None = None,
    status: str = "ran",
    fail_on: str = "high",
    tool: str = "semgrep",
    kind: str = "sast",
    trivy_fails: bool = False,
):
    target = tmp / "target"
    target.mkdir(exist_ok=True)

    def main_tool(_ctx: Any) -> ToolRun:
        run = ToolRun(tool, [kind], findings=list(findings))
        return run.fail("boom") if status == "failed" else run

    def trivy(_ctx: Any) -> ToolRun:
        return ToolRun("trivy", ["sca"]).fail("boom")

    tools = [(tool, [kind], main_tool)]
    if trivy_fails:
        tools.append(("trivy", ["sca"], trivy))
    opts = ScanOptions(
        target=str(target),
        out=tmp / name / "findings.json",
        tools=[t[0] for t in tools],
        fail_on=fail_on,
        baseline=baseline,
    )
    res = run_cli(opts, FakeRunner(), {"tools", "fail_on"}, static_tools=tools)
    return res, json.loads(opts.out.read_text())


def base_from(
    tmp: Path,
    findings: list[Finding],
    status: str = "ran",
    tool: str = "semgrep",
    kind: str = "sast",
) -> Baseline:
    scan_with(tmp, "run-base", findings, status=status, fail_on="never", tool=tool, kind=kind)
    return load_baseline(str(tmp / "run-base" / "findings.json"), tmp)


# criterion 1
def test_same_findings_as_the_base_exit_0_and_one_more_exits_1(tmp_path: Path) -> None:
    both = [finding("a"), finding("b")]
    base = base_from(tmp_path, both)
    res, out = scan_with(tmp_path, "pr1", both, base)
    assert res.code == 0 and out["run"]["exit_code"] == 0
    assert out["run"]["baseline"]["introduced"] == 0
    base_a = base_from(tmp_path, [finding("a")])
    res, out = scan_with(tmp_path, "pr2", both, base_a)
    assert res.code == 1 and out["run"]["baseline"]["introduced"] == 1


# criterion 2
def test_introduced_id_absent_from_the_live_base(tmp_path: Path) -> None:
    rejected_base = doc([jf("a", state="rejected")])
    assert introduced(rejected_base, doc([jf("a")])).ids == {fid("a")}
    live_base = doc([jf("a")])
    assert introduced(live_base, doc([jf("a", state="rejected")])).ids == frozenset()


# criterion 3
@pytest.mark.parametrize(
    ("before", "after", "counts"),
    [("medium", "high", True), ("high", "medium", False), ("high", "high", False)],
)
def test_severity_rise_is_introduced_and_a_drop_or_tie_is_not(
    before: str, after: str, counts: bool
) -> None:
    got = introduced(doc([jf("a", before)]), doc([jf("a", after)])).ids
    assert (fid("a") in got) is counts


def test_severity_rise_blocks_a_scan_with_fail_on_high(tmp_path: Path) -> None:
    base = base_from(tmp_path, [finding("a", "medium")])
    res, out = scan_with(tmp_path, "pr", [finding("a", "high")], base)
    assert res.code == 1 and out["run"]["baseline"]["introduced"] == 1


# criterion 4
def test_secret_that_became_confirmed_is_introduced_and_blocks() -> None:
    needs = jf("s", "low", "needs_validation", "secret", "trufflehog")
    sure = jf("s", "low", "confirmed", "secret", "trufflehog")
    assert introduced(doc([needs]), doc([sure])).ids == {fid("s")}
    assert introduced(doc([sure]), doc([sure])).ids == frozenset()


def test_confirmed_secret_blocks_the_scan(tmp_path: Path) -> None:
    base = base_from(
        tmp_path,
        [finding("s", "low", "needs_validation", "secret", "trufflehog")],
        tool="trufflehog", kind="secret",
    )  # fmt: skip
    now = [finding("s", "low", "confirmed", "secret", "trufflehog")]
    res, out = scan_with(tmp_path, "pr", now, base, tool="trufflehog", kind="secret")
    assert res.code == 1 and "1 verified credential(s)" in out["run"]["exit_reason"]


# criterion 5
def test_the_threshold_never_and_gate_decide_apply_only_to_the_introduced(tmp_path: Path) -> None:
    base = base_from(tmp_path, [finding("a", "critical")])
    now = [finding("a", "critical"), finding("n", "low")]
    assert scan_with(tmp_path, "p1", now, base, fail_on="high")[0].code == 0
    assert scan_with(tmp_path, "p2", now, base, fail_on="low")[0].code == 1
    assert scan_with(tmp_path, "p3", now, base, fail_on="never")[0].code == 0


# criterion 6
def test_failure_reason_and_run_baseline_shape(tmp_path: Path) -> None:
    base = base_from(tmp_path, [finding("a")])
    _, out = scan_with(tmp_path, "pr", [finding("a"), finding("b"), finding("c")], base)
    assert out["run"]["exit_reason"] == (
        "gate failed (new-only vs run-base): 2 new finding(s) at or above high"
    )
    assert out["run"]["baseline"] == {
        "id": "run-base",
        "commit": None,
        "introduced": 2,
        "new_ids": [fid("b"), fid("c")],
        "moved": 0,  # grounding S5, criterion 53: the count of findings recognised by snippet_fp
    }
    assert "/" not in out["run"]["baseline"]["id"]


# criterion 7
def test_a_failed_tool_keeps_exit_3_and_a_blocking_introduced_gives_1(tmp_path: Path) -> None:
    base = base_from(tmp_path, [finding("a")])
    res, out = scan_with(tmp_path, "p1", [finding("a")], base, trivy_fails=True)
    assert res.code == 3 and out["run"]["exit_code"] == 3
    res, out = scan_with(tmp_path, "p2", [finding("a"), finding("b")], base, trivy_fails=True)
    assert res.code == 1 and "also incomplete: trivy failed" in out["run"]["exit_reason"]


# criterion 8
def test_findings_of_a_tool_the_base_could_not_run_count_as_new(tmp_path: Path) -> None:
    base = base_from(tmp_path, [], status="failed")
    now = [finding("a"), finding("b"), finding("c")]
    res, out = scan_with(tmp_path, "pr", now, base)
    assert out["run"]["baseline"]["introduced"] == 3 and res.code == 1
    assert "baseline incomplete: semgrep; their findings count as new" in res.err
    # a base that covered it and found nothing: the same findings are new by id, no warning
    clean = base_from(tmp_path, [])
    res, _ = scan_with(tmp_path, "pr2", now, clean)
    assert "baseline incomplete" not in res.err


def test_a_tool_skipped_in_the_base_but_not_run_there_is_not_a_gap_when_it_also_ran() -> None:
    base = doc([], [
        {"tool": "semgrep", "kind": "sast", "status": "skipped", "reason": "x"},
        {"tool": "trivy", "kind": "sca", "status": "ran", "reason": None},
    ])  # fmt: skip
    now = doc([jf("a"), jf("t", kind="sca", tool="trivy")], [
        {"tool": "semgrep", "kind": "sast", "status": "ran", "reason": None},
        {"tool": "trivy", "kind": "sca", "status": "ran", "reason": None},
    ])  # fmt: skip
    got = introduced(base, now)
    assert got.incomplete == ("semgrep",)
    assert got.ids == {fid("a"), fid("t")}  # `t` is new by id, `a` by the gap


# criterion 9
def test_unreadable_baselines_exit_2_before_any_scan(tmp_path: Path) -> None:
    target = tmp_path / "t"
    target.mkdir()
    bad = tmp_path / "bad.json"
    bad.write_text("{not json")
    notdoc = tmp_path / "notdoc.json"
    notdoc.write_text('{"hello": 1}')
    for arg in ("2026-01-01T00-00-00Z", str(bad), str(notdoc), str(tmp_path / "nope.json")):
        result = CliRunner().invoke(app, ["scan", str(target), "--baseline", arg])
        assert result.exit_code == 2, arg
        assert not (target / ".assay").exists(), "no run folder, so no findings.json"


# criterion 10
def test_the_hunt_gate_uses_the_same_baseline(tmp_path: Path) -> None:
    opts = options(str(make_target(tmp_path)), tmp_path)
    base_doc = doc([{**jf("a", "medium"), "id": "aaaaaaaaaaaaaaaa"}])
    # semgrep_medium of the h4 harness finds id aaaa..., medium: nothing new in the scan, and the
    # reproduced high of the hunter is the introduced one
    opts.baseline = Baseline("run-base", base_doc)
    docker = PocDocker(poc_when_up)
    deps, _ = deps_for(docker, report_all(args()))
    code, _, _ = run_hunt_scan(opts, docker, deps)
    out = json.loads(opts.out.read_text())
    assert code == 1 and out["run"]["exit_code"] == 1
    assert out["run"]["exit_reason"].startswith("gate failed (new-only vs run-base): 1 new")
    assert out["run"]["baseline"]["introduced"] == 1
    assert HuntFlags().baseline is None


def test_gate_verdict_without_baseline_is_unchanged() -> None:
    document = {**doc([jf("a", "high")]), "run": {}}
    assert gate_verdict(document, "high").reason == "gate failed: 1 finding(s) at or above high"
    assert "baseline" not in document["run"]


# criterion 11
def test_without_baseline_the_document_is_what_it_was(tmp_path: Path) -> None:
    res, out = scan_with(tmp_path, "pr", [finding("a"), finding("b")])
    assert res.code == 1 and "baseline" not in out["run"]
    assert out["run"]["exit_reason"] == "gate failed: 2 finding(s) at or above high"


# criterion 12
def test_findings_are_all_kept_and_introduced_equals_entered_plus_raised(tmp_path: Path) -> None:
    base = base_from(tmp_path, [finding("a", "medium"), finding("b", "high"), finding("c", "high")])
    now = [finding("a", "high"), finding("b", "medium"), finding("c", "high"), finding("n", "low")]
    _, out = scan_with(tmp_path, "pr", now, base)
    validate(out)
    assert len(out["findings"]) == 4, "nothing is filtered from findings.json"
    diff = diff_documents(base.document, read_document(tmp_path / "pr" / "findings.json"))
    raised = [c["id"] for c in diff["changed"] if c["to"] != c["from"] and
              ["info", "low", "medium", "high", "critical"].index(c["to"])
              > ["info", "low", "medium", "high", "critical"].index(c["from"])]  # fmt: skip
    expected = {f["id"] for f in diff["entered"]} | set(raised)
    assert expected == {fid("a"), fid("n")}
    assert out["run"]["baseline"]["introduced"] == len(expected)
    assert introduced(base.document, out).ids == expected
