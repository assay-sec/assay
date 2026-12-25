"""pr-feedback fix pass (review P1-P6 and the cheap info items). No network, no Docker."""

from __future__ import annotations

import io
import json
import os
from datetime import datetime
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

import assay.cli_pr as cli_pr
from assay import pr_comment
from assay.cli import run_scan
from assay.config import ScanOptions
from assay.gate import Baseline
from assay.hunt.candidate import Candidate
from assay.hunt.run import gate_verdict, write_result
from assay.output import validate
from assay.redact import mask_secrets
from assay.runs import load_baseline
from assay.scan import Deps
from tests.conftest import FakeRunner
from tests.test_pf_s1 import base_from, doc, fid, finding, jf, scan_with
from tests.test_pf_s2 import BASE_ID, RUN_ID, comment, pair, write_run
from tests.test_pf_s3 import run_step
from tests.test_sc_s5 import Env, deps_with, load, sc_finding, triage_ledger, verdict_script


# P1: a re-gate of a new-only document keeps the new-only gate
def test_regate_of_a_baseline_document_stays_new_only(tmp_path: Path) -> None:
    base = base_from(tmp_path, [finding("a"), finding("b")])
    res, out = scan_with(tmp_path, "pr", [finding("a"), finding("b")], base)
    assert res.code == 0 and out["run"]["baseline"]["new_ids"] == []
    verdict = gate_verdict(out, "high")  # what `assay hunt <file>` and the web triage task call
    assert verdict.code == 0 and verdict.reason.startswith("gate passed (new-only vs run-base)")
    assert out["run"]["baseline"]["introduced"] == 0


def test_regate_blocks_on_the_recorded_introduced_ids(tmp_path: Path) -> None:
    base = base_from(tmp_path, [finding("a")])
    res, out = scan_with(tmp_path, "pr", [finding("a"), finding("b")], base)
    assert res.code == 1 and out["run"]["baseline"]["new_ids"] == [fid("b")]
    verdict = gate_verdict(out, "high")
    assert verdict.code == 1 and "(new-only vs run-base): 1 new finding(s)" in verdict.reason
    assert out["run"]["baseline"]["introduced"] == 1
    validate(out)


def test_regate_without_recorded_ids_falls_back_to_the_whole_run() -> None:
    document = {**doc([jf("a")]), "run": {"baseline": {"id": "b", "commit": None, "introduced": 0}}}
    assert gate_verdict(document, "high").code == 1  # an older document: nothing else to go on


def test_a_finding_the_hunt_adds_is_introduced(tmp_path: Path) -> None:
    base = base_from(tmp_path, [finding("a")])
    _, out = scan_with(tmp_path, "pr", [finding("a")], base)
    cand = Candidate(fid("z"), "new hole", "sast", "high", "CWE-79", {"path": "z.js"}, "d", "poc")
    prepared = SimpleNamespace(document=out, out=tmp_path / "hunted.json")
    code, reason = write_result(
        prepared,
        {"tool": "hunter", "kind": "hunt", "status": "ran", "reason": None},
        "high",
        SimpleNamespace(walk=lambda d: d),
        datetime(2026, 1, 1),
        [(cand, "poc.sh")],
    )
    assert code == 1 and "new-only vs run-base" in reason
    saved = json.loads(prepared.out.read_text())
    assert saved["run"]["baseline"]["new_ids"] == [fid("z")]
    assert saved["run"]["exit_code"] == 1


def test_triage_with_a_baseline_keeps_the_new_only_gate(tmp_path: Path) -> None:
    env = Env(tmp_path)
    same = sc_finding(severity="medium")
    base = Baseline("run-base", doc([same.to_json()]))

    def fake(_ctx: Any) -> Any:
        from assay.tools.base import ToolRun

        return ToolRun("supply-chain", ["supply-chain"], findings=[same])

    opts = ScanOptions(
        target=str(env.target),
        out=env.out,
        tools=["supply-chain"],
        fail_on="medium",
        baseline=base,
    )
    from assay.hunt.run import HuntFlags

    code = run_scan(
        opts,
        {"tools", "fail_on"},
        Deps(
            runner=FakeRunner(),
            static_tools=[("supply-chain", ["supply-chain"], fake)],
            cache_dir=env.cache,
        ),
        stdout=io.StringIO(),
        stderr=io.StringIO(),
        triage=HuntFlags(),
        triage_deps=deps_with(verdict_script),
    )
    document = load(env.out)
    assert code == 0 and triage_ledger(document)["status"] == "ran"
    assert document["run"]["exit_reason"].startswith("gate passed (new-only vs run-base)")


# P3
def test_a_bare_or_relative_baseline_gets_the_folder_name(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    base_from(tmp_path, [finding("a")])
    folder = tmp_path / "run-base"
    monkeypatch.chdir(folder)
    assert load_baseline("findings.json", folder).id == "run-base"
    assert load_baseline("../run-base/findings.json", folder).id == "run-base"
    monkeypatch.chdir(folder / "..")
    assert load_baseline("run-base/findings.json", folder).id == "run-base"


# P4
@pytest.mark.parametrize("bad", ["x\ncomment=/etc/passwd", "a\n..", "a\rb", "a\tb", "a\x1bb"])
def test_control_characters_in_a_path_input_are_rejected(tmp_path: Path, bad: str) -> None:
    proc, calls, out = run_step(tmp_path, "scan", {"ASSAY_COMMENT_FILE": bad})
    assert proc.returncode == 2 and calls == []
    assert "must be a relative path inside the workspace" in proc.stdout + proc.stderr
    assert "exit-code=2" in out


# P2
def test_the_workflow_scans_the_base_from_a_real_clone_and_does_not_hide_failures() -> None:
    page = (
        Path(__file__).resolve().parent.parent / "docs/integrations/github-actions.md"
    ).read_text()
    start = page.index("name: pr-feedback")
    block = page[start : page.index("```", start)]
    assert 'git worktree add "' not in block
    assert 'git clone --quiet --no-hardlinks "$GITHUB_WORKSPACE" "$RUNNER_TEMP/base"' in block
    assert 'checkout --quiet "$BASE_SHA"' in block
    assert "|| true" not in block
    assert 'if [ "$code" -ne 0 ] && [ "$code" -ne 3 ]' in block
    assert block.index("git clone") < block.index("docker run") < block.index("cp ")


# P5
def test_default_and_limits_are_pinned() -> None:
    assert pr_comment.DEFAULT_MAX_CHARS == 60_000 and pr_comment.MAX_MAX_CHARS == 65_536
    assert pr_comment.REASON_CUT == 200
    assert cli_pr.DEFAULT_MAX_CHARS == 60_000


def test_a_truncated_comment_cuts_the_reason_at_200_characters(tmp_path: Path) -> None:
    many = []
    for i in range(200):
        f = jf("a")
        f["id"] = f"{i:016x}"
        many.append(f)
    pair(tmp_path, [], many, exit_code=1, exit_reason="r" * 400)
    out = comment(tmp_path, "--max-chars", "1000").output
    line = next(ln for ln in out.splitlines() if ln.startswith("`rrr"))
    assert len(line) == 202 and line.endswith("...`")


def _compared_model() -> dict[str, Any]:
    fixed = []
    for i in range(10):
        f = jf("f")
        f["id"], f["title"] = f"{i:016x}", f"fixed {i} " + "t" * 60
        fixed.append(f)
    base = Baseline("b", doc([*fixed, jf("a", "medium")]))
    return pr_comment.build("r", doc([jf("a", "high"), jf("n")]), base, 10**9)


def test_fit_keeps_a_comment_that_is_exactly_max_chars_long() -> None:
    model = _compared_model()
    exact = len(pr_comment.render(model))
    assert pr_comment.fit(model, exact) is model
    assert pr_comment.fit(model, exact - 1)["truncated"] is True


def test_fit_stops_dropping_as_soon_as_the_comment_fits_exactly() -> None:
    model = _compared_model()
    once = pr_comment.fit(model, len(pr_comment.render(model)) - 1)
    assert once["omitted"] == ["Fixed"]
    assert pr_comment.fit(model, len(pr_comment.render(once))) == once


@pytest.mark.parametrize(
    "token",
    [
        "ghs_" + "a" * 36,
        "ghr_" + "b" * 36,
        "gho_" + "c" * 36,
        "ghu_" + "d" * 36,
        "github_pat_" + "A" * 22,
    ],
)
def test_github_token_prefixes_and_the_pat_minimum_are_masked(token: str) -> None:
    assert token not in mask_secrets(f"leaked {token} here")


def test_the_comment_file_is_written_through_os_replace(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    pair(tmp_path, [], [jf("a")])
    seen: list[tuple[str, str]] = []
    real = os.replace
    monkeypatch.setattr(
        cli_pr.os, "replace", lambda a, b: (seen.append((str(a), str(b))), real(a, b))[1]
    )
    target = tmp_path / "c.md"
    assert comment(tmp_path, "--out", str(target)).exit_code == 0
    assert seen == [(str(tmp_path / ".c.md.tmp"), str(target))]
    assert not (tmp_path / ".c.md.tmp").exists()


# P6: the gap clause is not redundant: a failed base tool that still emitted a finding
def test_a_finding_the_failed_base_tool_already_held_is_still_introduced() -> None:
    from assay.gate import introduced

    base = doc([jf("a")], [{"tool": "semgrep", "kind": "sast", "status": "failed", "reason": "x"}])
    now = doc([jf("a")])
    assert introduced(base, now).ids == {fid("a")}


# info: bidi controls and the two baseline messages
def test_bidi_controls_are_removed_from_the_spans(tmp_path: Path) -> None:
    f = jf("a")
    f["title"] = "safe‮evil⁦x‏"
    pair(tmp_path, [], [f])
    out = comment(tmp_path).output
    assert "safeevilx" in out
    assert not any(c in out for c in "‮⁦‏")


def test_a_baseline_document_rendered_without_a_base_does_not_say_none_was_given(
    tmp_path: Path,
) -> None:
    write_run(
        tmp_path,
        RUN_ID,
        doc([jf("a")]),
        baseline={"id": BASE_ID, "commit": None, "introduced": 0},
    )
    out = comment(tmp_path, base=None).output
    assert "No baseline given" not in out and "pass --baseline" in out
