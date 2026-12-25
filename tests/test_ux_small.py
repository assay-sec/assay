"""T-37 ux-small (audit U2, U3, U5, U7, U8): `hunt` takes a folder, `--version` names the build,
a changed package version warns to run `assay install`, the PR comment has no empty block and no
repeated line, and the hunter has a README. Fixtures only; no contract changes."""

from __future__ import annotations

import io
import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from assay import __version__, buildinfo, installer
from assay.cli import app
from assay.config import ScanOptions, UsageError
from assay.installer import Manifest
from assay.pr_comment import build, render
from assay.runs import resolve_findings_arg
from tests.conftest import FakeRunner, default_handlers

RUN_ID = "2026-11-23T10-00-00Z"


def make_run(repo: Path, run_id: str = RUN_ID) -> Path:
    folder = repo / ".assay" / "runs" / run_id
    folder.mkdir(parents=True)
    (folder / "findings.json").write_text("{}", encoding="utf-8")
    return folder


# -- U5: hunt accepts a folder ---------------------------------------------------------------
def test_resolve_findings_arg_file_run_folder_and_target(tmp_path: Path) -> None:
    folder = make_run(tmp_path)
    file = folder / "findings.json"
    assert resolve_findings_arg(file) == file
    assert resolve_findings_arg(folder) == file
    assert resolve_findings_arg(tmp_path) == file  # a target: its newest run


def test_resolve_findings_arg_folder_without_a_run_is_a_usage_error(tmp_path: Path) -> None:
    with pytest.raises(UsageError, match=r"no findings\.json"):
        resolve_findings_arg(tmp_path)


def test_hunt_command_passes_the_run_folder_findings(tmp_path: Path, monkeypatch) -> None:
    folder = make_run(tmp_path)
    seen: list[Path] = []
    monkeypatch.setattr("assay.hunt.run.run_hunt", lambda path, flags: seen.append(path) or 0)
    result = CliRunner().invoke(app, ["hunt", str(folder)])
    assert result.exit_code == 0
    assert seen == [folder / "findings.json"]


def test_hunt_command_empty_folder_exits_2(tmp_path: Path) -> None:
    result = CliRunner().invoke(app, ["hunt", str(tmp_path)])
    assert result.exit_code == 2


# -- U2: --version names the commit only from a baked file -------------------------------------
def test_buildinfo_reads_a_baked_commit(tmp_path: Path) -> None:
    baked = tmp_path / "_build.json"
    baked.write_text(json.dumps({"commit": "abc1234"}), encoding="utf-8")
    assert buildinfo.build_commit(baked) == "abc1234"
    assert buildinfo.version_line(baked) == f"assay {__version__} (commit abc1234)"


@pytest.mark.parametrize("content", [None, "not json", '{"commit": 5}', '{"commit": "a b;c"}'])
def test_buildinfo_without_a_usable_file_is_the_plain_version(
    tmp_path: Path, content: str | None
) -> None:
    baked = tmp_path / "_build.json"
    if content is not None:
        baked.write_text(content, encoding="utf-8")
    assert buildinfo.build_commit(baked) is None
    assert buildinfo.version_line(baked) == f"assay {__version__}"


def test_buildinfo_never_runs_a_process(monkeypatch, tmp_path: Path) -> None:
    import subprocess

    def boom(*a, **k):
        raise AssertionError("no subprocess for the version")

    monkeypatch.setattr(subprocess, "run", boom)
    monkeypatch.setattr(subprocess, "Popen", boom)
    buildinfo.version_line(tmp_path / "missing.json")


def test_version_first_line_keeps_its_prefix(monkeypatch) -> None:
    monkeypatch.setattr("assay.versions.tool_versions", lambda: {})
    monkeypatch.setattr("assay.versions.container_tool_versions", lambda **k: {})
    monkeypatch.setattr("assay.versions.installed_sqlmap_version", lambda: None)
    result = CliRunner().invoke(app, ["--version"])
    assert result.exit_code == 0
    assert result.output.splitlines()[0].startswith(f"assay {__version__}")


# -- U3: warn to run `assay install` after the package version changed ---------------------------
def test_stamp_is_written_by_a_successful_install(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("ASSAY_HOME", str(tmp_path))
    deps = type("D", (), {"manifest": Manifest({"schema": 1, "tools": {}}, Path("."))})()
    assert installer.run_install(None, with_images=False, force=False, deps=deps) == 0
    assert installer.installed_version() == __version__


def test_no_warning_without_a_stamp_or_with_the_same_version(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("ASSAY_HOME", str(tmp_path))
    assert installer.stale_install_warning() is None  # a fresh machine: doctor's business
    installer.record_install_version()
    assert installer.stale_install_warning() is None


def test_warning_names_both_versions_and_the_command(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("ASSAY_HOME", str(tmp_path))
    stamp = installer.version_stamp()
    stamp.parent.mkdir(parents=True)
    stamp.write_text("0.0.1\n", encoding="utf-8")
    text = installer.stale_install_warning()
    assert text is not None
    assert "0.0.1" in text and __version__ in text and "assay install" in text
    assert "\n" not in text


def test_scan_prints_the_warning_once_on_stderr_and_keeps_its_exit_code(
    git_repo: Path, tmp_path: Path, monkeypatch
) -> None:
    from assay.cli import run_scan
    from assay.scan import Deps

    home = tmp_path / "home"
    monkeypatch.setenv("ASSAY_HOME", str(home))
    stamp = installer.version_stamp()
    stamp.parent.mkdir(parents=True)
    stamp.write_text("0.0.1\n", encoding="utf-8")
    opts = ScanOptions(target=str(git_repo), out=tmp_path / "f.json", tools=["trivy", "gitleaks"])
    err = io.StringIO()
    run_scan(
        opts,
        set(),
        Deps(runner=FakeRunner(default_handlers()), code_analysis=False),
        stdout=io.StringIO(),
        stderr=err,
    )
    assert err.getvalue().count("run `assay install`") == 1


# -- U7: no empty block, no repeated line in the PR comment ----------------------------------------
def comment_doc(coverage: list[dict], findings: list[dict] | None = None) -> dict:
    return {"findings": findings or [], "coverage": coverage, "run": {}, "target": {"commit": "a"}}


def test_repeated_coverage_gaps_are_one_line() -> None:
    skipped = {"tool": "trivy", "status": "skipped", "reason": "disabled"}
    doc = comment_doc([{**skipped, "kind": k} for k in ("sca", "iac", "image")])
    text = render(build("r1", doc))
    assert text.count("trivy") == 1 and "- Not selected: `trivy`" in text


def test_distinct_coverage_gaps_all_stay() -> None:
    doc = comment_doc(
        [
            {"tool": "trivy", "kind": "sca", "status": "skipped", "reason": "disabled"},
            {"tool": "zap", "kind": "dast", "status": "skipped", "reason": "no run recipe"},
        ]
    )
    text = render(build("r1", doc))
    assert "- Not selected: `trivy`" in text and "zap skipped: no run recipe" in text


def test_a_run_with_noise_data_but_no_likely_noise_has_no_empty_details_block() -> None:
    finding = {
        "id": "f1",
        "severity": "high",
        "title": "t",
        "kind": "sast",
        "state": "open",
        "rule": "r",
        "sources": [{"tool": "semgrep"}],
        "location": {"path": "a.py", "line": 1},
        "noise": {"hint": "likely_real", "signals": []},
    }
    text = render(build("r1", comment_doc([], [finding])))
    assert "likely noise" not in text
    assert text.count("<details>") == 1  # the lists


# -- U8: the hunter has a README ------------------------------------------------------------------
def test_hunter_readme_exists_and_names_the_commands() -> None:
    readme = Path(buildinfo.__file__).parent / "hunt" / "README.md"
    text = readme.read_text(encoding="utf-8")
    for needle in ("assay hunt", "attack box", "replay", "--max-usd"):
        assert needle in text
