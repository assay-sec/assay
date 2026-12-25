"""Opengrep (criteria 10-11): a pull request head cannot hide findings from Opengrep."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from assay.config import ScanOptions
from assay.gate import Baseline
from assay.globalconfig import GlobalConfig
from assay.runner import Outcome
from assay.tools import opengrep, semgrep
from tests.conftest import FakeRunner, git, run_cli
from tests.test_hct_s1 import base


def test_flags_only_when_hardened(tmp_path: Path) -> None:
    rules = tmp_path / "opengrep-rules-abc1234"
    assert "--disable-nosem" not in opengrep.argv(rules, None, False, True)
    assert opengrep.IGNORE_FLAG not in opengrep.argv(rules, None, False, True)
    hard = opengrep.argv(rules, None, True, False)
    assert "--disable-nosem" in hard and opengrep.IGNORE_FLAG not in hard
    both = opengrep.argv(rules, None, True, True)
    assert "--disable-nosem" in both and opengrep.IGNORE_FLAG in both


def test_the_internal_flag_is_allowed_only_on_the_pinned_version() -> None:
    pinned = opengrep.pinned_version()
    assert pinned == "1.33.1"

    def runner(version: str) -> FakeRunner:
        return FakeRunner({"opengrep": lambda argv: Outcome(0, version + "\n")})

    assert opengrep.ignore_flag_allowed(runner(pinned))
    assert not opengrep.ignore_flag_allowed(runner("1.99.0"))
    assert not opengrep.ignore_flag_allowed(FakeRunner())


def baseline_scan(tmp_path: Path, versions: dict[str, str], tools: list[str]):
    repo = tmp_path / "repo"
    repo.mkdir(parents=True)
    (repo / ".semgrepignore").write_text("*\n")
    git(repo, "init", "-q")
    git(repo, "add", "-A")
    git(repo, "commit", "-qm", "c")

    def handler(name: str):
        def handle(argv: list[str]) -> Outcome:
            if argv[1] == "--version":
                return Outcome(0, versions[name] + "\n")
            return Outcome(0, json.dumps({"results": [], "errors": []}))

        return handle

    runner = FakeRunner({name: handler(name) for name in versions})
    opts = ScanOptions(
        target=str(repo),
        tools=tools,
        out=tmp_path / "f.json",
        history=False,
        baseline=Baseline("b", base("high", tools)),
    )
    run_cli(opts, runner, global_config=GlobalConfig())
    doc = json.loads((tmp_path / "f.json").read_text())
    return runner, doc["run"]["repo_config"]["tool_files"]["files"]


@pytest.fixture(autouse=True)
def rules_installed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    root = tmp_path / "rules" / "opengrep-rules-abc1234"
    (root / "python").mkdir(parents=True)
    monkeypatch.setattr(opengrep, "rules_root", lambda: root)


def test_scan_passes_both_flags_on_the_pinned_version(tmp_path: Path) -> None:
    runner, files = baseline_scan(tmp_path, {"opengrep": "1.33.1"}, ["opengrep"])
    scans = [c for c in runner.calls if c[:2] == ["opengrep", "scan"]]
    assert scans and all("--disable-nosem" in c and opengrep.IGNORE_FLAG in c for c in scans)
    assert [(f["path"], f["state"]) for f in files] == [(".semgrepignore", "neutralized")]


def test_scan_keeps_the_file_active_on_another_version(tmp_path: Path) -> None:
    runner, files = baseline_scan(tmp_path, {"opengrep": "1.99.0"}, ["opengrep"])
    scans = [c for c in runner.calls if c[:2] == ["opengrep", "scan"]]
    assert scans and all("--disable-nosem" in c for c in scans)
    assert not any(opengrep.IGNORE_FLAG in c for c in scans)
    assert [(f["path"], f["state"]) for f in files] == [(".semgrepignore", "active")]


def test_the_file_is_neutralized_only_when_every_reader_has_its_flag(tmp_path: Path) -> None:
    pinned = semgrep.pinned_version()
    assert pinned
    _, files = baseline_scan(
        tmp_path, {"semgrep": pinned, "opengrep": "1.33.1"}, ["semgrep", "opengrep"]
    )
    assert [f["state"] for f in files] == ["neutralized"]


def test_one_reader_without_its_flag_leaves_it_active(tmp_path: Path) -> None:
    pinned = semgrep.pinned_version()
    assert pinned
    _, files = baseline_scan(
        tmp_path / "a", {"semgrep": pinned, "opengrep": "1.99.0"}, ["semgrep", "opengrep"]
    )
    assert [f["state"] for f in files] == ["active"]
    _, files = baseline_scan(
        tmp_path / "b", {"semgrep": "1.0.0", "opengrep": "1.33.1"}, ["semgrep", "opengrep"]
    )
    assert [f["state"] for f in files] == ["active"]
