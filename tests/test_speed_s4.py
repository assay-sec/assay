"""scan-speed S4: opt-in incremental scan (criteria 26-28)."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path
from typing import Any

import pytest

from assay import __version__
from assay.config import ScanOptions
from assay.runs import load_baseline
from assay.speed.incremental import MAX_FILES, decide
from tests.conftest import FakeRunner, fixture, run_cli
from tests.test_s3_sast import semgrep_handler

BASE = "a" * 40
OPTS = {"tools": ["semgrep"], "history": True, "semgrep_rulesets": ["p/default"]}


def doc(**kw: Any) -> dict[str, Any]:
    d: dict[str, Any] = {
        "target": {"commit": BASE},
        "run": {"assay_version": __version__, "options": dict(OPTS)},
        "tools": [{"name": "semgrep", "version": "1.176.0"}],
    }
    d.update(kw)
    return d


def go(changed: Any = ("src/a.py",), **kw: Any):
    args: dict[str, Any] = dict(
        base_doc=doc(),
        head="b" * 40,
        ancestor=True,
        changed=None if changed is None else list(changed),
        current_options=dict(OPTS),
        assay_version=__version__,
        engine_versions={"semgrep": "1.176.0"},
    )
    args.update(kw)
    return decide(**args)


def test_c26_changed_files_make_it_active():
    d = go(changed=["src/b.py", "src/a.py"])
    assert d.active and d.files == ("src/a.py", "src/b.py") and d.base == BASE
    assert d.to_json() == {
        "active": True,
        "base": BASE,
        "files": 2,
        "paths": ["src/a.py", "src/b.py"],
    }


@pytest.mark.parametrize(
    ("override", "fragment"),
    [
        ({"base_doc": doc(target={})}, "no commit"),
        ({"head": None}, "no commit"),
        ({"ancestor": False}, "not an ancestor"),  # criterion 28: history rewrite
        ({"ancestor": None}, "not an ancestor"),  # criterion 28: unreadable
        ({"assay_version": "0.0.0"}, "Assay changed version"),
        ({"engine_versions": {"semgrep": "1.177.0"}}, "semgrep changed version"),
        ({"current_options": {**OPTS, "semgrep_rulesets": ["p/ci"]}}, "semgrep_rulesets"),
        ({"current_options": {**OPTS, "tools": ["semgrep", "codeql"]}}, "`tools`"),
        ({"changed": None}, "could not be listed"),
        ({"changed": []}, "no file changed"),
        ({"changed": ["a.py", "pkg/assay.yaml"]}, "configuration changed"),
        ({"changed": [".semgrepignore"]}, "configuration changed"),
        ({"changed": ["a[1].py"]}, "glob characters"),
        ({"changed": [f"f{i}.py" for i in range(MAX_FILES + 1)]}, "more than"),
    ],
)
def test_c28_unsafe_cases_run_in_full_and_say_why(override: dict[str, Any], fragment: str):
    d = go(**override)
    assert not d.active and fragment in d.reason and d.files == ()


def test_c28_exactly_max_files_is_still_incremental():
    assert go(changed=[f"f{i}.py" for i in range(MAX_FILES)]).active


# -- end to end with a real git repository ---------------------------------------------------------


def git(repo: Path, *args: str) -> str:
    env = {"GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@t", "GIT_COMMITTER_NAME": "t",
           "GIT_COMMITTER_EMAIL": "t@t", "PATH": "/usr/bin:/bin:/opt/homebrew/bin:/usr/local/bin",
           "HOME": str(repo)}  # fmt: skip
    return subprocess.run(
        ["git", "-C", str(repo), *args], check=True, capture_output=True, text=True, env=env
    ).stdout


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    r = tmp_path / "r"
    r.mkdir()
    git(r, "init", "-q", "-b", "main")
    (r / "a.py").write_text("x = 1\n")
    (r / "b.py").write_text("y = 1\n")
    git(r, "add", "-A")
    git(r, "commit", "-q", "-m", "one")
    return r


def semgrep_includes(runner: FakeRunner) -> list[list[str]]:
    return [
        [a for i, a in enumerate(c) if c[i - 1] == "--include"]
        for c in runner.calls
        if c[0] == "semgrep" and "--include" in c
    ]


def scan(repo: Path, tmp: Path, name: str, **kw: Any) -> tuple[FakeRunner, dict[str, Any], Any]:
    runner = FakeRunner({"semgrep": semgrep_handler(fixture("semgrep", "p-default.json"))})
    out = tmp / f"{name}.json"
    opts = ScanOptions(target=str(repo), out=out, tools=["semgrep"], no_cache=True, **kw)
    result = run_cli(opts, runner)
    return runner, json.loads(out.read_text()), result


def test_c26_c27_semgrep_reads_only_changed_files(repo: Path, tmp_path: Path, capfd):
    scan(repo, tmp_path, "first")
    (repo / "b.py").write_text("y = 2\n")
    git(repo, "add", "-A")
    git(repo, "commit", "-q", "-m", "two")
    (repo / "c.py").write_text("z = 1\n")  # untracked files count as changed
    base = load_baseline(str(tmp_path / "first.json"), repo)
    # the baseline names the first commit
    assert base.document["target"]["commit"]
    runner, doc2, _ = scan(repo, tmp_path, "second", baseline=base, incremental=True)
    assert semgrep_includes(runner)[0] == ["b.py", "c.py"]
    speed = doc2["run"]["speed"]
    assert speed["incremental"] is True
    assert speed["incremental_detail"]["files"] == 2
    err = capfd.readouterr().err
    assert "cross-file findings outside those files were not re-checked" in err


def test_c27_default_scan_is_never_incremental(repo: Path, tmp_path: Path):
    scan(repo, tmp_path, "first")
    (repo / "b.py").write_text("y = 2\n")
    base = load_baseline(str(tmp_path / "first.json"), repo)
    runner, doc2, _ = scan(repo, tmp_path, "second", baseline=base)
    assert "incremental" not in doc2["run"]["speed"]
    assert semgrep_includes(runner) == []


def test_c28_nothing_changed_runs_in_full_with_the_reason(repo: Path, tmp_path: Path, capfd):
    scan(repo, tmp_path, "first")
    base = load_baseline(str(tmp_path / "first.json"), repo)
    runner, doc2, _ = scan(repo, tmp_path, "second", baseline=base, incremental=True)
    assert semgrep_includes(runner) == []
    detail = doc2["run"]["speed"]["incremental_detail"]
    assert doc2["run"]["speed"]["incremental"] is False
    assert detail["active"] is False and "no file changed" in detail["reason"]
    assert "running a full scan" in capfd.readouterr().err


def test_c26_incremental_without_baseline_is_a_usage_error(tmp_path: Path):
    from typer.testing import CliRunner

    from assay.cli import app

    res = CliRunner().invoke(app, ["scan", str(tmp_path), "--incremental"])
    assert res.exit_code == 2
