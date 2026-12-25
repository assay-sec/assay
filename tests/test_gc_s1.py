"""global-config S1 (criteria 1-5): ~/.assay/config.yaml and the merge. Every test runs with
`ASSAY_HOME` in a tmp dir (conftest)."""

from __future__ import annotations

import json
import os
import stat
from pathlib import Path

import pytest
from typer.testing import CliRunner

from assay.cli import app
from assay.config import FileConfig, ScanOptions, UsageError
from assay.globalconfig import effective_config, hunt_for, load_global
from assay.home import assay_home, write_private
from tests.conftest import FakeRunner, default_handlers, run_cli

GLOBAL_HUNT = "hunt:\n  driver: claude-code\n  model: m\n  max_minutes: 5\n  max_steps: 9\n"


def write_global(home: Path, text: str) -> Path:
    home.mkdir(parents=True, exist_ok=True)
    path = home / "config.yaml"
    path.write_text(text, encoding="utf-8")
    return path


def settings(repo_cfg: FileConfig | None, flag_usd: float | None):
    from assay.hunt.settings import resolve_hunt

    return resolve_hunt(hunt_for(repo_cfg), max_usd=flag_usd, env={}, which=lambda binary: binary)


@pytest.mark.parametrize(
    ("repo_usd", "flag_usd", "expected"),
    [(5, None, 2), (1, None, 1), (None, None, 2), (5, 1, 1), (1, 5, 5)],  # P7: repo can only lower
)
def test_merge_precedence_table(_assay_home: Path, repo_usd, flag_usd, expected):
    write_global(_assay_home, GLOBAL_HUNT + "  max_usd: 2\n")
    repo = FileConfig.model_validate({"hunt": {"max_usd": repo_usd}} if repo_usd else {})
    assert settings(repo, flag_usd).max_usd == expected


def test_merge_precedence_table_default_layer(_assay_home: Path):
    """Nothing anywhere: the default (`high`); the global file beats the default."""
    rows = {n: (v, o) for n, v, o in effective_config(None, load_global())}
    assert rows["fail_on"] == ("high", "default")
    write_global(_assay_home, "fail_on: low\n")
    rows = {n: (v, o) for n, v, o in effective_config(None, load_global())}
    assert rows["fail_on"] == ("low", "global")


def test_no_repo_file_uses_global(_assay_home: Path, git_repo: Path, tmp_path: Path):
    write_global(_assay_home, "fail_on: never\ntools: [trivy, gitleaks]\n" + GLOBAL_HUNT)
    out = tmp_path / "f.json"
    opts = ScanOptions(target=str(git_repo), out=out)
    # the default handlers produce a high finding: only the global `fail_on: never` gives exit 0
    assert run_cli(opts, FakeRunner(default_handlers())).code == 0
    doc = json.loads(out.read_text())
    assert doc["run"]["fail_on"] == "never"
    assert doc["run"]["options"]["tools"] == ["trivy", "gitleaks"]
    merged = hunt_for(None)
    assert merged is not None and merged.model == "m"  # the `hunt` block of the global file


def test_global_run_and_unknown_key_refused(_assay_home: Path, git_repo: Path, tmp_path: Path):
    path = write_global(_assay_home, "run:\n  compose: c.yml\n  base_url: http://x\n")
    with pytest.raises(UsageError) as err:
        load_global()
    assert str(path) in str(err.value) and "run" in str(err.value)
    write_global(_assay_home, "colour: blue\n")
    with pytest.raises(UsageError) as err:
        load_global()
    assert str(path) in str(err.value) and "colour" in str(err.value)
    opts = ScanOptions(target=str(git_repo), out=tmp_path / "f.json")
    res = run_cli(opts, FakeRunner(default_handlers()))
    assert res.code == 2 and "colour" in res.err and str(path) in res.err


def test_config_show_origins(_assay_home: Path, tmp_path: Path):
    write_global(_assay_home, "hunt:\n  model: gm\n  max_usd: 2\n")
    repo = tmp_path / "r"
    repo.mkdir()
    (repo / "assay.yaml").write_text("hunt:\n  max_usd: 1\n")
    result = CliRunner().invoke(app, ["config", "--show", "--repo", str(repo), "--fail-on", "low"])
    assert result.exit_code == 0
    lines = {line.split(" = ")[0]: line for line in result.stdout.splitlines()}
    assert lines["fail_on"].endswith("(flag)")
    assert lines["hunt.max_usd"].endswith("1.0  (repo)")
    assert lines["hunt.model"].endswith('"gm"  (global)')
    assert lines["lang"].endswith("(default)")


def test_config_show_invalid_file_exits_2(_assay_home: Path):
    write_global(_assay_home, "fail_on: sometimes\n")
    assert CliRunner().invoke(app, ["config", "--show"]).exit_code == 2


def test_home_mode_0700(_assay_home: Path):
    assert not _assay_home.exists()
    CliRunner().invoke(app, ["config", "--show"])
    assert stat.S_IMODE(_assay_home.stat().st_mode) == 0o700
    os.chmod(_assay_home, 0o755)
    CliRunner().invoke(app, ["config", "--show"])
    assert stat.S_IMODE(_assay_home.stat().st_mode) == 0o700


def test_private_file_mode_0600(_assay_home: Path):
    target = assay_home() / "memory" / "x.json"
    write_private(target, "{}")
    assert stat.S_IMODE(target.stat().st_mode) == 0o600
    assert target.read_text() == "{}"
