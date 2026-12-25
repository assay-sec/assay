"""AD-081: without `--out`, every run keeps its results in `<target>/.assay/runs/<timestamp>/`,
`.assay/latest` points at the newest, and the static tools skip `.assay/`."""

from __future__ import annotations

import json
import os
import re
import tomllib
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from assay.config import ScanOptions
from assay.mcp_server import McpError, ScanManager
from assay.redact import Redactor
from assay.scan import Deps
from assay.tools import codeql, gitleaks, semgrep, trivy, trufflehog
from assay.tools.base import ToolContext
from tests.conftest import FakeRunner, default_handlers, git, run_cli
from tests.test_h1_hunt_session import (
    ASSAY_YAML,
    COMPOSE,
    HuntDocker,
    deps_for,
    document,
    hunt,
    ledger,
)

STAMP = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}-\d{2}-\d{2}Z(-\d+)?$")
T0 = datetime(2026, 11, 19, 10, 30, 0, tzinfo=UTC)


def scan(target: Path, now: datetime = T0, **kw: Any):
    opts = ScanOptions(target=str(target), tools=["trivy", "gitleaks"], **kw)
    return run_cli(opts, FakeRunner(default_handlers()), now=lambda: now)


def runs(target: Path) -> list[str]:
    return sorted(p.name for p in (target / ".assay" / "runs").iterdir())


def test_default_location_is_a_timestamped_run_in_the_target(plain_dir: Path):
    result = scan(plain_dir)
    run = plain_dir / ".assay" / "runs" / "2026-11-19T10-30-00Z"
    assert (run / "findings.json").is_file()
    assert (run / "findings.run" / "tools" / "trivy.out").is_file()
    assert f"output: {(run / 'findings.json').resolve()}" in result.out
    assert not (plain_dir / "findings.json").exists()


def test_history_is_kept_and_latest_points_at_the_newest(plain_dir: Path):
    scan(plain_dir, T0)
    base = plain_dir / ".assay"
    assert os.readlink(base / "latest") == "runs/2026-11-19T10-30-00Z"
    scan(plain_dir, T0 + timedelta(minutes=5))
    assert runs(plain_dir) == ["2026-11-19T10-30-00Z", "2026-11-19T10-35-00Z"]
    assert os.readlink(base / "latest") == "runs/2026-11-19T10-35-00Z"
    assert (base / "latest" / "findings.json").is_file()
    assert not os.path.isabs(os.readlink(base / "latest"))


def test_two_runs_in_the_same_second_do_not_collide(plain_dir: Path):
    scan(plain_dir, T0)
    scan(plain_dir, T0)
    names = runs(plain_dir)
    assert names == ["2026-11-19T10-30-00Z", "2026-11-19T10-30-00Z-1"]
    assert all(STAMP.match(n) for n in names)
    assert os.readlink(plain_dir / ".assay" / "latest") == "runs/2026-11-19T10-30-00Z-1"
    for n in names:
        assert (plain_dir / ".assay" / "runs" / n / "findings.json").is_file()


def test_out_wins_and_leaves_no_assay_dir(plain_dir: Path, tmp_path: Path):
    out = tmp_path / "elsewhere" / "f.json"
    scan(plain_dir, out=out)
    assert out.is_file()
    assert not (plain_dir / ".assay").exists()


def test_git_url_target_keeps_runs_in_the_current_directory(
    git_repo: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    cwd = tmp_path / "cwd"
    cwd.mkdir()
    monkeypatch.chdir(cwd)
    url = f"file://{git_repo}"
    opts = ScanOptions(target=url, tools=["trivy"])
    result = run_cli(opts, FakeRunner(default_handlers()), now=lambda: T0)
    assert result.code in (0, 1), result.err
    assert (cwd / ".assay" / "runs" / "2026-11-19T10-30-00Z" / "findings.json").is_file()
    assert os.readlink(cwd / ".assay" / "latest") == "runs/2026-11-19T10-30-00Z"


def test_unwritable_target_is_exit_2_with_one_line_suggesting_out(plain_dir: Path):
    plain_dir.chmod(0o555)
    try:
        if os.access(plain_dir, os.W_OK):
            pytest.skip("directory permissions are not enforced (running as root)")
        result = scan(plain_dir)
    finally:
        plain_dir.chmod(0o755)
    assert result.code == 2
    assert len(result.err.strip().splitlines()) == 1
    assert "cannot write" in result.err and "--out" in result.err
    assert not (plain_dir / ".assay").exists()


def test_a_failed_scan_does_not_move_latest(plain_dir: Path):
    scan(plain_dir, T0)
    opts = ScanOptions(target=str(plain_dir), tools=["trivy"], config=plain_dir / "missing.yaml")
    result = run_cli(opts, FakeRunner(default_handlers()), now=lambda: T0 + timedelta(hours=1))
    assert result.code == 2
    assert os.readlink(plain_dir / ".assay" / "latest") == "runs/2026-11-19T10-30-00Z"


def test_gitignore_is_never_touched(git_repo: Path):
    (git_repo / ".gitignore").write_text("node_modules\n")
    scan(git_repo)
    assert (git_repo / ".gitignore").read_text() == "node_modules\n"
    assert ".assay" in git(git_repo, "status", "--porcelain")


# -- the static tools skip .assay/ -------------------------------------------------------------


def ctx(target: Path, workdir: Path, history: bool = False, is_git: bool = False) -> ToolContext:
    return ToolContext(target, is_git, history, False, False, FakeRunner(), Redactor(), workdir)


def test_trivy_skips_assay_dir():
    argv = trivy.fs_argv("/t")
    assert argv[argv.index("--skip-dirs") + 1] == ".assay"


def test_semgrep_excludes_assay_dir():
    argv = semgrep.argv()
    assert argv[argv.index("--exclude") + 1] == "/.assay"


def test_gitleaks_dir_mode_allowlists_assay_dir(plain_dir: Path, tmp_path: Path):
    c = ctx(plain_dir, tmp_path)
    argv = gitleaks.argv(c, "r.json")
    assert argv[1] == "dir"
    config = Path(argv[argv.index("--config") + 1]).read_text()
    assert "useDefault = true" in config
    (pattern,) = tomllib.loads(config)["allowlists"][0]["paths"]  # a TOML string, parsed
    assert re.search(pattern, f"{plain_dir}/.assay/runs/x/findings.json")
    assert not re.search(pattern, f"{plain_dir}/src/.assay-not/x")


def test_gitleaks_dir_mode_extends_the_targets_own_config(plain_dir: Path, tmp_path: Path):
    (plain_dir / ".gitleaks.toml").write_text("title = 'mine'\n")
    c = ctx(plain_dir, tmp_path)
    argv = gitleaks.argv(c, "r.json")
    assert (
        f'path = "{plain_dir / ".gitleaks.toml"}"'
        in Path(argv[argv.index("--config") + 1]).read_text()
    )


def test_gitleaks_git_mode_reads_history_untouched(git_repo: Path, tmp_path: Path):
    argv = gitleaks.argv(ctx(git_repo, tmp_path, history=True, is_git=True), "r.json")
    assert argv[1] == "git" and "--config" not in argv


def test_trufflehog_filesystem_excludes_assay_dir(plain_dir: Path, tmp_path: Path):
    argv = trufflehog.argv(ctx(plain_dir, tmp_path))
    exclude = Path(argv[argv.index("--exclude-paths") + 1]).read_text()
    assert re.escape(str(plain_dir)) + r"/\.assay/" in exclude
    assert r"(^|/)\.git/" in exclude


def test_trufflehog_git_mode_has_no_exclude_file(git_repo: Path, tmp_path: Path):
    argv = trufflehog.argv(ctx(git_repo, tmp_path, history=True, is_git=True))
    assert "--exclude-paths" not in argv


def test_codeql_detection_skips_assay_dir(tmp_path: Path):
    (tmp_path / ".assay" / "runs" / "x").mkdir(parents=True)
    (tmp_path / ".assay" / "runs" / "x" / "a.py").write_text("x = 1\n")
    (tmp_path / "b.js").write_text("var a;\n")
    assert codeql.detect_languages(tmp_path) == ["javascript"]


def test_codeql_extraction_filters_assay_dir(plain_dir: Path, tmp_path: Path):
    runner = FakeRunner()
    c = ctx(plain_dir, tmp_path)
    c.runner = runner
    codeql._build(c, codeql._Job("javascript"), 0)
    create = [
        e
        for a, e in zip(runner.calls, runner.envs, strict=True)
        if a[:3] == ["codeql", "database", "create"]
    ]
    assert create == [{"LGTM_INDEX_FILTERS": "exclude:.assay"}]


# -- MCP ---------------------------------------------------------------------------------------


def test_mcp_scan_start_uses_the_target_assay_dir(plain_dir: Path):
    manager = ScanManager(lambda: Deps(runner=FakeRunner(default_handlers()), now=lambda: T0))
    started = manager.start(str(plain_dir), None, {"tools": "trivy"})
    run = manager.runs[started["run_id"]]
    assert run.thread is not None
    run.thread.join(30)
    expected = plain_dir.resolve() / ".assay" / "runs" / "2026-11-19T10-30-00Z" / "findings.json"
    assert started["findings_path"] == str(expected)
    status = manager.status(started["run_id"])
    assert status["status"] == "done" and status["findings_path"] == str(expected)
    assert os.readlink(plain_dir / ".assay" / "latest") == "runs/2026-11-19T10-30-00Z"


def test_mcp_out_option_is_refused(plain_dir: Path, tmp_path: Path):
    manager = ScanManager(lambda: Deps(runner=FakeRunner(default_handlers())))
    out = tmp_path / "x" / "f.json"
    with pytest.raises(McpError, match="unknown option 'out'"):
        manager.start(str(plain_dir), None, {"tools": "trivy", "out": str(out)})
    assert not out.exists() and not (plain_dir / ".assay").exists()


# -- hunt through latest -----------------------------------------------------------------------


def test_hunt_rewrites_the_file_it_was_given_through_latest(tmp_path: Path):
    target = tmp_path / "target"
    run = target / ".assay" / "runs" / "2026-11-19T10-30-00Z"
    run.mkdir(parents=True)
    (target / "compose.yaml").write_text(COMPOSE.replace('ports: ["8080:80"]', ""))
    (target / "assay.yaml").write_text(ASSAY_YAML)
    (target / "app.js").write_text("console.log(1)\n")
    (target / "init").mkdir()
    (run / "findings.json").write_text(json.dumps(document(str(target))))
    (run / "findings.run" / "tools").mkdir(parents=True)
    os.symlink("runs/2026-11-19T10-30-00Z", target / ".assay" / "latest")
    via_latest = target / ".assay" / "latest" / "findings.json"
    code, out, err = hunt(via_latest, deps_for(HuntDocker())[0])
    assert code == 0, out + err
    assert ledger(run / "findings.json")["status"] == "ran"
    assert sorted(p.name for p in (target / ".assay").iterdir()) == ["latest", "runs"]
    assert os.path.islink(target / ".assay" / "latest")


def test_timestamp_is_utc_even_when_now_is_local(plain_dir: Path):
    local = datetime(2026, 11, 19, 7, 30, 0, tzinfo=UTC).astimezone(
        __import__("datetime").timezone(timedelta(hours=-3))
    )
    scan(plain_dir, local)
    assert runs(plain_dir) == ["2026-11-19T07-30-00Z"]


def test_interrupted_scan_leaves_no_empty_run_folder(plain_dir: Path):
    handlers = default_handlers()

    def boom(argv: list[str]):
        raise KeyboardInterrupt

    handlers["trivy"] = boom
    opts = ScanOptions(target=str(plain_dir), tools=["trivy", "gitleaks"])
    with pytest.raises(KeyboardInterrupt):
        run_cli(opts, FakeRunner(handlers), now=lambda: T0)
    assert runs(plain_dir) == []
    assert not (plain_dir / ".assay" / "latest").exists()


def test_failed_latest_update_warns_and_keeps_the_run(
    plain_dir: Path, monkeypatch: pytest.MonkeyPatch
):
    import assay.cli as cli_module

    def refuse(findings: Path) -> None:
        raise OSError("read-only")

    monkeypatch.setattr(cli_module, "point_latest", refuse)
    result = scan(plain_dir)
    assert "could not update .assay/latest" in result.err
    assert (plain_dir / ".assay" / "runs" / "2026-11-19T10-30-00Z" / "findings.json").is_file()
