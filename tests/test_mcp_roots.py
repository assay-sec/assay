"""S-04: the MCP server reads only inside the roots it allows (AD-276)."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from assay import mcp_roots
from assay.config import UsageError
from assay.mcp_server import McpError, ScanManager, build_options
from assay.scan import Deps
from tests.conftest import FakeRunner, default_handlers


@pytest.fixture
def roots(tmp_path: Path) -> list[Path]:
    allowed = tmp_path / "allowed"
    allowed.mkdir()
    return [allowed.resolve()]


@pytest.fixture
def outside(tmp_path: Path) -> Path:
    folder = tmp_path / "outside"
    folder.mkdir()
    return folder


def test_default_roots_are_the_working_directory_and_the_env_list(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    extra = tmp_path / "extra"
    other = tmp_path / "other"
    extra.mkdir()
    other.mkdir()
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("ASSAY_MCP_ROOTS", os.pathsep.join([str(extra), "", str(other)]))
    assert mcp_roots.default_roots() == [tmp_path.resolve(), extra.resolve(), other.resolve()]
    monkeypatch.delenv("ASSAY_MCP_ROOTS")
    assert mcp_roots.default_roots() == [tmp_path.resolve()]


def test_a_target_outside_the_roots_is_refused_with_the_rule(
    roots: list[Path], outside: Path
) -> None:
    with pytest.raises(UsageError, match="outside the allowed roots") as info:
        build_options(str(outside), None, None, roots=roots)
    assert "ASSAY_MCP_ROOTS" in str(info.value)


def test_a_target_inside_a_root_is_accepted(roots: list[Path]) -> None:
    inner = roots[0] / "app"
    inner.mkdir()
    opts, _ = build_options(str(inner), None, None, roots=roots)
    assert opts.target == str(inner.resolve())


def test_the_target_that_is_scanned_is_the_resolved_one_that_was_checked(
    roots: list[Path],
) -> None:
    real = roots[0] / "real"
    real.mkdir()
    link = roots[0] / "link"
    link.symlink_to(real, target_is_directory=True)
    opts, _ = build_options(str(link), None, None, roots=roots)
    assert opts.target == str(real.resolve())
    assert mcp_roots.check_target("https://example.com/a/b.git", roots) == (
        "https://example.com/a/b.git"
    )


def test_a_symlink_out_of_the_roots_is_resolved_before_the_check(
    roots: list[Path], outside: Path
) -> None:
    link = roots[0] / "link"
    link.symlink_to(outside, target_is_directory=True)
    with pytest.raises(UsageError, match="outside the allowed roots"):
        build_options(str(link), None, None, roots=roots)


def test_a_dotdot_path_is_resolved_before_the_check(roots: list[Path], outside: Path) -> None:
    sneaky = roots[0] / ".." / "outside"
    with pytest.raises(UsageError, match="outside the allowed roots"):
        build_options(str(sneaky), None, None, roots=roots)


def test_a_file_url_is_checked_like_a_path(roots: list[Path], outside: Path) -> None:
    with pytest.raises(UsageError, match="outside the allowed roots"):
        build_options(f"file://{outside}", None, None, roots=roots)


def test_a_remote_git_url_is_not_a_local_path(roots: list[Path]) -> None:
    opts, _ = build_options("https://example.com/org/repo.git", None, None, roots=roots)
    assert opts.target == "https://example.com/org/repo.git"


@pytest.mark.parametrize("key", ["out", "sarif"])
def test_out_and_sarif_are_not_options_of_the_server(roots: list[Path], key: str) -> None:
    app = roots[0] / "app"
    app.mkdir()
    with pytest.raises(UsageError, match=f"unknown option '{key}'"):
        build_options(str(app), None, {key: str(roots[0] / "x.json")}, roots=roots)


def test_config_inside_the_target_is_accepted_and_outside_is_refused(
    roots: list[Path], outside: Path
) -> None:
    app = roots[0] / "app"
    app.mkdir()
    (app / "assay.yaml").write_text("fail_on: high\n")
    (outside / "evil.yaml").write_text("fail_on: never\n")
    opts, _ = build_options(str(app), None, {"config": "assay.yaml"}, roots=roots)
    assert opts.config == (app / "assay.yaml").resolve()
    with pytest.raises(UsageError, match="config must be inside the target"):
        build_options(str(app), None, {"config": str(outside / "evil.yaml")}, roots=roots)
    (app / "sneaky.yaml").symlink_to(outside / "evil.yaml")
    with pytest.raises(UsageError, match="config must be inside the target"):
        build_options(str(app), None, {"config": "sneaky.yaml"}, roots=roots)


def test_the_manager_answers_invalid_for_a_target_outside(roots: list[Path], outside: Path) -> None:
    manager = ScanManager(lambda: Deps(runner=FakeRunner(default_handlers())), roots=roots)
    with pytest.raises(McpError, match="invalid") as info:
        manager.start(str(outside), None, None)
    assert "outside the allowed roots" in str(info.value)


def test_a_findings_file_is_accepted_only_in_a_run_directory_of_a_root(
    roots: list[Path], outside: Path
) -> None:
    run = roots[0] / "app" / ".assay" / "runs" / "2026-01-01T00-00-00Z"
    run.mkdir(parents=True)
    good = run / "findings.json"
    good.write_text("{}")
    assert mcp_roots.run_findings(str(good), roots) == good.resolve()
    elsewhere = roots[0] / "findings.json"
    elsewhere.write_text("{}")
    with pytest.raises(UsageError, match="run directory"):
        mcp_roots.run_findings(str(elsewhere), roots)
    foreign = outside / ".assay" / "runs" / "x"
    foreign.mkdir(parents=True)
    (foreign / "findings.json").write_text("{}")
    with pytest.raises(UsageError, match="outside the allowed roots"):
        mcp_roots.run_findings(str(foreign / "findings.json"), roots)
    link = run / "other.json"
    link.symlink_to(elsewhere)
    with pytest.raises(UsageError, match="run directory"):
        mcp_roots.run_findings(str(link), roots)


def test_a_local_source_of_a_findings_document_must_be_inside_the_roots(
    roots: list[Path], outside: Path
) -> None:
    mcp_roots.check_source(str(roots[0]), roots)
    mcp_roots.check_source("https://example.com/org/repo.git", roots)
    with pytest.raises(UsageError, match="outside the allowed roots"):
        mcp_roots.check_source(str(outside), roots)


def test_a_missing_target_inside_the_roots_is_still_not_found(roots: list[Path]) -> None:
    with pytest.raises(UsageError, match="target not found"):
        build_options(str(roots[0] / "missing"), None, None, roots=roots)
