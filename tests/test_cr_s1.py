"""cli-runtimes S1 (criteria 1-3): Claude Code is the default `--fix-guide` driver. A fake `claude`
(a `which` that finds it and a fake driver) stands in for the CLI; no model is ever called."""

from __future__ import annotations

import io
from pathlib import Path

import pytest

from assay.cli import run_scan
from assay.config import HuntConfig, ScanOptions, UsageError
from assay.hunt.run import HuntFlags
from assay.hunt.settings import resolve_hunt
from assay.scan import Deps
from tests.conftest import FakeRunner
from tests.test_report_s3 import Setup, guides_in, three_groups


def claude_only(binary: str) -> str | None:
    return "/bin/claude" if binary == "claude" else None


def no_claude(binary: str) -> str | None:
    return None


def test_c1_default_settings_and_ledger(tmp_path: Path) -> None:
    got = resolve_hunt(None, env={}, which=claude_only, task="fix-guide")
    assert (got.driver, got.model, got.max_minutes, got.max_steps, got.max_usd) == (
        "claude-code",
        "sonnet",
        15.0,
        20,
        2.00,
    )
    assert got.is_default
    s = Setup(tmp_path, hunt_block=None)
    s.write(three_groups())
    code, out, _err, html = s.run(s.deps())
    assert code == 0
    assert "ledger: driver: claude-code (default)" in out
    assert len(guides_in(html)) == 3


@pytest.mark.parametrize("task", ["hunt", "triage"])
def test_c1_other_tasks_keep_requiring_a_driver(task: str) -> None:
    with pytest.raises(UsageError, match=r"hunt\.driver is missing"):
        resolve_hunt(None, env={}, which=claude_only, task=task)


def test_c2_no_driver_and_no_claude_exits_2_listing_the_options(tmp_path: Path) -> None:
    with pytest.raises(UsageError) as info:
        resolve_hunt(None, env={}, which=no_claude, task="fix-guide")
    text = str(info.value)
    for name in ("claude-code", "codex", "cursor", "openai", "Ollama", "anthropic"):
        assert name in text
    assert "~/.assay/config.yaml" in text and "assay.yaml" in text
    s = Setup(tmp_path, hunt_block=None)
    s.write(three_groups())
    deps = s.deps()
    deps.which = no_claude
    code, _, err, html = s.run(deps)
    assert code == 2 and "cursor" in err and html == "" and s.drivers == []


def test_c3_default_prints_group_count_and_plan_before_the_first_call(tmp_path: Path) -> None:
    s = Setup(tmp_path, hunt_block=None)
    s.write(three_groups())
    _, _, err, _ = s.run(s.deps())
    assert "requesting 3 group(s)" in err and "Claude Code plan" in err
    # fully cached: nothing is asked, nothing is announced
    _, _, err2, _ = s.run(s.deps())
    assert "requesting" not in err2


def test_c14_a_named_driver_or_a_partial_block_beats_the_default() -> None:
    named = resolve_hunt(
        HuntConfig(driver="claude-code", model="opus", max_usd=1, max_minutes=3, max_steps=4),
        env={},
        which=claude_only,
        task="fix-guide",
    )
    assert not named.is_default and named.model == "opus" and named.max_usd == 1
    flagged = resolve_hunt(
        HuntConfig(model="opus", max_usd=1, max_minutes=3, max_steps=4),
        env={},
        which=claude_only,
        task="fix-guide",
        driver="claude-code",
    )
    assert not flagged.is_default
    partial = resolve_hunt(
        HuntConfig(model="opus", max_usd=1, max_minutes=3, max_steps=4),
        env={},
        which=claude_only,
        task="fix-guide",
    )
    assert partial.is_default
    assert (partial.model, partial.max_usd, partial.max_minutes, partial.max_steps) == (
        "opus",
        1,
        3,
        4,
    )
    by_flag = resolve_hunt(
        None, env={}, which=claude_only, task="fix-guide", model="haiku", max_usd=0.5
    )
    assert (by_flag.model, by_flag.max_usd, by_flag.max_minutes) == ("haiku", 0.5, 15.0)


def test_c15_scan_html_fix_guide_exits_2_before_the_scan(tmp_path: Path) -> None:
    s = Setup(tmp_path, hunt_block=None)
    s.write(three_groups())
    deps = s.deps()
    deps.which = no_claude
    opts = ScanOptions(target=str(s.target), out=tmp_path / "o" / "findings.json")
    code = run_scan(
        opts,
        set(),
        Deps(runner=FakeRunner()),
        stdout=io.StringIO(),
        stderr=io.StringIO(),
        html_lang="en",
        fix_guide=HuntFlags(),
        guide_deps=deps,
    )
    assert code == 2 and not opts.out.exists()


def test_c23_claude_code_makes_no_docker_call(tmp_path: Path) -> None:
    s = Setup(tmp_path, hunt_block=None)
    s.write(three_groups())
    runner = FakeRunner()
    s.run(s.deps(runner=runner))
    assert all(call[0] != "docker" for call in runner.calls)
