"""hunt-tasks S6 (criteria 67-70): the default becomes the task queue, with `hunt.mode`, `--open`,
a one-line note, bench always open, and the docs. Fake Docker and drivers; no model."""

from __future__ import annotations

import io
import os
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from assay.cli import app, bench_hunt_flags
from assay.config import FileConfig, HuntConfig, UsageError, load_config
from assay.globalconfig import merge_hunt
from assay.hunt import taskrun, tasks
from assay.hunt.run import HuntFlags
from assay.hunt.settings import resolve_hunt
from tests.test_h1_hunt_session import HuntDocker, deps_for, hunt
from tests.test_h1_hunt_session import scan as scan
from tests.test_h4_scan_hunt import make_target, options
from tests.test_ht_s1 import Traffic, seed

ROOT = Path(__file__).resolve().parent.parent
NOTE = taskrun.MODE_NOTE
LITERAL = (
    "  note: tasks mode ran (the default); --open or hunt.mode: open runs the single open hunt"
)


def global_mode(value: str) -> None:
    home = Path(os.environ["ASSAY_HOME"])
    home.mkdir(parents=True, exist_ok=True)
    (home / "config.yaml").write_text(f"hunt:\n  mode: {value}\n")


def drivers(scan: Path, **flags: Any) -> tuple[int, str, int]:
    seed(scan)
    docker = HuntDocker()
    deps, made = deps_for(docker, Traffic(docker, [[("GET", "/search?q=1")]]))
    code, out, _ = hunt(scan, deps, **flags)
    return code, out, len(made)


# -- criterion 67 --------------------------------------------------------------------------------


def test_c67_the_default_is_tasks() -> None:
    assert tasks.DEFAULT_MODE == "tasks" and tasks.resolve_mode(None, []) == "queue"
    cfg = HuntConfig(driver="claude-code", model="m", max_minutes=1, max_steps=1, max_usd=1)
    assert resolve_hunt(cfg, env={}, which=lambda b: "/x").mode == "tasks"


def test_c67_global_open_and_no_flag_is_the_legacy_hunt(scan: Path) -> None:
    global_mode("open")
    code, out, n = drivers(scan, open=None)
    assert code == 0 and n == 1 and NOTE not in out


def test_c67_an_explicit_focus_wins_over_global_open(scan: Path) -> None:
    global_mode("open")
    code, out, n = drivers(scan, open=None, focus=["sqli"])
    assert code == 0 and n == 3 and LITERAL in out.splitlines()


def test_c67_open_wins_over_global_tasks(scan: Path) -> None:
    global_mode("tasks")
    _, out, n = drivers(scan, open=True)
    assert n == 1 and NOTE not in out


def test_c67_any_other_value_is_exit_2_naming_the_key(tmp_path: Path) -> None:
    with pytest.raises(UsageError) as exc:
        cfg = tmp_path / "assay.yaml"
        cfg.write_text("hunt:\n  mode: queue\n")
        load_config(cfg)
    assert "mode" in str(exc.value)
    global_mode("queue")
    from assay.globalconfig import load_global

    with pytest.raises(UsageError, match="mode"):
        load_global()


def test_c67_a_repository_value_is_ignored_with_a_warning() -> None:
    warned: list[str] = []
    merged = merge_hunt(
        HuntConfig(mode="open"), HuntConfig(mode="tasks"), repo_file="r.yaml", warn=warned.append
    )
    assert merged.mode == "tasks" and any("hunt.mode" in w and "r.yaml" in w for w in warned)
    merged = merge_hunt(HuntConfig(mode="open"), None, repo_file="r.yaml", warn=warned.append)
    assert merged.mode is None
    assert FileConfig(hunt=HuntConfig(mode="open")).hunt.mode == "open"


# -- criterion 68 --------------------------------------------------------------------------------


def test_c68_the_note_follows_a_tasks_hunt_and_never_an_open_one(scan: Path) -> None:
    _, out, _ = drivers(scan, open=None)
    assert out.splitlines().count(LITERAL) == 1
    _, out, _ = drivers(scan, open=True)
    assert "note:" not in out


def test_c68_scan_hunt_default_prints_the_note(tmp_path: Path) -> None:
    from assay.cli import run_scan
    from tests.test_h4_scan_hunt import Deps, FakeClock, FakeRunner, semgrep_medium

    opts = options(str(make_target(tmp_path)), tmp_path)
    docker = HuntDocker()
    hdeps, _ = deps_for(docker)
    out = io.StringIO()
    sdeps = Deps(
        runner=FakeRunner(),
        static_tools=[("semgrep", ["sast"], semgrep_medium)],
        docker=lambda runner: docker,
        clock=FakeClock(),
    )
    run_scan(opts, {"tools"}, sdeps, stdout=out, stderr=io.StringIO(),
             hunt=HuntFlags(), hunt_deps=hdeps)  # fmt: skip
    assert LITERAL in out.getvalue().splitlines()


# -- criterion 69 --------------------------------------------------------------------------------


def test_c69_bench_hunt_builds_its_call_open_whatever_the_config_says(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    global_mode("tasks")
    seen: list[HuntFlags] = []

    def fake_run_hunt(findings: Path, flags: HuntFlags, **kw: Any) -> int:
        seen.append(flags)
        return 0

    def fake_bench(cases, out, scan_fn, case, active, stdout, hunt_runner, *rest: Any) -> int:
        from assay.bench import HuntJob

        return hunt_runner(HuntJob(tmp_path / "f.json", tmp_path / "o.json", tmp_path / "a.yaml"))

    import assay.bench
    import assay.hunt.run

    monkeypatch.setattr(assay.hunt.run, "run_hunt", fake_run_hunt)
    monkeypatch.setattr(assay.bench, "run_bench", fake_bench)
    monkeypatch.setattr(assay.bench, "load_hunt_config", lambda path: HuntConfig())
    monkeypatch.setattr("assay.hunt.settings.resolve_hunt", lambda *a, **k: None)
    cfg = tmp_path / "a.yaml"
    cfg.write_text("hunt:\n  mode: tasks\n")
    result = CliRunner().invoke(app, ["bench", "--hunt", "--config", str(cfg)])
    assert result.exit_code == 0, result.output
    assert len(seen) == 1 and seen[0].open is True


def test_c69_the_flags_builder_sets_open() -> None:
    job = type("J", (), {"out": Path("o"), "config": Path("c")})()
    flags = bench_hunt_flags(job)  # type: ignore[arg-type]
    assert flags.open is True and flags.out == Path("o") and flags.config == Path("c")


# -- criterion 70 --------------------------------------------------------------------------------


@pytest.mark.parametrize("name", ["docs/integrations/cli.md", "CHANGELOG.md"])
def test_c70_docs_and_changelog_state_the_change(name: str) -> None:
    text = (ROOT / name).read_text()
    for needle in ("hunt.mode", "--open", "ceilings"):
        assert needle in text, (name, needle)
