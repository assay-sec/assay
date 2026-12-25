"""cli-runtimes S3 (criteria 11-13): which driver may serve which task, `assay doctor` and the docs
table. No runtime, model or Docker daemon is involved."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from assay.config import HuntConfig, UsageError
from assay.doctor import DoctorDeps, collect, render_text, run_doctor
from assay.home import assay_home
from assay.hunt.run import HuntFlags
from assay.hunt.settings import TASK_DRIVERS, resolve_hunt
from assay.installer import Manifest
from assay.runner import Outcome
from assay.supply_chain.triage import TriageDeps, check_settings

ROOT = Path(__file__).parent.parent
DRIVERS = ("claude-code", "codex", "cursor", "openai", "anthropic")
TASKS = ("hunt", "triage", "fix-guide", "chat")


def block(driver: str) -> HuntConfig:
    """A block that is valid for `driver` apart from the task policy."""
    common = {"driver": driver, "model": "m", "max_minutes": 5, "max_steps": 5}
    if driver == "claude-code":
        return HuntConfig(**common, max_usd=1)
    if driver == "anthropic":
        return HuntConfig(**common, max_usd=1, price={"input_per_mtok": 1, "output_per_mtok": 1})
    if driver == "openai":
        return HuntConfig(**common, base_url="http://localhost:11434/v1")
    return HuntConfig(**common)


def accepted(driver: str, task: str) -> bool:
    try:
        resolve_hunt(
            block(driver),
            env={"ANTHROPIC_API_KEY": "k"},
            which=lambda b: f"/bin/{b}",
            task=task,
        )
    except UsageError as exc:
        assert driver in str(exc) or "cannot run" in str(exc)
        return False
    return True


def test_c18_policy_table_over_all_20_cells() -> None:
    expected = {
        "hunt": {"claude-code", "openai", "anthropic"},
        "triage": {"claude-code", "openai", "anthropic"},
        "chat": {"claude-code", "openai", "anthropic"},
        "fix-guide": {"claude-code", "openai", "anthropic", "codex", "cursor"},
    }
    got = {t: {d for d in DRIVERS if accepted(d, t)} for t in TASKS}
    assert got == expected
    assert {t: set(v) for t, v in TASK_DRIVERS.items()} == expected


@pytest.mark.parametrize("task", ["hunt", "triage", "chat"])
@pytest.mark.parametrize("driver", ["codex", "cursor"])
def test_c11_text_drivers_are_refused_for_tool_tasks(driver: str, task: str) -> None:
    with pytest.raises(UsageError) as info:
        resolve_hunt(block(driver), env={}, task=task)
    text = str(info.value)
    assert driver in text and task in text
    for name in ("claude-code", "openai", "anthropic"):
        assert name in text
    assert "cannot be limited to the assay hunt tools" in text


def test_c11_triage_check_settings_refuses_cursor_before_any_call(tmp_path: Path) -> None:
    target = tmp_path / "t"
    target.mkdir()
    # AD-093: cursor can only be chosen by the global file or a flag, not by the repository
    home = assay_home()
    home.mkdir(parents=True, exist_ok=True)
    (home / "config.yaml").write_text(
        "hunt:\n  driver: cursor\n  model: m\n  max_minutes: 5\n  max_steps: 5\n"
    )
    with pytest.raises(UsageError, match="cursor cannot run the triage task"):
        check_settings(str(target), None, HuntFlags(), TriageDeps(env={}), task="triage")
    # the same block serves the fix guide
    got = check_settings(str(target), None, HuntFlags(), TriageDeps(env={}), task="fix-guide")
    assert got.driver == "cursor" and got.max_usd is None


def doctor_deps(present: dict[str, str]) -> DoctorDeps:
    def which(name: str) -> str | None:
        return present.get(name)

    def runner(argv, **kw):
        return Outcome(0, f"{Path(argv[0]).name} 4.5.6\n")

    return DoctorDeps(
        manifest=Manifest({"schema": 1, "tools": {}}, Path("/nowhere")),
        runner=runner,
        which=which,
        docker=lambda r: type("D", (), {"daemon_ok": lambda self: True})(),
    )


def test_c12_doctor_lists_the_three_runtimes() -> None:
    deps = doctor_deps({"claude": "/bin/claude", "codex": "/bin/codex"})
    report = collect(deps)
    by_name = {r["name"]: r for r in report["runtimes"]}
    assert set(by_name) == {"claude", "codex", "cursor-agent"}
    assert by_name["claude"]["version"] == "4.5.6" and by_name["claude"]["status"] == "ok"
    assert (
        by_name["cursor-agent"]["status"] == "missing"
        and by_name["cursor-agent"]["version"] is None
    )
    text = render_text(report)
    assert "claude" in text and "4.5.6" in text and "cursor-agent" in text and "missing" in text
    # a missing runtime never changes the exit code
    code, _output = run_doctor(False, deps)
    assert code == 0
    code_json, as_json = run_doctor(True, doctor_deps({}))
    assert code_json == 0
    assert [r["status"] for r in json.loads(as_json)["runtimes"]] == ["missing"] * 3


def test_c19_cursor_in_the_schema_and_api_key_env_for_the_text_drivers() -> None:
    assert HuntConfig(driver="cursor").driver == "cursor"
    with pytest.raises(ValueError, match="one of"):
        HuntConfig(driver="gemini")
    for driver in ("codex", "cursor"):
        cfg = block(driver)
        cfg.api_key_env = "MY_KEY"
        got = resolve_hunt(cfg, env={"MY_KEY": "abc"}, task="fix-guide")
        assert got.api_key_env == "MY_KEY"
    cfg = block("claude-code")
    cfg.api_key_env = "MY_KEY"
    with pytest.raises(UsageError, match="does not apply to driver claude-code"):
        resolve_hunt(cfg, env={"MY_KEY": "abc"}, which=lambda b: "/bin/claude", task="fix-guide")


def table_cells(path: Path) -> dict[tuple[str, str], str]:
    lines = path.read_text(encoding="utf-8").splitlines()
    start = next(i for i, ln in enumerate(lines) if ln.startswith("| Task |"))
    header = [c.strip(" `") for c in lines[start].strip("|").split("|")]
    cells: dict[tuple[str, str], str] = {}
    for line in lines[start + 2 :]:
        if not line.startswith("|"):
            break
        row = [c.strip(" `") for c in line.strip("|").split("|")]
        for driver, value in zip(header[1:], row[1:], strict=True):
            cells[(row[0], driver)] = value
    return cells


@pytest.mark.parametrize("doc", ["docs/ai.md", "docs/integrations/providers.md"])
def test_c13_docs_carry_the_task_by_driver_table(doc: str) -> None:
    cells = table_cells(ROOT / doc)
    assert len(cells) == 20
    for task in TASKS:
        for driver in DRIVERS:
            want = "yes" if driver in TASK_DRIVERS[task] else "no"
            assert cells[(task, driver)] == want, (doc, task, driver)
    text = (ROOT / doc).read_text(encoding="utf-8")
    assert "Ollama" in text and "driver: openai" in text and "base_url" in text
    assert "runtime box" in text and "assay-runtime-box" in text
