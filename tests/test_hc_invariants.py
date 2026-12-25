"""hunt-context invariants (criteria 38-44): nothing the feature adds changes an outcome."""

from __future__ import annotations

import ast
import json
from pathlib import Path
from typing import Any

import pytest

from assay.hunt import compactor, repeats, taskrun, taskview
from assay.hunt.candidate import Candidate
from assay.hunt.histories import OPENAI
from assay.hunt.settings import HuntSettings
from assay.hunt.tasks import free_task
from assay.redact import Redactor
from tests.hc_helpers import Box, history, make_tools
from tests.test_h2_hunt_replay import args

HUNT = Path(__file__).resolve().parents[1] / "src" / "assay" / "hunt"
NEW = ("context", "ledger", "repeats", "compactor", "histories")


def imported(path: Path) -> set[str]:
    names: set[str] = set()
    for node in ast.walk(ast.parse(path.read_text())):
        if isinstance(node, ast.ImportFrom):
            names.add(node.module or "")
            names.update(a.name for a in node.names)
        elif isinstance(node, ast.Import):
            names.update(a.name for a in node.names)
    return names


# -- criterion 39 ------------------------------------------------------------------------------


@pytest.mark.parametrize("module", ["replay", "oracles", "regate", "candidate", "quotes"])
def test_c39_the_replay_reads_none_of_the_new_modules(module: str) -> None:
    names = imported(HUNT / f"{module}.py")
    for new in NEW:
        assert f"assay.hunt.{new}" not in names and new not in names, (module, new)


# -- criteria 40, 41 ---------------------------------------------------------------------------


def run_session(tmp_path: Path, feature: bool) -> tuple[list[Candidate], dict[str, Any]]:
    tools = make_tools(tmp_path, steps=40, box=Box({"cmd 1": (0, "q" * 30000, "")}))
    if feature:
        tools.stream_limit = 2000
    for i in range(1, 13):
        tools.box_exec(f"cmd {i}")
    if feature:  # the hooks run over a history that is far over its budget
        backend = type("B", (), {"messages": history(12, 2000), "history": OPENAI})()
        compactor.Compactor(tools, backend, 4000).before_turn()
    tools.box_exec("cmd 1")  # a repeat: a notice, never a verdict
    res = tools.report_finding(**args())
    rec = taskrun.Record(free_task())
    rec.candidates = [c.id for c in tools.candidates]
    rec.context = tools.stats.as_dict() if feature and tools.stats.active() else None
    state = taskrun.verdict(
        rec, True, [], [(c.location.get("url", ""), None) for c in tools.candidates]
    )
    doc = taskrun.document("queue", "d", [rec])
    return tools.candidates, {"res": res, "state": state, "counts": taskview.counts(doc)}


def test_c40_c41_the_same_candidates_and_states_with_the_feature_on_and_off(tmp_path: Path) -> None:
    off_c, off = run_session(tmp_path / "off", False)
    on_c, on = run_session(tmp_path / "on", True)
    assert [c.id for c in on_c] == [c.id for c in off_c] and on_c
    assert [c.severity for c in on_c] == [c.severity for c in off_c]
    assert on == off


# -- criterion 42 ------------------------------------------------------------------------------


def test_c42_a_planted_secret_is_in_no_written_file_and_no_model_text(tmp_path: Path) -> None:
    secret = "ZZ-planted-secret-4242"
    box = Box({f"curl -H 'x: {secret}' $TARGET_URL": (0, f"token {secret} " + "y" * 3000, "")})
    tools = make_tools(tmp_path, steps=40, box=box, redactor=Redactor([secret]))
    shown = [tools.box_exec(f"curl -H 'x: {secret}' $TARGET_URL")]
    for i in range(2, 14):
        shown.append(tools.box_exec(f"cmd {i}"))
    tools.box_exec(f"curl -H 'x: {secret}' $TARGET_URL")
    tools.box_exec(f"curl -H 'x: {secret}' $TARGET_URL")  # refused: the 3rd
    backend = type("B", (), {"messages": history(12, 2000), "history": OPENAI})()
    backend.messages[3]["content"] = json.dumps(shown[0])
    compactor.Compactor(tools, backend, 4000).before_turn()
    everything = json.dumps(shown) + json.dumps(backend.messages)
    everything += "".join(p.read_text() for p in tmp_path.rglob("*") if p.is_file())
    assert secret not in everything


# -- criterion 43 ------------------------------------------------------------------------------


def test_c43_run_py_does_not_grow_and_new_modules_stay_small() -> None:
    assert len((HUNT / "run.py").read_text().splitlines()) <= 1062
    for name in NEW:
        assert len((HUNT / f"{name}.py").read_text().splitlines()) < 250, name


# -- criterion 44 ------------------------------------------------------------------------------


def test_c44_a_broken_detector_never_ends_a_task(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def boom(self: Any, *a: Any, **k: Any) -> Any:
        raise RuntimeError("detector")

    monkeypatch.setattr(repeats.Repeats, "check", boom)
    monkeypatch.setattr(repeats.Repeats, "record", boom)
    tools = make_tools(tmp_path)
    for _ in range(4):
        res = tools.box_exec("same")
        assert "error" not in res and "notice" not in res
    assert not tools.repeat_stopped
    assert '"kind": "warn"' in (tmp_path / "hunt" / "transcript.jsonl").read_text()


def test_c44_the_loop_survives_a_compactor_that_fails_to_build(tmp_path: Path) -> None:
    from assay.hunt.agent import AgentLoopDriver, Backend, Turn

    class Done(Backend):
        owns_history = True
        history = None  # a broken adapter

        def __init__(self) -> None:
            self.messages: list[dict] = []

        def turn(self) -> Turn:
            return Turn("done", [])

    tools = make_tools(tmp_path)
    settings = HuntSettings("openai", "m", 5, 5, None, context_tokens=4000)
    driver = AgentLoopDriver(settings, lambda e: None, {}, lambda b: Done())
    driver.start("brief", type("E", (), {"tools": tools})())  # type: ignore[arg-type]
    driver._thread.join(timeout=10)  # type: ignore[union-attr]
    assert driver.result is not None and driver.result.status == "completed"
