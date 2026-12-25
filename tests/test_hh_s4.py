"""hunt-hardening S4 (criteria 34-43, 39a): the wrap-up reserve and one forced round."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from assay.hunt import caps as caps_mod
from assay.hunt.agent import AgentLoopDriver, Backend, ToolUse, Turn
from assay.hunt.caps import Caps, reserve_usd
from assay.hunt.driver import HUNT_TOOLSET
from assay.hunt.settings import HuntSettings
from assay.hunt.tools import HuntLog, HuntTools
from assay.redact import Redactor
from tests.test_h1_hunt_session import (
    HuntDocker,
    deps_for,
    hunt,
    ledger,
    scan,  # noqa: F401  (fixture)
)
from tests.test_hh_s1 import Sess


def caps(max_usd: float | None, spent: list[float | None], reserve: bool = True) -> Caps:
    c = Caps(max_usd, 60, 50, 0.0, clock=lambda: 0.0, reserve=reserve)
    c.cost = lambda: spent[0]
    return c


def test_c34_reserve_floor_and_ceiling() -> None:
    assert reserve_usd(10) == pytest.approx(0.50)
    assert reserve_usd(0.50) == pytest.approx(0.05)
    assert reserve_usd(0.10) == pytest.approx(0.025)


def test_c35_phase_run_wrapup_stop() -> None:
    spent: list[float | None] = [9.00]
    c = caps(10, spent)
    assert c.phase() == "run"
    spent[0] = 9.60
    assert c.phase() == "wrapup"  # a step cost 0.60, and 0.40 left is below the reserve too
    spent[0] = 10.0
    assert c.phase() == "stop"


def test_c35_largest_step_cost_grows_the_reserve() -> None:
    spent: list[float | None] = [0.0]
    c = caps(10, spent)
    for value in (0.0, 2.0, 4.0, 6.0):  # steps of 2.0
        spent[0] = value
        assert c.phase() == "run"
    spent[0] = 7.9  # 2.1 left: above the step cost 2.0 and the reserve 0.50
    assert c.phase() == "run"
    spent[0] = 8.1  # 1.9 left: above the reserve, below the step cost
    assert c.phase() == "wrapup"


def test_c35_step_cost_is_capped_by_the_ceiling() -> None:
    spent: list[float | None] = [0.0]
    c = caps(10, spent)
    c.phase()
    spent[0] = 4.0  # one step of 4.0, capped at 25% = 2.5
    assert c.phase() == "run"
    spent[0] = 7.4  # 2.6 left: above the capped 2.5 (a step of 3.4 again, still capped)
    assert c.phase() == "run"
    spent[0] = 7.6  # 2.4 left: below the capped 2.5
    assert c.phase() == "wrapup"


def test_c35_boundary_at_exactly_the_reserve_still_runs() -> None:
    spent: list[float | None] = [9.50]
    assert caps(10, spent).phase() == "run"
    spent[0] = 9.51
    assert caps(10, spent).phase() == "wrapup"


def test_c39_no_max_usd_or_no_cost_means_run() -> None:
    assert caps(None, [99.0]).phase() == "run"
    assert caps(10, [None]).phase() == "run"


def test_c39a_and_c42_no_reserve_keeps_todays_refusal() -> None:
    c = caps(10, [9.9], reserve=False)
    assert c.phase() == "run"
    assert c.refusal(0) is None
    c = caps(10, [10.0], reserve=False)
    assert c.refusal(0) == f"{caps_mod.BUDGET}: max_usd 10.00 is spent; {caps_mod.ALLOWED}"


def tools_for(tmp: Path, spent: list[float | None], max_usd: float = 10) -> HuntTools:
    t = HuntTools(Sess("hello"), HuntLog(tmp, Redactor()), 50)
    t.caps = caps(max_usd, spent)
    return t


def test_c36_wrapup_refuses_commands_without_counting_a_step(tmp_path: Path) -> None:
    t = tools_for(tmp_path, [9.60])
    msg = (
        "wrap-up: budget reserve reached ($9.60 of $10.00 used): no more commands; report each "
        "finding you can already prove with report_finding, then reply with your summary"
    )
    assert t.box_exec("id") == {"error": msg}
    assert t.target_restart() == {"error": msg}
    assert t.steps == 0 and t.commands == 0 and t.limit_hit is None


CANDIDATE: dict[str, Any] = {
    "title": "t",
    "kind": "dast",
    "severity": "high",
    "cwe": "CWE-89",
    "location": {"method": "GET", "url": "http://web:80/x", "param": "q"},
    "description": "d",
    "poc": "curl $TARGET_URL",
}


def test_c37_report_finding_runs_in_wrapup_and_is_refused_at_stop(tmp_path: Path) -> None:
    spent: list[float | None] = [9.60]
    t = tools_for(tmp_path, spent)
    t.base_url = "http://web:80"
    r = t.report_finding(**CANDIDATE)
    assert "accepted" in r and "marker" not in json.dumps(r) and "ASSAY-DATA" not in str(r)
    assert t.wrapup_started and t.wrapup_base == 0
    spent[0] = 10.0
    r2 = t.report_finding(**{**CANDIDATE, "title": "u", "cwe": "CWE-79"})
    assert r2["error"].startswith(caps_mod.BUDGET)


def test_c38_one_more_turn_then_the_loop_stops(tmp_path: Path) -> None:
    spent: list[float | None] = [9.60]
    t = tools_for(tmp_path, spent)
    t.base_url = "http://web:80"
    seen: list[Any] = []

    class B(Backend):
        def __init__(self) -> None:
            self.n = 0

        def turn(self) -> Turn:
            self.n += 1
            uses = [ToolUse(f"c{self.n}", "box_exec", {"command": "id"})]
            if self.n == 2:
                uses.append(ToolUse("r", "report_finding", {**CANDIDATE}))
            return Turn("", uses, 1, 1)

        def add_results(self, uses: list[ToolUse], results: list[Any]) -> None:
            seen.append(results)

        def classify(self, exc: Exception) -> str:
            return str(exc)

    class Endpoint:
        url = token = ""
        tools = t

    settings = HuntSettings("openai", "m", max_usd=None, max_minutes=5, max_steps=50)
    b = B()
    d = AgentLoopDriver(settings, lambda e: None, {}, lambda brief: b, HUNT_TOOLSET)
    d.start("brief", Endpoint())
    assert d._done.wait(10)
    assert b.n == 2 and len(seen) == 2
    assert seen[0][0][0]["error"].startswith("wrap-up:")
    assert seen[1][0][0]["error"].startswith("wrap-up:")
    assert "accepted" in seen[1][1][0]
    assert d.result is not None and d.result.status == "completed"


def test_c40_time_and_steps_have_no_reserve(tmp_path: Path) -> None:
    t = tools_for(tmp_path, [1.0])
    t.max_steps = 1
    t.caps.max_steps = 1  # type: ignore[union-attr]
    assert "accepted" not in t.box_exec("a")  # a framed result, not a refusal
    r = t.box_exec("b")
    assert r["error"].startswith(caps_mod.STEPS) and caps_mod.ALLOWED in r["error"]


def api_hunt(scan: Path) -> None:  # noqa: F811
    """The scan's recipe with an `anthropic` hunt block (price set, so the cap is measurable)."""
    from tests.test_h1_hunt_session import ASSAY_YAML, HUNT_YAML

    cfg = scan.parent.parent.parent.parent.parent / "target" / "assay.yaml"
    block = (
        "hunt:\n  driver: anthropic\n  model: m\n  max_minutes: 5\n  max_steps: 10\n"
        "  max_usd: 1\n  price: {input_per_mtok: 1, output_per_mtok: 1}\n"
    )
    cfg.write_text(ASSAY_YAML.replace(HUNT_YAML, block))


def test_c41_ledger_and_summary_when_entered(scan: Path) -> None:  # noqa: F811
    api_hunt(scan)
    docker = HuntDocker()

    def script(t: HuntTools) -> None:
        t.box_exec("id")

    deps, _ = deps_for(docker, script, env={"ANTHROPIC_API_KEY": "x"})
    made_cost = 0.97
    orig = deps.driver_factory

    def factory(settings: Any, sink: Any) -> Any:
        d = orig(settings, sink)
        d.cost = made_cost
        return d

    deps.driver_factory = factory
    _, out, _ = hunt(scan, deps)
    w = ledger(scan)["wrapup"]
    assert w == {"entered": True, "reserve_usd": 0.05, "reported_after": 0}
    assert "  wrap-up: entered at $0.97 of $1.00, 0 reported after" in out


def test_c41_not_entered_prints_no_line(scan: Path) -> None:  # noqa: F811
    api_hunt(scan)
    deps, _ = deps_for(HuntDocker(), lambda t: t.box_exec("id"), env={"ANTHROPIC_API_KEY": "x"})
    _, out, _ = hunt(scan, deps)
    assert ledger(scan)["wrapup"] == {"entered": False, "reserve_usd": 0.05, "reported_after": 0}
    assert "wrap-up:" not in out


def test_c39a_claude_code_has_no_reserve(scan: Path) -> None:  # noqa: F811
    deps, _ = deps_for(HuntDocker(), lambda t: t.box_exec("id"))
    _, out, _ = hunt(scan, deps, driver="claude-code", max_usd=2.0)
    assert "wrapup" not in ledger(scan)
    assert "wrap-up reserve: not available for claude-code (the CLI enforces the cap)" in out


def test_c42_other_toolsets_construct_caps_without_a_reserve() -> None:
    import inspect

    from assay.attack import run as attack_run
    from assay.report import guide
    from assay.supply_chain import triage

    for mod in (attack_run, guide, triage):
        assert "reserve" not in inspect.getsource(mod)
