"""Hunter S3: the hunt stops at its ceilings and says what it did (criteria 25-31). The cap logic is
pure and driver-independent (`assay.hunt.caps`); the end-to-end cases use a fake driver and fake
Docker."""

from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from assay.config import Price
from assay.hunt import driver as driver_mod
from assay.hunt.caps import BUDGET, STEPS, TIME, Caps, cost_from_tokens
from assay.hunt.driver import ClaudeCodeDriver, Progress
from assay.hunt.tools import HuntTools
from assay.output import run_dir_for
from tests.test_h1_hunt_session import (
    ASSAY_YAML,
    ENDPOINT,
    SETTINGS,
    FakeDriver,
    HuntDocker,
    deps_for,
    document,
    fake_popen,
    hunt,
    init_event,
    ledger,
    torn_down,
)
from tests.test_h2_hunt_replay import PocDocker, args, poc_when_up
from tests.test_h2_hunt_replay import scan as scan
from tests.test_s5_dynamic import FakeClock

# -- criterion 25: budget -----------------------------------------------------------------------


def caps(max_usd: float | None, spent: float | None, **kw: Any) -> Caps:
    kw.setdefault("clock", lambda: 0.0)
    return Caps(max_usd, kw.pop("minutes", 30), kw.pop("steps", 100), 0.0, lambda: spent, **kw)


def test_c25_no_step_starts_at_or_above_the_cap() -> None:
    assert caps(1.00, 0.98).refusal(0) is None  # 0.98 < 1.00: this step may start
    refused = caps(1.00, 1.03).refusal(0)  # it ended at 1.03
    assert refused is not None and refused.startswith(f"{BUDGET}: ")
    assert caps(1.00, 1.00).refusal(0) is not None  # at the cap: no step
    assert caps(1.00, 1.00).reached() == BUDGET


def test_c25_a_local_model_without_a_price_has_no_budget_stop() -> None:
    unknown = caps(None, None)
    assert unknown.reached() is None and unknown.refusal(5) is None
    assert caps(1.0, None).reached() is None  # a cap but no cost known: only the other caps
    assert cost_from_tokens(1_000, 1_000, None) is None


def test_c25_cost_is_tokens_times_price_per_million() -> None:
    price = Price(input_per_mtok=3.0, output_per_mtok=15.0)
    assert cost_from_tokens(1_000_000, 500_000, price) == pytest.approx(10.5)
    assert cost_from_tokens(0, 0, price) == 0.0


class Spending(FakeDriver):
    """A fake driver whose reported cost the script can move."""

    def __init__(self, script: Callable[[HuntTools, Spending], None]) -> None:
        super().__init__(lambda t: script(t, self), cost=0.0)


def with_driver(deps: Any, drv: FakeDriver) -> None:
    deps.driver_factory = lambda s, sink: drv


def test_c25_budget_reached_replays_the_accepted_candidates_and_keeps_ran(scan: Path) -> None:
    results: list[dict[str, Any]] = []

    def script(t: HuntTools, drv: Spending) -> None:
        drv.cost = 0.98
        results.append(t.box_exec("id"))  # starts at 0.98 < 1.00
        results.append(t.report_finding(**args()))
        drv.cost = 1.03  # that step took it over the cap
        results.append(t.box_exec("id"))  # must not start

    docker = PocDocker(poc_when_up)
    deps, _ = deps_for(docker)
    with_driver(deps, Spending(script))
    code, out, _ = hunt(scan, deps, max_usd=1.0)
    assert "accepted" in results[1] and results[2]["error"].startswith(BUDGET)
    entry = ledger(scan)
    assert (entry["status"], entry["reason"], entry["cost_usd"]) == ("ran", BUDGET, 1.03)
    assert (entry["candidates"], entry["reproduced"]) == (1, 1)  # replayed after the cut
    assert "budget reached" in out
    torn_down(docker)
    assert code == 1  # the reproduced finding is high


# -- criterion 26: time and steps ----------------------------------------------------------------


def test_c26_time_and_step_refusals() -> None:
    now = {"t": 0.0}
    c = Caps(None, 2, 3, 0.0, lambda: None, clock=lambda: now["t"])
    assert c.refusal(0) is None
    assert c.refusal(3) == f"{STEPS} (3): no further tool call runs; reply with your summary"
    now["t"] = 119.9
    assert c.reached() is None
    now["t"] = 120.0
    assert c.reached() == TIME
    assert (c.refusal(0) or "").startswith(f"{TIME}: ")


def test_c26_the_tools_refuse_steps_past_the_time_limit_and_name_it(scan: Path) -> None:
    seen: list[dict[str, Any]] = []
    clock = {"t": 0.0}

    def script(t: HuntTools) -> None:
        t.caps = Caps(None, 1, 50, 0.0, lambda: None, clock=lambda: clock["t"])
        seen.append(t.box_exec("id"))
        clock["t"] = 61.0
        seen.append(t.box_exec("id"))

    deps, _ = deps_for(HuntDocker(), script)
    hunt(scan, deps)
    assert "exit_code" in seen[0] and seen[1]["error"].startswith(TIME)
    assert ledger(scan)["reason"] == TIME


def test_c26_max_minutes_ends_the_driver_and_still_replays(scan: Path) -> None:
    src = Path(json.loads(scan.read_text())["target"]["source"])
    (src / "assay.yaml").write_text(ASSAY_YAML.replace("max_minutes: 5", "max_minutes: 0.001"))

    class Endless(FakeDriver):
        def progress(self) -> Progress:
            return Progress(False, None)

    clock = {"t": 1000.0}

    def script(t: HuntTools) -> None:
        t.report_finding(**args())
        clock["t"] += 600.0  # far past 0.001 minutes, whatever the machine load

    docker = PocDocker(poc_when_up)
    deps, _ = deps_for(docker)
    deps.monotonic = lambda: clock["t"]
    drv = Endless(script)
    with_driver(deps, drv)
    hunt(scan, deps)
    entry = ledger(scan)
    assert (entry["status"], entry["reason"]) == ("ran", TIME) and drv.stopped
    assert entry["reproduced"] == 1


def test_c26_max_steps_reports_step_limit_reached(scan: Path) -> None:
    src = Path(json.loads(scan.read_text())["target"]["source"])
    (src / "assay.yaml").write_text(ASSAY_YAML.replace("max_steps: 10", "max_steps: 2"))

    def script(t: HuntTools) -> None:
        for _ in range(3):
            t.box_exec("id")

    deps, _ = deps_for(HuntDocker(), script)
    hunt(scan, deps)
    assert ledger(scan)["reason"] == STEPS


# -- criterion 27 and 28 ------------------------------------------------------------------------


def test_c27_ledger_fields(scan: Path) -> None:
    def script(t: HuntTools) -> None:
        t.box_exec("a")
        t.box_exec("b")
        t.report_finding(**args())
        loc = {"method": "GET", "url": "http://web:80/x", "param": ""}
        t.report_finding(**args(location=loc, poc="curl $TARGET_URL/x"))

    def handler(script_text: str, stopped: bool) -> Any:
        from assay.runner import Outcome

        if "/x" in script_text:
            return Outcome(0)
        return poc_when_up(script_text, stopped)

    deps, _ = deps_for(PocDocker(handler), script)
    hunt(scan, deps, max_usd=2.0)
    entry = ledger(scan)
    assert {k: entry[k] for k in ("driver", "model", "cost_usd", "commands")} == {
        "driver": "claude-code",
        "model": "sonnet",
        "cost_usd": 0.12,
        "commands": 2,
    }
    assert (entry["candidates"], entry["reproduced"], entry["discarded"]) == (2, 1, 1)


def test_c28_no_candidates_is_ran_with_zero_and_findings_unchanged(scan: Path) -> None:
    before = json.loads(scan.read_text())
    deps, _ = deps_for(HuntDocker(), lambda t: t.box_exec("id"))
    code, _, _ = hunt(scan, deps)
    after = json.loads(scan.read_text())
    entry = ledger(scan)
    assert (entry["status"], entry["candidates"], entry["reproduced"]) == ("ran", 0, 0)
    assert after["findings"] == before["findings"] and code == 0
    assert not (run_dir_for(scan) / "hunt" / "replays").exists()


# -- criterion 29: failures ------------------------------------------------------------------


class Failing(FakeDriver):
    def __init__(self, reason: str, refused: bool = False, status: str = "error") -> None:
        super().__init__(lambda t: t.box_exec("id") if not refused else None, cost=0.0)
        self.reason, self.refused, self.status = reason, refused, status

    def stop(self) -> driver_mod.DriverResult:
        self.stopped = True
        return driver_mod.DriverResult(self.status, self.reason, 0.0, [], refused=self.refused)


@pytest.mark.parametrize(
    "reason",
    [
        "provider rejected the API key (HTTP 401)",
        "API error three times in a row: HTTP 503",
        "model does not support tool calls",
        "claude CLI is not authenticated: Not logged in",
    ],
)
def test_c29_provider_and_cli_failures_mark_hunter_failed_and_exit_3(
    scan: Path, reason: str
) -> None:
    docker = HuntDocker()
    deps, _ = deps_for(docker)
    with_driver(deps, Failing(reason))
    code, out, _ = hunt(scan, deps)
    entry = ledger(scan)
    assert (entry["status"], entry["reason"]) == ("failed", reason)
    assert code == 3 and reason in out
    torn_down(docker)


def test_c29_a_model_that_refuses_before_the_first_command_fails(scan: Path) -> None:
    deps, _ = deps_for(HuntDocker())
    with_driver(deps, Failing("", refused=True, status="completed"))
    code, _, _ = hunt(scan, deps)
    entry = ledger(scan)
    assert entry["status"] == "failed" and "refused the task" in entry["reason"] and code == 3


def test_c29_a_refusal_flag_after_commands_ran_is_not_a_failure(scan: Path) -> None:
    class Late(Failing):
        def __init__(self) -> None:
            super().__init__("", refused=True, status="completed")
            self.script = lambda t: t.box_exec("id")

    deps, _ = deps_for(HuntDocker())
    with_driver(deps, Late())
    code, _, _ = hunt(scan, deps)
    assert ledger(scan)["status"] == "ran" and code == 0


def test_c29_failed_hunter_with_a_failing_gate_still_exits_1(scan: Path) -> None:
    d = json.loads(scan.read_text())
    d["findings"][0]["severity"] = "high"
    scan.write_text(json.dumps(d))
    deps, _ = deps_for(HuntDocker())
    with_driver(deps, Failing("model does not support tool calls"))
    code, _, _ = hunt(scan, deps)
    assert code == 1 and ledger(scan)["status"] == "failed"


def cli_result(**over: Any) -> dict[str, Any]:
    return {"type": "result", "subtype": "success", "is_error": False, "total_cost_usd": 0.0} | over


def test_c29_claude_cli_not_authenticated_and_refusal_are_mapped() -> None:
    init = init_event(list(driver_mod.ALLOWED_TOOLS))
    drv = ClaudeCodeDriver(
        SETTINGS,
        lambda e: None,
        env={},
        popen=fake_popen([init, cli_result(is_error=True, result="Not logged in")], {}),
    )
    drv.start("b", ENDPOINT)
    result = drv.stop()
    assert (
        result.status == "error"
        and result.reason == "claude CLI is not authenticated: Not logged in"
    )
    # no tool call at all: flagged for the driver-independent layer
    drv = ClaudeCodeDriver(
        SETTINGS, lambda e: None, env={}, popen=fake_popen([init, cli_result()], {})
    )
    drv.start("b", ENDPOINT)
    result = drv.stop()
    assert result.status == "completed" and result.refused
    # the CLI's own budget stop is a completed hunt, not an error
    drv = ClaudeCodeDriver(
        SETTINGS,
        lambda e: None,
        env={},
        popen=fake_popen(
            [init, cli_result(subtype="error_max_budget_usd", is_error=True, total_cost_usd=0.51)],
            {},
        ),
    )
    drv.start("b", ENDPOINT)
    result = drv.stop()
    assert (result.status, result.cost_usd) == ("completed", 0.51)


def test_c25_the_cli_stopping_at_its_own_budget_is_budget_reached(scan: Path) -> None:
    class Capped(FakeDriver):
        def stop(self) -> driver_mod.DriverResult:
            return driver_mod.DriverResult("completed", None, 0.5, [])

    deps, _ = deps_for(HuntDocker())
    with_driver(deps, Capped(lambda t: t.box_exec("id"), cost=0.5))
    hunt(scan, deps)  # the file's max_usd is 0.5
    assert ledger(scan)["reason"] == BUDGET


# -- criterion 30: stdout summary ---------------------------------------------------------------


def test_c30_summary_lists_cost_time_counts_and_one_line_per_new_finding(scan: Path) -> None:
    other = args(
        title="IDOR on orders",
        severity="medium",
        cwe="CWE-639",
        location={"method": "GET", "url": "http://web:80/api/orders/2", "param": "id"},
    )

    def script(t: HuntTools) -> None:
        t.box_exec("id")
        t.report_finding(**args())
        t.report_finding(**other)

    deps, _ = deps_for(PocDocker(poc_when_up), script)
    _, out, _ = hunt(scan, deps)
    assert "cost $0.1200" in out and "time " in out
    assert "candidates 2, reproduced 2, discarded 0" in out
    ids = {f["title"]: f for f in json.loads(scan.read_text())["findings"]}
    for title, severity in (("SQL injection in search", "high"), ("IDOR on orders", "medium")):
        poc = ids[title]["poc"]["path"]
        assert f"new {severity} {title} - poc {poc}" in out


# -- criterion 31: Ctrl-C -------------------------------------------------------------------------


def test_c31_ctrl_c_during_the_replay_tears_down_and_leaves_findings_intact(scan: Path) -> None:
    def handler(script_text: str, stopped: bool) -> Any:
        raise KeyboardInterrupt

    docker = PocDocker(handler)
    deps, made = deps_for(docker, lambda t: t.report_finding(**args()))
    before = scan.read_text()
    with pytest.raises(KeyboardInterrupt):
        hunt(scan, deps)
    assert scan.read_text() == before
    assert made[0].stopped
    torn_down(docker)
    removed = [c for c in docker.calls if c[:3] == ("container", "rm", "-f")]
    assert any("-poc-" in c[3] for c in removed)  # the replay box too


def test_c31_ctrl_c_while_the_driver_runs(scan: Path) -> None:
    docker = HuntDocker()

    def script(t: HuntTools) -> None:
        raise KeyboardInterrupt

    deps, made = deps_for(docker, script)
    with pytest.raises(KeyboardInterrupt):
        hunt(scan, deps)
    assert made[0].stopped
    assert (ledger(scan)["status"], ledger(scan)["reason"]) == ("failed", "interrupted")
    torn_down(docker)


# the fixtures other test modules own, kept referenced so the imports stay honest
_ = (document, FakeClock)
