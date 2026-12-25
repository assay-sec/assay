"""Hunter S5: a hunt session over `assay mcp` for an external agent (criteria 37-43). Fake Docker,
the real MCP client in-process; no model, no network."""

from __future__ import annotations

import json
import threading
from pathlib import Path
from typing import Any

import anyio
from mcp import Client

from assay.hunt.external import HuntManager
from assay.hunt.run import HuntDeps
from assay.mcp_server import HUNT_TOOL_NAMES, TOOL_NAMES, build_server
from assay.output import run_dir_for
from assay.runner import Outcome
from tests.conftest import FakeRunner
from tests.fixtures.hunt_hardening.frames import unframe
from tests.test_h1_hunt_session import ASSAY_YAML, HuntDocker, ledger, torn_down
from tests.test_h2_hunt_replay import PocDocker, args, poc_when_up
from tests.test_h2_hunt_replay import scan as scan
from tests.test_s5_dynamic import FakeClock

NO_HUNT_YAML = ASSAY_YAML.split("hunt:")[0]


class Ticks:
    def __init__(self) -> None:
        self.t = 0.0

    def __call__(self) -> float:
        return self.t


def manager(docker: HuntDocker, ticks: Ticks | None = None) -> HuntManager:
    deps = HuntDeps(runner=FakeRunner(), docker=docker, clock=FakeClock(), env={})
    return HuntManager(deps, trust_repo_recipe=True, clock=ticks or Ticks(), watch_s=None)


def call(server: Any, name: str, arguments: dict[str, Any]) -> tuple[bool, Any]:
    async def go() -> tuple[bool, Any]:
        async with Client(server) as client:
            result = await client.call_tool(name, arguments)
            text = "".join(getattr(c, "text", "") for c in result.content)
            if result.is_error:
                return True, text.removeprefix(f"Error executing tool {name}: ")
            data = result.structured_content
            if isinstance(data, dict) and set(data) == {"result"}:
                data = data["result"]
            return False, data if data is not None else json.loads(text)

    return anyio.run(go)


def open_session(server: Any, scan: Path) -> str:
    err, started = call(server, "hunt_start", {"findings_path": str(scan)})
    assert not err, started
    return started["session_id"]


def test_server_serves_gate_tools_plus_the_five_hunt_tools() -> None:
    server = build_server(hunts=manager(HuntDocker()))

    async def names() -> list[str]:
        async with Client(server) as client:
            return sorted(t.name for t in (await client.list_tools()).tools)

    assert anyio.run(names) == sorted(TOOL_NAMES + HUNT_TOOL_NAMES)


# criterion 37
def test_c37_hunt_start_opens_the_session_without_hunt_block_and_returns_the_brief(
    scan: Path,
) -> None:
    (scan.parents[4] / "target" / "assay.yaml").write_text(NO_HUNT_YAML)
    docker = HuntDocker()
    server = build_server(hunts=manager(docker))
    err, out = call(server, "hunt_start", {"findings_path": str(scan)})
    assert not err, out
    assert out["session_id"]
    assert "Findings of the scan: 1" in out["brief"] and "codeql: skipped" in out["brief"]
    names = docker.names()
    assert names.index("network-create") < names.index("compose")
    assert any(c[:3] == ("container", "run", "-d") for c in docker.calls)  # the attack box
    call(server, "hunt_finish", {"session_id": out["session_id"]})
    torn_down(docker)


def test_c37_invalid_findings_is_an_invalid_error_and_starts_nothing(tmp_path: Path) -> None:
    docker = HuntDocker()
    server = build_server(hunts=manager(docker))
    err, text = call(server, "hunt_start", {"findings_path": str(tmp_path / "nope.json")})
    assert err and text.startswith("invalid: assay: error: findings path")
    assert docker.calls == []


# criterion 38
def test_c38_tools_behave_like_the_embedded_ones_and_log_commands(scan: Path) -> None:
    docker = PocDocker(poc_when_up)
    server = build_server(hunts=manager(docker))
    sid = open_session(server, scan)
    err, ran = call(server, "box_exec", {"session_id": sid, "command": "id", "timeout_s": 9})
    assert not err and ran["exit_code"] == 0
    assert unframe(ran["stdout"]) == "uid=1000\n" and unframe(ran["stderr"]) == ""
    assert "9" in docker.execs[0]
    err, rep = call(server, "report_finding", {"session_id": sid, **args()})
    assert not err and "accepted" in rep
    err, dup = call(server, "report_finding", {"session_id": sid, **args()})
    assert dup["rejected"] == "duplicate" and "rule" in dup
    err, bad = call(server, "report_finding", {"session_id": sid, **args(poc="")})
    assert bad["rejected"] == "poc" and "rule" in bad
    err, restart = call(server, "target_restart", {"session_id": sid})
    assert restart == {"status": "ready"}
    log = (run_dir_for(scan) / "hunt" / "commands.log").read_text()
    assert log.count("\n") == 1 and 'command="id"' in log
    call(server, "hunt_finish", {"session_id": sid})


# criteria 39, 40
def test_c39_c40_finish_replays_merges_tears_down_and_ledger_is_external(scan: Path) -> None:
    docker = PocDocker(lambda s, stopped: Outcome(0) if s == "exit 0" else poc_when_up(s, stopped))
    server = build_server(hunts=manager(docker))
    sid = open_session(server, scan)
    call(server, "report_finding", {"session_id": sid, **args()})
    liar = args(title="lie", location=dict(args()["location"], param="x"), poc="exit 0")
    call(server, "report_finding", {"session_id": sid, **liar})
    err, done = call(server, "hunt_finish", {"session_id": sid})
    assert not err, done
    assert [r["title"] for r in done["reproduced"]] == ["SQL injection in search"]
    assert len(done["discarded"]) == 1  # criterion 9: the code is the reason, the detail apart
    assert done["discarded"][0]["reason"] == "passes_with_target_stopped"
    assert done["discarded"][0]["detail"] == ""
    assert done["findings_path"] == str(scan)
    assert done["exit_code"] == 1  # a reproduced high fails the default gate
    torn_down(docker)
    entry = ledger(scan)
    assert (entry["driver"], entry["model"], entry["cost_usd"]) == ("external", None, None)
    assert (entry["status"], entry["candidates"], entry["reproduced"], entry["discarded"]) == (
        "ran",
        2,
        1,
        1,
    )
    doc = json.loads(scan.read_text())
    assert any(f["sources"][-1]["tool"] == "hunter" for f in doc["findings"])
    err, text = call(server, "box_exec", {"session_id": sid, "command": "id"})
    assert err and text.startswith("unknown_session")


def test_c39_finish_with_no_candidates_exits_zero(scan: Path) -> None:
    server = build_server(hunts=manager(HuntDocker()))
    sid = open_session(server, scan)
    _err, done = call(server, "hunt_finish", {"session_id": sid})
    assert done["reproduced"] == [] and done["discarded"] == [] and done["exit_code"] == 0


# criterion 41
def test_c41_idle_ten_minutes_ends_the_session_like_finish(scan: Path) -> None:
    (scan.parents[4] / "target" / "assay.yaml").write_text(NO_HUNT_YAML)  # no max_minutes
    docker, ticks = PocDocker(poc_when_up), Ticks()
    hunts = manager(docker, ticks)
    server = build_server(hunts=hunts)
    sid = open_session(server, scan)
    call(server, "report_finding", {"session_id": sid, **args()})
    ticks.t = 500
    call(server, "box_exec", {"session_id": sid, "command": "id"})  # a call resets the idle clock
    ticks.t = 500 + 599
    assert hunts.tick() is None and hunts.live is not None
    ticks.t = 500 + 600
    assert hunts.tick() == "idle timeout"
    torn_down(docker)
    entry = ledger(scan)
    assert (entry["status"], entry["reason"], entry["reproduced"]) == ("ran", "idle timeout", 1)
    err, text = call(server, "hunt_finish", {"session_id": sid})
    assert err and text.startswith("unknown_session")


def test_c41_hunt_max_minutes_ends_the_session(scan: Path) -> None:
    docker, ticks = PocDocker(poc_when_up), Ticks()  # the recipe has max_minutes: 5
    hunts = manager(docker, ticks)
    server = build_server(hunts=hunts)
    sid = open_session(server, scan)
    call(server, "report_finding", {"session_id": sid, **args()})
    for t in (100, 200, 299):  # calls keep it from idling, the clock is still under 5 minutes
        ticks.t = t
        call(server, "box_exec", {"session_id": sid, "command": "id"})
        assert hunts.tick() is None
    ticks.t = 300
    assert hunts.tick() == "time limit reached"
    torn_down(docker)
    entry = ledger(scan)
    assert (entry["status"], entry["reason"], entry["reproduced"]) == (
        "ran",
        "time limit reached",
        1,
    )


def test_c41_a_call_in_flight_is_not_idle(scan: Path) -> None:
    gate, entered = threading.Event(), threading.Event()
    docker, ticks = HuntDocker(), Ticks()

    def slow(argv: list[str]) -> Outcome:
        entered.set()
        gate.wait(10)
        return Outcome(0, "")

    docker.exec_handler = slow
    hunts = manager(docker, ticks)
    server = build_server(hunts=hunts)
    sid = open_session(server, scan)
    worker = threading.Thread(
        target=call, args=(server, "box_exec", {"session_id": sid, "command": "sleep"})
    )
    worker.start()
    assert entered.wait(10)
    ticks.t = 5000  # idle by the clock, but a call is running (and no max_minutes hit: 5 min)
    hunts.live.max_minutes = None  # type: ignore[union-attr]
    assert hunts.tick() is None
    gate.set()
    worker.join(10)
    call(server, "hunt_finish", {"session_id": sid})


# criterion 42
def test_c42_one_session_at_a_time_and_unknown_session(scan: Path) -> None:
    docker = HuntDocker()
    server = build_server(hunts=manager(docker))
    sid = open_session(server, scan)
    err, text = call(server, "hunt_start", {"findings_path": str(scan)})
    assert err and text == f"busy: hunt session {sid} is open"
    for tool, extra in (
        ("box_exec", {"command": "id"}),
        ("target_restart", {}),
        ("hunt_finish", {}),
    ):
        err, text = call(server, tool, {"session_id": "nope", **extra})
        assert err and text.startswith("unknown_session")
    call(server, "hunt_finish", {"session_id": sid})
    err, again = call(server, "hunt_start", {"findings_path": str(scan)})  # free again
    assert not err and again["session_id"] != sid
    call(server, "hunt_finish", {"session_id": again["session_id"]})


def test_c42_failed_open_frees_the_slot_and_records_failure(scan: Path) -> None:
    docker = HuntDocker(fail_pull="nginx")
    hunts = manager(docker)
    server = build_server(hunts=hunts)
    err, text = call(server, "hunt_start", {"findings_path": str(scan)})
    assert err and text.startswith("failed:") and hunts.live is None
    assert ledger(scan)["status"] == "failed" and ledger(scan)["driver"] == "external"
    assert "network-create" not in docker.names()


# criterion 43
def test_c43_shutdown_removes_everything_and_is_idempotent(scan: Path) -> None:
    docker = HuntDocker()
    hunts = manager(docker)
    server = build_server(hunts=hunts)
    open_session(server, scan)
    hunts.shutdown()
    torn_down(docker)
    hunts.shutdown()
    assert hunts.live is None
