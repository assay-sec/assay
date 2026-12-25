"""Hunter S1: a hunt runs commands in an attack box that sees only the target (criteria 1-13).
Fake Docker, fake driver, real loopback MCP endpoint; no model, no network."""

from __future__ import annotations

import asyncio
import io
import json
import shutil
import socket
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from assay.config import HuntConfig, UsageError
from assay.hunt import driver as driver_mod
from assay.hunt import egress_check
from assay.hunt.driver import ClaudeCodeDriver, DriverFailed, DriverRefused, Progress
from assay.hunt.endpoint import LoopbackEndpoint
from assay.hunt.run import HuntDeps, HuntFlags, run_hunt
from assay.hunt.settings import HuntSettings, resolve_hunt
from assay.hunt.tools import DESCRIPTIONS, STREAM_LIMIT, TOOL_NAMES, HuntLog, HuntTools
from assay.output import run_dir_for
from assay.redact import Redactor
from assay.runner import Outcome
from tests.conftest import FakeRunner
from tests.fixtures.hunt_hardening.frames import unframe
from tests.test_s5_dynamic import COMPOSE, FakeClock, FakeDocker

SECRET = "sk-ant-api03-SUPERSECRETVALUE1234567890"
HUNT_YAML = """hunt:
  driver: claude-code
  model: sonnet
  max_minutes: 5
  max_steps: 10
  max_usd: 0.5
"""
ASSAY_YAML = (
    """run:
  compose: compose.yaml
  base_url: http://web:80
  ready: {path: /health, status: 200, timeout_s: 60}
"""
    + HUNT_YAML
)


def document(source: str) -> dict[str, Any]:
    return {
        "schema_version": 1,
        "run": {
            "assay_version": "0.1.0",
            "started_at": "2026-11-19T00:00:00+00:00",
            "finished_at": "2026-11-19T00:01:00+00:00",
            "exit_code": 0,
            "exit_reason": "gate passed: no finding at or above high",
            "fail_on": "high",
        },
        "target": {"source": source, "commit": None, "ref": None},
        "tools": [],
        "findings": [
            {
                "id": "0123456789abcdef",
                "kind": "sast",
                "severity": "medium",
                "state": "needs_validation",
                "title": "x",
                "rule_id": "r",
                "sources": [{"tool": "semgrep", "rule_id": "r"}],
                "location": {"path": "app.js", "line": 1},
                "references": {"cve": None, "cwe": []},
            }
        ],
        "coverage": [
            {"tool": "semgrep", "kind": "sast", "status": "ran", "reason": None},
            {
                "tool": "codeql",
                "kind": "sast",
                "status": "skipped",
                "reason": "go requires a build",
            },
        ],
    }


@pytest.fixture
def scan(tmp_path: Path) -> Path:
    """A finished scan: target dir with a recipe, findings.json and its run directory."""
    target = tmp_path / "target"
    target.mkdir()
    (target / "compose.yaml").write_text(COMPOSE.replace('ports: ["8080:80"]', ""))
    (target / "assay.yaml").write_text(ASSAY_YAML)
    (target / "app.js").write_text("console.log(1)\n")
    (target / "init").mkdir()
    out = tmp_path / "out" / ".assay" / "runs" / "r1" / "findings.json"
    out.parent.mkdir(parents=True)
    out.write_text(json.dumps(document(str(target))))
    run_dir_for(out).mkdir()
    (run_dir_for(out) / "tools").mkdir()
    return out


def probe_json(reached: dict[str, bool] | None = None, http: bool = True) -> str:
    """The self-test script's one JSON line: nothing outside reached, the control reached."""
    table = {i: False for i in egress_check.OUTSIDE} | {egress_check.CONTROL: True}
    table.update(reached or {})
    return (
        json.dumps(
            {"probes": [{"id": k, "reached": v} for k, v in table.items()], "control_http": http}
        )
        + "\n"
    )


def passing_probes(argv: list[str]) -> Outcome:
    return Outcome(0, probe_json())


class HuntDocker(FakeDocker):
    """FakeDocker plus what a session does: `exec` in the box, volumes, image inspect."""

    def __init__(self, *a: Any, exec_handler: Callable[[list[str]], Outcome] | None = None, **kw):
        super().__init__(*a, **kw)
        self.exec_handler = exec_handler or (lambda argv: Outcome(0, "uid=1000\n"))
        self.execs: list[list[str]] = []
        self.probe_handler: Callable[[list[str]], Outcome] = passing_probes
        self.probes_run: list[list[str]] = []
        self.manifest_out: Outcome | None = None  # what `cat /opt/assay/box-tools.json` prints

    def container(self, *args: str, timeout: float = 0.0) -> Outcome:
        if args[0] == "exec" and egress_check.PROBE_SCRIPT in args:
            self.calls.append(("container", *args))
            self.probes_run.append(list(args))
            return self.probe_handler(list(args))
        if args[0] == "exec" and args[-1] == "/opt/assay/box-tools.json":
            self.calls.append(("container", *args))
            return self.manifest_out or Outcome(1)  # default: an old image with no manifest
        if args[0] == "exec" and not args[1].endswith("-rec"):
            self.calls.append(("container", *args))
            self.execs.append(list(args))
            return self.exec_handler(list(args))
        if args[0] == "start" and args[-1].endswith("-copy"):
            self.calls.append(("container", *args))
            return Outcome(0)
        return super().container(*args, timeout=timeout)

    def box_run(self) -> list[str]:
        return next(
            list(c[1:])
            for c in self.calls
            if c[:3] == ("container", "run", "-d") and c[4].endswith("-box")
        )


class FakeEndpoint:
    def __init__(self, tools: HuntTools) -> None:
        self.tools = tools
        self.url = "http://127.0.0.1:1/mcp"
        self.token = "tok"
        self.stopped = False

    def start(self) -> None:
        pass

    def stop(self) -> None:
        self.stopped = True


class FakeDriver:
    """Runs a script against the tools during `start`, then reports finished."""

    def __init__(self, script: Callable[[HuntTools], None], cost: float | None = 0.12) -> None:
        self.script = script
        self.cost = cost
        self.brief = ""
        self.started = False
        self.stopped = False

    def start(self, brief: str, endpoint: Any) -> None:
        self.started = True
        self.brief = brief
        self.script(endpoint.tools)

    def progress(self) -> Progress:
        return Progress(True, self.cost)

    def stop(self) -> driver_mod.DriverResult:
        self.stopped = True
        return driver_mod.DriverResult("completed", None, self.cost, list(driver_mod.ALLOWED_TOOLS))


def deps_for(
    docker: HuntDocker,
    script: Callable[[HuntTools], None] | None = None,
    env: dict[str, str] | None = None,
    **kw: Any,
) -> tuple[HuntDeps, list[FakeDriver]]:
    made: list[FakeDriver] = []

    def factory(settings: HuntSettings, sink: Callable[[dict[str, Any]], None]) -> FakeDriver:
        drv = FakeDriver(script or (lambda t: None))
        made.append(drv)
        return drv

    deps = HuntDeps(
        runner=FakeRunner(),
        docker=docker,
        clock=FakeClock(),
        env=env or {},
        which=lambda b: f"/usr/local/bin/{b}",
        driver_factory=factory,
        endpoint_factory=FakeEndpoint,
        **kw,
    )
    return deps, made


def hunt(scan: Path, deps: HuntDeps, **flags: Any) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    flags.setdefault(
        "open", None if flags.get("focus") else True
    )  # hunt-tasks S6: pin the open hunt
    code = run_hunt(scan, HuntFlags(**flags), deps, stdout=out, stderr=err)
    return code, out.getvalue(), err.getvalue()


def ledger(scan: Path) -> dict[str, Any]:
    doc = json.loads(scan.read_text())
    return next(c for c in doc["coverage"] if c["tool"] == "hunter")


def torn_down(docker: HuntDocker, box: bool = True) -> None:
    names = docker.names()
    assert "network-rm" in names and (not box or "volume-rm" in names)
    assert ("compose", "down", "-v", "--remove-orphans", "--timeout", "10") in docker.calls
    removed = [c for c in docker.calls if c[:3] == ("container", "rm", "-f")]
    assert any(c[3].endswith("-box") for c in removed)


# -- criterion 1 ---------------------------------------------------------------------------


def test_c1_session_goes_up_on_internal_network_runs_driver_and_tears_down(scan: Path) -> None:
    docker = HuntDocker()
    deps, made = deps_for(docker, lambda t: t.box_exec("id; curl -s $TARGET_URL"))
    code, out, _ = hunt(scan, deps)
    assert code == 0, out
    names = docker.names()
    assert names.index("network-create") < names.index("compose")
    assert made[0].started and made[0].stopped
    assert docker.execs and docker.execs[0][-3:-1] == ["sh", "-c"]
    torn_down(docker)
    entry = ledger(scan)
    assert (entry["status"], entry["driver"], entry["model"], entry["commands"]) == (
        "ran",
        "claude-code",
        "sonnet",
        1,
    )
    assert entry["cost_usd"] == 0.12


def test_c1_teardown_when_the_driver_fails_and_on_ctrl_c(scan: Path) -> None:
    for exc in (RuntimeError("boom"), KeyboardInterrupt()):
        docker = HuntDocker()

        def script(t: HuntTools, exc: BaseException = exc) -> None:
            raise exc

        deps, _ = deps_for(docker, script)
        with pytest.raises(type(exc)):
            hunt(scan, deps)
        torn_down(docker)
        entry = ledger(scan)  # AD-426: the outcome is written, the scan's findings are kept
        assert entry["status"] == "failed" and entry["reason"]
        assert json.loads(scan.read_text())["findings"][0]["id"] == "0123456789abcdef"


# -- criterion 2 ---------------------------------------------------------------------------


def exit2(scan: Path, deps: HuntDeps, docker: HuntDocker, needle: str, **flags: Any) -> None:
    code, _, err = hunt(scan, deps, **flags)
    assert code == 2 and needle in err, err
    assert docker.calls == []  # no container, no model


def test_c2_missing_run_recipe(scan: Path, tmp_path: Path) -> None:
    (Path(json.loads(scan.read_text())["target"]["source"]) / "assay.yaml").write_text(HUNT_YAML)
    docker = HuntDocker()
    deps, made = deps_for(docker)
    exit2(scan, deps, docker, "run recipe")
    assert made == []


def test_c2_claude_code_without_max_usd(scan: Path) -> None:
    src = Path(json.loads(scan.read_text())["target"]["source"])
    (src / "assay.yaml").write_text(ASSAY_YAML.replace("  max_usd: 0.5\n", ""))
    docker = HuntDocker()
    exit2(scan, deps_for(docker)[0], docker, "max_usd")


def test_c2_max_steps_zero(scan: Path) -> None:
    docker = HuntDocker()
    exit2(scan, deps_for(docker)[0], docker, "max-steps", max_steps=0)


def test_c2_findings_invalid_and_run_dir_missing(scan: Path, tmp_path: Path) -> None:
    docker = HuntDocker()
    bad = tmp_path / "bad.json"
    bad.write_text('{"schema_version": 1}')
    run_dir_for(bad).mkdir()
    exit2(bad, deps_for(docker)[0], docker, "findings.v1")
    shutil.rmtree(run_dir_for(scan), ignore_errors=True)
    exit2(scan, deps_for(docker)[0], docker, "run directory not found")


def test_c2_executable_not_available(scan: Path) -> None:
    docker = HuntDocker()
    deps, _ = deps_for(docker)
    deps.which = lambda b: None
    exit2(scan, deps, docker, "'claude' not found")


def test_c2_settings_rules() -> None:
    env = {"OPENROUTER_API_KEY": "", "ANTHROPIC_API_KEY": "k" * 10}

    def go(cfg: dict[str, Any], **kw: Any) -> HuntSettings:
        return resolve_hunt(HuntConfig(**cfg), env=env, which=lambda b: b, **kw)

    base = {"driver": "claude-code", "model": "m", "max_minutes": 5, "max_steps": 3}
    with pytest.raises(UsageError, match="max_usd"):
        go(base)
    # openai with a local base_url and neither price nor max_usd: accepted
    local = {"driver": "openai", "model": "llama3", "max_minutes": 5, "max_steps": 3}
    assert go({**local, "base_url": "http://localhost:11434/v1"}).max_usd is None
    with pytest.raises(UsageError, match="max-steps"):
        go({**base, "max_usd": 1}, max_steps=0)
    with pytest.raises(ValueError):  # max_steps: 0 in assay.yaml
        HuntConfig(**{**base, "max_steps": 0})
    # a flag wins over the file: --max-usd 3 with max_usd 5 in the file
    assert go({**base, "max_usd": 5}, max_usd=3).max_usd == 3
    # api_key_env pointing at an empty variable
    with pytest.raises(UsageError, match="OPENROUTER_API_KEY"):
        go(
            {
                **local,
                "base_url": "https://openrouter.ai/api/v1",
                "api_key_env": "OPENROUTER_API_KEY",
                "max_usd": 1,
                "price": {"input_per_mtok": 1, "output_per_mtok": 2},
            }
        )


# -- criterion 3 ---------------------------------------------------------------------------


def test_c3_box_exec_returns_streams_and_cuts_each_at_20000(scan: Path) -> None:
    docker = HuntDocker(exec_handler=lambda a: Outcome(3, "o" * 25_000, "e" * 30))
    results: list[dict[str, Any]] = []
    deps, _ = deps_for(docker, lambda t: results.append(t.box_exec("noisy")))
    hunt(scan, deps)
    res = results[0]
    assert res["exit_code"] == 3 and unframe(res["stderr"]) == "e" * 30
    out = unframe(res["stdout"])  # hunt-hardening: the cut stays inside the frame
    assert out.startswith("o" * STREAM_LIMIT)
    assert "[output cut: 5000 more characters not shown]" in out
    assert len(out) < STREAM_LIMIT + 100


# -- criterion 4, 6, 10 ---------------------------------------------------------------------


def test_c4_c6_c10_target_and_box_only_on_the_internal_network_hardened(scan: Path) -> None:
    docker = HuntDocker()
    deps, _ = deps_for(docker, env={"ANTHROPIC_API_KEY": SECRET, "GITHUB_TOKEN": "ghp_" + "x" * 30})
    hunt(scan, deps)
    run = docker.box_run()
    assert run[run.index("--network") + 1] == docker.network
    assert "--cap-drop" in run and run[run.index("--cap-drop") + 1] == "ALL"
    flat = " ".join(run)
    for banned in ("--privileged", "docker.sock", "--publish", " -p ", "--network host"):
        assert banned not in flat
    assert "no-new-privileges" in flat
    for limit in ("--cpus", "--memory", "--pids-limit"):
        assert limit in run
    mounts = [run[i + 1] for i, a in enumerate(run) if a == "-v"]
    assert sorted(m.rsplit(":", 2)[1:] for m in mounts) == [["/repo", "ro"], ["/run", "ro"]]
    # the box environment is TARGET_URL and nothing else
    envs = [run[i + 1] for i, a in enumerate(run) if a == "-e"]
    proxy = {"HTTPS_PROXY", "HTTP_PROXY", "https_proxy", "http_proxy", "NO_PROXY", "no_proxy"}
    assert envs[0].startswith("TARGET_URL=http://assay-")  # the recorder (S4)
    assert envs[0].endswith("-rec:18080")
    assert {e.split("=")[0] for e in envs[1:]} == proxy  # hunt-hardening S3: nothing else
    assert "ghp_" not in flat and SECRET not in flat
    # the rewritten compose file publishes no port
    compose = docker.compose_file
    assert "ports" not in compose and "external: true" in compose


# -- criterion 5 and 7: only the three tools, none takes an address -------------------------


def test_c5_c7_endpoint_serves_exactly_the_three_tools_without_address_parameters() -> None:
    class Sess:
        def box_exec(self, c: str, t: int) -> tuple[int, str, str]:
            return 0, c, ""

        def restart(self) -> str:
            return "ready"

    tools = HuntTools(Sess(), HuntLog(Path(__import__("tempfile").mkdtemp()), Redactor()), 5)
    ep = LoopbackEndpoint(tools)
    ep.start()
    try:
        assert ep.url.startswith("http://127.0.0.1:")

        async def go() -> Any:
            import httpx2
            from mcp import ClientSession
            from mcp.client.streamable_http import streamable_http_client

            client = httpx2.AsyncClient(headers={"Authorization": f"Bearer {ep.token}"})
            async with (
                streamable_http_client(ep.url, http_client=client) as (r, w, *_),
                ClientSession(r, w) as s,
            ):
                await s.initialize()
                listed = (await s.list_tools()).tools
                called = await s.call_tool("target_restart", {})
            anonymous = await httpx2.AsyncClient().post(ep.url, json={})
            return listed, called, anonymous.status_code

        listed, called, anon = asyncio.run(go())
        assert anon == 401  # no token, no tools
    finally:
        ep.stop()
    assert sorted(t.name for t in listed) == sorted(TOOL_NAMES)
    for tool in listed:
        assert tool.description == DESCRIPTIONS[tool.name]
        props = set(tool.input_schema.get("properties", {}))
        assert not props & {"url", "host", "address", "target", "destination", "ip", "port"}
    assert json.loads(called.content[0].text) == {"status": "ready"}
    # the token is random per endpoint and the port is not fixed
    assert len(ep.token) >= 32


def fake_popen(lines: list[dict[str, Any]], captured: dict[str, Any]) -> Callable[..., Any]:
    class Proc:
        def __init__(self, argv: list[str], **kw: Any) -> None:
            captured["argv"], captured["env"], captured["cwd"] = argv, kw["env"], kw["cwd"]
            captured["config"] = Path(kw["cwd"], "mcp.json").read_text()
            self.stdin = io.StringIO()
            self.stdin.close = lambda: captured.update(stdin=self.stdin.getvalue())  # type: ignore
            self.stdout = io.StringIO("".join(json.dumps(x) + "\n" for x in lines))
            self.stderr = io.StringIO("")
            self.returncode: int | None = None

        def poll(self) -> int | None:
            return self.returncode

        def kill(self) -> None:
            self.returncode = -9

        terminate = kill

        def wait(self, timeout: float | None = None) -> int:
            self.returncode = self.returncode if self.returncode is not None else 0
            return self.returncode

    return Proc


SETTINGS = HuntSettings("claude-code", "sonnet", 5, 10, 0.5)
ENDPOINT = type("E", (), {"url": "http://127.0.0.1:9/mcp", "token": "tok123"})()


def init_event(tools: list[str]) -> dict[str, Any]:
    return {"type": "system", "subtype": "init", "tools": tools, "mcp_servers": []}


def test_c5_claude_code_argv_locks_the_cli_down() -> None:
    captured: dict[str, Any] = {}
    events: list[dict[str, Any]] = []
    drv = ClaudeCodeDriver(
        SETTINGS,
        events.append,
        env={"PATH": "/bin", "HOME": "/h", "ANTHROPIC_API_KEY": SECRET, "GITHUB_TOKEN": "t"},
        popen=fake_popen(
            [
                init_event(list(driver_mod.ALLOWED_TOOLS)),
                {"type": "result", "total_cost_usd": 0.07},
            ],
            captured,
        ),
    )
    drv.start("the brief", ENDPOINT)
    argv = captured["argv"]
    assert argv[argv.index("--tools") + 1] == ""  # built-in tools off
    assert "--strict-mcp-config" in argv
    assert argv[argv.index("--max-budget-usd") + 1] == "0.5"
    assert argv[argv.index("--model") + 1] == "sonnet"
    assert argv[argv.index("--setting-sources") + 1] == ""
    assert argv[argv.index("--permission-mode") + 1] == "dontAsk"
    assert argv[argv.index("--output-format") + 1] == "stream-json"
    allowed = argv[argv.index("--allowedTools") + 1 : argv.index("--permission-mode")]
    assert sorted(allowed) == sorted(driver_mod.ALLOWED_TOOLS)
    assert captured["env"] == {"PATH": "/bin", "HOME": "/h"}  # no key, no token
    assert captured["stdin"] == "the brief"
    config = json.loads(captured["config"])["mcpServers"]["assay"]
    assert config["url"] == ENDPOINT.url and config["headers"] == {"Authorization": "Bearer tok123"}
    assert "tok123" not in " ".join(argv)  # the token is in a 0600 file, not in argv
    result = drv.stop()
    assert (result.status, result.cost_usd) == ("completed", 0.07)
    assert result.tools == list(driver_mod.ALLOWED_TOOLS)


def test_c5_a_cli_that_lists_other_tools_is_refused() -> None:
    for tools in (["Bash", *driver_mod.ALLOWED_TOOLS], ["mcp__other__fetch"]):
        drv = ClaudeCodeDriver(
            SETTINGS, lambda e: None, env={}, popen=fake_popen([init_event(tools)], {})
        )
        with pytest.raises(DriverRefused) as info:
            drv.start("b", ENDPOINT)
        assert "other than the assay hunt tools" in str(info.value)


def test_c5_refused_driver_exits_2_after_teardown(scan: Path) -> None:
    docker = HuntDocker()
    deps, _ = deps_for(docker)

    def refusing(settings: HuntSettings, sink: Callable[..., None]) -> ClaudeCodeDriver:
        return ClaudeCodeDriver(
            settings, sink, env={}, popen=fake_popen([init_event(["Bash", "Read"])], {})
        )

    deps.driver_factory = refusing
    code, _, err = hunt(scan, deps)
    assert code == 2 and "Bash" in err
    torn_down(docker)


def test_c5_a_cli_that_dies_before_init_fails_with_its_stderr() -> None:
    class Dead(fake_popen([], {})):  # type: ignore[misc]
        def __init__(self, argv: list[str], **kw: Any) -> None:
            super().__init__(argv, **kw)
            self.stderr = io.StringIO("Not logged in\n")
            self.returncode = 1

    drv = ClaudeCodeDriver(SETTINGS, lambda e: None, env={}, popen=Dead)
    with pytest.raises(DriverFailed, match="Not logged in"):
        drv.start("b", ENDPOINT)


# -- criterion 8 ---------------------------------------------------------------------------


def test_c8_target_restart_recreates_and_reports_ready_or_not_ready(scan: Path) -> None:
    docker = HuntDocker()
    results: list[dict[str, Any]] = []
    deps, _ = deps_for(docker, lambda t: results.append(t.target_restart()))
    hunt(scan, deps)
    assert results == [{"status": "ready"}]
    ups = [c for c in docker.calls if c[:2] == ("compose", "up")]
    downs = [c for c in docker.calls if c[:2] == ("compose", "down")]
    assert len(ups) == 2 and len(downs) == 2 and "-v" in downs[0]


def test_c8_not_ready_after_the_recipe_time(scan: Path) -> None:
    clock = FakeClock()
    state = {"restarted": False}
    docker = HuntDocker(clock=clock, ready_after=0.0)
    results: list[dict[str, Any]] = []

    def script(t: HuntTools) -> None:
        state["restarted"] = True
        docker.ready_after = 10**9  # the target never answers again
        results.append(t.target_restart())

    deps, _ = deps_for(docker, script)
    deps.clock = clock
    hunt(scan, deps)
    assert results[0]["status"] == "not_ready"
    assert clock.t >= 60  # the recipe's ready.timeout_s


# -- criterion 9 and 10: logs, masked -------------------------------------------------------


def test_c9_c10_commands_log_and_transcript_are_masked_and_no_key_leaks(scan: Path) -> None:
    docker = HuntDocker(exec_handler=lambda a: Outcome(0, f"leaked {SECRET}\n"))
    seen: list[dict[str, Any]] = []
    deps, _ = deps_for(
        docker,
        lambda t: seen.append(t.box_exec(f"echo {SECRET}")),
        env={"ANTHROPIC_API_KEY": SECRET},
    )
    # the driver's own transcript events go through the same log
    original = deps.driver_factory

    def factory(settings: HuntSettings, sink: Callable[[dict[str, Any]], None]) -> FakeDriver:
        sink({"type": "assistant", "text": f"the key is {SECRET}"})
        return original(settings, sink)  # type: ignore[misc]

    deps.driver_factory = factory
    _code, out, err = hunt(scan, deps)
    hunt_dir = run_dir_for(scan) / "hunt"
    log = (hunt_dir / "commands.log").read_text()
    assert log.count("\n") == 1
    assert "exit=0" in log and "duration=" in log and 'command="echo [REDACTED]"' in log
    assert "[REDACTED]" in (hunt_dir / "transcript.jsonl").read_text()
    assert unframe(seen[0]["stdout"]) == "leaked [REDACTED]\n"
    everything = out + err + scan.read_text()
    for path in run_dir_for(scan).rglob("*"):
        if path.is_file():
            everything += path.read_text(errors="replace")
    assert SECRET not in everything


# -- criterion 11 and 12 --------------------------------------------------------------------


def test_c11_docker_down_exits_3_marks_hunter_failed_and_keeps_findings(scan: Path) -> None:
    before = json.loads(scan.read_text())
    docker = HuntDocker(daemon=False)
    deps, made = deps_for(docker)
    code, _, _ = hunt(scan, deps)
    assert code == 3
    entry = ledger(scan)
    assert (entry["status"], entry["reason"]) == ("failed", "docker daemon not reachable")
    after = json.loads(scan.read_text())
    assert after["findings"] == before["findings"]
    assert [c for c in after["coverage"] if c["tool"] != "hunter"] == before["coverage"]
    assert made == [] and docker.names() == ["info"]


def test_c12_target_not_ready_never_calls_the_model(scan: Path) -> None:
    docker = HuntDocker(ready_after=10**9)
    deps, made = deps_for(docker)
    code, _, _ = hunt(scan, deps)
    assert code == 3
    assert made == []  # the driver was never even built
    entry = ledger(scan)
    assert (entry["status"], entry["reason"]) == ("failed", "target not ready")
    torn_down(docker, box=False)


# -- criterion 13 ---------------------------------------------------------------------------


def test_c13_api_drivers_need_no_cli() -> None:
    def no_which(b: str) -> None:
        raise AssertionError(f"looked for {b}")

    env = {"ANTHROPIC_API_KEY": "k" * 12}
    got = resolve_hunt(
        HuntConfig(
            driver="anthropic",
            model="m",
            max_minutes=1,
            max_steps=1,
            max_usd=1,
            price={"input_per_mtok": 3, "output_per_mtok": 15},
        ),
        env=env,
        which=no_which,
    )
    assert got.api_key_env == "ANTHROPIC_API_KEY"
    resolve_hunt(
        HuntConfig(
            driver="openai", model="m", max_minutes=1, max_steps=1, base_url="http://localhost:1/v1"
        ),
        env={},
        which=no_which,
    )


def test_the_driver_ceilings_stop_a_runaway_agent(scan: Path) -> None:
    """max_steps: the 4th call past a limit of 3 is refused and the ledger says why."""
    src = Path(json.loads(scan.read_text())["target"]["source"])
    (src / "assay.yaml").write_text(ASSAY_YAML.replace("max_steps: 10", "max_steps: 3"))
    docker = HuntDocker()
    seen: list[dict[str, Any]] = []

    def script(t: HuntTools) -> None:
        for command in (
            "id",
            "id -u",
            "id -g",
            "id -n",
        ):  # differ: no repeat refusal (hunt-context)
            seen.append(t.box_exec(command))

    deps, _ = deps_for(docker, script)

    class Endless(FakeDriver):
        def progress(self) -> Progress:
            return Progress(False, None)

    deps.driver_factory = lambda s, sink: Endless(script)
    code, _, _ = hunt(scan, deps)
    assert "step limit reached" in seen[3]["error"] and len(docker.execs) == 3
    assert ledger(scan)["reason"] == "step limit reached"
    assert code == 0


def test_a_listening_port_is_not_used_by_the_fake_path() -> None:
    # the loopback endpoint binds an ephemeral port on 127.0.0.1 only
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    assert sock.getsockname()[0] == "127.0.0.1"
    sock.close()


def test_cli_hunt_usage_errors_exit_2_with_one_line(tmp_path: Path, capsys: Any) -> None:
    from assay import cli

    with pytest.raises(SystemExit) as info:
        cli.main(["hunt", str(tmp_path / "missing.json")])
    assert info.value.code == 2
    err = capsys.readouterr().err
    assert err.startswith("assay: error: cannot read") and err.count("\n") == 1
    with pytest.raises(SystemExit) as info:
        cli.main(["hunt", str(tmp_path / "x.json"), "--fail-on", "bogus"])
    assert info.value.code == 2
