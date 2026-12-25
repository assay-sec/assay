"""hunt-model-server: the preflight of the model endpoint, the host command that starts it, the
death check and the stop at the end. A real loopback HTTP endpoint and a tiny python script as the
model server; fake Docker and drivers."""

from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any

import pytest
import yaml

from assay.config import HuntConfig
from assay.globalconfig import merge_hunt
from assay.hunt import modelserver
from assay.hunt.driver import DriverFailed
from assay.hunt.tools import HuntTools
from assay.output import run_dir_for
from tests.test_h1_hunt_session import HuntDocker, deps_for, hunt, ledger
from tests.test_h1_hunt_session import scan as scan
from tests.test_ht_s1 import Traffic, seed, tasks_json

ONE = [("GET", "/search?q=1")]


def _wait_gone(pid: int, limit_s: float = 10.0) -> None:
    """Until the killed process has exited (gone or a zombie), at most `limit_s`."""
    end = time.monotonic() + limit_s
    while time.monotonic() < end:
        out = subprocess.run(["ps", "-o", "stat=", "-p", str(pid)], capture_output=True, text=True)
        if not out.stdout.strip() or out.stdout.strip().startswith("Z"):
            return
        time.sleep(0.05)
    raise AssertionError(f"pid {pid} still running after {limit_s} s")


SERVER = """
import http.server, os, sys, time
port, delay, mode, pidfile = int(sys.argv[1]), float(sys.argv[2]), sys.argv[3], sys.argv[4]
open(pidfile, "w").write(str(os.getpid()))
time.sleep(delay)
if mode.startswith("exit"):
    print("model failed to load", flush=True)
    sys.exit(int(mode[4:]))
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200); self.end_headers(); self.wfile.write(b"{}")
    def log_message(self, *a):
        pass
http.server.HTTPServer(("127.0.0.1", port), H).serve_forever()
"""


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


class Fake:
    """A fake model server: a script Assay starts, and a loopback endpoint a test can raise."""

    def __init__(self, tmp: Path) -> None:
        self.port = free_port()
        self.script = tmp / "fake_server.py"
        self.script.write_text(SERVER)
        self.pidfile = tmp / "pid"
        self.log = tmp / "server.log"
        self.url = f"http://127.0.0.1:{self.port}/v1"

    def command(self, delay: float = 0.0, mode: str = "serve") -> list[str]:
        return [
            sys.executable,
            str(self.script),
            str(self.port),
            str(delay),
            mode,
            str(self.pidfile),
        ]

    @property
    def pid(self) -> int:
        return int(self.pidfile.read_text())

    def alive(self) -> bool:
        try:
            os.kill(self.pid, 0)
        except (ProcessLookupError, FileNotFoundError):
            return False
        return True


@pytest.fixture
def fake(tmp_path: Path) -> Fake:
    f = Fake(tmp_path)
    yield f
    if f.pidfile.exists() and f.alive():
        os.kill(f.pid, 9)


def configure(
    scan: Path, fake: Fake, server: dict[str, Any] | None, repo_server: Any = None
) -> None:
    """The repo's hunt block points at the fake endpoint; the global file carries `server`."""
    repo_yaml = Path(json.loads(scan.read_text())["target"]["source"]) / "assay.yaml"
    doc = yaml.safe_load(repo_yaml.read_text())
    doc["hunt"] = {
        "driver": "openai",
        "model": "m",
        "base_url": fake.url,
        "max_minutes": 5,
        "max_steps": 100,
    }
    if repo_server is not None:
        doc["hunt"]["server"] = repo_server
    repo_yaml.write_text(yaml.safe_dump(doc))
    if server is not None:
        home = Path(os.environ["ASSAY_HOME"])
        home.mkdir(parents=True, exist_ok=True)
        (home / "config.yaml").write_text(yaml.safe_dump({"hunt": {"server": server}}))


def server_cfg(fake: Fake, **kw: Any) -> dict[str, Any]:
    cfg: dict[str, Any] = {"command": fake.command(), "ready_timeout_s": 20, "log": str(fake.log)}
    return cfg | kw


def notes(scan: Path) -> list[str]:
    lines = (run_dir_for(scan) / "logs" / "hunter.jsonl").read_text().splitlines()
    return [json.loads(x)["line"] for x in lines if json.loads(x).get("kind") == "note"]


@pytest.fixture
def endpoint():
    """A loopback endpoint that answers 200 on /v1/models; returns a stop function per port."""
    servers: list[HTTPServer] = []

    class H(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"{}")

        def log_message(self, *a: Any) -> None:
            pass

    def raise_it(port: int) -> None:
        srv = HTTPServer(("127.0.0.1", port), H)
        servers.append(srv)
        threading.Thread(target=srv.serve_forever, daemon=True).start()

    yield raise_it
    for s in servers:
        s.shutdown()
        s.server_close()


def run(scan: Path, docker: HuntDocker | None = None, **kw: Any) -> tuple[int, HuntDocker]:
    seed(scan)
    docker = docker or HuntDocker()
    deps, _ = deps_for(docker, Traffic(docker, [ONE]))
    code, _out, _err = hunt(scan, deps, focus=["GET /search"], **kw)
    return code, docker


def test_reachable_endpoint_is_used_as_is_and_nothing_is_started(
    scan: Path, fake: Fake, endpoint: Any
) -> None:
    endpoint(fake.port)
    configure(scan, fake, server_cfg(fake))
    run(scan)
    assert not fake.pidfile.exists() and not fake.log.exists()
    assert f"model server: reachable at {fake.url}" in notes(scan)


def test_not_reachable_is_started_ready_and_stopped_at_the_end(scan: Path, fake: Fake) -> None:
    configure(scan, fake, server_cfg(fake, command=fake.command(delay=1.0)))
    _code, docker = run(scan)
    assert docker.calls and ledger(scan)["status"] != "failed"
    n = notes(scan)
    assert n[0].startswith("model server: starting ") and str(fake.log) in n[0]
    assert n[1].startswith("model server: ready after ")
    assert not fake.alive()
    assert "=== assay hunt" in fake.log.read_text()


def test_the_server_runs_detached_in_its_own_session(fake: Fake) -> None:
    cfg = modelserver.HuntServerConfig(**server_cfg(fake, command=fake.command(delay=0.2)))
    srv = modelserver.ModelServer(fake.url, cfg)
    srv.ensure(lambda m: None)
    try:
        assert os.getsid(srv.proc.pid) == srv.proc.pid != os.getsid(0)
    finally:
        srv.stop()
    assert srv.proc is None


def test_start_timeout_fails_before_docker_and_stops_the_process(scan: Path, fake: Fake) -> None:
    configure(scan, fake, server_cfg(fake, command=fake.command(delay=30), ready_timeout_s=1.5))
    _code, docker = run(scan)
    assert docker.calls == []
    assert "not ready after 1.5 s" in ledger(scan)["reason"]
    assert not fake.alive()


def test_the_process_exiting_during_startup_fails_fast(scan: Path, fake: Fake) -> None:
    configure(scan, fake, server_cfg(fake, command=fake.command(delay=0.3, mode="exit3")))
    t0 = time.monotonic()
    _code, docker = run(scan)
    assert time.monotonic() - t0 < 15
    assert docker.calls == []
    assert "exited during startup (code 3)" in ledger(scan)["reason"]
    assert "model failed to load" in fake.log.read_text()


def test_not_reachable_and_no_server_configured_fails_before_any_docker_call(
    scan: Path, fake: Fake
) -> None:
    configure(scan, fake, None)
    _code, docker = run(scan)
    assert docker.calls == []
    reason = ledger(scan)["reason"]
    assert reason == (
        f"model not reachable at {fake.url} (connection refused); "
        "start it or set hunt.server in ~/.assay/config.yaml"
    )
    rows = tasks_json(scan)["tasks"]
    assert rows and all(r["state"] == "not_tested" for r in rows)


def test_a_server_that_cannot_be_executed_is_a_clear_failure(scan: Path, fake: Fake) -> None:
    configure(scan, fake, server_cfg(fake, command=["/nonexistent/llama-server"]))
    _code, docker = run(scan)
    assert docker.calls == []
    assert "could not start /nonexistent/llama-server" in ledger(scan)["reason"]


def test_a_repository_hunt_server_is_ignored_with_a_warning(
    scan: Path, fake: Fake, capsys: pytest.CaptureFixture[str]
) -> None:
    configure(scan, fake, None, repo_server={"command": [sys.executable, str(fake.script)]})
    _code, docker = run(scan)
    assert docker.calls == [] and not fake.pidfile.exists()
    assert "ignoring hunt.server from" in capsys.readouterr().err
    assert "set hunt.server in ~/.assay/config.yaml" in ledger(scan)["reason"]


def test_merge_hunt_ignores_the_repo_server_and_keeps_the_global_one() -> None:
    warned: list[str] = []
    repo = HuntConfig.model_validate({"server": {"command": ["evil"]}})
    glob = HuntConfig.model_validate({"server": {"command": "llama-server --port 8080"}})
    merged = merge_hunt(repo, glob, warn=warned.append)
    assert merged.server is not None and merged.server.argv() == ["llama-server", "--port", "8080"]
    assert any("ignoring hunt.server" in w for w in warned)
    none = merge_hunt(repo, None, warn=warned.append)
    assert none.server is None


def test_server_config_shape() -> None:
    cfg = HuntConfig.model_validate({"server": {"command": ["a", "b"]}}).server
    assert cfg is not None and (cfg.ready_timeout_s, cfg.stop, cfg.log) == (600.0, True, None)
    with pytest.raises(ValueError):
        HuntConfig.model_validate({"server": {"command": []}})
    with pytest.raises(ValueError):
        HuntConfig.model_validate({"server": {"command": "x", "shell": True}})


def test_stop_false_leaves_the_server_running_and_says_so(scan: Path, fake: Fake) -> None:
    configure(scan, fake, server_cfg(fake, stop=False))
    run(scan)
    try:
        assert fake.alive()
        assert any("left running" in n for n in notes(scan))
    finally:
        os.kill(fake.pid, 9)


def test_the_server_dying_mid_run_stops_the_queue_with_model_server_died(
    scan: Path, fake: Fake
) -> None:
    configure(scan, fake, server_cfg(fake))
    seed(scan, "".join(f"http://web:80/p{i}?q=1\n" for i in range(6)))
    docker = HuntDocker()
    deps, _ = deps_for(docker, Traffic(docker, [ONE]))
    real, calls = deps.driver_factory, {"n": 0}

    def factory(settings: Any, sink: Any) -> Any:
        calls["n"] += 1
        if calls["n"] == 1:
            os.kill(fake.pid, 9)
            _wait_gone(fake.pid)
            raise DriverFailed("connection error")
        return real(settings, sink)

    deps.driver_factory = factory
    hunt(scan, deps, focus=["sqli"])
    rows = tasks_json(scan)["tasks"]
    assert calls["n"] == 1  # not three: the queue stopped at once
    assert rows[0]["detail"] == (
        f"model server exited (code -9); see {fake.log}; driver: connection error"
    )
    assert all(r["state"] == "not_tested" for r in rows)
    entry = ledger(scan)
    assert entry["status"] == "failed" and entry["reason"] == "model_server_died"


def test_an_endpoint_that_is_not_ours_going_down_says_not_reachable() -> None:
    srv = modelserver.ModelServer("http://localhost:8080/v1", None, probe_fn=lambda *a: "timed out")
    detail, died = srv.diagnose()
    assert not died and detail.startswith("model not reachable at http://localhost:8080/v1")
    assert srv.stop() is False  # never stops what it did not start
    up = modelserver.ModelServer("http://localhost:8080/v1", None, probe_fn=lambda *a: None)
    assert up.diagnose() == (None, False)


def test_an_interrupt_still_stops_the_server_it_started(scan: Path, fake: Fake) -> None:
    configure(scan, fake, server_cfg(fake))
    seed(scan)
    docker = HuntDocker()

    def script(t: HuntTools) -> None:
        raise KeyboardInterrupt  # what the SIGHUP and SIGTERM handlers raise

    deps, _ = deps_for(docker, script)
    with pytest.raises(KeyboardInterrupt):
        hunt(scan, deps, focus=["sqli"])
    assert fake.pidfile.exists() and not fake.alive()


def test_cli_drivers_and_anthropic_skip_the_preflight() -> None:
    from assay.hunt.settings import HuntSettings

    for driver in ("claude-code", "anthropic", "codex"):
        s = HuntSettings(driver, "m", 1, 1, 1.0, base_url="http://127.0.0.1:1/v1")
        assert modelserver.for_settings(s, {}) is None
    s = HuntSettings("openai", "m", 1, 1, None, base_url="http://127.0.0.1:1/v1")
    assert modelserver.for_settings(s, {}) is not None


def test_probe_reasons() -> None:
    assert (
        modelserver.probe(f"http://127.0.0.1:{free_port()}/v1", timeout=1) == "connection refused"
    )


def test_an_interrupt_while_the_model_loads_stops_the_server(tmp_path: Path) -> None:
    from assay.config import HuntServerConfig
    from assay.hunt.modelserver import ModelServer

    cfg = HuntServerConfig(command=["sleep", "300"], log=str(tmp_path / "m.log"))
    calls = {"n": 0}

    def probe(url: str, timeout: float = 5.0) -> str | None:
        calls["n"] += 1
        if calls["n"] >= 3:
            raise KeyboardInterrupt
        return "connection refused"

    server = ModelServer("http://127.0.0.1:9/v1", cfg, probe_fn=probe, poll_s=0.01)
    started: list[Any] = []
    real_start = server._start

    def spy(emit: Any) -> None:
        real_start(emit)
        started.append(server.proc)

    server._start = spy  # type: ignore[method-assign]
    with pytest.raises(KeyboardInterrupt):
        server.ensure(lambda _m: None)
    assert started and started[0].poll() is not None  # stopped, not left behind
    assert server.proc is None
