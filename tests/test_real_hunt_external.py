"""Hunter S5 against the real Docker daemon (criteria 37-43). Opt-in:
`uv run pytest -m docker tests/test_real_hunt_external.py`. The MCP client below stands in for the
integrator's agent: no model is called."""

from __future__ import annotations

import json
import shutil
import signal
import subprocess
import sys
import time
import uuid
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import anyio
import pytest
import yaml
from mcp import Client

from assay.hunt.external import HuntManager
from assay.mcp_server import build_server
from assay.output import run_dir_for
from assay.runner import run_binary
from tests.fixtures.hunt_hardening.frames import unframe
from tests.test_h1_hunt_session import document

pytestmark = pytest.mark.docker

COMPOSE = {"services": {"web": {"image": "nginx:1.27-alpine"}}}
RECIPE = {"run": {"compose": "compose.yaml", "base_url": "http://web:80"}}  # no hunt block


@pytest.fixture
def tmp_path() -> Iterator[Path]:
    """Colima only mounts paths under $HOME: a git-ignored `.tools/`."""
    base = Path(__file__).resolve().parent.parent / ".tools" / "real-ext" / uuid.uuid4().hex[:8]
    base.mkdir(parents=True)
    try:
        yield base
    finally:
        shutil.rmtree(base, ignore_errors=True)


def make_scan(tmp_path: Path) -> Path:
    target = tmp_path / "app"
    target.mkdir()
    (target / "compose.yaml").write_text(yaml.safe_dump(COMPOSE))
    (target / "assay.yaml").write_text(yaml.safe_dump(RECIPE))
    # over MCP the document must be in a run directory of the target
    out = target / ".assay" / "runs" / "2026-01-01T00-00-00Z" / "findings.json"
    out.parent.mkdir(parents=True)
    out.write_text(json.dumps(document(str(target))))
    run_dir_for(out).mkdir()
    return out


def test_hunt_over_mcp_tools_against_nginx_leaves_nothing(
    tmp_path: Path, new_docker_objects
) -> None:
    out = make_scan(tmp_path)
    hunts = HuntManager(trust_repo_recipe=True)
    server = build_server(hunts=hunts)
    seen: dict[str, Any] = {}

    async def drive() -> None:
        async with Client(server) as client:

            async def tool(name: str, **kw: Any) -> dict[str, Any]:
                result = await client.call_tool(name, kw)
                assert not result.is_error, result.content
                return result.structured_content or {}

            started = await tool("hunt_start", findings_path=str(out))
            sid = seen["sid"] = started["session_id"]
            seen["brief"] = started["brief"]
            seen["curl"] = await tool(
                "box_exec",
                session_id=sid,
                command="curl -s -o /dev/null -w '%{http_code}' $TARGET_URL",
                timeout_s=30,
            )
            seen["busy"] = await client.call_tool("hunt_start", {"findings_path": str(out)})
            loc = {"method": "GET", "url": "http://web:80/", "param": ""}
            seen["report"] = await tool(
                "report_finding",
                session_id=sid,
                title="welcome page",
                kind="dast",
                severity="medium",
                cwe="CWE-200",
                location=loc,
                description="the welcome page answers",
                poc='curl -sf --max-time 10 "$TARGET_URL/" | grep -q "Welcome to nginx"',
            )
            seen["liar"] = await tool(
                "report_finding",
                session_id=sid,
                title="always passes",
                kind="dast",
                severity="medium",
                cwe="CWE-200",
                location=dict(loc, param="x"),
                description="d",
                poc="exit 0",
            )
            seen["finish"] = await tool("hunt_finish", session_id=sid)

    anyio.run(drive)
    assert unframe(seen["curl"]["stdout"]) == "200"
    assert "Findings of the scan: 1" in seen["brief"]
    assert seen["busy"].is_error and seen["sid"] in seen["busy"].content[0].text
    assert "accepted" in seen["report"]
    done = seen["finish"]
    assert [r["title"] for r in done["reproduced"]] == ["welcome page"]
    assert len(done["discarded"]) == 1 and done["exit_code"] == 0
    assert done["findings_path"] == str(out)
    doc = json.loads(out.read_text())
    entry = next(c for c in doc["coverage"] if c["tool"] == "hunter")
    assert (entry["driver"], entry["model"], entry["cost_usd"]) == ("external", None, None)
    assert (run_dir_for(out) / "hunt" / "commands.log").read_text().count("\n") == 1
    assert new_docker_objects() == set()


def rpc(proc: subprocess.Popen[str], method: str, params: dict[str, Any], id_: int | None) -> Any:
    assert proc.stdin and proc.stdout
    msg: dict[str, Any] = {"jsonrpc": "2.0", "method": method, "params": params}
    if id_ is not None:
        msg["id"] = id_
    proc.stdin.write(json.dumps(msg) + "\n")
    proc.stdin.flush()
    while id_ is not None:
        reply = json.loads(proc.stdout.readline())
        if reply.get("id") == id_:
            return reply


def open_in_subprocess(out: Path, new_docker_objects) -> subprocess.Popen[str]:
    assay = Path(sys.executable).parent / "assay"
    proc = subprocess.Popen(
        [str(assay), "mcp", "--trust-repo-recipe"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        text=True,
    )
    init = {
        "protocolVersion": "2025-06-18",
        "capabilities": {},
        "clientInfo": {"name": "t", "version": "0"},
    }
    rpc(proc, "initialize", init, 1)
    rpc(proc, "notifications/initialized", {}, None)
    reply = rpc(
        proc,
        "tools/call",
        {"name": "hunt_start", "arguments": {"findings_path": str(out)}},
        2,
    )
    assert not reply["result"].get("isError"), reply
    running = run_binary(["docker", "ps", "--filter", "name=assay-", "-q"]).stdout.split()
    assert new_docker_objects() & set(running)  # the session is up: a container of it runs
    return proc


@pytest.mark.parametrize("how", ["stdin-closed", "sigterm", "sigint"])
def test_assay_mcp_exiting_with_a_session_open_removes_everything(
    tmp_path: Path, new_docker_objects, how: str
) -> None:
    proc = open_in_subprocess(make_scan(tmp_path), new_docker_objects)
    try:
        if how == "stdin-closed":
            assert proc.stdin
            proc.stdin.close()
        else:
            proc.send_signal(signal.SIGTERM if how == "sigterm" else signal.SIGINT)
        proc.wait(timeout=120)
    finally:
        if proc.poll() is None:
            proc.kill()
    deadline = time.monotonic() + 5
    while new_docker_objects() and time.monotonic() < deadline:
        time.sleep(0.5)
    assert new_docker_objects() == set()
