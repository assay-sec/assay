"""S9: the MCP server, for an agent to call the scan (criteria 58-64)."""

from __future__ import annotations

import json
import threading
import time
from pathlib import Path
from typing import Any

import anyio
import pytest
from mcp import Client

from assay.mcp_server import TOOL_NAMES, ScanManager, build_server
from assay.runner import Outcome
from assay.scan import Deps
from tests.conftest import FakeRunner, default_handlers
from tests.test_s2_secrets import VALUES
from tests.test_s2_secrets import handlers as secret_handlers


def manager(tmp_path: Path, handlers: dict | None = None, gate: threading.Event | None = None):
    runner = FakeRunner(handlers or default_handlers())
    if gate is not None:
        original = runner.handlers["trivy"]

        def slow(argv: list[str]) -> Outcome:
            gate.wait(10)
            return original(argv)

        runner.handlers["trivy"] = slow
    return ScanManager(lambda: Deps(runner=runner))


def call(server: Any, name: str, args: dict[str, Any]) -> tuple[bool, Any]:
    async def go() -> tuple[bool, Any]:
        async with Client(server) as client:
            result = await client.call_tool(name, args)
            text = "".join(getattr(c, "text", "") for c in result.content)
            if result.is_error:
                return True, text
            data = result.structured_content
            if isinstance(data, dict) and set(data) == {"result"}:
                data = data["result"]
            return False, data if data is not None else json.loads(text)

    return anyio.run(go)


def wait_done(server: Any, run_id: str) -> dict:
    for _ in range(200):
        err, status = call(server, "scan_status", {"run_id": run_id})
        assert not err, status
        if status["status"] != "running":
            return status
        time.sleep(0.05)
    raise AssertionError("scan did not finish")


OPTS = {"tools": ["trivy", "gitleaks"]}


# criterion 58
def test_serves_exactly_the_five_tools(tmp_path: Path):
    server = build_server(manager(tmp_path))

    async def names() -> list[str]:
        async with Client(server) as client:
            return sorted(t.name for t in (await client.list_tools()).tools)

    assert anyio.run(names) == sorted(TOOL_NAMES)


# criterion 59
def test_scan_start_returns_fast_and_runs_in_background(git_repo: Path, tmp_path: Path):
    gate = threading.Event()
    server = build_server(manager(tmp_path, gate=gate))
    # the scan is held on `gate`, so a call that waited for it would never return: it returns
    # while the gate is still closed, and the scan is still running below
    err, started = call(server, "scan_start", {"target": str(git_repo), "options": OPTS})
    assert not err, started
    assert not gate.is_set()
    err, status = call(server, "scan_status", {"run_id": started["run_id"]})
    assert status["status"] == "running"
    gate.set()
    done = wait_done(server, started["run_id"])
    out = Path(done["findings_path"])
    assert out.name == "findings.json" and out.exists()
    assert (out.parent / "findings.run" / "tools" / "trivy.out").exists()  # same files as the CLI


# criterion 60
def test_status_done_with_cli_exit_code_and_unknown_run(git_repo: Path, tmp_path: Path):
    server = build_server(manager(tmp_path))
    _, started = call(server, "scan_start", {"target": str(git_repo), "options": OPTS})
    done = wait_done(server, started["run_id"])
    assert done["status"] == "done" and done["exit_code"] == 1
    assert {"trivy", "gitleaks"} <= set(done["tools_done"])
    err, text = call(server, "scan_status", {"run_id": "nope"})
    assert err and "unknown_run" in text


def test_status_running_lists_tools_done(git_repo: Path, tmp_path: Path):
    # scan-speed S1: the secret tools (phase A) finish before any independent tool starts, so the
    # slow tool is trivy (phase B) and the tool listed as done while it runs is gitleaks
    gate = threading.Event()
    server = build_server(manager(tmp_path, gate=gate))
    _, started = call(server, "scan_start", {"target": str(git_repo), "options": OPTS})
    for _ in range(100):
        _, status = call(server, "scan_status", {"run_id": started["run_id"]})
        if status["tools_done"]:
            break
        time.sleep(0.05)
    assert status["status"] == "running" and status["tools_done"][0] == "gitleaks"
    assert "trivy" not in status["tools_done"]
    gate.set()
    wait_done(server, started["run_id"])


# criterion 61
def test_findings_list_filters_orders_and_pages(git_repo: Path, tmp_path: Path):
    server = build_server(manager(tmp_path))
    _, started = call(server, "scan_start", {"target": str(git_repo), "options": OPTS})
    done = wait_done(server, started["run_id"])
    doc = json.loads(Path(done["findings_path"]).read_text())
    run_id = started["run_id"]
    _, page = call(server, "findings_list", {"run_id": run_id})
    assert [f["id"] for f in page["findings"]] == [f["id"] for f in doc["findings"]]
    _, sca = call(server, "findings_list", {"run_id": run_id, "kind": "sca"})
    assert sca["findings"] and all(f["kind"] == "sca" for f in sca["findings"])
    _, high = call(server, "findings_list", {"run_id": run_id, "min_severity": "high"})
    assert all(f["severity"] in ("critical", "high") for f in high["findings"])
    _, conf = call(server, "findings_list", {"run_id": run_id, "state": "confirmed"})
    assert all(f["state"] == "confirmed" for f in conf["findings"])
    _, one = call(server, "finding_get", {"run_id": run_id, "id": doc["findings"][0]["id"]})
    assert one.pop("evidence")["v"] == 1  # finding-evidence S6: the proof rides along
    # the finding's own evidence sentence moves to `evidence_text`, it is not lost
    assert "evidence" in doc["findings"][0]
    one["evidence"] = one.pop("evidence_text")
    assert one == doc["findings"][0]
    _, cov = call(server, "coverage_get", {"run_id": run_id})
    assert cov["coverage"] == doc["coverage"]


def test_findings_list_pages_of_50_with_cursor(tmp_path: Path):
    mgr = manager(tmp_path)
    out = tmp_path / "f.json"
    findings = [
        {"id": f"{i:016x}", "kind": "sast", "severity": "low", "state": "needs_validation"}
        for i in range(120)
    ]
    out.write_text(json.dumps({"findings": findings, "coverage": []}))
    from assay.mcp_server import Run

    mgr.runs["r"] = Run("r", out, status="done", exit_code=0)
    first = mgr.findings("r")
    assert len(first["findings"]) == 50 and first["next_cursor"] == "50"
    third = mgr.findings("r", cursor="100")
    assert len(third["findings"]) == 20 and third["next_cursor"] is None
    assert third["total"] == 120


# criterion 62
def test_never_returns_a_secret_value(git_repo: Path, tmp_path: Path):
    server = build_server(manager(tmp_path, secret_handlers()))
    _, started = call(
        server,
        "scan_start",
        {"target": str(git_repo), "options": {"tools": ["gitleaks", "trufflehog"]}},
    )
    wait_done(server, started["run_id"])
    run_id = started["run_id"]
    texts = [
        json.dumps(call(server, "findings_list", {"run_id": run_id})),
        json.dumps(call(server, "coverage_get", {"run_id": run_id})),
        json.dumps(call(server, "scan_status", {"run_id": run_id})),
    ]
    for text in texts:
        for value in VALUES:
            assert value not in text


# criterion 63
@pytest.mark.parametrize(
    ("args", "cli_text"),
    [
        (
            {"target": "/definitely/not/here"},
            "assay: error: target /definitely/not/here is outside the allowed roots",
        ),
        ({"target": ".", "options": {"fail_on": "sometimes"}}, "assay: error: invalid --fail-on"),
        ({"target": ".", "options": {"tools": ["nmap"]}}, "assay: error: unknown tool 'nmap'"),
        ({"target": ".", "options": {"only": "nope"}}, "assay: error: unknown kind 'nope'"),
    ],
)
def test_invalid_start_returns_cli_text_without_starting(tmp_path: Path, args, cli_text):
    mgr = manager(tmp_path)
    err, text = call(build_server(mgr), "scan_start", args)
    assert err and cli_text in text
    assert mgr.runs == {}


# criterion 64
def test_one_scan_at_a_time(git_repo: Path, tmp_path: Path):
    gate = threading.Event()
    server = build_server(manager(tmp_path, gate=gate))
    _, first = call(server, "scan_start", {"target": str(git_repo), "options": OPTS})
    err, text = call(server, "scan_start", {"target": str(git_repo), "options": OPTS})
    assert err and "busy" in text and first["run_id"] in text
    gate.set()
    wait_done(server, first["run_id"])
    err, second = call(server, "scan_start", {"target": str(git_repo), "options": OPTS})
    assert not err
    wait_done(server, second["run_id"])
