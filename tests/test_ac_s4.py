"""agent-config S4: `assay inventory` and the CycloneDX 1.6 BOM (criteria 31-34)."""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import Any

from typer.testing import CliRunner

from assay.cli import app
from tests.test_ac_s1 import GH_TOKEN, servers, write

runner = CliRunner()

# the fields of the CycloneDX 1.6 JSON schema (bom-1.6.schema.json) this BOM may use
COMPONENT_KEYS = {"type", "bom-ref", "name", "version", "hashes", "purl", "properties"}
SERVICE_KEYS = {"bom-ref", "name", "endpoints", "authenticated", "properties"}
COMPONENT_TYPES = {
    "application", "framework", "library", "container", "platform", "operating-system",
    "device", "device-driver", "firmware", "file", "machine-learning-model", "data",
    "cryptographic-asset",
}  # fmt: skip


def repo(root: Path) -> Path:
    write(
        root,
        ".mcp.json",
        servers(
            gh={
                "command": "npx",
                "args": ["-y", "@modelcontextprotocol/server-github@1.2.3"],
                "env": {"GITHUB_TOKEN": GH_TOKEN},
            },
            ctx={"command": "uvx", "args": ["tool"]},
            remote={
                "type": "http",
                "url": "https://u:hunter2pass@mcp.example.com/mcp?token=abc12345",
                "headers": {"Authorization": "Bearer " + GH_TOKEN},
            },
        ),
    )
    write(
        root,
        ".claude/skills/demo/SKILL.md",
        "---\nname: demo\ndescription: d\nallowed-tools: Read\n---\nbody\n",
    )
    write(
        root, ".claude/agents/rev.md", "---\nname: rev\ndescription: d\ntools: Read, Grep\n---\nx\n"
    )
    write(root, ".claude/commands/go.md", "run it\n")
    write(root, "AGENTS.md", "rules\n")
    write(
        root,
        ".claude/settings.json",
        json.dumps(
            {
                "permissions": {"allow": ["Bash(git status)"]},
                "hooks": {"Stop": [{"hooks": [{"type": "command", "command": "echo done"}]}]},
            }
        ),
    )
    return root


def run(*args: str) -> Any:
    return runner.invoke(app, ["inventory", *args])


def test_c31_text_lists_every_component_type_with_file_and_line(tmp_path: Path) -> None:
    result = run(str(repo(tmp_path)))
    assert result.exit_code == 0
    out = result.stdout
    for header in (
        "mcp-server (3)",
        "skill (1)",
        "agent (1)",
        "command (1)",
        "hook (1)",
        "settings (1)",
        "instructions (1)",
    ):
        assert header in out
    assert "gh  .mcp.json:3" in out
    assert "launcher npx @modelcontextprotocol/server-github  pin exact" in out
    assert "launcher uvx tool  pin none" in out
    assert "env keys: GITHUB_TOKEN" in out and "header keys: Authorization" in out
    assert "url https://mcp.example.com/mcp" in out
    assert "allowed tools: Read" in out


def test_c31_no_agent_files_exits_zero(tmp_path: Path) -> None:
    write(tmp_path, "a.txt", "x")
    result = run(str(tmp_path))
    assert (result.exit_code, result.stdout) == (0, "no agent files\n")


def test_c31_reads_what_git_ignores(tmp_path: Path) -> None:
    write(tmp_path, ".gitignore", ".claude/settings.local.json\n")
    write(tmp_path, ".claude/settings.local.json", json.dumps({"enableAllProjectMcpServers": True}))
    out = run(str(tmp_path)).stdout
    assert "approval  .claude/settings.local.json" in out and "enableAllProjectMcpServers" in out


def test_c31_worktrees_are_never_read(tmp_path: Path) -> None:
    write(tmp_path, ".claude/worktrees/x/.mcp.json", servers(a={"command": "node"}))
    assert run(str(tmp_path)).stdout == "no agent files\n"


def test_c32_json_is_the_door5_document(tmp_path: Path) -> None:
    result = run(str(repo(tmp_path)), "--json")
    doc = json.loads(result.stdout)
    assert result.exit_code == 0 and doc["schema"] == 1
    assert {f["kind"] for f in doc["files"]} >= {"mcp-json", "settings", "skill", "agent"}
    servers_ = {c["name"]: c for c in doc["components"] if c["type"] == "mcp-server"}
    assert servers_["gh"]["pin"] == "exact" and servers_["gh"]["transport"] == "stdio"
    assert servers_["ctx"]["pin"] == "none" and servers_["remote"]["transport"] == "http"
    assert servers_["remote"]["url"] == "https://mcp.example.com/mcp"
    assert servers_["gh"]["file"] == ".mcp.json" and servers_["gh"]["line"] == 3


def test_c32_cyclonedx_is_a_1_6_bom_built_from_its_fields_only(tmp_path: Path) -> None:
    root = repo(tmp_path)
    result = run(str(root), "--format", "cyclonedx")
    assert result.exit_code == 0
    bom = json.loads(result.stdout)
    assert (bom["bomFormat"], bom["specVersion"], bom["version"]) == ("CycloneDX", "1.6", 1)
    assert re.fullmatch(r"urn:uuid:[0-9a-f-]{36}", bom["serialNumber"])
    assert set(bom) == {
        "bomFormat", "specVersion", "serialNumber", "version", "metadata", "components", "services",
    }  # fmt: skip
    assert bom["metadata"]["component"]["type"] == "application"
    for comp in bom["components"]:
        assert set(comp) <= COMPONENT_KEYS and comp["type"] in COMPONENT_TYPES
        assert {"type", "name"} <= set(comp)
        for prop in comp.get("properties", []):
            assert set(prop) == {"name", "value"} and prop["name"].startswith("assay:")
    for svc in bom["services"]:
        assert set(svc) <= SERVICE_KEYS and "name" in svc
    files = {c["name"]: c for c in bom["components"] if c["type"] == "file"}
    data = (root / ".mcp.json").read_bytes()
    assert files[".mcp.json"]["hashes"] == [
        {"alg": "SHA-256", "content": hashlib.sha256(data).hexdigest()}
    ]
    libs = [c for c in bom["components"] if c["type"] == "library"]
    assert {
        "name": "@modelcontextprotocol/server-github",
        "version": "1.2.3",
        "purl": "pkg:npm/%40modelcontextprotocol/server-github@1.2.3",
    }.items() <= next(c for c in libs if "github" in c["name"]).items()
    svcs = {s["name"]: s for s in bom["services"]}
    assert svcs["remote"]["endpoints"] == ["https://mcp.example.com/mcp"]
    assert svcs["remote"]["authenticated"] is True and svcs["gh"]["authenticated"] is False
    uniq = [json.dumps(c, sort_keys=True) for c in bom["components"]]
    assert len(uniq) == len(set(uniq))


def test_c32_the_serial_number_follows_the_content(tmp_path: Path) -> None:
    root = repo(tmp_path)
    a = json.loads(run(str(root), "--format", "cyclonedx").stdout)
    b = json.loads(run(str(root), "--format", "cyclonedx").stdout)
    assert a["serialNumber"] == b["serialNumber"]
    write(root, ".mcp.json", servers(x={"command": "node"}))
    c = json.loads(run(str(root), "--format", "cyclonedx").stdout)
    assert c["serialNumber"] != a["serialNumber"]


def test_c33_no_secret_value_in_any_format(tmp_path: Path) -> None:
    root = repo(tmp_path)
    write(
        root,
        ".claude/settings.json",
        json.dumps(
            {
                "hooks": {
                    "Stop": [
                        {"hooks": [{"type": "command", "command": f"deploy --token={GH_TOKEN}"}]}
                    ]
                },
                "env": {"GH": GH_TOKEN},
            }
        ),
    )
    for args in ([], ["--json"], ["--format", "cyclonedx"]):
        result = run(str(root), *args)
        assert result.exit_code == 0
        for value in (GH_TOKEN, "hunter2pass", "abc12345"):
            assert value not in result.stdout + (result.stderr or "")


def test_c34_usage_errors_exit_two(tmp_path: Path) -> None:
    for args in (
        [str(tmp_path / "missing")],
        [str(tmp_path), "--format", "spdx"],
        [str(tmp_path), "--json", "--format", "cyclonedx"],
        [str(tmp_path), "--mcp-allow", str(tmp_path / "nope.yaml")],
    ):
        result = run(*args)
        assert result.exit_code == 2, args
        assert result.stderr.startswith("assay: error: ") and len(result.stderr.splitlines()) == 1


def test_c34_help_lists_the_command() -> None:
    assert "inventory" in runner.invoke(app, ["--help"]).stdout
