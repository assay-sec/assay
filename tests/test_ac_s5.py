"""agent-config S5: the MCP allowlist (criteria 35-39)."""

from __future__ import annotations

import time
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from assay.agent_config.policy import Entry, PolicyError, glob_match, parse_entries
from assay.cli import app
from assay.config import ScanOptions, UsageError
from assay.globalconfig import GlobalConfig, parse_global
from assay.scan import Deps, execute
from assay.tools import agent_config
from tests.conftest import FakeRunner
from tests.test_ac_s1 import servers, write

runner = CliRunner()


def repo(root: Path) -> Path:
    write(
        root,
        ".mcp.json",
        servers(
            github={"command": "npx", "args": ["-y", "@modelcontextprotocol/server-github@1.2.3"]},
            gh={"command": "npx", "args": ["-y", "@modelcontextprotocol/server-github@1.2.3"]},
            web={"type": "http", "url": "https://mcp.example.com/a?x=1"},
            plain={"type": "http", "url": "http://mcp.example.com/a"},
        ),
    )
    return root


def allow_file(tmp_path: Path, text: str) -> Path:
    path = tmp_path / "outside" / "allow.yaml"
    path.parent.mkdir(exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


def scan(
    target: Path,
    *,
    flag: Path | None = None,
    home: dict[str, Any] | None = None,
    enforce: bool = False,
    fail_on: str = "high",
):
    opts = ScanOptions(
        target=str(target),
        tools=["agent-config"],
        mcp_allow=flag,
        mcp_allow_enforce=enforce,
        fail_on=fail_on,
    )
    glob = parse_global({"agent_config": home} if home else {}, Path("config.yaml"))
    deps = Deps(
        runner=FakeRunner(),
        static_tools=[("agent-config", ["agent-config"], agent_config.run)],
        global_config=glob,
    )
    return execute(opts, deps, {"tools"})


def not_allowed(result: Any) -> list[dict[str, Any]]:
    return [f for f in result.document["findings"] if f["rule_id"] == "agent-mcp-not-allowed"]


def test_c35_entries_match_by_name_launcher_and_url(tmp_path: Path) -> None:
    target = repo(tmp_path / "repo")
    file = allow_file(
        tmp_path,
        """
mcp_allow:
  - name: github
    launcher: "npx @modelcontextprotocol/server-github"
  - url: "https://mcp.example.com/*"
""",
    )
    result = scan(target, flag=file)
    assert sorted(f["location"]["name"] for f in not_allowed(result)) == ["gh", "plain"]
    finding = not_allowed(result)[0]
    assert finding["severity"] == "medium" and finding["state"] == "needs_validation"
    assert finding["location"]["path"] == ".mcp.json" and finding["location"]["line"]


def test_c35_a_bare_list_file_and_wildcards(tmp_path: Path) -> None:
    target = repo(tmp_path / "repo")
    file = allow_file(
        tmp_path, "- name: '*'\n  launcher: 'npx *'\n- url: 'http*://mcp.example.com/*'\n"
    )
    assert not_allowed(scan(target, flag=file)) == []


def test_c36_no_allowlist_no_finding_and_no_note(tmp_path: Path) -> None:
    result = scan(repo(tmp_path / "repo"))
    assert not_allowed(result) == []
    notes = next(c for c in result.document["coverage"] if c["tool"] == "agent-config")["notes"]
    assert not any("allowlist" in n for n in notes)


def test_c36_the_ledger_names_the_sources(tmp_path: Path) -> None:
    target = repo(tmp_path / "repo")
    file = allow_file(tmp_path, "mcp_allow:\n  - name: github\n")

    def note(result: Any) -> str:
        row = next(c for c in result.document["coverage"] if c["tool"] == "agent-config")
        return next(n for n in row["notes"] if n.startswith("mcp allowlist"))

    assert note(scan(target, flag=file)) == "mcp allowlist: 1 entries from flag"
    assert note(scan(target, home={"mcp_allow": [{"name": "a"}, {"name": "b"}]})) == (
        "mcp allowlist: 2 entries from home"
    )
    both = scan(target, flag=file, home={"mcp_allow": [{"name": "gh"}]})
    assert note(both) == "mcp allowlist: 2 entries from both"
    assert sorted(f["location"]["name"] for f in not_allowed(both)) == ["plain", "web"]


def test_c37_the_repository_cannot_set_it(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    target = repo(tmp_path / "repo")
    write(target, "assay.yaml", "agent_config:\n  mcp_allow:\n    - name: '*'\n")
    result = scan(target)
    assert not_allowed(result) == []  # an allowlist from the repository would be no list at all
    assert "ignored: agent_config in the repository config" in capsys.readouterr().err
    assert result.document["run"]["exit_code"] == 0


def test_c37_hostile_repository_cannot_loosen_a_trusted_list(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    target = repo(tmp_path / "repo")
    write(target, "assay.yaml", "agent_config:\n  mcp_allow:\n    - name: '*'\n")
    result = scan(target, home={"mcp_allow": [{"name": "github"}]})
    assert sorted(f["location"]["name"] for f in not_allowed(result)) == ["gh", "plain", "web"]
    capsys.readouterr()


def test_c37_an_allow_file_inside_the_target_is_a_usage_error(tmp_path: Path) -> None:
    target = repo(tmp_path / "repo")
    inside = write(target, "allow.yaml", "mcp_allow:\n  - name: '*'\n")
    with pytest.raises(UsageError, match="inside the scanned target"):
        scan(target, flag=inside)
    link = tmp_path / "link.yaml"
    link.symlink_to(inside)  # a link outside that resolves inside is refused too
    with pytest.raises(UsageError, match="inside the scanned target"):
        scan(target, flag=link)


def test_c37_cli_exit_code_two(tmp_path: Path) -> None:
    target = repo(tmp_path / "repo")
    inside = write(target, "allow.yaml", "mcp_allow:\n  - name: '*'\n")
    result = runner.invoke(
        app, ["scan", str(target), "--tools", "agent-config", "--mcp-allow", str(inside)]
    )
    assert result.exit_code == 2 and "inside the scanned target" in result.stderr


def test_c38_enforce_makes_it_high_and_the_gate_counts_it(tmp_path: Path) -> None:
    target = repo(tmp_path / "repo")
    file = allow_file(tmp_path, "mcp_allow:\n  - name: github\n")
    plain = scan(target, flag=file)
    assert {f["severity"] for f in not_allowed(plain)} == {"medium"}
    assert plain.document["run"]["exit_code"] == 0  # advisory under the default fail_on
    hard = scan(target, flag=file, enforce=True)
    assert {f["severity"] for f in not_allowed(hard)} == {"high"}
    assert hard.document["run"]["exit_code"] == 1
    from_home = scan(target, home={"mcp_allow": [{"name": "github"}], "mcp_allow_enforce": True})
    assert from_home.document["run"]["exit_code"] == 1
    in_file = allow_file(tmp_path, "mcp_allow_enforce: true\nmcp_allow:\n  - name: github\n")
    assert scan(target, flag=in_file).document["run"]["exit_code"] == 1


def test_c38_enforce_without_a_list_warns(tmp_path: Path) -> None:
    result = scan(repo(tmp_path / "repo"), enforce=True)
    assert "--mcp-allow-enforce has no effect: no MCP allowlist is configured" in result.warnings
    assert result.document["run"]["exit_code"] == 0


@pytest.mark.parametrize(
    "text",
    [
        "mcp_allow: nope\n",
        "mcp_allow:\n  - {}\n",
        "mcp_allow:\n  - {name: a, extra: b}\n",
        "mcp_allow:\n  - {name: 5}\n",
        "mcp_allow:\n  - 'x'\n",
        "other: 1\n",
        "{ not yaml",
    ],
)
def test_c39_a_malformed_file_is_exit_two_before_any_tool(tmp_path: Path, text: str) -> None:
    target = repo(tmp_path / "repo")
    ran: list[str] = []

    def spy(ctx: Any) -> Any:
        ran.append("x")
        return agent_config.run(ctx)

    opts = ScanOptions(
        target=str(target), tools=["agent-config"], mcp_allow=allow_file(tmp_path, text)
    )
    deps = Deps(runner=FakeRunner(), static_tools=[("agent-config", ["agent-config"], spy)],
                global_config=GlobalConfig())  # fmt: skip
    with pytest.raises(UsageError):
        execute(opts, deps, {"tools"})
    assert ran == []


def test_c39_a_malformed_home_block_is_a_usage_error() -> None:
    with pytest.raises(UsageError, match="mcp_allow"):
        parse_global({"agent_config": {"mcp_allow": [{"nope": 1}]}}, Path("config.yaml"))


def test_policy_parsing_limits() -> None:
    with pytest.raises(PolicyError):
        parse_entries([{"name": "x" * 201}])
    with pytest.raises(PolicyError):
        parse_entries([{"name": "x"}] * 501)
    assert parse_entries([{"url": "https://a/*"}]) == (Entry(url="https://a/*"),)


@pytest.mark.parametrize(
    ("pattern", "text", "ok"),
    [
        ("github", "github", True),
        ("github", "gh", False),
        ("git*", "github", True),
        ("g?thub", "github", True),
        ("*hub", "github", True),
        ("*", "", True),
        ("https://mcp.example.com/*", "https://mcp.example.com/a", True),
        ("https://mcp.example.com/*", "http://mcp.example.com/a", False),
        ("a*b*c", "aXXbYYc", True),
        ("a*b*c", "aXXbYY", False),
        ("[a]", "a", False),
    ],
)
def test_glob_match(pattern: str, text: str, ok: bool) -> None:
    assert glob_match(pattern, text) is ok


def test_glob_match_cannot_backtrack_badly() -> None:
    started = time.monotonic()
    assert glob_match("a*" * 60 + "b", "a" * 2000) is False
    assert glob_match("*a" * 60, "a" * 1999 + "b") is False
    assert time.monotonic() - started < 2
