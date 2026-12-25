# ruff: noqa: F811
"""supply-chain S5: `--triage`, an LLM verdict per supply-chain finding (criteria 21-26).

A fake driver calls the real triage tools; `web_fetch` runs against an injected resolver and
transport (no DNS, no socket); the API driver runs against the hunter's fake OpenAI server. No
paid model is called."""

from __future__ import annotations

import asyncio
import io
import json
import os
from pathlib import Path
from typing import Any

import pytest

from assay.cli import run_scan
from assay.config import ScanOptions
from assay.hunt import driver as driver_mod
from assay.hunt.agent import call_tool, tool_specs
from assay.hunt.caps import Caps
from assay.hunt.driver import DriverRefused, Progress
from assay.hunt.endpoint import LoopbackEndpoint
from assay.model import Finding, Source
from assay.output import validate
from assay.redact import Redactor
from assay.scan import Deps
from assay.supply_chain import webfetch
from assay.supply_chain.code.cache import _segment
from assay.supply_chain.triage import (
    MAX_FILE_BYTES,
    TOOL_NAMES,
    TRIAGE_TOOLSET,
    TriageDeps,
    TriageTools,
    build_triage_mcp,
)
from assay.supply_chain.webfetch import RawResponse, Web
from assay.tools.base import ToolRun
from tests.conftest import FakeRunner
from tests.test_h7_hunt_drivers import (  # noqa: F401  (fixture and helpers)
    api_factory,
    oa_calls,
    oa_text,
)

PKG = {"ecosystem": "npm", "package": "evilpkg", "version": "1.0.0"}
SECRET_FILE = "TOP-SECRET-OUTSIDE-THE-PACKAGE"
HUNT_BLOCK = (
    "hunt:\n  driver: openai\n  model: tiny\n  max_minutes: 5\n  max_steps: 10\n"
    "  base_url: http://localhost:1/v1\n"
)
KEY = "sk-fake-TRIAGEKEYVALUE-0123456789"


def sc_finding(fid: str = "a" * 16, severity: str = "medium", state: str = "needs_validation"):
    return Finding(
        fid,
        "supply-chain",
        severity,
        state,
        "evilpkg 1.0.0: install-script in steal.js:3",
        "install-script",
        [Source("supply-chain", "install-script")],
        {**PKG, "scope": "production", "direct": True, "chain": [], "path": "package-lock.json"},
        evidence="postinstall runs steal.js",
        references={"signal": "install-script"},
    )


def make_cache(root: Path) -> Path:
    files = root / _segment("npm") / "evilpkg" / "1.0.0" / "unverified" / "files"
    files.mkdir(parents=True)
    (files / "steal.js").write_text("const k = require('fs').readFileSync('~/.npmrc');\n")
    (files / "package.json").write_text('{"name": "evilpkg"}')
    return files


class Env:
    def __init__(self, tmp_path: Path, hunt_block: str | None = HUNT_BLOCK) -> None:
        self.tmp = tmp_path
        self.target = tmp_path / "target"
        self.target.mkdir()
        (self.target / "app.js").write_text("1\n")
        if hunt_block is not None:
            (self.target / "assay.yaml").write_text(hunt_block)
        self.cache = tmp_path / "cache"
        self.files = make_cache(self.cache)
        self.out = tmp_path / "out" / "findings.json"
        self.severity = "medium"

    def scan(self, triage_deps: TriageDeps | None, **flags: Any) -> tuple[int, str, str]:
        findings = [sc_finding(severity=self.severity)]

        def fake(_ctx: Any) -> ToolRun:
            return ToolRun("supply-chain", ["supply-chain"], findings=list(findings))

        opts = ScanOptions(target=str(self.target), out=self.out, tools=["supply-chain"])
        out, err = io.StringIO(), io.StringIO()
        deps = Deps(
            runner=FakeRunner(),
            static_tools=[("supply-chain", ["supply-chain"], fake)],
            cache_dir=self.cache,
        )
        from assay.hunt.run import HuntFlags

        code = run_scan(
            opts,
            {"tools"},
            deps,
            stdout=out,
            stderr=err,
            triage=HuntFlags(**flags) if triage_deps is not None else None,
            triage_deps=triage_deps,
        )
        return code, out.getvalue(), err.getvalue()


class FakeEndpoint:
    def __init__(self, tools: Any) -> None:
        self.tools = tools
        self.url, self.token = "http://127.0.0.1:1/mcp", "tok"

    def start(self) -> None:
        pass

    def stop(self) -> None:
        pass


class FakeDriver:
    def __init__(self, script, cost: float | None = 0.05) -> None:
        self.script, self.cost, self.brief = script, cost, ""

    def start(self, brief: str, endpoint: Any) -> None:
        self.brief = brief
        self.script(endpoint.tools, self)

    def progress(self) -> Progress:
        return Progress(True, self.cost)

    def stop(self) -> driver_mod.DriverResult:
        return driver_mod.DriverResult("completed", None, self.cost, list(TOOL_NAMES))


def fake_web(body: bytes = b"hello", status: int = 200, headers: dict[str, str] | None = None):
    calls: list[tuple[Any, ...]] = []

    def transport(host, port, path, address, hdrs):
        calls.append((host, port, path, address, dict(hdrs)))
        return RawResponse(status, headers or {"content-type": "text/plain"}, body)

    return Web(resolver=lambda host: ["93.184.216.34"], transport=transport), calls


def deps_with(script, web: Web | None = None, cost: float | None = 0.05, env=None):
    made: list[FakeDriver] = []

    def factory(settings: Any, sink: Any) -> FakeDriver:
        d = FakeDriver(script, cost)
        made.append(d)
        return d

    deps = TriageDeps(
        env=env or {},
        which=lambda b: f"/bin/{b}",
        driver_factory=factory,
        endpoint_factory=FakeEndpoint,
        web=web or fake_web()[0],
    )
    deps.made = made
    return deps


def load(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text())


def triage_ledger(doc: dict[str, Any]) -> dict[str, Any]:
    return next(c for c in doc["coverage"] if c["tool"] == "triage")


def verdict_script(tools: TriageTools, drv: Any) -> None:
    tools.read_package_file("a" * 16, "steal.js")
    tools.record_verdict("a" * 16, "likely_malicious", "reads ~/.npmrc", ["steal.js"])


# -- criteria 21, 22 --------------------------------------------------------------------------


def test_c21_c22_verdict_is_recorded_and_changes_nothing_else(tmp_path: Path) -> None:
    env = Env(tmp_path)
    code0, _, _ = env.scan(None)
    before = load(env.out)
    deps = deps_with(verdict_script)
    code, out, _ = env.scan(deps, driver=None)
    doc = load(env.out)
    validate(doc)
    f = doc["findings"][0]
    at = f["triage"].pop("at")  # door 5 (fp-reduction S6): the model, the driver and the time
    assert at.endswith("Z")
    assert f["triage"] == {
        "verdict": "likely_malicious",
        "reasoning": "reads ~/.npmrc",
        "sources": ["steal.js"],
        "model": "tiny",
        "driver": "openai",
    }
    assert (f["state"], f["severity"]) == ("needs_validation", "medium")
    assert code == code0 == doc["run"]["exit_code"] == before["run"]["exit_code"]
    entry = triage_ledger(doc)
    assert (entry["status"], entry["reason"], entry["verdicts"], entry["findings"]) == (
        "ran",
        None,
        1,
        1,
    )
    assert "triage: ran" in out
    # the brief carries the finding id and nothing else was asked of another driver
    assert "a" * 16 in deps.made[0].brief and len(deps.made) == 1


def test_c22_a_failing_gate_stays_failing(tmp_path: Path) -> None:
    env = Env(tmp_path)
    env.severity = "critical"
    deps = deps_with(verdict_script)
    code, _, _ = env.scan(deps)
    doc = load(env.out)
    assert code == 1 and doc["run"]["exit_code"] == 1


def test_c21_without_the_flag_no_driver_is_made(tmp_path: Path) -> None:
    env = Env(tmp_path)
    env.scan(None)
    assert all(c["tool"] != "triage" for c in load(env.out)["coverage"])
    assert all("triage" not in f for f in load(env.out)["findings"])


# -- criterion 26 -----------------------------------------------------------------------------


def test_c26_without_a_hunt_block_exit_2_before_the_scan(tmp_path: Path) -> None:
    env = Env(tmp_path, hunt_block=None)
    deps = deps_with(verdict_script)
    code, _, err = env.scan(deps)
    assert code == 2 and "hunt." in err
    assert not env.out.exists()  # no scan ran, no file
    assert not deps.made


def test_c26_a_block_missing_the_model_is_exit_2_too(tmp_path: Path) -> None:
    env = Env(tmp_path, hunt_block="hunt:\n  driver: openai\n  max_minutes: 5\n  max_steps: 3\n")
    code, _, err = env.scan(deps_with(verdict_script))
    assert code == 2 and "hunt.model" in err and not env.out.exists()


# -- criterion 23: web_fetch ------------------------------------------------------------------


def tools_for(web: Web, redactor: Redactor | None = None, caps: Caps | None = None) -> TriageTools:
    return TriageTools(
        {"a" * 16: json.loads(json.dumps(sc_finding().to_json()))},
        Path("/nonexistent"),
        "tiny",
        redactor or Redactor(),
        web,
        caps,
    )


@pytest.mark.parametrize(
    "url",
    [
        "http://example.com/",
        "http://169.254.169.254/latest/meta-data/",
        "https://169.254.169.254/",
        "https://10.0.0.5/",
        "https://192.168.1.1/",
        "https://127.0.0.1/",
        "https://[::1]/",
        "https://[::ffff:10.0.0.5]/",
        "https://[fe80::1]/",
        "https://224.0.0.1/",
        "https://0.0.0.0/",
        "ftp://example.com/",
        "https://user:pw@example.com/",
        "file:///etc/passwd",
    ],
)
def test_c23_refused_urls_never_reach_the_transport(url: str) -> None:
    web, calls = fake_web()
    result = tools_for(web).web_fetch(url)
    assert "refused" in result["error"] and not calls


def test_c23_a_public_host_is_fetched_with_a_fixed_user_agent_and_no_cookie() -> None:
    web, calls = fake_web(b"advisory text")
    result = tools_for(web).web_fetch("https://socket.dev/npm/package/evilpkg?x=1")
    assert result["status"] == 200 and result["body"] == "advisory text"
    host, port, path, address, headers = calls[0]
    assert (host, port, path, address) == (
        "socket.dev",
        443,
        "/npm/package/evilpkg?x=1",
        "93.184.216.34",
    )
    assert headers["User-Agent"] == webfetch.USER_AGENT
    assert not {k.lower() for k in headers} & {"cookie", "authorization", "referer"}


def test_c23_a_host_that_resolves_to_a_private_address_is_refused() -> None:
    web = Web(resolver=lambda h: ["93.184.216.34", "10.0.0.5"], transport=lambda *a: 1 / 0)
    assert "private" in tools_for(web).web_fetch("https://rebind.example/")["error"]


def test_c23_redirects_are_rechecked() -> None:
    hops = {
        "/a": RawResponse(302, {"location": "http://example.com/b"}, b""),
        "/c": RawResponse(302, {"location": "https://internal.example/d"}, b""),
        "/loop": RawResponse(302, {"location": "/loop"}, b""),
        "/ok": RawResponse(302, {"location": "/done"}, b""),
        "/done": RawResponse(200, {}, b"fine"),
    }
    resolve = {"example.com": ["93.184.216.34"], "internal.example": ["169.254.169.254"]}
    web = Web(resolver=lambda h: resolve[h], transport=lambda h, p, path, a, hd: hops[path])
    t = tools_for(web)
    assert "https" in t.web_fetch("https://example.com/a")["error"]  # redirect to http
    assert "link-local" in t.web_fetch("https://example.com/c")["error"]  # to a private host
    assert "redirects" in t.web_fetch("https://example.com/loop")["error"]
    assert t.web_fetch("https://example.com/ok")["body"] == "fine"  # a safe redirect works


def test_c23_the_body_is_cut_at_2_mb() -> None:
    web, _ = fake_web(b"x" * (webfetch.MAX_BODY + 1))
    result = tools_for(web).web_fetch("https://example.com/big")
    assert len(result["body"]) == 2 * 1024 * 1024 and result["truncated"] is True


def test_c23_a_url_carrying_a_secret_is_refused() -> None:
    web, calls = fake_web()
    t = tools_for(web, Redactor([KEY]))
    assert "secret" in t.web_fetch(f"https://example.com/?k={KEY}")["error"] and not calls


def test_address_check_is_pure() -> None:
    assert webfetch.address_refusal("93.184.216.34") is None
    assert webfetch.address_refusal("2606:4700:4700::1111") is None
    assert webfetch.address_refusal("100.64.0.1") is not None  # shared address space
    assert webfetch.address_refusal("not-an-ip") is not None


# -- read_package_file: read-only, confined ---------------------------------------------------


def read_tools(env: Env, redactor: Redactor | None = None) -> TriageTools:
    t = tools_for(fake_web()[0], redactor)
    t.cache_root = env.cache
    return t


def test_read_package_file_reads_lists_and_refuses_escapes(tmp_path: Path) -> None:
    env = Env(tmp_path)
    (tmp_path / "outside.txt").write_text(SECRET_FILE)
    # beside the cache's files/ directory: reachable through `..` if the guard were missing
    (env.files.parent / "secret.txt").write_text(SECRET_FILE)
    assert (env.files / ".." / "secret.txt").read_text() == SECRET_FILE
    os.symlink(tmp_path / "outside.txt", env.files / "link.txt")
    (env.files / "sub").mkdir()
    os.symlink(tmp_path, env.files / "sub" / "dirlink")
    (env.files / "big.js").write_text("y" * (MAX_FILE_BYTES + 10))
    t = read_tools(env)
    fid = "a" * 16
    assert "readFileSync" in t.read_package_file(fid, "steal.js")["content"]
    assert "steal.js" in t.read_package_file(fid, ".")["files"]
    for bad in (
        "../outside.txt",
        "../secret.txt",
        "sub/../../secret.txt",
        "sub/../../outside.txt",
        "/etc/passwd",
        str(tmp_path / "outside.txt"),
        "link.txt",
        "sub/dirlink/outside.txt",
        "missing.js",
        "sub",
        "a\0b",
    ):
        result = t.read_package_file(fid, bad)
        assert "error" in result and SECRET_FILE not in json.dumps(result), bad
    big = t.read_package_file(fid, "big.js")
    assert len(big["content"]) == MAX_FILE_BYTES and big["truncated"] is True
    assert "unknown finding_id" in t.read_package_file("f" * 16, "steal.js")["error"]


def test_read_package_file_with_nothing_cached(tmp_path: Path) -> None:
    env = Env(tmp_path)
    t = read_tools(env)
    t.findings["a" * 16]["location"]["package"] = "other"
    assert "no files" in t.read_package_file("a" * 16, "x")["error"]


def test_tools_expose_no_write_and_no_run() -> None:
    assert TOOL_NAMES == ("read_package_file", "web_fetch", "record_verdict")
    t = tools_for(fake_web()[0])
    for name in ("bash", "shell", "box_exec", "run", "exec", "write_file"):
        result, is_error = call_tool(t, name, {"command": "id"}, TOOL_NAMES)
        assert is_error and "unknown tool" in result["error"]
    names = [s["name"] for s in tool_specs(TRIAGE_TOOLSET)]
    assert names == list(TOOL_NAMES)


# -- record_verdict validation ----------------------------------------------------------------


def test_record_verdict_validates_and_masks() -> None:
    t = tools_for(fake_web()[0], Redactor([KEY]))
    fid = "a" * 16
    assert "error" in t.record_verdict(fid, "malicious", "x", [])
    assert "error" in t.record_verdict(fid, "likely_benign", "  ", [])
    assert "error" in t.record_verdict("b" * 16, "likely_benign", "x", [])
    assert "error" in t.record_verdict(fid, "likely_benign", "x", "not-a-list")
    assert not t.verdicts
    ok = t.record_verdict(fid, "inconclusive", f"saw {KEY} in a file", [f"https://x/?k={KEY}"])
    assert ok == {"recorded": fid, "verdict": "inconclusive"}
    assert KEY not in json.dumps(t.verdicts)


# -- criterion 24: ceilings -------------------------------------------------------------------


def test_c24_the_step_ceiling_stops_the_triage_and_keeps_verdicts(tmp_path: Path) -> None:
    env = Env(tmp_path)

    def script(tools: TriageTools, drv: Any) -> None:
        tools.record_verdict("a" * 16, "inconclusive", "first look", [])
        assert "error" not in tools.read_package_file("a" * 16, "steal.js")  # step 1
        assert "error" not in tools.read_package_file("a" * 16, "package.json")  # step 2
        refused = tools.read_package_file("a" * 16, "steal.js")  # step 3 > max_steps 2
        assert "step limit reached" in refused["error"]
        tools.record_verdict("a" * 16, "likely_malicious", "enough", ["steal.js"])

    _code, out, _ = env.scan(deps_with(script), max_steps=2)
    doc = load(env.out)
    entry = triage_ledger(doc)
    assert entry["status"] == "ran" and entry["reason"] == "step limit reached"
    assert doc["findings"][0]["triage"]["verdict"] == "likely_malicious"
    assert "triage: ran (step limit reached)" in out


def test_c24_the_dollar_ceiling_stops_the_triage(tmp_path: Path) -> None:
    env = Env(tmp_path, hunt_block=HUNT_BLOCK + "  max_usd: 1.0\n")

    def script(tools: TriageTools, drv: FakeDriver) -> None:
        tools.record_verdict("a" * 16, "likely_benign", "looks fine", [])
        drv.cost = 2.0
        assert "budget reached" in tools.web_fetch("https://example.com/")["error"]

    _code, _, _ = env.scan(deps_with(script, cost=0.0))
    doc = load(env.out)
    assert triage_ledger(doc)["reason"] == "budget reached"
    assert doc["findings"][0]["triage"]["verdict"] == "likely_benign"


def test_c24_a_failed_driver_is_in_the_ledger_and_the_gate_says_incomplete(tmp_path: Path) -> None:
    env = Env(tmp_path)

    class Failing(FakeDriver):
        def stop(self) -> driver_mod.DriverResult:
            return driver_mod.DriverResult("error", "model does not support tool calls", 0.0, [])

    deps = deps_with(lambda t, d: None)
    deps.driver_factory = lambda s, k: Failing(lambda t, d: None)
    code, _, _ = env.scan(deps)
    doc = load(env.out)
    entry = triage_ledger(doc)
    assert entry["status"] == "failed" and "tool calls" in entry["reason"]
    assert code == 3 and "triage failed" in doc["run"]["exit_reason"]


def test_a_time_ceiling_is_reported() -> None:
    caps = Caps(None, 1.0, 5, started=0.0, clock=lambda: 61.0)
    t = tools_for(fake_web()[0], caps=caps)
    assert "time limit reached" in t.web_fetch("https://example.com/")["error"]
    assert t.limit_hit == "time limit reached"


# -- criterion 25 and door 6: only three tools ------------------------------------------------


def test_c25_the_claude_code_argv_allows_only_the_three_triage_tools() -> None:
    from assay.hunt.settings import HuntSettings

    settings = HuntSettings("claude-code", "m", 5, 10, 1.0)
    argv = driver_mod.claude_argv(
        settings,
        Path("/x/mcp.json"),
        "claude",
        TRIAGE_TOOLSET.allowed,
        TRIAGE_TOOLSET.system_prompt,
    )
    i = argv.index("--allowedTools")
    allowed = argv[i + 1 : argv.index("--permission-mode")]
    assert allowed == [f"mcp__assay__{n}" for n in TOOL_NAMES]
    assert argv[argv.index("--tools") + 1] == ""  # every built-in tool is off
    assert "--strict-mcp-config" in argv


def test_c25_the_init_check_refuses_any_other_tool() -> None:
    sink: list[Any] = []
    from assay.hunt.settings import HuntSettings

    d = driver_mod.ClaudeCodeDriver(
        HuntSettings("claude-code", "m", 5, 10, 1.0), sink.append, toolset=TRIAGE_TOOLSET
    )
    d._observe({"type": "system", "subtype": "init", "tools": list(TRIAGE_TOOLSET.allowed)})
    assert d.violation is None
    d2 = driver_mod.ClaudeCodeDriver(
        HuntSettings("claude-code", "m", 5, 10, 1.0), sink.append, toolset=TRIAGE_TOOLSET
    )
    # the hunter's own tools are foreign to the triage, and so are the CLI's built-ins
    d2._observe({"type": "system", "subtype": "init", "tools": ["mcp__assay__box_exec", "Bash"]})
    assert d2.violation and "box_exec" in d2.violation and "Bash" in d2.violation


def test_c25_a_refused_driver_is_exit_2_after_the_scan(tmp_path: Path) -> None:
    env = Env(tmp_path)

    class Refusing(FakeDriver):
        def start(self, brief: str, endpoint: Any) -> None:
            raise DriverRefused("claude CLI exposes tools other than the assay hunt tools: Bash")

    deps = deps_with(lambda t, d: None)
    deps.driver_factory = lambda s, k: Refusing(lambda t, d: None)
    code, _, err = env.scan(deps)
    assert code == 2 and "Bash" in err
    assert all("triage" not in f for f in load(env.out)["findings"])


def test_the_loopback_endpoint_serves_exactly_the_three_triage_tools(tmp_path: Path) -> None:
    env = Env(tmp_path)
    t = TriageTools(
        {"a" * 16: sc_finding().to_json()},
        env.cache,
        "tiny",
        Redactor(),
        fake_web()[0],
    )
    ep = LoopbackEndpoint(t, build_triage_mcp)
    ep.start()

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
            called = await s.call_tool(
                "record_verdict",
                {
                    "finding_id": "a" * 16,
                    "verdict": "likely_benign",
                    "reasoning": "r",
                    "sources": [],
                },
            )
        anon = await httpx2.AsyncClient().post(ep.url, json={})
        return listed, called, anon.status_code

    try:
        listed, called, anon = asyncio.run(go())
    finally:
        ep.stop()
    assert anon == 401
    assert sorted(x.name for x in listed) == sorted(TOOL_NAMES)
    assert json.loads(called.content[0].text)["recorded"] == "a" * 16
    assert t.verdicts["a" * 16]["verdict"] == "likely_benign"


# -- masking ----------------------------------------------------------------------------------


def test_the_provider_key_is_masked_everywhere(tmp_path: Path) -> None:
    env = Env(tmp_path, hunt_block=HUNT_BLOCK)
    from assay.home import assay_home

    assay_home().mkdir(parents=True, exist_ok=True)  # P2: the key variable is global-only
    (assay_home() / "config.yaml").write_text(
        "hunt:\n  api_key_env: MY_KEY\n  base_url: http://localhost:1/v1\n"
    )

    def script(tools: TriageTools, drv: Any) -> None:
        tools.record_verdict("a" * 16, "inconclusive", f"the key is {KEY}", [f"https://x/{KEY}"])

    env_vars = {"MY_KEY": KEY, "GITHUB_TOKEN": "ghp_0123456789abcdefghijklmnopqrstuvwxyz"}
    deps = deps_with(script, env=env_vars)
    _code, out, err = env.scan(deps)
    tree = "\n".join(p.read_text(errors="replace") for p in tmp_path.rglob("*") if p.is_file())
    assert KEY not in tree and KEY not in out + err
    assert "[REDACTED]" in load(env.out)["findings"][0]["triage"]["reasoning"]


# -- end to end with the API driver against a fake OpenAI-compatible server -------------------


def test_end_to_end_with_the_openai_driver_and_a_fake_server(tmp_path: Path, api_factory) -> None:
    fid = "a" * 16
    api = api_factory(
        [
            oa_calls(("read_package_file", {"finding_id": fid, "path": "steal.js"})),
            oa_calls(("bash", {"command": "id"})),  # a tool outside the three: error, no effect
            oa_calls(
                (
                    "record_verdict",
                    {
                        "finding_id": fid,
                        "verdict": "likely_malicious",
                        "reasoning": "reads .npmrc",
                        "sources": ["steal.js"],
                    },
                )
            ),
            oa_text("done"),
        ]
    )
    env = Env(tmp_path, hunt_block=HUNT_BLOCK.replace("http://localhost:1", api.url))
    deps = TriageDeps(env={}, which=lambda b: b, endpoint_factory=FakeEndpoint)
    code, _out, err = env.scan(deps)
    assert code == 0, err
    doc = load(env.out)
    validate(doc)
    assert doc["findings"][0]["triage"]["verdict"] == "likely_malicious"
    assert triage_ledger(doc)["status"] == "ran"
    sent = [t["function"]["name"] for t in api.requests[0]["json"]["tools"]]
    assert sent == list(TOOL_NAMES)
    # the tool result of the file reached the model, the bash call got an error back
    second = json.dumps(api.requests[1]["json"]["messages"])
    assert "readFileSync" in second
    assert "unknown tool" in json.dumps(api.requests[2]["json"]["messages"])
