# ruff: noqa: F811
"""Hunter S7: the user picks the provider (criteria 51-57). The `openai` and `anthropic` drivers run
end to end against local fake API servers (in-process HTTP threads) and the fake Docker session;
the `codex` driver is refused. No paid provider is ever called."""

from __future__ import annotations

import json
import re
import threading
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest

from assay.config import UsageError
from assay.hunt.agent import call_tool, cost_of, tool_specs
from assay.hunt.codex import CODEX_REFUSAL, CodexDriver
from assay.hunt.driver import SYSTEM_PROMPT, DriverRefused
from assay.hunt.framing import PROMPT_TAIL
from assay.hunt.run import HuntDeps
from assay.hunt.tools import DESCRIPTIONS, TOOL_NAMES
from assay.output import run_dir_for
from tests.conftest import FakeRunner
from tests.test_h1_hunt_session import (
    ASSAY_YAML,
    FakeEndpoint,
    HuntDocker,
    hunt,
    ledger,
    scan,  # noqa: F401  (fixture)
)
from tests.test_s5_dynamic import FakeClock

PRICE = "  price: {input_per_mtok: 3.0, output_per_mtok: 15.0}\n"
KEY = "sk-fake-SECRETKEYVALUE-0123456789"
HOST_KEY = "sk-host-SHOULDNEVERBESENT-9999"
FINDING = {
    "title": "SQL injection in /login",
    "kind": "dast",
    "severity": "high",
    "cwe": "CWE-89",
    "location": {"method": "POST", "url": "http://web:80/login", "param": "user"},
    "description": "the user parameter reaches a query",
    "poc": "curl -s $TARGET_URL/login",
}


class FakeApi:
    """One server for both wire formats. `script` is a list of (status, body) answered in order;
    every request is recorded with its path, headers and JSON body."""

    def __init__(self, script: list[tuple[int, dict[str, Any]]]) -> None:
        self.script = list(script)
        self.requests: list[dict[str, Any]] = []
        api = self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # the model preflight (GET /models); not recorded
                self.send_response(200)
                self.send_header("content-length", "2")
                self.end_headers()
                self.wfile.write(b"{}")

            def do_POST(self) -> None:
                length = int(self.headers.get("content-length") or 0)
                body = json.loads(self.rfile.read(length) or b"{}")
                api.requests.append(
                    {
                        "path": self.path,
                        "headers": {k.lower(): v for k, v in self.headers.items()},
                        "json": body,
                    }
                )
                status, payload = api.script.pop(0) if api.script else (500, {"error": "empty"})
                data = json.dumps(payload).encode()
                self.send_response(status)
                self.send_header("content-type", "application/json")
                self.send_header("content-length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def log_message(self, *args: Any) -> None:
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()


@pytest.fixture
def api_factory() -> Iterator[Any]:
    made: list[FakeApi] = []

    def make(script: list[tuple[int, dict[str, Any]]]) -> FakeApi:
        server = FakeApi(script)
        made.append(server)
        return server

    yield make
    for server in made:
        server.close()


def oa_calls(*calls: tuple[str, dict[str, Any] | str], tokens: tuple[int, int] = (1000, 100)):
    tool_calls = [
        {
            "id": f"call_{i}",
            "type": "function",
            "function": {
                "name": name,
                "arguments": args if isinstance(args, str) else json.dumps(args),
            },
        }
        for i, (name, args) in enumerate(calls)
    ]
    return (
        200,
        {
            "id": "c",
            "object": "chat.completion",
            "created": 1,
            "model": "m",
            "choices": [
                {
                    "index": 0,
                    "finish_reason": "tool_calls",
                    "message": {"role": "assistant", "content": None, "tool_calls": tool_calls},
                }
            ],
            "usage": {
                "prompt_tokens": tokens[0],
                "completion_tokens": tokens[1],
                "total_tokens": sum(tokens),
            },
        },
    )


def oa_text(text: str, tokens: tuple[int, int] = (1000, 100)):
    return (
        200,
        {
            "id": "c",
            "object": "chat.completion",
            "created": 1,
            "model": "m",
            "choices": [
                {
                    "index": 0,
                    "finish_reason": "stop",
                    "message": {"role": "assistant", "content": text},
                }
            ],
            "usage": {
                "prompt_tokens": tokens[0],
                "completion_tokens": tokens[1],
                "total_tokens": sum(tokens),
            },
        },
    )


def an_message(content: list[dict[str, Any]], tokens: tuple[int, int] = (1000, 100)):
    return (
        200,
        {
            "id": "msg_1",
            "type": "message",
            "role": "assistant",
            "model": "m",
            "content": content,
            "stop_reason": "tool_use"
            if any(b["type"] == "tool_use" for b in content)
            else "end_turn",
            "stop_sequence": None,
            "usage": {"input_tokens": tokens[0], "output_tokens": tokens[1]},
        },
    )


def an_tool(i: int, name: str, args: dict[str, Any]) -> dict[str, Any]:
    return {"type": "tool_use", "id": f"toolu_{i}", "name": name, "input": args}


OPENAI_SCRIPT = [
    oa_calls(("box_exec", {"command": "id; curl -s $TARGET_URL"})),
    oa_calls(("bash", {"command": "rm -rf /"})),
    oa_calls(("report_finding", FINDING)),
    oa_text("done"),
]
ANTHROPIC_SCRIPT = [
    an_message([an_tool(0, "box_exec", {"command": "id; curl -s $TARGET_URL"})]),
    an_message([an_tool(1, "bash", {"command": "rm -rf /"})]),
    an_message([an_tool(2, "report_finding", FINDING)]),
    an_message([{"type": "text", "text": "done"}]),
]


def configure(scan: Path, hunt_block: str) -> None:
    """Replace the hunt block of the target's assay.yaml (the recipe part is kept)."""
    recipe = ASSAY_YAML.split("hunt:")[0]
    target = Path(json.loads(scan.read_text())["target"]["source"])
    (target / "assay.yaml").write_text(recipe + hunt_block)


def run_driver(
    scan: Path, env: dict[str, str], docker: HuntDocker | None = None, **flags: Any
) -> tuple[int, str, str, HuntDocker]:
    docker = docker or HuntDocker()
    deps = HuntDeps(
        runner=FakeRunner(),
        docker=docker,
        clock=FakeClock(),
        env=env,
        which=lambda b: f"/usr/local/bin/{b}",
        endpoint_factory=FakeEndpoint,
    )
    code, out, err = hunt(scan, deps, **flags)
    return code, out, err, docker


def openai_block(url: str, extra: str = "") -> str:
    return (
        "hunt:\n  driver: openai\n  model: qwen3:8b\n  max_minutes: 5\n  max_steps: 10\n"
        f"  base_url: {url}/v1\n{extra}"
    )


def anthropic_block(url: str, extra: str = "") -> str:
    return (
        "hunt:\n  driver: anthropic\n  model: claude-sonnet-5-5\n  max_minutes: 5\n"
        f"  max_steps: 10\n  max_usd: 1.0\n  base_url: {url}\n"
        f"{'' if 'price:' in extra else PRICE}{extra}"
    )


def write_global_hunt_url(url: str, extra: str = "") -> None:
    from assay.home import assay_home

    home = assay_home()
    home.mkdir(parents=True, exist_ok=True)
    (home / "config.yaml").write_text(f"hunt:\n  base_url: {url}\n{extra}")


def tree_text(root: Path) -> str:
    return "\n".join(p.read_text(errors="replace") for p in root.rglob("*") if p.is_file())


def names_of(request: dict[str, Any], openai: bool) -> list[str]:
    tools = request["json"]["tools"]
    return [t["function"]["name"] if openai else t["name"] for t in tools]


# -- criterion 55: one definition for every driver ------------------------------------------


def test_c55_tool_specs_are_the_three_session_tools_with_the_s1_descriptions() -> None:
    specs = tool_specs()
    assert [s["name"] for s in specs] == list(TOOL_NAMES)
    assert {s["name"]: s["description"] for s in specs} == DESCRIPTIONS
    assert specs[0]["schema"]["required"] == ["command"]


def test_c5_unknown_tool_and_bad_arguments_return_an_error_with_no_effect() -> None:
    class Tools:
        steps = 0

        def box_exec(self, command: str, timeout_s: int = 120) -> dict[str, Any]:
            raise AssertionError("must not run")

    result, is_error = call_tool(Tools(), "bash", {"command": "id"})  # type: ignore[arg-type]
    assert is_error and "unknown tool 'bash'" in result["error"]
    result, is_error = call_tool(Tools(), "box_exec", {"cmd": "id"})  # type: ignore[arg-type]
    assert is_error and "bad arguments" in result["error"]
    assert call_tool(Tools(), "box_exec", "id")[1]  # type: ignore[arg-type]


def test_c56_cost_is_usage_times_price_or_null() -> None:
    from assay.config import Price

    price = Price(input_per_mtok=3.0, output_per_mtok=15.0)
    assert cost_of(price, 1_000_000, 100_000) == pytest.approx(4.5)
    assert cost_of(None, 5, 5) is None


# -- criterion 51: openai ---------------------------------------------------------------------


def test_c51_openai_driver_runs_the_loop_with_key_from_the_named_env_var(
    scan: Path, api_factory: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("OPENAI_API_KEY", HOST_KEY)
    api = api_factory(list(OPENAI_SCRIPT))
    price = "  price: {input_per_mtok: 1.0, output_per_mtok: 4.0}\n  max_usd: 2.0\n"
    configure(scan, openai_block(api.url, price))
    # P2: the key variable is chosen by the global file only, never by the repository; with a key
    # the repository's base_url is ignored too, so the global one is the whole endpoint
    write_global_hunt_url(f"{api.url}/v1", "  api_key_env: MY_PROVIDER_KEY\n")
    code, out, err, docker = run_driver(scan, {"MY_PROVIDER_KEY": KEY})
    assert code == 0, out + err
    assert len(api.requests) == 4
    first = api.requests[0]
    assert first["path"] == "/v1/chat/completions"
    assert first["headers"]["authorization"] == f"Bearer {KEY}"
    assert first["json"]["model"] == "qwen3:8b"
    # criterion 5 and 55: exactly the three tools, the same descriptions
    for request in api.requests:
        assert names_of(request, True) == list(TOOL_NAMES)
        described = {
            t["function"]["name"]: t["function"]["description"] for t in request["json"]["tools"]
        }
        assert described == DESCRIPTIONS
        assert HOST_KEY not in json.dumps(request["headers"])
    # the unknown tool went back as an error and ran nothing in the box
    tool_msgs = [m for m in api.requests[2]["json"]["messages"] if m["role"] == "tool"]
    assert tool_msgs[1]["tool_call_id"] == "call_0"
    assert "unknown tool 'bash'" in tool_msgs[1]["content"]
    assert len(docker.execs) == 2  # box_exec, then the AD-461 dry run of the reported PoC
    entry = ledger(scan)
    assert (entry["status"], entry["driver"], entry["model"]) == ("ran", "openai", "qwen3:8b")
    assert entry["base_url"] == f"{api.url}/v1"
    assert (entry["commands"], entry["candidates"]) == (1, 1)
    assert entry["cost_usd"] == pytest.approx(4 * (1000 * 1.0 + 100 * 4.0) / 1e6)
    # the key is nowhere in what the run wrote
    assert KEY not in tree_text(run_dir_for(scan)) + scan.read_text() + out + err


def test_c51_openai_driver_without_key_sends_no_host_key_and_cost_is_null(
    scan: Path, api_factory: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("OPENAI_API_KEY", HOST_KEY)
    api = api_factory([oa_calls(("target_restart", {})), oa_text("done")])
    configure(scan, openai_block(api.url))
    code, out, err, _ = run_driver(scan, {"OPENAI_API_KEY": HOST_KEY})
    assert code == 0, out + err
    assert all(HOST_KEY not in json.dumps(r["headers"]) for r in api.requests)
    assert names_of(api.requests[0], True) == list(TOOL_NAMES)
    entry = ledger(scan)
    assert entry["cost_usd"] is None and entry["driver"] == "openai"
    assert HOST_KEY not in tree_text(run_dir_for(scan))


def test_c51_openai_reported_cost_wins_over_price(scan: Path, api_factory: Any) -> None:
    first, reply = oa_calls(("target_restart", {})), oa_text("done")
    first[1]["usage"]["cost"] = 0.02  # OpenRouter reports the cost of each call
    reply[1]["usage"]["cost"] = 0.0221
    api = api_factory([first, reply])
    configure(scan, openai_block(api.url, "  max_usd: 1.0\n" + PRICE))
    code, *_ = run_driver(scan, {})
    assert code == 0 and ledger(scan)["cost_usd"] == pytest.approx(0.0421)


def test_c29_model_without_tool_support_is_a_clear_failure(scan: Path, api_factory: Any) -> None:
    api = api_factory(
        [
            (
                400,
                {
                    "error": {
                        "message": "registry.ollama.ai/library/gemma:2b does not support tools",
                        "type": "api_error",
                    }
                },
            )
        ]
    )
    configure(scan, openai_block(api.url))
    code, out, err, docker = run_driver(scan, {})
    assert code == 3, out + err
    entry = ledger(scan)
    assert entry["status"] == "failed"
    assert entry["reason"].startswith("model does not support tool calls:")
    assert "does not support tools" in entry["reason"]
    assert "network-rm" in docker.names()  # torn down


def test_c29_provider_refusing_the_key_names_it_without_the_key(
    scan: Path, api_factory: Any
) -> None:
    body = {"error": {"message": f"Incorrect API key provided: {KEY}", "type": "invalid"}}
    api = api_factory([(401, body)])
    configure(scan, openai_block(api.url, "  api_key_env: MY_PROVIDER_KEY\n"))
    code, out, err, _ = run_driver(scan, {"MY_PROVIDER_KEY": KEY})
    assert code == 3
    entry = ledger(scan)
    assert entry["reason"] == "provider refused the key (HTTP 401)"
    assert KEY not in tree_text(run_dir_for(scan)) + scan.read_text() + out + err


def test_c29_three_attempts_then_failed(scan: Path, api_factory: Any) -> None:
    api = api_factory([(500, {"error": {"message": "boom"}})] * 3)
    configure(scan, openai_block(api.url))
    code, *_ = run_driver(scan, {})
    assert code == 3 and len(api.requests) == 3
    assert "after 3 attempts (HTTP 500)" in ledger(scan)["reason"]


# -- criterion 52: anthropic ------------------------------------------------------------------


def test_c52_anthropic_driver_runs_the_loop_with_the_default_key_variable(
    scan: Path, api_factory: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("ANTHROPIC_AUTH_TOKEN", HOST_KEY)
    api = api_factory(list(ANTHROPIC_SCRIPT))
    price = "  price: {input_per_mtok: 3.0, output_per_mtok: 15.0}\n"
    # AD-092: a repository base_url is ignored when the key is the driver's default variable, so
    # the fake server URL comes from the global file
    configure(scan, anthropic_block("", price).replace("  base_url: \n", ""))
    write_global_hunt_url(api.url)
    code, out, err, docker = run_driver(scan, {"ANTHROPIC_API_KEY": KEY})
    assert code == 0, out + err
    assert len(api.requests) == 4
    first = api.requests[0]
    assert first["path"] == "/v1/messages"
    assert first["headers"]["authorization"] == f"Bearer {KEY}"
    assert first["json"]["model"] == "claude-sonnet-5-5"
    for request in api.requests:
        assert names_of(request, False) == list(TOOL_NAMES)
        described = {t["name"]: t["description"] for t in request["json"]["tools"]}
        assert described == DESCRIPTIONS
        assert HOST_KEY not in json.dumps(request["headers"])
    results = api.requests[2]["json"]["messages"][-1]["content"]
    assert results[0]["is_error"] is True and "unknown tool 'bash'" in results[0]["content"]
    assert len(docker.execs) == 2  # box_exec, then the AD-461 dry run of the reported PoC
    entry = ledger(scan)
    assert (entry["status"], entry["driver"], entry["model"]) == (
        "ran",
        "anthropic",
        "claude-sonnet-5-5",
    )
    assert entry["base_url"] == api.url
    assert entry["cost_usd"] == pytest.approx(4 * (1000 * 3.0 + 100 * 15.0) / 1e6)
    assert (entry["commands"], entry["candidates"]) == (1, 1)
    assert KEY not in tree_text(run_dir_for(scan)) + scan.read_text() + out + err


def test_c52_anthropic_without_the_key_variable_exits_2(scan: Path, api_factory: Any) -> None:
    api = api_factory([])
    configure(scan, anthropic_block(api.url))
    code, _, err, docker = run_driver(scan, {})
    assert code == 2 and "ANTHROPIC_API_KEY" in err
    assert docker.calls == [] and api.requests == []


def test_c52_anthropic_error_is_a_failure_without_the_key(scan: Path, api_factory: Any) -> None:
    body = {"type": "error", "error": {"type": "authentication_error", "message": f"bad {KEY}"}}
    api = api_factory([(401, body)])
    configure(scan, anthropic_block(api.url))
    code, out, err, _ = run_driver(scan, {"ANTHROPIC_API_KEY": KEY})
    assert code == 3
    assert ledger(scan)["reason"] == "provider refused the key (HTTP 401)"
    assert KEY not in tree_text(run_dir_for(scan)) + scan.read_text() + out + err


# -- criteria 55 and 59: same brief, same tools, same commands ---------------------------------


def commands_of(scan: Path) -> list[str]:
    log = (run_dir_for(scan) / "hunt" / "commands.log").read_text()
    return [re.sub(r"^\S+ exit=\d+ duration=\S+ ", "", line) for line in log.splitlines()]


def test_c55_same_hunt_with_either_api_driver_gives_the_same_commands_and_brief(
    scan: Path, api_factory: Any
) -> None:
    original = scan.read_text()  # both drivers start from the same findings.json
    oa = api_factory(list(OPENAI_SCRIPT))
    configure(scan, openai_block(oa.url, "  max_usd: 1.0\n" + PRICE))
    assert run_driver(scan, {})[0] == 0
    openai_commands = commands_of(scan)
    scan.write_text(original)
    an = api_factory(list(ANTHROPIC_SCRIPT))
    configure(scan, anthropic_block("").replace("  base_url: \n", ""))  # AD-092: URL via global
    write_global_hunt_url(an.url)
    assert run_driver(scan, {"ANTHROPIC_API_KEY": KEY})[0] == 0
    one = [  # the box_exec, then the AD-461 dry run of the reported PoC
        f"command={json.dumps('id; curl -s $TARGET_URL')}",
        f"command={json.dumps('curl -s $TARGET_URL/login')}",
    ]
    assert openai_commands == one
    assert commands_of(scan) == one + one  # the same run directory's log is appended to
    messages = oa.requests[0]["json"]["messages"]
    assert messages[0] == {"role": "system", "content": f"{SYSTEM_PROMPT} {PROMPT_TAIL}"}
    brief = messages[1]["content"]
    assert messages[1]["role"] == "user" and brief
    assert an.requests[0]["json"]["system"] == f"{SYSTEM_PROMPT} {PROMPT_TAIL}"
    assert an.requests[0]["json"]["messages"][0] == {"role": "user", "content": brief}
    # the tail reaches the model once per driver: in the system prompt, not in the brief
    assert PROMPT_TAIL not in brief
    assert json.dumps(oa.requests[0]["json"]).count(PROMPT_TAIL) == 1
    assert json.dumps(an.requests[0]["json"]).count(PROMPT_TAIL) == 1


# -- criterion 54: codex ---------------------------------------------------------------------


def test_c54_codex_is_refused_with_exit_2_before_any_container(scan: Path) -> None:
    # AD-093: a repository cannot select codex, so the driver comes from the global file
    from assay.home import assay_home

    home = assay_home()
    home.mkdir(parents=True, exist_ok=True)
    (home / "config.yaml").write_text(
        "hunt:\n  driver: codex\n  model: gpt-5\n  max_minutes: 5\n  max_steps: 10\n  max_usd: 1\n"
    )
    configure(scan, "")
    code, _, err, docker = run_driver(scan, {})
    assert code == 2
    assert "codex" in err and "cannot be limited to the assay hunt tools" in err
    assert docker.calls == []


def test_c54_codex_driver_never_starts_even_if_called() -> None:
    with pytest.raises(DriverRefused, match="criteria 5 and 54"):
        CodexDriver().start("brief", object())  # type: ignore[arg-type]
    assert "criteria 5 and 54" in CODEX_REFUSAL
    assert issubclass(UsageError, Exception)


# -- criterion 57: --driver and --model for one run ---------------------------------------------


def test_c57_driver_and_model_flags_override_the_file_for_one_run(
    scan: Path, api_factory: Any
) -> None:
    api = api_factory(
        [
            an_message([an_tool(0, "target_restart", {})]),
            an_message([{"type": "text", "text": "done"}]),
        ]
    )
    # AD-092: the repository's base_url would be ignored for the anthropic key, so it is global
    configure(scan, openai_block("", "  max_usd: 1.0\n" + PRICE).replace("  base_url: /v1\n", ""))
    write_global_hunt_url(f"{api.url}/v1")
    before = (Path(json.loads(scan.read_text())["target"]["source"]) / "assay.yaml").read_text()
    code, out, err, _ = run_driver(
        scan, {"ANTHROPIC_API_KEY": KEY}, driver="anthropic", model="claude-sonnet-5-5"
    )
    assert code == 0, out + err
    entry = ledger(scan)
    assert (entry["driver"], entry["model"]) == ("anthropic", "claude-sonnet-5-5")
    assert api.requests[0]["json"]["model"] == "claude-sonnet-5-5"
    assert (
        Path(json.loads(scan.read_text())["target"]["source"]) / "assay.yaml"
    ).read_text() == before
