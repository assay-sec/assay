"""web-mode S3 (checks C14-C19): the chat with the hunt driver over the read tools. A scripted
driver plays the model; the routes are exercised through Starlette's TestClient. No model, Docker or
network."""

from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any

import pytest
from starlette.testclient import TestClient

from assay.chat.engine import ChatHub
from assay.chat.tools import READ_TOOLS, ChatTools, Window
from assay.home import assay_home
from assay.hunt.caps import Caps
from assay.redact import Redactor
from assay.web.deps import WebDeps
from tests.chat_support import (
    Scripts,
    chat_deps,
    events_of,
    say,
    wait_for,
    wait_idle,
)
from tests.conftest import FakeRunner, gitleaks_handler
from tests.web_support import (
    RUN_A,
    RUN_B,
    SECRET,
    fid,
    make_client,
    make_repo,
    post_headers,
    write_hunt_config,
)


def chat_client(
    tmp_path: Path, scripts: Scripts, env: dict[str, str] | None = None
) -> tuple[TestClient, Path, ChatHub]:
    tmp_path.mkdir(parents=True, exist_ok=True)
    repo = make_repo(tmp_path)
    write_hunt_config(repo)
    client, _ = make_client(repo, WebDeps(chat_deps=chat_deps(scripts, env)))
    return client, repo, client.app.state.web.deps.extras["chat_hub"]


def open_chat(client: TestClient, run: str = RUN_B) -> str:
    res = client.post("/api/chats", json={"run": run}, headers=post_headers())
    assert res.status_code == 201, res.text
    return res.json()["id"]


def send(client: TestClient, chat_id: str, text: str):
    return client.post(
        f"/api/chats/{chat_id}/messages", json={"text": text}, headers=post_headers()
    )


def sse(client: TestClient, hub: ChatHub, chat_id: str) -> list[tuple[str, Any]]:
    """The events of a conversation as the page receives them (the stream ends when the hub is
    closing, so the test client does not wait forever)."""
    hub.closing = True
    try:
        res = client.get(f"/api/chats/{chat_id}/events")
    finally:
        hub.closing = False
    assert res.status_code == 200
    out: list[tuple[str, Any]] = []
    name = ""
    for line in res.text.splitlines():
        if line.startswith("event:"):
            name = line.split(":", 1)[1].strip()
        elif line.startswith("data:"):
            out.append((name, json.loads(line.split(":", 1)[1])))
    return out


# -- C14 -----------------------------------------------------------------------------------


def test_chat_open_starts_hunt_driver_with_summary_and_read_tools(tmp_path: Path) -> None:
    seen: dict[str, Any] = {}

    def script(tools: Any, sink: Any) -> None:
        seen["list"] = tools.list_findings("severity:critical")
        seen["get"] = tools.get_finding(fid(3))
        seen["missing"] = tools.get_finding("zzzzzzzz")
        sink({"type": "assistant", "text": "two findings"})

    scripts = Scripts([script])
    client, _repo, hub = chat_client(tmp_path, scripts)
    chat_id = open_chat(client)
    assert send(client, chat_id, "what is critical here?").status_code == 202
    chat = hub.get(chat_id)
    assert chat is not None
    wait_idle(chat)
    (driver,) = scripts.made
    settings = driver.settings  # type: ignore[attr-defined]
    # the same driver and ceilings as the `hunt` block
    assert (settings.driver, settings.model) == ("claude-code", "sonnet")
    assert (settings.max_minutes, settings.max_steps, settings.max_usd) == (5, 10, 0.5)
    # only the read tools of door 3, never the box tools
    assert driver.toolset.names == READ_TOOLS
    assert not {"box_exec", "report_finding", "target_restart"} & set(driver.toolset.names)
    # the run summary and the question reach the model
    assert fid(1) in driver.brief and fid(3) in driver.brief and "what is critical" in driver.brief
    assert [f["id"] for f in seen["list"]["findings"]] == [fid(1)]
    assert seen["get"]["finding"]["title"] == "title 3"
    assert "no finding" in seen["missing"]["error"]


# -- C15 -----------------------------------------------------------------------------------


def tools_for(repo: Path, runner: Any = None, redactor: Redactor | None = None) -> ChatTools:
    caps = Caps(None, 5, 1000, time.monotonic())
    return ChatTools(
        repo,
        repo / ".assay" / "runs" / RUN_B,
        redactor or Redactor(),
        runner or FakeRunner(handlers={"gitleaks": gitleaks_handler("[]", rc=0)}),
        lambda *a, **k: None,
        Window(caps),
        lambda: {},
        lambda text: {},
    )


def test_read_repo_file_refusal_table(tmp_path: Path) -> None:
    repo = make_repo(tmp_path)
    (repo / "src").mkdir()
    (repo / "src" / "app.py").write_text("line1\nline2\nline3\n", encoding="utf-8")
    (repo / ".git").mkdir()
    (repo / ".git" / "config").write_text("[core]\n", encoding="utf-8")
    (repo / "sub" / ".Git").mkdir(parents=True)
    (repo / "sub" / ".Git" / "HEAD").write_text("ref\n", encoding="utf-8")
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "secret.txt").write_text("outside\n", encoding="utf-8")
    (repo / "src" / "link").symlink_to(outside / "secret.txt")
    (repo / "linkdir").symlink_to(outside, target_is_directory=True)
    (repo / "src" / "gitlink").symlink_to(repo / ".git" / "config")
    (repo / "big.txt").write_bytes(b"x" * (200 * 1024 + 1))
    (repo / "edge.txt").write_bytes(b"x" * (200 * 1024))
    tools = tools_for(repo)
    refused = [
        str(outside / "secret.txt"),  # absolute
        "/etc/passwd",
        "../../etc/passwd",
        "src/../../outside/secret.txt",
        "src/link",  # symlink out of the target
        "linkdir/secret.txt",  # a symlinked directory out of the target
        ".git/config",
        ".GIT/config",
        ".Git/config",
        "sub/.git/HEAD",  # any segment, any case
        ".assay/runs/" + RUN_B + "/findings.json",
        ".ASSAY/notes.json",
        "src/gitlink",  # a symlink into .git, caught after resolving
        "big.txt",  # above 200 KB
        "src",  # a directory
        "",
    ]
    for path in refused:
        result = tools.read_repo_file(path)
        assert "error" in result and "content" not in result, path
    assert tools.read_repo_file("src/app.py")["content"] == "line1\nline2\nline3\n"
    assert tools.read_repo_file("src/app.py", "2-3")["content"] == "line2\nline3"
    assert "error" in tools.read_repo_file("src/app.py", "x-y")
    assert len(tools.read_repo_file("edge.txt")["content"]) == 200 * 1024  # the cap is inclusive


# -- C16 -----------------------------------------------------------------------------------


def test_chat_events_text_tool_calls_cost(tmp_path: Path) -> None:
    def script(tools: Any, sink: Any) -> None:
        sink({"type": "assistant", "text": "let me look"})
        tools.read_repo_file("src/app.py", "1")
        sink({"type": "assistant", "text": "it prints hello"})

    scripts = Scripts([script], cost=0.04)
    client, _repo, hub = chat_client(tmp_path, scripts)
    chat_id = open_chat(client)
    send(client, chat_id, "look at app.py")
    chat = hub.get(chat_id)
    assert chat is not None
    wait_idle(chat)
    events = sse(client, hub, chat_id)
    names = [n for n, _ in events]
    for expected in ("opened", "user", "text", "tool_call", "tool_result", "cost", "status"):
        assert expected in names, expected
    texts = [d["text"] for n, d in events if n == "text"]
    assert texts == ["let me look", "it prints hello"]
    (call,) = [d for n, d in events if n == "tool_call"]
    assert call == {"name": "read_repo_file", "arguments": {"path": "src/app.py", "lines": "1"}}
    (result,) = [d for n, d in events if n == "tool_result"]
    assert result["result"]["content"] == "print('hello')"
    # the order is the order of the conversation: user, text, call, result, text
    order = [n for n in names if n in ("user", "text", "tool_call", "tool_result")]
    assert order == ["user", "text", "tool_call", "tool_result", "text"]
    costs = [d["usd"] for n, d in events if n == "cost"]
    assert costs[-1] == pytest.approx(0.04)
    send(client, chat_id, "and again")
    wait_for(lambda: len(events_of(chat, "user")) == 2 and chat.state == "idle")
    assert [d["usd"] for n, d in sse(client, hub, chat_id) if n == "cost"][-1] == pytest.approx(
        0.08
    )
    assert client.get("/api/chats/aaaaaaaaaaaa/events").status_code == 404


# -- C17 -----------------------------------------------------------------------------------


def test_chat_jsonl_masked_and_reopened(tmp_path: Path) -> None:
    def script(tools: Any, sink: Any) -> None:
        sink({"type": "assistant", "text": f"the key is {SECRET}"})
        tools.read_repo_file("src/app.py")

    scripts = Scripts([script])
    client, repo, hub = chat_client(tmp_path, scripts, env={"ANTHROPIC_API_KEY": SECRET})
    chat_id = open_chat(client)
    send(client, chat_id, f"my token is {SECRET}")
    chat = hub.get(chat_id)
    assert chat is not None
    wait_idle(chat)
    path = repo.resolve() / ".assay" / "chats" / f"{chat_id}.jsonl"
    raw = path.read_text(encoding="utf-8")
    assert SECRET not in raw and "[REDACTED]" in raw
    lines = [json.loads(line) for line in raw.splitlines()]
    assert lines[0]["event"] == "opened" and lines[0]["data"]["run"] == RUN_B
    assert any(e["event"] == "user" for e in lines)
    assert SECRET not in json.dumps(chat.snapshot(0))  # the page never sees it either
    # listed by run, and reopened from disk by a fresh server
    listing = client.get(f"/api/runs/{RUN_B}/chats").json()["chats"]
    assert [c["id"] for c in listing] == [chat_id] and listing[0]["messages"] == 1
    assert client.get(f"/api/runs/{RUN_A}/chats").json() == {"chats": []}
    scripts2 = Scripts([say("welcome back")])
    client2, _ = make_client(repo, WebDeps(chat_deps=chat_deps(scripts2)))
    hub2: ChatHub = client2.app.state.web.deps.extras["chat_hub"]
    assert [c["id"] for c in client2.get(f"/api/runs/{RUN_B}/chats").json()["chats"]] == [chat_id]
    assert client2.get(f"/api/chats/{chat_id}").json()["run"] == RUN_B
    names = [n for n, _ in sse(client2, hub2, chat_id)]
    assert names.count("user") == 1 and "tool_call" in names  # the history is back
    send(client2, chat_id, "continue please")
    reopened = hub2.get(chat_id)
    assert reopened is not None
    wait_idle(reopened)
    assert "my token is [REDACTED]" in scripts2.made[0].brief  # the model gets the history
    assert "continue please" in scripts2.made[0].brief
    assert client.get("/api/chats/..%2F..%2Fetc/events").status_code == 404


# -- C18 -----------------------------------------------------------------------------------


def test_chat_ceiling_needs_confirmation_to_continue(tmp_path: Path) -> None:
    def greedy(tools: Any, sink: Any) -> None:
        for _ in range(13):  # max_steps is 10
            tools.list_findings("")
        sink({"type": "assistant", "text": "done"})

    scripts = Scripts([greedy, say("fresh start")])
    client, _repo, hub = chat_client(tmp_path, scripts)
    chat_id = open_chat(client)
    chat = hub.get(chat_id)
    assert chat is not None
    send(client, chat_id, "go")
    wait_idle(chat, "blocked")
    (blocked,) = events_of(chat, "blocked")
    assert "step limit reached" in blocked["reason"]
    results = [d["result"] for d in events_of(chat, "tool_result")]
    assert sum("error" in r for r in results) == 3  # the 11th, 12th and 13th were refused
    refused = send(client, chat_id, "one more")
    assert refused.status_code == 409 and "step limit" in refused.json()["blocked"]
    assert client.get(f"/api/chats/{chat_id}").json()["blocked"] == blocked["reason"]
    assert (
        client.post(f"/api/chats/{chat_id}/continue", json={}, headers=post_headers()).status_code
        == 202
    )
    assert send(client, chat_id, "one more").status_code == 202
    wait_idle(chat)
    assert scripts.made[1].brief.endswith("User: one more") or "one more" in scripts.made[1].brief
    # continuing when nothing is stopped is refused
    assert (
        client.post(f"/api/chats/{chat_id}/continue", json={}, headers=post_headers()).status_code
        == 409
    )


def test_chat_driver_failure_and_budget_stop_the_conversation(tmp_path: Path) -> None:
    scripts = Scripts([say("x")], status="error", reason="provider refused the key (HTTP 401)")
    client, _repo, hub = chat_client(tmp_path, scripts)
    chat_id = open_chat(client)
    chat = hub.get(chat_id)
    assert chat is not None
    send(client, chat_id, "hi")
    wait_idle(chat, "blocked")
    assert events_of(chat, "error")[0]["message"] == "provider refused the key (HTTP 401)"
    assert send(client, chat_id, "again").status_code == 409
    # a reply that spends past `max_usd` stops the conversation with the budget as the reason
    scripts2 = Scripts([say("x")], cost=0.6)
    client2, _, hub2 = chat_client(tmp_path / "b", scripts2)
    chat2 = hub2.get(open_chat(client2))
    assert chat2 is not None
    send(client2, chat2.id, "hi")
    wait_idle(chat2, "blocked")
    assert events_of(chat2, "blocked")[0]["reason"] == "budget reached"
    # a reply in flight is a 409 too
    gate = {"go": False}

    def slow(tools: Any, sink: Any) -> None:
        wait_for(lambda: gate["go"])

    scripts3 = Scripts([slow])
    client3, _, hub3 = chat_client(tmp_path / "c", scripts3)
    chat3 = hub3.get(open_chat(client3))
    assert chat3 is not None
    assert send(client3, chat3.id, "first").status_code == 202
    assert send(client3, chat3.id, "second").status_code == 409
    gate["go"] = True
    wait_idle(chat3)


# -- C19 -----------------------------------------------------------------------------------


def test_chat_without_hunt_block_422(tmp_path: Path) -> None:
    # web-ux AD-094 supersedes the 422 for a missing `hunt` block: it now needs no `claude` too
    repo = make_repo(tmp_path)  # no assay.yaml, no global file
    deps = chat_deps(Scripts())
    deps.which = lambda _name: None  # `claude` is not on PATH
    client, _ = make_client(repo, WebDeps(chat_deps=deps))
    res = client.post("/api/chats", json={"run": RUN_B}, headers=post_headers())
    assert res.status_code == 422
    message = res.json()["error"]
    assert "hunt" in message and "assay.yaml" in message and "~/.assay/config.yaml" in message
    client, _ = make_client(repo, WebDeps(chat_deps=chat_deps(Scripts())))
    assert (
        client.post("/api/chats", json={"run": "nope"}, headers=post_headers()).status_code == 422
    )
    assert client.post("/api/chats", json={}, headers=post_headers()).status_code == 422
    # AD-091/093: codex and cursor (only selectable from the global file) cannot serve the chat
    for driver in ("codex", "cursor"):
        home = assay_home()
        home.mkdir(parents=True, exist_ok=True)
        (home / "config.yaml").write_text(
            f"hunt:\n  driver: {driver}\n  model: m\n  max_minutes: 5\n  max_steps: 5\n",
            encoding="utf-8",
        )
        res = client.post("/api/chats", json={"run": RUN_B}, headers=post_headers())
        assert res.status_code == 422 and driver in res.json()["error"], driver
