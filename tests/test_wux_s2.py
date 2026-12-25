"""web-ux S2 (checks C10-C22, C17, C32, C46): the chat that works without configuring, streams its
text, shows Markdown and keeps a history. A scripted driver or a fake `claude` executable plays the
model; no model, Docker or network."""

from __future__ import annotations

import json
import re
import stat
import sys
from pathlib import Path
from typing import Any

import pytest
from starlette.testclient import TestClient

from assay.chat.engine import ChatDeps, resolve_chat_settings
from assay.chat.stream import DeltaMasker, partial_text
from assay.config import UsageError
from assay.hunt.driver import ClaudeCodeDriver, claude_argv
from assay.hunt.settings import HuntSettings
from assay.redact import Redactor
from assay.web.app import STATIC
from assay.web.deps import WebDeps
from tests.chat_support import Scripts, chat_deps, events_of, say, wait_idle
from tests.js_support import run_node, scannable
from tests.test_web_s3 import sse
from tests.web_support import (
    RUN_B,
    SECRET,
    make_client,
    make_repo,
    post_headers,
    write_hunt_config,
)


def client_for(
    tmp_path: Path, scripts: Scripts, hunt: bool = False, env: dict[str, str] | None = None
):
    tmp_path.mkdir(parents=True, exist_ok=True)
    repo = make_repo(tmp_path)
    if hunt:
        write_hunt_config(repo)
    client, _ = make_client(repo, WebDeps(chat_deps=chat_deps(scripts, env)))
    return client, repo, client.app.state.web.deps.extras["chat_hub"]


def open_chat(client: TestClient) -> str:
    res = client.post("/api/chats", json={"run": RUN_B}, headers=post_headers())
    assert res.status_code == 201, res.text
    return res.json()["id"]


def send(client: TestClient, chat_id: str, text: str):
    return client.post(
        f"/api/chats/{chat_id}/messages", json={"text": text}, headers=post_headers()
    )


def ask(client: TestClient, hub: Any, chat_id: str, text: str) -> Any:
    assert send(client, chat_id, text).status_code == 202
    chat = hub.get(chat_id)
    wait_idle(chat)
    return chat


# -- C10-C12: the default driver and the caps ----------------------------------------------------


def scripts_seen(chat: Any) -> list[Any]:
    return events_of(chat, "user")


def test_default_driver_claude_code_and_caps(tmp_path: Path) -> None:
    client, _repo, hub = client_for(tmp_path, Scripts([say("a"), say("b")]))
    chat_id = open_chat(client)
    meta = client.get(f"/api/chats/{chat_id}").json()
    assert (meta["driver"], meta["model"]) == ("claude-code", "sonnet")
    usage = meta["usage"]
    assert (usage["max_minutes"], usage["max_steps"], usage["max_usd"]) == (15, 20, 2.0)
    opened = events_of(hub.get(chat_id), "opened")[0]
    assert (opened["max_minutes"], opened["max_steps"], opened["max_usd"]) == (15, 20, 2.0)
    # the ceilings count the whole conversation: the second turn adds to the first
    ask(client, hub, chat_id, "one")
    ask(client, hub, chat_id, "two")
    chat = hub.get(chat_id)
    assert chat.settings.max_usd == 2.0 and chat.settings.is_default is True
    assert len(scripts_seen(chat)) == 2


def test_no_hunt_and_no_claude_422(tmp_path: Path) -> None:
    repo = make_repo(tmp_path)
    deps = chat_deps(Scripts())
    deps.which = lambda _name: None
    client, _ = make_client(repo, WebDeps(chat_deps=deps))
    res = client.post("/api/chats", json={"run": RUN_B}, headers=post_headers())
    assert res.status_code == 422
    message = res.json()["error"]
    assert "install Claude Code and log in, or add a hunt block" in message
    assert "~/.assay/config.yaml" in message
    assert str(tmp_path) not in message  # no host path


def settings_with(tmp_path: Path, repo_yaml: str | None, global_yaml: str | None) -> HuntSettings:
    from assay.home import assay_home

    tmp_path.mkdir(parents=True, exist_ok=True)
    repo = make_repo(tmp_path)
    if repo_yaml is not None:
        (repo / "assay.yaml").write_text(repo_yaml, encoding="utf-8")
    config = assay_home() / "config.yaml"
    config.parent.mkdir(parents=True, exist_ok=True)
    if global_yaml is None:
        config.unlink(missing_ok=True)
    else:
        config.write_text(global_yaml, encoding="utf-8")
    return resolve_chat_settings(repo, chat_deps(Scripts()))


def test_hunt_block_kept_and_repo_only_lowers_caps(tmp_path: Path) -> None:
    # a hunt block keeps its driver and ceilings
    block = (
        "hunt:\n  driver: claude-code\n  model: opus\n  max_minutes: 7\n  max_steps: 9\n"
        "  max_usd: 1.5\n"
    )
    kept = settings_with(tmp_path / "a", block, None)
    assert (kept.driver, kept.model, kept.max_minutes, kept.max_steps, kept.max_usd) == (
        "claude-code", "opus", 7, 9, 1.5,
    )  # fmt: skip
    assert kept.is_default is False
    # no driver anywhere: the repository can only lower the ceilings
    high = settings_with(tmp_path / "b", "hunt:\n  max_usd: 5\n", None)
    assert (high.driver, high.max_usd, high.max_minutes, high.max_steps) == (
        "claude-code",
        2.0,
        15,
        20,
    )
    low = settings_with(tmp_path / "c", "hunt:\n  max_usd: 0.50\n  max_steps: 5\n", None)
    assert (low.driver, low.max_usd, low.max_steps) == ("claude-code", 0.5, 5)
    # a repository cannot choose codex or cursor: ignored, claude-code applies
    for driver in ("codex", "cursor"):
        picked = settings_with(tmp_path / driver, f"hunt:\n  driver: {driver}\n", None)
        assert (picked.driver, picked.max_usd, picked.is_default) == ("claude-code", 2.0, True)
    # the global file sets the default ceilings, the repository still lowers them
    glob = "hunt:\n  max_usd: 4\n  max_minutes: 30\n"
    raised = settings_with(tmp_path / "d", None, glob)
    assert (raised.max_usd, raised.max_minutes, raised.max_steps) == (4, 30, 20)
    lowered = settings_with(tmp_path / "e", "hunt:\n  max_usd: 1\n", glob)
    assert lowered.max_usd == 1
    with pytest.raises(UsageError):  # an invalid block is still refused
        settings_with(tmp_path / "f", "hunt:\n  driver: nope\n  model: m\n", None)


# -- C13-C15: streaming --------------------------------------------------------------------------


def stream_events(*pieces: str, message_id: str = "msg_1") -> list[dict[str, Any]]:
    """The events Claude Code prints with --include-partial-messages for one text block."""
    events: list[dict[str, Any]] = [
        {"type": "stream_event", "event": {"type": "message_start", "message": {"id": message_id}}},
        {"type": "stream_event", "event": {"type": "content_block_start", "index": 0}},
    ]
    for piece in pieces:
        events.append(
            {
                "type": "stream_event",
                "event": {
                    "type": "content_block_delta",
                    "index": 0,
                    "delta": {"type": "text_delta", "text": piece},
                },
            }
        )
    events += [
        {"type": "stream_event", "event": {"type": "content_block_stop", "index": 0}},
        {"type": "stream_event", "event": {"type": "message_stop"}},
        {
            "type": "assistant",
            "message": {"id": message_id, "content": [{"type": "text", "text": "".join(pieces)}]},
        },
    ]
    return events


def play(events: list[dict[str, Any]]):
    def script(tools: Any, sink: Any) -> None:
        for event in events:
            sink(event)

    return script


def test_text_deltas_then_final_text(tmp_path: Path) -> None:
    scripts = Scripts([play(stream_events("Olá ", "mundo"))])
    client, repo, hub = client_for(tmp_path, scripts)
    chat_id = open_chat(client)
    chat = ask(client, hub, chat_id, "oi")
    deltas = events_of(chat, "text_delta")
    assert "".join(d["delta"] for d in deltas) == "Olá mundo"
    assert len(deltas) == 2 and len({d["message_id"] for d in deltas}) == 1
    (final,) = events_of(chat, "text")
    assert final["text"] == "Olá mundo" and final["message_id"] == deltas[0]["message_id"]
    # the page receives deltas then the final text (SSE), the log keeps only the final text
    names = [n for n, _ in sse(client, hub, chat_id)]
    assert names.index("text_delta") < names.index("text")
    stored = (repo / ".assay" / "chats" / f"{chat_id}.jsonl").read_text(encoding="utf-8")
    assert "text_delta" not in stored and '"event": "text"' in stored
    # a reopened conversation has the final text and no delta
    reopened = hub.store.load(chat_id)
    assert reopened is not None
    assert [e["event"] for e in reopened].count("text") == 1
    # the cost event now carries the steps used
    assert "steps" in events_of(chat, "cost")[-1]
    # a second block of the same message gets its own id, in order
    two = Scripts([play(stream_events("one ") + stream_events("two ", message_id="msg_2"))])
    client2, _r, hub2 = client_for(tmp_path / "two", two)
    chat2 = ask(client2, hub2, open_chat(client2), "oi")
    ids = [d["message_id"] for d in events_of(chat2, "text_delta")]
    assert len(set(ids)) == 2
    assert [d["message_id"] for d in events_of(chat2, "text")] == list(dict.fromkeys(ids))


def emitted_text(chat: Any) -> str:
    return json.dumps(chat.snapshot(0), ensure_ascii=False)


def test_split_secret_never_emitted_whole(tmp_path: Path) -> None:
    env = {"ANTHROPIC_API_KEY": SECRET}
    cut = [
        ("sk-ant-api03-SUPER", "SECRETVALUE1234567890"),  # two deltas
        ("sk-", "ant-api03-", "SUPERSECRET", "VALUE1234567890"),  # four deltas
        ("sk-ant-api03-SUPERSECRETVALUE12345678", "90"),  # the value ends one character late
    ]
    for n, pieces in enumerate(cut):
        scripts = Scripts([play(stream_events("the key is ", *pieces, " done"))])
        client, repo, hub = client_for(tmp_path / str(n), scripts, env=env)
        chat = ask(client, hub, open_chat(client), "show me")
        deltas = "".join(d["delta"] for d in events_of(chat, "text_delta"))
        assert SECRET not in emitted_text(chat), pieces
        assert SECRET not in deltas
        for k in range(14, len(SECRET)):  # not even a long piece of it was shown
            assert SECRET[:k] not in deltas, (pieces, k)
        assert deltas == "the key is [REDACTED] done", (pieces, deltas)
        (final,) = events_of(chat, "text")
        assert final["text"] == "the key is [REDACTED] done"
        log = next((repo / ".assay" / "chats").glob("*.jsonl")).read_text(encoding="utf-8")
        assert SECRET not in log


def test_delta_masker_table() -> None:
    red = Redactor(["hunter2hunter2"])

    def run(*pieces: str, finish: bool = True) -> list[str]:
        masker = DeltaMasker(red)
        out = [masker.feed(p) for p in pieces]
        if finish:
            out.append(masker.finish())
        return out

    # a value inside one delta
    assert "".join(run("x hunter2hunter2 y")) == "x [REDACTED] y"
    # a value split in two and in three
    assert "".join(run("x hunter2", "hunter2 y")) == "x [REDACTED] y"
    assert "".join(run("x hun", "ter2hun", "ter2 y")) == "x [REDACTED] y"
    # the first piece releases nothing that could start the value
    first = run("x hunter2", "hunter2 y")[0]
    assert "hunter" not in first and first.startswith("x")
    # a prefix of the value that never completes is released at the end of the turn
    pieces = run("see hunter2hun", " and more")
    assert "".join(pieces) == "see hunter2hun and more"
    assert "hunter2hun" not in pieces[0]
    assert "".join(run("trailing hunter2hun")) == "trailing hunter2hun"
    # the pattern pass sees a whole word: an AWS key id split in two is masked
    aws = "AKIAABCDEFGHIJKLMNOP"
    assert "".join(run("id " + aws[:6], aws[6:] + " ok")) == "id [REDACTED] ok"
    assert aws[:6] not in run("id " + aws[:6], aws[6:] + " ok")[0]
    # partial_text reads the Claude Code shape and ignores the rest
    delta = {
        "type": "stream_event",
        "event": {"type": "content_block_delta", "delta": {"type": "text_delta", "text": "hi"}},
    }
    assert partial_text(delta) == ("delta", "hi")
    assert partial_text({"type": "assistant"}) is None
    assert partial_text({"type": "stream_event", "event": "odd"}) is None
    other = {
        "type": "stream_event",
        "event": {
            "type": "content_block_delta",
            "delta": {"type": "input_json_delta", "partial_json": "{"},
        },
    }
    assert partial_text(other) is None


def test_node_chat_stream_replaces_deltas() -> None:
    run_node("format.test.mjs", "stream buffer replaces")


def test_no_deltas_only_text(tmp_path: Path) -> None:
    scripts = Scripts([say("whole answer")])  # the loop drivers (openai, anthropic) send no deltas
    client, _repo, hub = client_for(tmp_path, scripts)
    chat = ask(client, hub, open_chat(client), "hi")
    assert events_of(chat, "text_delta") == []
    (final,) = events_of(chat, "text")
    assert final["text"] == "whole answer" and final["message_id"]
    assert events_of(chat, "error") == []
    # a stream event of a shape we do not know is ignored, the turn text still arrives
    odd = [{"type": "stream_event", "event": {"type": "surprise"}}, *stream_events("x")[-1:]]
    client2, _r, hub2 = client_for(tmp_path / "odd", Scripts([play(odd)]))
    chat2 = ask(client2, hub2, open_chat(client2), "hi")
    assert events_of(chat2, "text_delta") == [] and len(events_of(chat2, "text")) == 1


FAKE_CLAUDE = """#!{python}
import json, sys
from pathlib import Path
here = Path(__file__).parent
(here / "argv.json").write_text(json.dumps(sys.argv))
sys.stdin.read()
mode = (here / "mode.txt").read_text().strip()
tools = json.loads((here / "tools.json").read_text())
def out(event):
    print(json.dumps(event), flush=True)
def delta(text):
    inner = {{"type": "text_delta", "text": text}}
    out({{"type": "stream_event", "event": {{"type": "content_block_delta", "delta": inner}}}})
out({{"type": "system", "subtype": "init", "tools": tools}})
if mode == "partial":
    out({{"type": "stream_event", "event": {{"type": "message_start", "message": {{"id": "m1"}}}}}})
    delta("Olá ")
    delta("mundo")
    out({{"type": "stream_event", "event": {{"type": "content_block_stop", "index": 0}}}})
block = {{"type": "text", "text": "Olá mundo"}}
out({{"type": "assistant", "message": {{"id": "m1", "content": [block]}}}})
out({{"type": "result", "subtype": "success", "is_error": False, "total_cost_usd": 0.01}})
"""


def fake_claude_deps(bin_dir: Path, mode: str) -> ChatDeps:
    from assay.chat.tools import READ_TOOLSET

    bin_dir.mkdir(parents=True, exist_ok=True)
    script = bin_dir / "claude"
    script.write_text(FAKE_CLAUDE.format(python=sys.executable), encoding="utf-8")
    script.chmod(script.stat().st_mode | stat.S_IEXEC)
    (bin_dir / "mode.txt").write_text(mode)
    (bin_dir / "tools.json").write_text(json.dumps(list(READ_TOOLSET.allowed)))
    deps = chat_deps(Scripts())
    deps.driver_factory = None  # the real ClaudeCodeDriver, over the fake executable
    deps.env = {"PATH": f"{bin_dir}:/usr/bin:/bin", "HOME": str(bin_dir)}
    return deps


def test_fake_claude_emits_both_shapes(tmp_path: Path) -> None:
    for mode in ("partial", "plain"):
        bin_dir = tmp_path / mode / "bin"
        repo_dir = tmp_path / mode / "w"
        repo_dir.mkdir(parents=True)
        repo = make_repo(repo_dir)
        deps = fake_claude_deps(bin_dir, mode)
        client, _ = make_client(repo, WebDeps(chat_deps=deps))
        hub = client.app.state.web.deps.extras["chat_hub"]
        chat = ask(client, hub, open_chat(client), "hi")
        argv = json.loads((bin_dir / "argv.json").read_text())
        assert "--include-partial-messages" in argv  # criterion 15: the chat asks for them
        (final,) = events_of(chat, "text")
        assert final["text"] == "Olá mundo"
        deltas = [d["delta"] for d in events_of(chat, "text_delta")]
        assert ("".join(deltas) == "Olá mundo") if mode == "partial" else deltas == []
        assert events_of(chat, "error") == [], mode


def test_chat_argv_has_partial_flag_hunt_does_not(tmp_path: Path) -> None:
    settings = HuntSettings("claude-code", "sonnet", 5, 5, 1.0)
    cfg = tmp_path / "mcp.json"
    assert "--include-partial-messages" not in claude_argv(settings, cfg)  # hunt and triage
    assert "--include-partial-messages" in claude_argv(settings, cfg, partial_messages=True)
    assert ClaudeCodeDriver(settings, lambda e: None).partial_messages is False
    # only the chat factory turns it on
    deps = ChatDeps()
    chat_driver = deps.make_driver(
        settings,
        lambda e: None,
        __import__("assay.chat.tools", fromlist=["READ_TOOLSET"]).READ_TOOLSET,
    )
    assert isinstance(chat_driver, ClaudeCodeDriver) and chat_driver.partial_messages is True
    root = Path(__file__).parent.parent / "src" / "assay"
    for rel in ("hunt/run.py", "supply_chain/triage.py", "report/guide.py"):
        assert "partial_messages" not in (root / rel).read_text(encoding="utf-8"), rel


# -- C16-C18, C32, C46: Markdown and the unsafe-pattern scan -------------------------------------


def test_node_markdown_renders_subset_and_links_as_text() -> None:
    run_node("markdown.test.mjs", "markdown renders the subset")


def test_node_markdown_hostile_html_is_text() -> None:
    run_node("markdown.test.mjs", "markdown hostile html")


def test_node_markdown_malformed_and_limits() -> None:
    run_node("markdown.test.mjs", "markdown malformed and limits")


FORBIDDEN = {
    "innerHTML": r"innerHTML",
    "outerHTML": r"outerHTML",
    "insertAdjacentHTML": r"insertAdjacentHTML",
    "document.write": r"document\.write",
    "eval(": r"\beval\s*\(",
    "new Function": r"new\s+Function",
    "href/src/srcdoc assignment": r"\.(?:href|src|srcdoc)\s*=(?!=)",
    ".on<event> =": r"\.on[a-z]+\s*=(?!=)",
    "setAttribute of href/src/srcdoc/style/on*": (
        r"setAttribute\(\s*[\"'](?:href|src|srcdoc|style|on[a-z]*)[\"']"
    ),
}


def scan(source: str) -> list[str]:
    return [name for name, pattern in FORBIDDEN.items() if re.search(pattern, source)]


def test_static_scripts_forbid_unsafe_patterns() -> None:
    # the scan itself catches each pattern
    bad = {
        "a.innerHTML = x": "innerHTML",
        "a.outerHTML": "outerHTML",
        "a.insertAdjacentHTML('x', y)": "insertAdjacentHTML",
        "document.write(x)": "document.write",
        "eval(x)": "eval(",
        "new Function('x')": "new Function",
        "a.href = x": "href/src/srcdoc assignment",
        "a.src='x'": "href/src/srcdoc assignment",
        "a.srcdoc = x": "href/src/srcdoc assignment",
        "source.onerror = () => 1": ".on<event> =",
        "el.onclick=f": ".on<event> =",
        "el.setAttribute('href', u)": "setAttribute of href/src/srcdoc/style/on*",
        'el.setAttribute("style", s)': "setAttribute of href/src/srcdoc/style/on*",
        "el.setAttribute('onclick', s)": "setAttribute of href/src/srcdoc/style/on*",
    }
    for snippet, name in bad.items():
        assert name in scan(snippet), snippet
    assert scan("el.setAttribute('role', 'separator'); el.addEventListener('error', f)") == []
    files = sorted(STATIC.glob("*.js"))
    assert {f.name for f in files} >= {
        "dashboard.js",
        "chat.js",
        "layout.js",
        "markdown.js",
        "format.js",
    }
    for path in files:
        assert scan(scannable(path.name, path.read_text(encoding="utf-8"))) == [], path.name
    dashboard = (STATIC / "dashboard.js").read_text(encoding="utf-8")
    assert "addEventListener('error'" in dashboard and ".onerror" not in dashboard
    # markdown.js builds nodes with createElement and textContent only
    markdown = (STATIC / "markdown.js").read_text(encoding="utf-8")
    assert "createElement" in markdown and "textContent" in markdown
    assert "<a" not in markdown.replace("// ", "")  # it never writes an anchor


# -- C19-C22: history, brief, meter, ceilings ----------------------------------------------------


def test_conversation_list_titles_and_reopen(tmp_path: Path) -> None:
    env = {"ANTHROPIC_API_KEY": SECRET}
    scripts = Scripts([say("first answer"), say("second")], cost=0.25)
    client, repo, hub = client_for(tmp_path, scripts, env=env)
    first = open_chat(client)
    long_text = f"explain this finding {SECRET} " + "very " * 30 + "long"
    ask(client, hub, first, long_text)
    second = open_chat(client)  # "nova conversa" makes another one
    ask(client, hub, second, "short question")
    listing = client.get(f"/api/runs/{RUN_B}/chats").json()["chats"]
    assert {c["id"] for c in listing} == {first, second}
    by_id = {c["id"]: c for c in listing}
    assert by_id[second]["title"] == "short question"
    title = by_id[first]["title"]
    assert len(title) <= 60 and title.startswith("explain this finding ")
    assert SECRET not in title and "[REDACTED]" in title
    assert by_id[first]["started"] and by_id[first]["cost_usd"] == pytest.approx(0.25)
    assert client.get("/api/runs/2020-01-01T00-00-00Z/chats").status_code == 404
    # reopen from a new hub (a restarted server): history, pending state and cost are rebuilt
    client2, _ = make_client(repo, WebDeps(chat_deps=chat_deps(Scripts([say("x")]), env)))
    hub2 = client2.app.state.web.deps.extras["chat_hub"]
    meta = client2.get(f"/api/chats/{first}").json()
    assert meta["cost_usd"] == pytest.approx(0.25) and meta["title"] == title
    replay = sse(client2, hub2, first)
    assert [d["text"] for n, d in replay if n == "user"] == [
        long_text.replace(SECRET, "[REDACTED]")
    ]
    assert [d["text"] for n, d in replay if n == "text"] == ["first answer"]
    assert client2.get("/api/chats/aaaaaaaaaaaa").status_code == 404


def test_history_stays_in_brief(tmp_path: Path) -> None:
    scripts = Scripts([say("the answer one"), say("the answer two")])
    client, _repo, hub = client_for(tmp_path, scripts)
    chat_id = open_chat(client)
    ask(client, hub, chat_id, "first question")
    ask(client, hub, chat_id, "second question")
    brief = scripts.made[1].brief
    assert "User: first question" in brief and "Assistant: the answer one" in brief
    assert brief.rstrip().endswith("User: second question")
    assert "Run summary" in brief


def test_meta_usage_and_caps(tmp_path: Path) -> None:
    def script(tools: Any, sink: Any) -> None:
        tools.list_findings("")
        tools.get_finding("0" * 16)
        sink({"type": "assistant", "text": "done"})

    scripts = Scripts([script], cost=0.42)
    client, _repo, hub = client_for(tmp_path, scripts, hunt=True)
    chat_id = open_chat(client)
    ask(client, hub, chat_id, "go")
    usage = client.get(f"/api/chats/{chat_id}").json()["usage"]
    assert usage["cost_usd"] == pytest.approx(0.42) and usage["max_usd"] == 0.5
    assert usage["steps"] == 2 and usage["max_steps"] == 10
    assert usage["max_minutes"] == 5 and 0 <= usage["minutes"] < 1
    assert events_of(hub.get(chat_id), "cost")[-1]["steps"] == 2
    # a driver that reports no cost leaves the cost unknown (the header says so)
    unknown = Scripts([say("x")], cost=None)
    client2, _r, hub2 = client_for(tmp_path / "u", unknown)
    chat2 = open_chat(client2)
    ask(client2, hub2, chat2, "go")
    assert client2.get(f"/api/chats/{chat2}").json()["usage"]["cost_usd"] is None


def test_node_format_meter() -> None:
    run_node("format.test.mjs", "meter")


def test_ceiling_blocks_and_continue_needs_click(tmp_path: Path) -> None:
    scripts = Scripts([say("started")], status="error", reason="max_usd reached")
    client, _repo, hub = client_for(tmp_path, scripts)
    chat_id = open_chat(client)
    assert send(client, chat_id, "go").status_code == 202
    chat = hub.get(chat_id)
    wait_idle(chat, "blocked")  # the reply ends blocked, not idle
    assert chat.state == "blocked"
    meta = client.get(f"/api/chats/{chat_id}").json()
    assert meta["blocked"] == "max_usd reached"
    assert events_of(chat, "blocked")[-1]["reason"] == "max_usd reached"
    # a message is refused until the user confirms a new ceiling
    assert send(client, chat_id, "more").status_code == 409
    assert chat.state == "blocked"
    res = client.post(f"/api/chats/{chat_id}/continue", json={}, headers=post_headers())
    assert res.status_code == 202
    assert client.get(f"/api/chats/{chat_id}").json()["blocked"] is None
    assert chat.state == "idle" and events_of(chat, "continued")
    # nothing ran by itself: no action events exist, only the ones the conversation produced
    assert not [e for e in chat.snapshot(0) if e["event"].startswith("action_")]
