"""web-mode S4 (checks C20-C25, and the rest of C8): a test session asked for in the chat. A
scripted driver plays the model, a fake DockerOps plays Docker; nothing is started for real."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from starlette.testclient import TestClient

from assay.chat.engine import ChatHub
from assay.chat.tools import BOX_TOOLS, READ_TOOLS, TEST_TOOLSET
from assay.hunt.agent import call_tool, tool_specs
from assay.runner import Outcome
from assay.web.deps import WebDeps
from tests.chat_support import Scripts, chat_deps, events_of, say, wait_for, wait_idle
from tests.fixtures.hunt_hardening.frames import unframe
from tests.test_h1_hunt_session import ASSAY_YAML, HuntDocker
from tests.test_h2_hunt_replay import LOC, PocDocker, args, poc_when_up
from tests.test_s5_dynamic import COMPOSE, FakeClock
from tests.web_support import RUN_B, make_client, make_repo, post_headers

REPORT_SQLI = args()
REPORT_BAD = args(
    title="Not really a flaw", location={**LOC, "url": "http://web:80/other"}, poc="exit 1"
)


def session_repo(tmp_path: Path, recipe: bool = True) -> Path:
    tmp_path.mkdir(parents=True, exist_ok=True)
    repo = make_repo(tmp_path)
    (repo / "assay.yaml").write_text(
        ASSAY_YAML
        if recipe
        else "hunt:\n  driver: claude-code\n  model: sonnet\n  max_minutes: 5\n  max_steps: 10\n"
        "  max_usd: 0.5\n"
    )
    (repo / "compose.yaml").write_text(COMPOSE.replace('ports: ["8080:80"]', ""))
    (repo / "init").mkdir()
    (repo / "src").mkdir()
    (repo / "src" / "app.py").write_text("print('hello')\n")
    return repo


def request_it(tools: Any, sink: Any) -> None:
    sink({"type": "assistant", "text": "I need a live test"})
    tools.open_test_session()


def setup(
    tmp_path: Path,
    scripts: Scripts,
    docker: HuntDocker | None = None,
    recipe: bool = True,
    **kw: Any,
) -> tuple[TestClient, ChatHub, HuntDocker]:
    docker = docker or HuntDocker()
    repo = session_repo(tmp_path, recipe)
    deps = chat_deps(scripts, docker=docker, clock=FakeClock(), **kw)
    client, _ = make_client(repo, WebDeps(chat_deps=deps))
    return client, client.app.state.web.deps.extras["chat_hub"], docker


def new_chat(client: TestClient, hub: ChatHub, text: str = "test the search"):
    chat_id = client.post("/api/chats", json={"run": RUN_B}, headers=post_headers()).json()["id"]
    chat = hub.get(chat_id)
    assert chat is not None
    client.post(f"/api/chats/{chat_id}/messages", json={"text": text}, headers=post_headers())
    wait_idle(chat)
    return chat


def confirm(client: TestClient, chat_id: str):
    return client.post(f"/api/chats/{chat_id}/session/confirm", json={}, headers=post_headers())


def open_session(client: TestClient, hub: ChatHub, scripts: Scripts):
    chat = new_chat(client, hub)
    assert confirm(client, chat.id).status_code == 202
    wait_for(lambda: len(scripts.made) >= 2 and chat.state in ("idle", "blocked"))
    return chat


def findings(repo: Path) -> dict[str, Any]:
    return json.loads((repo / ".assay" / "runs" / RUN_B / "findings.json").read_text())


# -- C20 -----------------------------------------------------------------------------------


def test_confirm_opens_session_with_box_tools(tmp_path: Path) -> None:
    out: dict[str, Any] = {}

    def test_it(tools: Any, sink: Any) -> None:
        out["exec"] = tools.box_exec("id; curl -s $TARGET_URL")
        out["report"] = tools.report_finding(**REPORT_SQLI)
        out["restart"] = tools.target_restart()

    scripts = Scripts([request_it, test_it])
    client, hub, docker = setup(tmp_path, scripts)
    chat = new_chat(client, hub)
    # the request alone starts nothing
    assert chat.pending_session is not None and not chat.session
    assert "network-create" not in docker.names()
    assert scripts.made[0].toolset.names == READ_TOOLS
    assert confirm(client, chat.id).status_code == 202
    wait_for(lambda: len(scripts.made) == 2 and chat.state == "idle")
    # as `assay hunt`: the internal network, the target on it, the attack box with TARGET_URL
    names = docker.names()
    assert names.index("network-create") < names.index("compose")
    run = docker.box_run()
    assert "--network" in run
    # the box reaches the target through the recording hop (hunt-proof S4)
    assert any(a.startswith("TARGET_URL=http://assay-") and a.endswith("-rec:18080") for a in run)
    assert "-p" not in run and "--publish" not in run
    # the agent now has the box tools next to the read tools, and they work
    assert scripts.made[1].toolset.names == (*READ_TOOLS, *BOX_TOOLS)
    assert out["exec"]["exit_code"] == 0 and "uid=1000" in out["exec"]["stdout"]
    assert out["report"]["accepted"] and out["restart"]["status"] in ("ready", "not_ready")
    assert [d["identities"] for d in events_of(chat, "session_opened")] == [[]]
    assert client.get(f"/api/chats/{chat.id}").json()["session"]["candidates"] == 1


# -- C21 -----------------------------------------------------------------------------------


def test_no_recipe_returns_reason(tmp_path: Path) -> None:
    seen: dict[str, Any] = {}

    def ask(tools: Any, sink: Any) -> None:
        seen["result"] = tools.open_test_session()

    scripts = Scripts([ask])
    client, hub, docker = setup(tmp_path, scripts, recipe=False)
    chat = new_chat(client, hub)
    assert "run recipe is missing" in seen["result"]["error"]
    assert chat.pending_session is None
    (shown,) = events_of(chat, "session_unavailable")  # the chat shows the reason
    assert shown["reason"] == seen["result"]["error"]
    assert docker.names() == []
    assert confirm(client, chat.id).status_code == 409  # nothing to confirm


# -- C22 -----------------------------------------------------------------------------------


def test_session_commands_stream_live(tmp_path: Path) -> None:
    gate = {"go": False}
    big = "A" * 30_000

    def test_it(tools: Any, sink: Any) -> None:
        tools.box_exec("cat /etc/hostname")
        wait_for(lambda: gate["go"])  # the reply is still running when the page looks
        tools.box_exec("cat big")

    def handler(argv: list[str]) -> Outcome:
        return Outcome(0, big if argv[-1] == "cat big" else "web\n")

    scripts = Scripts([request_it, test_it])
    client, hub, _docker = setup(tmp_path, scripts, HuntDocker(exec_handler=handler))
    chat = new_chat(client, hub)
    confirm(client, chat.id)
    wait_for(lambda: events_of(chat, "command"))
    assert chat.state == "busy"  # live: the output is on the stream before the reply ends
    first = events_of(chat, "command")[0]
    assert first["command"] == "cat /etc/hostname" and unframe(first["stdout"]) == "web\n"
    assert first["exit_code"] == 0
    gate["go"] = True
    wait_for(lambda: chat.state == "idle")
    second = events_of(chat, "command")[1]
    assert second["command"] == "cat big"
    assert 4000 <= len(second["stdout"]) < 4100 and "more" in second["stdout"]  # cut for the page
    called = [d for d in events_of(chat, "tool_call") if d["name"] == "box_exec"]
    assert [d["arguments"]["command"] for d in called] == ["cat /etc/hostname", "cat big"]


# -- C23 -----------------------------------------------------------------------------------


def test_close_idle_ceiling_replay_and_merge(tmp_path: Path) -> None:
    def tester(tools: Any, sink: Any) -> None:
        tools.box_exec("id")
        tools.report_finding(**REPORT_SQLI)
        tools.report_finding(**REPORT_BAD)

    def poc(script: str, stopped: bool) -> Outcome:
        return poc_when_up(script, stopped) if "SQLITE_ERROR" in script else Outcome(1)

    # 1. the user closes it
    scripts = Scripts([request_it, tester])
    docker = PocDocker(poc)
    client, hub, _ = setup(tmp_path / "a", scripts, docker)
    chat = open_session(client, hub, scripts)
    before = {f["id"] for f in findings(tmp_path / "a" / "repo")["findings"]}
    res = client.delete(f"/api/chats/{chat.id}/session", headers=post_headers())
    assert res.status_code == 202
    wait_for(lambda: events_of(chat, "session_closed"))
    (closed,) = events_of(chat, "session_closed")
    assert closed["reason"] == "closed by the user"
    assert [c["title"] for c in closed["reproduced"]] == ["SQL injection in search"]
    assert [c["title"] for c in closed["discarded"]] == ["Not really a flaw"]
    doc = findings(tmp_path / "a" / "repo")
    new = [f for f in doc["findings"] if f["id"] not in before]
    assert [f["title"] for f in new] == ["SQL injection in search"]
    hunter = next(c for c in doc["coverage"] if c["tool"] == "hunter")
    assert (hunter["reproduced"], hunter["discarded"], hunter["commands"]) == (1, 1, 1)
    assert "network-rm" in docker.names() and "volume-rm" in docker.names()
    assert chat.session is None and hub.sessions.holder() is None
    assert client.delete(f"/api/chats/{chat.id}/session", headers=post_headers()).status_code == 404

    # 2. ten idle minutes
    clock = {"t": 1000.0}
    scripts2 = Scripts([request_it, tester])
    docker2 = PocDocker(poc)
    client2, hub2, _ = setup(
        tmp_path / "b", scripts2, docker2, monotonic=lambda: clock["t"], idle_seconds=600
    )
    chat2 = open_session(client2, hub2, scripts2)
    clock["t"] += 599
    hub2.sessions.check_idle()
    assert chat2.session is not None  # not yet
    clock["t"] += 2
    hub2.sessions.check_idle()
    (closed2,) = events_of(chat2, "session_closed")
    assert closed2["reason"].startswith("idle for 10 minutes") and len(closed2["reproduced"]) == 1
    assert "volume-rm" in docker2.names() and chat2.session is None

    # 3. a ceiling
    def greedy(tools: Any, sink: Any) -> None:
        tools.report_finding(**REPORT_SQLI)
        for _ in range(12):  # max_steps is 10
            tools.box_exec("id")

    scripts3 = Scripts([request_it, greedy])
    docker3 = PocDocker(poc)
    client3, hub3, _ = setup(tmp_path / "c", scripts3, docker3)
    chat3 = open_session(client3, hub3, scripts3)
    assert chat3.state == "blocked"
    (closed3,) = events_of(chat3, "session_closed")
    assert closed3["reason"].startswith("ceiling: step limit reached")
    assert len(closed3["reproduced"]) == 1 and chat3.session is None
    assert "volume-rm" in docker3.names()


# -- C24 -----------------------------------------------------------------------------------


def test_one_session_at_a_time(tmp_path: Path) -> None:
    seen: dict[str, Any] = {}

    def second(tools: Any, sink: Any) -> None:
        seen["second"] = tools.open_test_session()

    scripts = Scripts([request_it, say("ready"), second])
    client, hub, docker = setup(tmp_path, scripts)
    first = open_session(client, hub, scripts)
    assert first.session is not None and hub.sessions.holder() == first.id
    other_id = client.post("/api/chats", json={"run": RUN_B}, headers=post_headers()).json()["id"]
    other = hub.get(other_id)
    assert other is not None
    client.post(f"/api/chats/{other_id}/messages", json={"text": "me too"}, headers=post_headers())
    wait_idle(other)
    assert "only one at a time" in seen["second"]["error"]
    assert seen["second"]["conversation_id"] == first.id  # the agent is told who holds it
    assert other.pending_session is None
    assert docker.names().count("network-create") == 1  # nothing else came up
    # and the holder cannot ask twice
    asked: dict[str, Any] = {}
    first.hub.sessions.request(first)
    asked["again"] = first.hub.sessions.request(first)
    assert "already open" in asked["again"]["error"]


# -- C25 -----------------------------------------------------------------------------------


def test_session_gives_no_host_command(tmp_path: Path) -> None:
    # the toolset is the read tools plus the hunter's three, and no tool takes an address
    assert TEST_TOOLSET.names == (*READ_TOOLS, *BOX_TOOLS)
    forbidden = {"host", "address", "destination", "network", "docker", "argv", "cwd", "ip"}
    for spec in tool_specs(TEST_TOOLSET):
        params = set(spec["schema"].get("properties", {}))
        assert not params & forbidden, (spec["name"], params)
    outcome: dict[str, Any] = {}

    def test_it(tools: Any, sink: Any) -> None:
        for name in ("host_exec", "shell", "docker", "curl"):  # no such tool is callable
            outcome[name] = call_tool(tools, name, {"command": "id"}, TEST_TOOLSET.names)
        outcome["outside"] = tools.report_finding(
            **args(location={"method": "GET", "url": "http://evil.example/x", "param": ""})
        )
        tools.box_exec("curl -s http://evil.example")

    scripts = Scripts([request_it, test_it])
    client, hub, docker = setup(tmp_path, scripts)
    open_session(client, hub, scripts)
    for name in ("host_exec", "shell", "docker", "curl"):
        result, is_error = outcome[name]
        assert is_error and "unknown tool" in result["error"]
    assert "rejected" in outcome["outside"]  # a destination outside the recipe's base_url
    # the command runs inside the box, never on the host: `docker exec ... <box> ... sh -c`
    (call,) = docker.execs
    assert call[:3] == ["exec", "-w", "/work"] and call[3].endswith("-box")
    assert call[-3:-1] == ["sh", "-c"]
    run = docker.box_run()
    assert run[run.index("--network") + 1].endswith("-net") and "--cap-drop" in run


# -- C8, the part about an open session ----------------------------------------------------


def test_shutdown_removes_open_session(tmp_path: Path) -> None:
    scripts = Scripts([request_it, say("ready")])
    client, hub, docker = setup(tmp_path, scripts)
    chat = open_session(client, hub, scripts)
    assert chat.session is not None and "volume-rm" not in docker.names()
    client.app.state.web.shutdown()  # what Ctrl-C runs
    names = docker.names()
    assert "network-rm" in names and "volume-rm" in names
    assert ("compose", "down", "-v", "--remove-orphans", "--timeout", "10") in docker.calls
    removed = [c for c in docker.calls if c[:3] == ("container", "rm", "-f")]
    assert any(c[3].endswith("-box") for c in removed)
    assert chat.session is None and hub.sessions.holder() is None
