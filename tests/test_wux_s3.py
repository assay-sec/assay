"""web-ux S3 (checks C23-C32, C48 and part of C47/C49): the actions the agent suggests are buttons
that run only on the user's click. A scripted driver plays the model, a fake Docker the host; no
model, Docker or network."""

from __future__ import annotations

import json
import threading
from pathlib import Path
from typing import Any

import pytest
from starlette.testclient import TestClient

from assay.chat.actions import MAX_PENDING
from assay.chat.tools import DESCRIPTIONS, READ_TOOLS
from assay.notes import load_notes, notes_path
from assay.report.guide import GuideDeps
from assay.web.deps import WebDeps
from tests.chat_support import Scripts, chat_deps, events_of, say, wait_for, wait_idle
from tests.test_h1_hunt_session import HuntDocker
from tests.test_s5_dynamic import FakeClock
from tests.test_web_s2 import fake_scan
from tests.test_web_s4 import session_repo
from tests.web_support import RUN_B, fid, make_client, post_headers

TITLE = "title 1"  # the run's own title of finding fid(1)


def suggest(*calls: tuple[Any, ...]):
    """A script that calls `suggest_action(*args)` for each tuple and records the answers."""
    answers: list[Any] = []

    def script(tools: Any, sink: Any) -> None:
        sink({"type": "assistant", "text": "Here are the next steps."})
        for args in calls:
            answers.append(tools.suggest_action(*args))

    script.answers = answers  # type: ignore[attr-defined]
    return script


def setup(tmp_path: Path, script: Any, deps_kw: dict[str, Any] | None = None, **chat_kw: Any):
    repo = session_repo(tmp_path)
    docker = HuntDocker()
    scripts = Scripts([script, say("again")])
    deps = chat_deps(scripts, docker=docker, clock=FakeClock(), **chat_kw)
    client, _ = make_client(repo, WebDeps(chat_deps=deps, **(deps_kw or {})))
    hub = client.app.state.web.deps.extras["chat_hub"]
    return client, hub, repo, docker, scripts


def ask(client: TestClient, hub: Any, text: str = "what now?", chat_id: str | None = None):
    if chat_id is None:
        chat_id = client.post("/api/chats", json={"run": RUN_B}, headers=post_headers()).json()[
            "id"
        ]
    chat = hub.get(chat_id)
    res = client.post(f"/api/chats/{chat_id}/messages", json={"text": text}, headers=post_headers())
    assert res.status_code == 202, res.text
    wait_idle(chat)
    return chat


def act(client: TestClient, chat: Any, n: int, what: str = "run"):
    return client.post(f"/api/chats/{chat.id}/actions/{n}/{what}", headers=post_headers())


def nothing_ran(repo: Path, docker: HuntDocker, client: TestClient) -> None:
    assert not notes_path(repo).exists()
    assert not [c for c in docker.calls if c[0] in ("compose", "container")]
    assert client.app.state.web.tasks.running() is None
    assert client.get("/api/runs").json()["runs"][0]["id"] == RUN_B


# -- C23 ---------------------------------------------------------------------------------------


def test_suggest_returns_pending_emits_event_and_runs_nothing(tmp_path: Path) -> None:
    script = suggest(
        ("mark_note", fid(1), "Ver detalhes", "false_positive"),
        ("test_finding", fid(1), "Testar esta injeção"),
    )
    client, hub, repo, docker, _ = setup(tmp_path, script)
    chat = ask(client, hub)
    assert script.answers == [{"n": 1, "state": "pending"}, {"n": 2, "state": "pending"}]
    first, second = events_of(chat, "action_suggested")
    assert first == {
        "n": 1,
        "kind": "mark_note",
        "finding_id": fid(1),
        "label": "Ver detalhes",
        "status": "false_positive",
        "title": TITLE,  # from the run, never from the model
    }
    assert second["label"] == "Testar esta injeção" and second["kind"] == "test_finding"
    nothing_ran(repo, docker, client)
    meta = client.get(f"/api/chats/{chat.id}").json()
    assert [(a["n"], a["state"]) for a in meta["actions"]] == [(1, "pending"), (2, "pending")]


def test_the_page_draws_a_fixed_badge_and_the_runs_title() -> None:
    from assay.web.app import STATIC
    from assay.web.i18n import UI

    chat_js = (STATIC / "chat.js").read_text(encoding="utf-8")
    assert "a.title" in chat_js and "badgeText(a)" in chat_js
    # the badge texts are fixed per kind and per language, never taken from the model
    assert UI["pt-BR"]["badge_mark_note_false_positive"] == "nota: falso positivo"
    assert UI["pt-BR"]["badge_test_finding"] == "testar"
    assert UI["pt-BR"]["badge_fix_guide"] == "tutorial"
    assert UI["pt-BR"]["badge_mark_note_accepted"] == "nota: aceito"
    assert UI["pt-BR"]["badge_rescan"] == "novo scan"
    assert UI["en"]["badge_test_finding"] == "test"


def test_tools_are_registered_for_the_agent() -> None:
    assert "suggest_action" in READ_TOOLS and "propose_patch" in READ_TOOLS
    assert "suggest_action" in DESCRIPTIONS and "never applies" in DESCRIPTIONS["propose_patch"]


# -- C24 ---------------------------------------------------------------------------------------


def test_invalid_suggestions_are_errors_and_create_no_button(tmp_path: Path) -> None:
    script = suggest(
        ("delete_all", fid(1), "x"),
        ("rescan", "f" * 16, "x"),
        ("rescan", fid(1), ""),
        ("rescan", fid(1), "two\nlines"),
        ("rescan", fid(1), "x" * 81),
        ("mark_note", fid(1), "note"),
        ("mark_note", fid(1), "note", "wontfix"),
    )
    client, hub, repo, docker, _ = setup(tmp_path, script)
    chat = ask(client, hub)
    assert len(script.answers) == 7 and all("error" in a for a in script.answers)
    assert events_of(chat, "action_suggested") == []
    assert client.get(f"/api/chats/{chat.id}").json()["actions"] == []
    nothing_ran(repo, docker, client)


def test_the_sixth_pending_action_is_refused(tmp_path: Path) -> None:
    script = suggest(*[("rescan", fid(1), f"scan {i}") for i in range(8)])  # C48: a hostile target
    client, hub, repo, docker, _ = setup(tmp_path, script)
    chat = ask(client, hub)
    ok = [a for a in script.answers if "error" not in a]
    assert len(ok) == MAX_PENDING == 5
    assert all("error" in a for a in script.answers[5:])
    assert len(events_of(chat, "action_suggested")) == 5
    nothing_ran(repo, docker, client)  # the only effect is the list of buttons
    # a dismissed button frees its place
    assert act(client, chat, 1, "dismiss").status_code == 202


# -- C25 ---------------------------------------------------------------------------------------


def test_test_finding_click_only_asks_for_the_session(tmp_path: Path) -> None:
    script = suggest(("test_finding", fid(1), "Testar esta injeção"))
    client, hub, _repo, docker, scripts = setup(tmp_path, script)
    chat = ask(client, hub)
    res = act(client, chat, 1)
    assert res.status_code == 202
    assert res.json() == {
        "n": 1,
        "kind": "test_finding",
        "finding_id": fid(1),
        "state": "session_requested",
    }
    assert events_of(chat, "action_run")[0]["state"] == "session_requested"
    assert len(events_of(chat, "session_request")) == 1
    assert not [c for c in docker.calls if c[0] in ("compose", "container")]  # no container yet
    assert client.get(f"/api/chats/{chat.id}").json()["pending_session"] is not None
    confirm = client.post(f"/api/chats/{chat.id}/session/confirm", headers=post_headers())
    assert confirm.status_code == 202
    wait_for(lambda: len(scripts.made) >= 2 and chat.state in ("idle", "blocked"))
    assert [c for c in docker.calls if c[0] in ("compose", "container")]  # only now


def test_test_finding_without_a_recipe_is_422_and_stays_pending(tmp_path: Path) -> None:
    script = suggest(("test_finding", fid(1), "Testar"))
    client, hub, repo, _docker, _ = setup(tmp_path, script)
    (repo / "assay.yaml").write_text(
        "hunt:\n  driver: claude-code\n  model: sonnet\n  max_minutes: 5\n  max_steps: 10\n"
        "  max_usd: 0.5\n"
    )
    chat = ask(client, hub)
    res = act(client, chat, 1)
    assert res.status_code == 422 and "recipe" in res.json()["error"]
    assert client.get(f"/api/chats/{chat.id}").json()["actions"][0]["state"] == "pending"


# -- C26 ---------------------------------------------------------------------------------------


def test_fix_guide_click_starts_the_guide_task(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    calls: list[Any] = []

    def fake_report(findings: Path, out: Any, lang: str, *args: Any, **kw: Any) -> int:
        calls.append((findings.parent.name, lang))
        return 0

    monkeypatch.setattr("assay.report.run.run_report", fake_report)
    script = suggest(("fix_guide", fid(1), "Show me how to fix it"))
    guide = GuideDeps(which=lambda n: f"/usr/bin/{n}", env={})
    client, hub, _repo, _docker, _ = setup(tmp_path, script, {"guide_deps": guide})
    chat = ask(client, hub)
    res = act(client, chat, 1)
    assert res.status_code == 202
    task_id = res.json()["task_id"]
    assert res.json()["state"] == "done"
    task = client.app.state.web.tasks.get(task_id)
    wait_for(lambda: task.done)
    assert calls == [(RUN_B, "en")]
    assert events_of(chat, "action_run")[0]["task_id"] == task_id


def test_fix_guide_without_a_driver_is_422(tmp_path: Path) -> None:
    script = suggest(("fix_guide", fid(1), "guide"))
    guide = GuideDeps(which=lambda n: None, env={})
    client, hub, _repo, _docker, _ = setup(tmp_path, script, {"guide_deps": guide})
    chat = ask(client, hub)
    res = act(client, chat, 1)
    assert res.status_code == 422
    assert client.get(f"/api/chats/{chat.id}").json()["actions"][0]["state"] == "pending"


# -- C27 ---------------------------------------------------------------------------------------


def test_mark_note_click_writes_the_note_and_nothing_else(tmp_path: Path) -> None:
    script = suggest(("mark_note", fid(1), "Looks like a false alarm", "false_positive"))
    client, hub, repo, _docker, _ = setup(tmp_path, script)
    runs_before = client.get("/api/runs").json()["runs"]
    findings_before = (repo / ".assay/runs" / RUN_B / "findings.json").read_bytes()
    chat = ask(client, hub)
    assert not notes_path(repo).exists()  # the suggestion alone writes nothing
    res = act(client, chat, 1)
    assert res.status_code == 202 and res.json()["state"] == "done"
    note = load_notes(notes_path(repo))[fid(1)]
    assert note["status"] == "false_positive"
    assert note["text"] == "suggested by the assistant: Looks like a false alarm"
    view = client.get(f"/api/runs/{RUN_B}").json()
    assert "suggested by the assistant: Looks like a false alarm" in json.dumps(view)
    # state, severity and the gate do not move
    assert (repo / ".assay/runs" / RUN_B / "findings.json").read_bytes() == findings_before
    assert client.get("/api/runs").json()["runs"] == runs_before  # same exit code and counts


def test_note_text_follows_the_page_language(tmp_path: Path) -> None:
    from assay.chat.engine import ChatDeps

    script = suggest(("mark_note", fid(1), "Parece alarme falso", "accepted"))
    client, hub, repo, _docker, _ = setup(tmp_path, script)
    hub.lang = "pt-BR"
    chat = ask(client, hub)
    assert act(client, chat, 1).status_code == 202
    assert (
        load_notes(notes_path(repo))[fid(1)]["text"]
        == "sugerido pelo assistente: Parece alarme falso"
    )
    assert ChatDeps  # imported for the type only


# -- C28 ---------------------------------------------------------------------------------------


def test_rescan_click_starts_a_scan_and_a_second_is_409(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    script = suggest(("rescan", fid(1), "Scan again"), ("rescan", fid(3), "Scan once more"))
    client, hub, repo, _docker, _ = setup(tmp_path, script)
    gate = threading.Event()
    captured: dict[str, Any] = {}
    monkeypatch.setattr("assay.cli.run_scan", fake_scan(repo, captured, gate))
    chat = ask(client, hub)
    first = act(client, chat, 1)
    assert first.status_code == 202 and first.json()["state"] == "done"
    second = act(client, chat, 2)
    assert second.status_code == 409 and second.json()["task_id"] == first.json()["task_id"]
    assert client.get(f"/api/chats/{chat.id}").json()["actions"][1]["state"] == "pending"
    gate.set()
    task = client.app.state.web.tasks.get(first.json()["task_id"])
    wait_for(lambda: task.done)
    assert captured["opts"].target == str(repo.resolve())
    assert captured["given"] == set()  # the default options, as the new-scan button sends


# -- C29 ---------------------------------------------------------------------------------------


def test_dismiss_then_any_click_is_409(tmp_path: Path) -> None:
    script = suggest(("rescan", fid(1), "Scan"), ("mark_note", fid(1), "Note", "accepted"))
    client, hub, _repo, _docker, _ = setup(tmp_path, script)
    chat = ask(client, hub)
    done = act(client, chat, 2)
    assert done.status_code == 202
    dismissed = act(client, chat, 1, "dismiss")
    assert dismissed.status_code == 202 and dismissed.json() == {"n": 1, "state": "dismissed"}
    assert events_of(chat, "action_dismissed") == [{"n": 1}]
    for n in (1, 2):  # dismissed and used
        assert act(client, chat, n).status_code == 409
        assert act(client, chat, n, "dismiss").status_code == 409
    assert (
        act(client, chat, 9).status_code == 404
        and act(client, chat, 9, "dismiss").status_code == 404
    )
    unknown = client.post("/api/chats/ffffffffffff/actions/1/run", headers=post_headers())
    assert unknown.status_code == 404
    nothing = client.app.state.web.tasks.running()
    assert nothing is None  # the dismissed rescan never ran


def test_the_new_routes_keep_the_security_rules(tmp_path: Path) -> None:
    script = suggest(("rescan", fid(1), "Scan"))
    client, hub, repo, _docker, _ = setup(tmp_path, script)
    chat = ask(client, hub)
    url = f"/api/chats/{chat.id}/actions/1/run"
    assert client.post(url).status_code == 403  # no Origin
    bad = client.post(url, headers={"Origin": "http://evil.example"})
    assert bad.status_code == 403
    anon, _ = make_client(repo, authed=False)
    assert anon.post(url, headers=post_headers()).status_code == 401
    wrong_host = client.post(url, headers={**post_headers(), "Host": "evil.example"})
    assert wrong_host.status_code == 421
    res = client.get("/api/ui")
    assert res.headers["x-content-type-options"] == "nosniff"
    assert "default-src 'self'" in res.headers["content-security-policy"]


# -- C30 ---------------------------------------------------------------------------------------


def test_a_new_message_expires_the_pending_buttons(tmp_path: Path) -> None:
    script = suggest(("rescan", fid(1), "Scan"), ("mark_note", fid(1), "Note", "accepted"))
    client, hub, _repo, _docker, _ = setup(tmp_path, script)
    chat = ask(client, hub)
    assert act(client, chat, 2).status_code == 202  # used: stays used
    ask(client, hub, "and now?", chat.id)
    states = {a["n"]: a["state"] for a in client.get(f"/api/chats/{chat.id}").json()["actions"]}
    assert states == {1: "expired", 2: "done"}
    assert events_of(chat, "action_expired") == [{"n": 1}]
    assert act(client, chat, 1).status_code == 409
    nothing = client.app.state.web.tasks.running()
    assert nothing is None


def test_the_open_run_changing_expires_them_too(tmp_path: Path) -> None:
    script = suggest(("rescan", fid(1), "Scan"))
    client, hub, _repo, _docker, _ = setup(tmp_path, script)
    chat = ask(client, hub)
    res = client.post(f"/api/chats/{chat.id}/actions/expire", headers=post_headers())
    assert res.status_code == 202
    assert client.get(f"/api/chats/{chat.id}").json()["actions"][0]["state"] == "expired"
    assert act(client, chat, 1).status_code == 409


# -- C31 and C49 -------------------------------------------------------------------------------


def stored(repo: Path, chat_id: str) -> list[dict[str, Any]]:
    path = repo / ".assay" / "chats" / f"{chat_id}.jsonl"
    return [json.loads(line) for line in path.read_text().splitlines()]


def test_clicks_are_logged_and_a_reopened_conversation_shows_them(tmp_path: Path) -> None:
    script = suggest(
        ("mark_note", fid(1), "Note", "accepted"),
        ("rescan", fid(1), "Scan"),
        ("rescan", fid(3), "Later"),
    )
    client, hub, repo, _docker, _ = setup(tmp_path, script)
    chat = ask(client, hub)
    act(client, chat, 1)
    act(client, chat, 2, "dismiss")
    ask(client, hub, "next", chat.id)  # expires #3
    kinds = [e["event"] for e in stored(repo, chat.id)]
    for name in ("action_suggested", "action_run", "action_dismissed", "action_expired"):
        assert name in kinds, name
    # a new process: the conversation is rebuilt from the log with the states
    hub.chats.clear()
    reopened = hub.get(chat.id)
    assert [(a["n"], a["state"]) for a in reopened.actions] == [
        (1, "done"),
        (2, "dismissed"),
        (3, "expired"),
    ]
    again = client.get(f"/api/chats/{chat.id}").json()
    assert [a["state"] for a in again["actions"]] == ["done", "dismissed", "expired"]


def test_stored_action_events_are_masked(tmp_path: Path) -> None:
    secret = "sk-ant-api03-SUPERSECRETVALUE1234567890"
    script = suggest(("rescan", fid(1), f"leak {secret}"))
    client, hub, repo, _docker, _ = setup(tmp_path, script, env={"ANTHROPIC_API_KEY": secret})
    chat = ask(client, hub)
    text = (repo / ".assay" / "chats" / f"{chat.id}.jsonl").read_text()
    assert "action_suggested" in text and secret not in text
    assert secret not in json.dumps(chat.snapshot(0))


# -- C32 ---------------------------------------------------------------------------------------


def test_labels_and_titles_enter_the_page_only_as_text() -> None:
    from assay.web.app import STATIC

    chat_js = (STATIC / "chat.js").read_text(encoding="utf-8")
    body = chat_js.split("function addAction", 1)[1].split("function line", 1)[0]
    assert "h('strong', 'action-title', a.title)" in body and "button(a.label" in body
    assert "innerHTML" not in chat_js and "insertAdjacentHTML" not in chat_js
