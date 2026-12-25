"""web-mode S5 (checks C26-C34): confinement, confirmation and the CLI. Batch 1: C26 headers, C29
run ids, C30 scan options, C31 Origin, C34 notes and diff. Batch 2: the chat checks (C26 chat view,
C27, C28, C29 read_run_file, C32, C33, C34 chat)."""

from __future__ import annotations

import io
import json
import time
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

import assay.cli_notes as cli_notes
import assay.web.app as web_app
import assay.web.routes_actions as routes_actions
from assay.cli import app as cli_app
from assay.cli_chat import run_chat
from assay.config import ScanOptions
from assay.home import assay_home
from assay.memory.store import MemoryStore
from assay.redact import Redactor
from assay.web.deps import WebDeps
from tests.chat_support import Scripts, chat_deps, events_of, say, wait_idle
from tests.conftest import FakeRunner, gitleaks_handler
from tests.test_h2_hunt_replay import PocDocker, args, poc_when_up
from tests.test_s5_dynamic import FakeClock
from tests.test_web_s3 import chat_client, open_chat, send, sse, tools_for
from tests.test_web_s4 import confirm, new_chat, request_it, session_repo, setup
from tests.web_support import (
    ORIGIN,
    PORT,
    RUN_A,
    RUN_B,
    SECRET,
    document,
    fid,
    finding,
    make_client,
    make_repo,
    post_headers,
    write_hunt_config,
)

CSP = (
    "default-src 'self'; script-src 'self'; style-src 'self'; connect-src 'self'; "
    "img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'"
)


def test_csp_and_nosniff_on_every_response(tmp_path: Path) -> None:
    client, auth = make_client(make_repo(tmp_path), authed=False)
    responses = {
        401: client.get("/api/runs"),
        421: client.get("/api/runs", headers={"Host": "evil.example"}),
        403: client.post("/api/scans", json={}, headers={"Origin": "http://evil.example"}),
        303: client.get("/", params={"token": auth.token}, follow_redirects=False),
    }
    responses[200] = client.get("/api/runs")  # the exchange above left the cookie in the jar
    responses[404] = client.get("/api/runs/2020-01-01T00-00-00Z")
    assert set(responses) == {200, 303, 401, 403, 404, 421}
    for status, res in responses.items():
        assert res.status_code == status
        assert res.headers["content-security-policy"] == CSP, status
        assert res.headers["x-content-type-options"] == "nosniff", status
    for path in ("/", "/static/dashboard.js", "/static/report-view.js", "/static/report.css"):
        res = client.get(path)
        assert res.status_code == 200 and res.headers["content-security-policy"] == CSP


TRAVERSAL = [
    "..%2F..%2Fetc",
    "..%2F..%2F..%2Fetc%2Fpasswd",
    "%2Fetc%2Fpasswd",
    f"{RUN_A}%2F..%2F..%2F..",
    f"{RUN_A}%2F..",
    "latest",
    "..",
    "2026-11-18T10-00-00Z%00",
]


def test_run_id_confinement_table(tmp_path: Path) -> None:
    repo = make_repo(tmp_path)
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "findings.json").write_text(json.dumps(document([finding(5)])), encoding="utf-8")
    (repo / ".assay" / "runs" / "2026-12-01T00-00-00Z").symlink_to(outside)  # right format, escapes
    client, _ = make_client(repo)
    for bad in [*TRAVERSAL, "2026-12-01T00-00-00Z"]:
        assert client.get(f"/api/runs/{bad}").status_code == 404, bad
        assert client.get(f"/api/runs/{bad}/diff/{RUN_A}").status_code == 404, bad
        if bad != "..":  # the HTTP client itself folds `/diff/..` into `/`, never reaching us
            assert client.get(f"/api/runs/{RUN_A}/diff/{bad}").status_code == 404, bad
        res = client.post(f"/api/runs/{bad}/triage", json={}, headers=post_headers())
        assert res.status_code == 404, bad
    assert client.get(f"/api/runs/{RUN_A}").status_code == 200
    ids = [r["id"] for r in client.get("/api/runs").json()["runs"]]
    assert "2026-12-01T00-00-00Z" not in ids  # a symlinked folder is not a run


def test_scan_option_allow_list_table(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    repo = make_repo(tmp_path)
    seen: list[ScanOptions] = []

    def fake_scan(opts: ScanOptions, given: set[str], **kw: Any) -> int:
        seen.append(opts)
        return 0

    monkeypatch.setattr("assay.cli.run_scan", fake_scan)
    client, _ = make_client(repo, WebDeps())
    accepted = [
        {"tools": ["semgrep"]},
        {"fail_on": "never"},
        {"no_verification": True},
        {"html": True},
        {"html": True, "lang": "en"},
        {"lang": "pt-BR"},
        {},
    ]
    for body in accepted:
        res = client.post("/api/scans", json=body, headers=post_headers())
        assert res.status_code == 202, body
        for _ in range(100):  # wait for the one-task slot to free
            if client.app.state.web.tasks.running() is None:
                break
            time.sleep(0.02)
    assert len(seen) == len(accepted)
    refused = [
        {"target": "/etc"},
        {"config": "/tmp/evil.yaml"},
        {"out": "/tmp/out"},
        {"url": "http://169.254.169.254/"},
        {"tools": ["semgrep"], "ref": "main"},
        {"tools": ["not-a-tool"]},
        {"fail_on": "whenever"},
        {"lang": "klingon"},
        {"html": "yes"},
    ]
    for body in refused:
        res = client.post("/api/scans", json=body, headers=post_headers())
        assert res.status_code == 422, body
    assert len(seen) == len(accepted)  # nothing started for a refused body
    bad_json = client.post("/api/scans", content=b"not json", headers=post_headers())
    assert bad_json.status_code == 422


ORIGIN_CASES = [
    (ORIGIN, "127.0.0.1", True),
    (f"http://localhost:{PORT}", "localhost", True),
    (f"http://127.0.0.1:{PORT + 1}", "127.0.0.1", False),
    (f"https://127.0.0.1:{PORT}", "127.0.0.1", False),
    (f"http://127.0.0.1:{PORT}/", "127.0.0.1", False),
    (f"http://evil.example:{PORT}", "127.0.0.1", False),
    (f"http://127.0.0.1.evil.example:{PORT}", "127.0.0.1", False),
    (f"http://localhost:{PORT}", "127.0.0.1", True),  # Host and Origin are checked on their own
    ("null", "127.0.0.1", False),
    (None, "127.0.0.1", False),
]


@pytest.mark.parametrize(("origin", "host", "ok"), ORIGIN_CASES)
def test_origin_exact_match_table(tmp_path: Path, origin: str | None, host: str, ok: bool) -> None:
    client, _ = make_client(make_repo(tmp_path))
    headers = {"Host": f"{host}:{PORT}"}
    if origin is not None:
        headers["Origin"] = origin
    res = client.put(
        f"/api/notes/{fid(1)}", json={"status": "accepted", "text": "x"}, headers=headers
    )
    assert (res.status_code == 200) is ok, (origin, res.status_code)
    if not ok:
        assert res.status_code == 403
    for method in ("POST", "DELETE"):  # every mutating method needs the Origin
        res = client.request(method, "/api/scans", headers={"Host": f"{host}:{PORT}"})
        assert res.status_code == 403


def test_origin_rejected_on_get_too(tmp_path: Path) -> None:
    client, _ = make_client(make_repo(tmp_path))
    res = client.get("/api/runs", headers={"Origin": "http://evil.example"})
    assert res.status_code == 403
    assert client.get("/api/runs", headers={"Origin": ORIGIN}).status_code == 200


def invoke(*args: str) -> Any:
    return CliRunner().invoke(cli_app, list(args))


def test_notes_cli_set_list_json_and_exit_2(tmp_path: Path) -> None:
    repo = make_repo(tmp_path)
    r = str(repo)
    done = invoke("notes", "set", fid(1), "false_positive", "--text", "test fixture", "--repo", r)
    assert done.exit_code == 0 and "false_positive" in done.output
    as_json = invoke("notes", "list", "--repo", r, "--json")
    assert as_json.exit_code == 0
    notes = json.loads(as_json.output)
    assert notes[fid(1)]["status"] == "false_positive" and notes[fid(1)]["text"] == "test fixture"
    plain = invoke("notes", "list", "--repo", r)
    assert plain.exit_code == 0 and fid(1) in plain.output
    setj = invoke("notes", "set", fid(3), "accepted", "--text", "ok", "--repo", r, "--json")
    assert setj.exit_code == 0 and json.loads(setj.output)[fid(3)]["status"] == "accepted"
    unknown = invoke("notes", "set", "ffffffffffffffff", "accepted", "--text", "x", "--repo", r)
    assert unknown.exit_code == 2
    bad = invoke("notes", "set", fid(1), "wontfix", "--text", "x", "--repo", r)
    assert bad.exit_code == 2
    empty = invoke("notes", "set", fid(1), "accepted", "--text", " ", "--repo", r)
    assert empty.exit_code == 2


def test_diff_cli_json_and_exit_2(tmp_path: Path) -> None:
    repo = make_repo(tmp_path)
    r = str(repo)
    res = invoke("diff", RUN_A, RUN_B, "--repo", r, "--json")
    assert res.exit_code == 0
    body = json.loads(res.output)
    assert body["base"] == RUN_A and body["current"] == RUN_B
    assert [f["id"] for f in body["entered"]] == [fid(3)]
    assert [f["id"] for f in body["left"]] == [fid(2)]
    assert [(f["from"], f["to"]) for f in body["changed"]] == [("high", "critical")]
    text = invoke("diff", RUN_A, RUN_B, "--repo", r)
    assert text.exit_code == 0 and "1 entered, 1 left, 1 changed severity" in text.output
    by_path = invoke("diff", str(repo / ".assay/runs" / RUN_A), str(repo / ".assay/runs" / RUN_B))
    assert by_path.exit_code == 0
    assert invoke("diff", RUN_A, "2020-01-01T00-00-00Z", "--repo", r).exit_code == 2
    assert invoke("diff", "../..", RUN_B, "--repo", r).exit_code == 2


def test_dashboard_and_cli_share_functions(tmp_path: Path) -> None:
    assert cli_notes.set_note is routes_actions.set_note
    assert cli_notes.diff_files is web_app.diff_files
    repo = make_repo(tmp_path)
    client, _ = make_client(repo)
    api = client.get(f"/api/runs/{RUN_B}/diff/{RUN_A}").json()
    cli = json.loads(invoke("diff", RUN_A, RUN_B, "--repo", str(repo), "--json").output)
    assert api == cli
    put = client.put(
        f"/api/notes/{fid(2)}",
        json={"status": "accepted", "text": "from web"},
        headers=post_headers(),
    )
    assert put.status_code == 200
    listed = json.loads(invoke("notes", "list", "--repo", str(repo), "--json").output)
    assert listed[fid(2)]["text"] == "from web"
    invoke("notes", "set", fid(1), "accepted", "--text", "from cli", "--repo", str(repo))
    assert client.get("/api/notes").json()[fid(1)]["text"] == "from cli"


# -- batch 2: the chat -----------------------------------------------------------------------


def test_chat_view_uses_textcontent_only() -> None:
    root = Path(web_app.__file__).parent / "static"
    chat_js = (root / "chat.js").read_text(encoding="utf-8")
    for word in (
        "innerHTML",
        "outerHTML",
        "insertAdjacentHTML",
        "document.write",
        "eval(",
        "innerText",
        "setAttribute(",
        "new Function",
    ):
        assert word not in chat_js, word
    # every piece of text the chat shows goes through the one helper that sets textContent
    assert "e.textContent = String(text)" in chat_js
    for shown in ("d.text", "d.message", "d.command", "d.stdout", "pretty(d.arguments)", "p.text"):
        assert shown in chat_js  # agent text, errors, commands, output, arguments, memories
    assert "registerPanel(openPanel)" in chat_js
    # the module is part of the page
    assert "/static/chat.js" in (root / "index.html").read_text(encoding="utf-8")


def test_open_test_session_needs_confirmation(tmp_path: Path) -> None:
    scripts = Scripts([request_it, say("understood")])
    client, hub, docker = setup(tmp_path, scripts)
    chat = new_chat(client, hub)
    # the request alone: registered, shown with the ceilings, and no container
    assert docker.names() == [] and chat.session is None
    (request,) = events_of(chat, "session_request")
    assert request["max_usd"] == 0.5 and request["max_minutes"] == 5 and request["max_steps"] == 10
    meta = client.get(f"/api/chats/{chat.id}").json()
    assert meta["pending_session"]["max_steps"] == 10 and meta["session"] is None
    page = (Path(web_app.__file__).parent / "static" / "chat.js").read_text()
    assert "session/confirm" in page and "session/deny" in page  # the two buttons
    # a denial starts nothing and the agent is told on its next turn
    res = client.post(f"/api/chats/{chat.id}/session/deny", json={}, headers=post_headers())
    assert res.status_code == 202 and docker.names() == []
    assert events_of(chat, "session_denied")
    assert confirm(client, chat.id).status_code == 409  # nothing left to confirm
    again = client.post(
        f"/api/chats/{chat.id}/messages", json={"text": "ok then"}, headers=post_headers()
    )
    assert again.status_code == 202
    wait_idle(chat)
    assert "denied by the user" in scripts.made[-1].brief
    assert docker.names() == [] and scripts.made[-1].toolset.names == scripts.made[0].toolset.names
    # the confirmation needs the Origin check like every mutation
    client2, hub2, docker2 = setup(tmp_path / "b", Scripts([request_it]))
    chat2 = new_chat(client2, hub2)
    url = f"/api/chats/{chat2.id}/session/confirm"
    bad = client2.post(url, json={}, headers={"Origin": "http://evil.example"})
    assert bad.status_code == 403 and docker2.names() == []
    assert client2.post(url, json={}).status_code == 403


LEAK = "ghp_abcdefghijklmnopqrstuvwxyz0123456789AB"


def leak_runner(found: str | None) -> FakeRunner:
    report = json.dumps([{"RuleID": "github-pat", "Secret": found, "File": "output.txt"}])
    return FakeRunner(handlers={"gitleaks": gitleaks_handler(report)} if found else {})


def test_read_tools_output_redacted_and_scanned(tmp_path: Path) -> None:
    repo = make_repo(tmp_path)
    (repo / "src").mkdir()
    (repo / "src" / "cfg.py").write_text(f"TOKEN = '{LEAK}'\nKEY = '{SECRET}'\n")
    log = repo / ".assay" / "runs" / RUN_B / "tools"
    log.mkdir(parents=True)
    (log / "semgrep.log").write_text(f"found {LEAK} and {SECRET}\n")
    runner = leak_runner(LEAK)
    notes: list[str] = []
    tools = tools_for(repo, runner, Redactor([SECRET]))
    tools.emit = lambda event, **data: notes.append(event)
    for result in (tools.read_repo_file("src/cfg.py"), tools.read_run_file("tools/semgrep.log")):
        text = result["content"]
        assert LEAK not in text and SECRET not in text  # Gitleaks found one, the Redactor the other
        assert text.count("[REDACTED]") == 2
    # Gitleaks ran over the output, in a temporary folder
    scans = [c for c in runner.calls if c[:2] == ["gitleaks", "dir"]]
    assert len(scans) == 2 and all(str(repo) not in c[2] for c in scans)
    # without Gitleaks the reads fail closed (review P1), and the agent loop notes the gap once
    tools2 = tools_for(repo, leak_runner(None), Redactor([SECRET]))
    tools2.emit = lambda event, **data: notes.append(event)
    got = tools2.read_repo_file("src/cfg.py")
    assert got == {"error": "secret scanning unavailable"}
    tools2.read_run_file("tools/semgrep.log")
    assert notes.count("note") == 1


def test_read_run_file_confined_to_run_folder(tmp_path: Path) -> None:
    repo = make_repo(tmp_path)
    folder = repo / ".assay" / "runs" / RUN_B
    (folder / "tools").mkdir(parents=True)
    (folder / "tools" / "semgrep.log").write_text("ok log\n")
    outside = tmp_path / "outside.txt"
    outside.write_text("outside\n")
    (folder / "tools" / "link").symlink_to(outside)
    (folder / "tools" / "dirlink").symlink_to(tmp_path, target_is_directory=True)
    tools = tools_for(repo)
    assert tools.read_run_file("tools/semgrep.log")["content"] == "ok log\n"
    assert "findings" in tools.read_run_file("findings.json")["content"]
    for path in (
        f"../{RUN_A}/findings.json",  # another run
        "../findings.json",
        f"tools/../../{RUN_A}/findings.json",
        str(folder / "findings.json"),  # absolute, even inside the folder
        str(outside),
        "tools/link",  # a symlink out
        "tools/dirlink/outside.txt",
        "../../notes.json",
        "",
    ):
        assert "error" in tools.read_run_file(path), path
    client, _repo, hub = chat_client(tmp_path / "w", Scripts([say("x")]))
    for run in ("../..", "..%2F..%2Fetc", "/etc", f"{RUN_B}/../{RUN_A}"):
        res = client.post("/api/chats", json={"run": run}, headers=post_headers())
        assert res.status_code == 422, run
    assert hub.chats == {}


def test_hunt_422_only_when_merged_config_has_none(tmp_path: Path) -> None:
    # web-ux AD-094: with no `hunt` block the chat still opens when `claude` is on PATH
    glob = (
        "hunt:\n  driver: claude-code\n  model: sonnet\n  max_minutes: 5\n  max_steps: 10\n"
        "  max_usd: 0.5\n"
    )

    def attempt(root: Path, repo_block: bool, global_block: bool, claude: bool = False) -> int:
        root.mkdir(parents=True)
        repo = make_repo(root)
        if repo_block:
            write_hunt_config(repo)
        config = assay_home() / "config.yaml"
        config.parent.mkdir(parents=True, exist_ok=True)
        if global_block:
            config.write_text(glob)
        else:
            config.unlink(missing_ok=True)
        deps = chat_deps(Scripts())
        deps.which = (lambda b: f"/bin/{b}") if claude else (lambda _b: None)
        client, _ = make_client(repo, WebDeps(chat_deps=deps))
        return client.post("/api/chats", json={"run": RUN_B}, headers=post_headers()).status_code

    assert attempt(tmp_path / "none", False, False) == 422  # neither file, and no `claude`
    assert attempt(tmp_path / "default", False, False, claude=True) == 201  # AD-094 default
    assert attempt(tmp_path / "glob", False, True, claude=True) == 201  # the global file has it
    assert attempt(tmp_path / "repo", True, False, claude=True) == 201  # the repository has it
    assert attempt(tmp_path / "both", True, True, claude=True) == 201


def memory_files() -> list[Path]:
    root = MemoryStore().root
    return sorted(root.rglob("*.json")) if root.exists() else []


def test_remember_preference_needs_confirmation(tmp_path: Path) -> None:
    def propose(tools: Any, sink: Any) -> None:
        tools.remember_preference("prefers short answers")
        tools.remember_preference("never test on Fridays")

    repo = make_repo(tmp_path)
    write_hunt_config(repo)
    runner = FakeRunner(handlers={"gitleaks": gitleaks_handler("[]", rc=0)})  # memory needs it
    client, _ = make_client(repo, WebDeps(chat_deps=chat_deps(Scripts([propose]), runner=runner)))
    hub = client.app.state.web.deps.extras["chat_hub"]
    chat_id = open_chat(client)
    send(client, chat_id, "hello")
    chat = hub.get(chat_id)
    assert chat is not None
    wait_idle(chat)
    assert memory_files() == []  # only proposed
    proposed = events_of(chat, "preference_proposed")
    assert [p["text"] for p in proposed] == ["prefers short answers", "never test on Fridays"]
    listed = client.get(f"/api/chats/{chat_id}").json()["preferences"]
    assert [p["status"] for p in listed] == ["pending", "pending"]
    url = f"/api/chats/{chat_id}/preferences"
    assert client.post(f"{url}/9/confirm", json={}, headers=post_headers()).status_code == 404
    assert client.post(f"{url}/1/confirm", json={}).status_code == 403  # Origin required
    assert memory_files() == []
    ok = client.post(f"{url}/1/confirm", json={}, headers=post_headers())
    assert ok.status_code == 202 and ok.json()["saved"] is True
    (saved,) = memory_files()
    assert "prefers short answers" in saved.read_text()
    denied = client.post(f"{url}/2/deny", json={}, headers=post_headers())
    assert denied.status_code == 202 and len(memory_files()) == 1  # nothing for the denied one
    assert client.post(f"{url}/1/confirm", json={}, headers=post_headers()).status_code == 404
    names = [n for n, _ in sse(client, hub, chat_id)]
    assert "preference_saved" in names and "preference_denied" in names


def feed(lines: list[str], prompts: list[str]) -> Any:
    queue = list(lines)

    def ask(prompt: str) -> str:
        prompts.append(prompt)
        if not queue:
            raise EOFError
        return queue.pop(0)

    return ask


def prober(tools: Any, sink: Any) -> None:
    sink({"type": "assistant", "text": "testing now"})
    tools.box_exec("id")
    tools.report_finding(**args())


def test_chat_cli_confirmation(tmp_path: Path) -> None:
    # the user says no: the same request as on the page, no container, the agent is told
    scripts = Scripts([request_it, say("fine")])
    docker = PocDocker(poc_when_up)
    repo = session_repo(tmp_path / "no")
    deps = chat_deps(scripts, docker=docker, clock=FakeClock())
    out, err, prompts = io.StringIO(), io.StringIO(), []
    answers = ["test the search", "n", "and now?", "/quit"]
    assert run_chat(RUN_B, repo, deps, feed(answers, prompts), out, err) == 0, err.getvalue()
    assert any(p.startswith("Open the test session?") for p in prompts)
    assert "Ceilings: $0.5, 5 min, 10 steps" in out.getvalue()
    assert "denied by the user" in out.getvalue() and docker.names() == []
    assert "denied by the user" in scripts.made[-1].brief
    assert "assistant: fine" in out.getvalue()

    # the user says yes: the session opens, the commands show, quitting replays and merges
    scripts = Scripts([request_it, prober])
    docker = PocDocker(poc_when_up)
    repo = session_repo(tmp_path / "yes")
    deps = chat_deps(scripts, docker=docker, clock=FakeClock())
    out, err, prompts = io.StringIO(), io.StringIO(), []
    code = run_chat(RUN_B, repo, deps, feed(["test the search", "y", "/quit"], prompts), out, err)
    assert code == 0, err.getvalue()
    text = out.getvalue()
    assert "[session] open" in text and "$ id" in text and "assistant: testing now" in text
    assert "[session] closed: 1 reproduced, 0 discarded" in text
    assert "network-rm" in docker.names() and "volume-rm" in docker.names()
    doc = json.loads((repo / ".assay" / "runs" / RUN_B / "findings.json").read_text())
    assert any(f["title"] == "SQL injection in search" for f in doc["findings"])

    # a proposal to remember something asks the same way
    def propose(tools: Any, sink: Any) -> None:
        tools.remember_preference("answers in Portuguese")

    repo = session_repo(tmp_path / "pref")
    prompts = []
    assert memory_files() == []
    quiet = (io.StringIO(), io.StringIO())
    runner = FakeRunner(handlers={"gitleaks": gitleaks_handler("[]", rc=0)})
    deps = chat_deps(Scripts([propose]), runner=runner)
    run_chat(RUN_B, repo, deps, feed(["hi", "n", "/quit"], prompts), *quiet)
    assert any("answers in Portuguese" in p and p.endswith("[y/N] ") for p in prompts)
    assert memory_files() == []
    deps = chat_deps(Scripts([propose]), runner=runner)
    run_chat(RUN_B, repo, deps, feed(["hi", "y", "/quit"], []), *quiet)
    assert len(memory_files()) == 1

    # exit 2: an unknown run, and a merged config with no driver
    err = io.StringIO()
    unknown = "2020-01-01T00-00-00Z"
    assert run_chat(unknown, repo, chat_deps(Scripts()), feed([], []), io.StringIO(), err) == 2
    assert "unknown run" in err.getvalue()
    bare = make_repo(tmp_path / "bare")
    err = io.StringIO()
    no_claude = chat_deps(Scripts())
    no_claude.which = lambda _name: None  # web-ux criterion 45: no `hunt` block and no `claude`
    assert run_chat(RUN_B, bare, no_claude, feed([], []), io.StringIO(), err) == 2
    assert "hunt" in err.getvalue()
    helped = CliRunner().invoke(cli_app, ["chat", "--help"])
    assert helped.exit_code == 0 and "Exit 0" in helped.output
