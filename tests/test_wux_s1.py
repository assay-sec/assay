"""web-ux S1 (checks C1-C9, C33-C35): the three-column layout, the context chips and the code
excerpt route. The pure layout rules are proved in Node (`tests/js/layout.test.mjs`); the routes
through Starlette's TestClient with a scripted driver. No browser, model or Docker."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from starlette.testclient import TestClient

from assay.chat.engine import ChatHub
from assay.report.render import JS_MODULE
from assay.web.app import STATIC
from assay.web.deps import WebDeps
from assay.web.i18n import UI
from assay.web.security import CSP
from tests.chat_support import Scripts, chat_deps, say, wait_idle
from tests.conftest import FakeRunner
from tests.js_support import run_node
from tests.test_web_s5 import LEAK, leak_runner
from tests.web_support import (
    RUN_B,
    SECRET,
    document,
    fid,
    finding,
    make_client,
    make_repo,
    post_headers,
    write_hunt_config,
    write_run,
)

CSS = (STATIC / "dashboard.css").read_text(encoding="utf-8")
REPORT_CSS = (STATIC.parent.parent / "report" / "assets" / "report.css").read_text(encoding="utf-8")
APP_CSS = (STATIC / "app.css").read_text(encoding="utf-8")
# enterprise-ui: the assistant is a slide-over, so the grid is nav | centre
GRID = "grid-template-columns:var(--nav-w) minmax(0,1fr)"


def squeeze(text: str) -> str:
    return re.sub(r"\s+", " ", text)


# -- C1-C7: the layout rules (Node) and the page's static shape ----------------------------------


def test_grid_literal_and_default_widths() -> None:
    assert GRID in squeeze(APP_CSS).replace("; ", ";").replace(": ", ":").replace(", ", ",")
    shell = (STATIC / "shell.js").read_text(encoding="utf-8")
    chat = (STATIC / "chat.js").read_text(encoding="utf-8")
    for column in ("'topbar'", "'nav'", "'main'", "'col-chat'"):
        assert column in shell or column.replace("'", "") in shell
    assert "role" in shell and "separator" in shell
    assert "t('new_chat')" in chat and "textarea" in chat  # criterion 1: empty column
    assert "setProperty('--col-chat'" in shell


def test_node_layout_defaults() -> None:
    run_node("layout.test.mjs", "layout defaults")


def test_node_layout_clamp_step_and_restore() -> None:
    run_node("layout.test.mjs", "layout clamp step and restore")


def test_node_layout_storage_throws() -> None:
    run_node("layout.test.mjs", "layout storage throws")


def test_node_layout_collapse_roundtrip() -> None:
    run_node("layout.test.mjs", "layout collapse roundtrip")


def test_node_layout_drawer_breakpoint() -> None:
    run_node("layout.test.mjs", "layout drawer breakpoint")
    assert (
        "@media (max-width: 1099px)" in APP_CSS
    )  # 1099 is a drawer; the chat is one at every width
    assert "Escape" in (STATIC / "shell-model.js").read_text(encoding="utf-8")


def test_node_layout_theme_resolution() -> None:
    run_node("layout.test.mjs", "layout theme resolution")


def test_node_chips_max_five_and_remove() -> None:
    run_node("layout.test.mjs", "chips max five and remove")


def luminance(color: str) -> float:
    rgb = [int(color[i : i + 2], 16) / 255 for i in (1, 3, 5)]
    lin = [c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4 for c in rgb]
    return 0.2126 * lin[0] + 0.7152 * lin[1] + 0.0722 * lin[2]


def contrast(a: str, b: str) -> float:
    hi, lo = sorted((luminance(a), luminance(b)), reverse=True)
    return (hi + 0.05) / (lo + 0.05)


def tokens(block: str) -> dict[str, str]:
    found = {}
    for name, value in re.findall(r"--([a-z]+):(#[0-9a-fA-F]{3,6})\b", block):
        if len(value) == 4:
            value = "#" + "".join(ch * 2 for ch in value[1:])
        found[name] = value
    return found


def test_theme_tokens_contrast_at_least_4_5() -> None:
    light = tokens(re.search(r":root\{(.*?)\}", REPORT_CSS, re.S).group(1))  # type: ignore[union-attr]
    dark = tokens(re.search(r":root\[data-theme=dark\]\{(.*?)\}", REPORT_CSS, re.S).group(1))  # type: ignore[union-attr]
    for name, theme in (("light", light), ("dark", dark)):
        for fg in ("fg", "muted", "accent", "critical", "high", "medium", "low", "info"):
            for bg in ("bg", "card", "code"):
                ratio = contrast(theme[fg], theme[bg])
                assert ratio >= 4.5, f"{name}: {fg} on {bg} is {ratio:.2f}"
    # the media-query copy of the dark tokens is the same set
    media = re.search(
        r"prefers-color-scheme:dark\)\{:root:not\(\[data-theme=light\]\)\{(.*?)\}\}",
        REPORT_CSS,
        re.S,
    )
    assert media is not None and tokens(media.group(1)) == dark


def test_report_hooks_offer_finding_and_group_buttons() -> None:
    assert "hooks.group" in JS_MODULE  # the report view calls the group hook for each group
    assert "hooks.occurrence" in JS_MODULE
    dashboard = (STATIC / "dashboard.js").read_text(encoding="utf-8")
    assert "kind: 'group', id: g.key" in dashboard
    assert "kind: 'finding', id: o.id" in dashboard
    assert "💬" in dashboard


# -- C8: context chips ---------------------------------------------------------------------------


def chat_client(tmp_path: Path, scripts: Scripts) -> tuple[TestClient, Path, ChatHub]:
    tmp_path.mkdir(parents=True, exist_ok=True)
    repo = make_repo(tmp_path)
    write_hunt_config(repo)
    client, _ = make_client(repo, WebDeps(chat_deps=chat_deps(scripts)))
    return client, repo, client.app.state.web.deps.extras["chat_hub"]


def open_chat(client: TestClient) -> str:
    res = client.post("/api/chats", json={"run": RUN_B}, headers=post_headers())
    assert res.status_code == 201, res.text
    return res.json()["id"]


def send(client: TestClient, chat_id: str, body: dict[str, Any]):
    return client.post(f"/api/chats/{chat_id}/messages", json=body, headers=post_headers())


def test_context_chips_event_brief_and_422(tmp_path: Path) -> None:
    scripts = Scripts([say("ok")])
    repo = make_repo(tmp_path)
    write_hunt_config(repo)
    many = [
        finding(
            n,
            "low",
            kind="sca",
            sources=[{"tool": "trivy", "rule_id": "CVE-1"}],
            location={"package": "lib", "installed_version": "1.0", "fixed_version": "2.0"},
        )
        for n in range(100, 125)
    ]
    write_run(repo, "2026-11-20T10-00-00Z", document([finding(1, "critical"), *many]))
    client, _ = make_client(repo, WebDeps(chat_deps=chat_deps(scripts)))
    hub = client.app.state.web.deps.extras["chat_hub"]
    run = "2026-11-20T10-00-00Z"
    res = client.post("/api/chats", json={"run": run}, headers=post_headers())
    chat_id = res.json()["id"]
    chat = hub.get(chat_id)
    assert chat is not None
    group_key = "sca|lib|1.0|2.0"
    # a finding chip and a group chip: ids in the user event, details in the brief
    items = [{"kind": "finding", "id": fid(1)}, {"kind": "group", "id": group_key}]
    assert send(client, chat_id, {"text": "explain", "context": items}).status_code == 202
    wait_idle(chat)
    user = next(e["data"] for e in chat.snapshot(0) if e["event"] == "user")
    assert user["context"] == items and user["text"] == "explain"
    brief = scripts.made[0].brief
    assert "title 1" in brief and "critical" in brief and "semgrep" in brief
    assert "src/f1.py:1" in brief
    assert brief.count("trivy") == 20  # a group contributes at most 20 findings (25 exist)
    assert "(25 findings)" in brief
    # a message without chips has no context field and no attached-context section
    assert send(client, chat_id, {"text": "again"}).status_code == 202
    wait_idle(chat)
    last_user = [e["data"] for e in chat.snapshot(0) if e["event"] == "user"][-1]
    assert "context" not in last_user
    assert "attached this context" not in scripts.made[-1].brief.split("Conversation so far")[0]
    # 422: an unknown finding, an unknown group, 6 items, a malformed item
    bad = [
        {"text": "x", "context": [{"kind": "finding", "id": fid(999)}]},
        {"text": "x", "context": [{"kind": "group", "id": "nope"}]},
        {"text": "x", "context": [{"kind": "finding", "id": fid(1)}] * 6},
        {"text": "x", "context": [{"kind": "file", "id": fid(1)}]},
        {"text": "x", "context": "all"},
    ]
    for body in bad:
        res = send(client, chat_id, body)
        assert res.status_code == 422, body
    assert "no máximo 5 itens de contexto" in send(client, chat_id, bad[2]).json()["error"]
    five = [{"kind": "finding", "id": fid(1)}] * 5
    assert send(client, chat_id, {"text": "five", "context": five}).status_code == 202
    wait_idle(chat)
    # nothing was logged for the refused messages
    texts = [e["data"]["text"] for e in chat.snapshot(0) if e["event"] == "user"]
    assert texts == ["explain", "again", "five"]
    # 404 and the cookie rule still apply
    assert send(client, "0" * 12, {"text": "x"}).status_code == 404


# -- C9: static files and CSP --------------------------------------------------------------------


def test_static_allow_list_and_csp_unchanged(tmp_path: Path) -> None:
    repo = make_repo(tmp_path)
    client, _ = make_client(repo)
    for name in ("markdown.js", "layout.js", "dashboard.js", "chat.js"):
        res = client.get(f"/static/{name}")
        assert res.status_code == 200, name
        assert res.headers["content-type"].startswith("text/javascript"), name
    assert client.get("/static/outro.js").status_code == 404
    assert client.get("/static/../app.py").status_code in (404, 422)
    expected = (
        "default-src 'self'; script-src 'self'; style-src 'self'; connect-src 'self'; "
        "img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'"
    )
    assert expected == CSP
    for path in ("/", "/static/markdown.js", "/api/runs", "/static/outro.js"):
        res = client.get(path)
        assert res.headers["content-security-policy"] == expected, path
        assert res.headers["x-content-type-options"] == "nosniff", path
    # the new routes carry the same headers and need the cookie (the same middleware)
    anon, _ = make_client(repo, authed=False)
    for path in ("/api/runs/x/findings/y/code", "/static/markdown.js"):
        res = anon.get(path)
        assert res.status_code == 401 and res.headers["content-security-policy"] == expected
    page = client.get("/").text
    assert not re.search(r"(?:src|href)=[\"'](?!/static/)", page)  # nothing outside /static/
    assert "http://" not in page and "https://" not in page


# -- C33-C35: the code route ---------------------------------------------------------------------


def code_client(tmp_path: Path, runner: FakeRunner) -> tuple[TestClient, Path]:
    repo = make_repo(tmp_path)
    (repo / "src").mkdir()
    lines = [f"line {i}" for i in range(1, 101)]
    lines[41] = "the finding is here"
    (repo / "src" / "app.py").write_text("\n".join(lines) + "\n")
    (repo / "src" / "short.py").write_text("a\nb\nc\nd\n")
    (repo / ".env").write_text("TOKEN=abc\n")
    (repo / "src" / "cfg.py").write_text(f"x = 1\nTOKEN = '{LEAK}'\nKEY = '{SECRET}'\ny = 2\n")
    findings = [
        finding(1, location={"path": "src/app.py", "line": 42}),
        finding(2, location={"path": "src/app.py", "line": 3}),
        finding(3, location={"path": ".env", "line": 1}),
        finding(4, location={"image": "nginx:1.0"}),
        finding(5, location={"path": "src/app.py"}),
        finding(6, location={"path": "../outside.txt", "line": 1}),
        finding(7, location={"path": ".git/config", "line": 1}),
        finding(8, location={"path": "src/cfg.py", "line": 2}),
        finding(9, location={"path": "src/short.py", "line": 99}),
        finding(10, location={"path": "src/big.py", "line": 1}),
        finding(11, location={"path": "src/link.py", "line": 1}),
    ]
    (repo / "src" / "big.py").write_text("x" * (200 * 1024 + 1))
    (tmp_path / "outside.txt").write_text("secret place\n")
    (repo / "src" / "link.py").symlink_to(tmp_path / "outside.txt")
    write_run(repo, "2026-11-21T10-00-00Z", document(findings))
    deps = WebDeps(chat_deps=chat_deps(Scripts(), {"ANTHROPIC_API_KEY": SECRET}, runner=runner))
    deps_client, _ = make_client(repo, deps)
    return deps_client, repo


CODE = "/api/runs/2026-11-21T10-00-00Z/findings/{}/code"


def test_code_route_window_table(tmp_path: Path) -> None:
    client, _ = code_client(tmp_path, leak_runner("none-registered"))  # Gitleaks ran, found a decoy
    cases = [
        (fid(1), "", (32, 52, 42)),  # criterion 33: ten lines around 42
        (fid(2), "", (1, 13, 3)),  # line 3 gives lines 1 to 13
        (fid(1), "?context=0", (42, 42, 42)),
        (fid(1), "?context=5", (37, 47, 42)),
        (fid(1), "?context=500", (22, 62, 42)),  # above 20 is clamped to 20
    ]
    for ident, query, (start, end, line) in cases:
        res = client.get(CODE.format(ident) + query)
        assert res.status_code == 200, (ident, query, res.text)
        data = res.json()
        assert (data["start_line"], data["end_line"], data["line"]) == (start, end, line)
        assert data["path"] == "src/app.py" and len(data["lines"]) == end - start + 1
        assert data["lines"][line - start] == ("the finding is here" if line == 42 else "line 3")
    assert client.get(CODE.format(fid(1)) + "?context=abc").status_code == 422
    # the end of the file bounds the window
    short = code_client(tmp_path / "s", leak_runner("none-registered"))[0]
    assert short.get(CODE.format(fid(9))).status_code == 422  # line 99 of a 4-line file


def test_code_route_read_rules_masking_and_fail_closed(tmp_path: Path) -> None:
    client, repo = code_client(tmp_path, leak_runner(LEAK))
    # a credentials file, a traversal, .git, an oversized file and a link out are refused
    for n in (3, 6, 7, 10, 11):
        res = client.get(CODE.format(fid(n)))
        assert res.status_code == 422, n
        assert "secret place" not in res.text and "TOKEN=abc" not in res.text
        assert str(repo) not in res.text  # no host path in the error
    # a value Gitleaks reports and a value the Redactor knows both come out masked
    res = client.get(CODE.format(fid(8)) + "?context=2")
    assert res.status_code == 200
    text = "\n".join(res.json()["lines"])
    assert LEAK not in text and "[REDACTED]" in text
    # the env-key value is masked by Assay's own pass (`KEY = ...`)
    assert SECRET not in text
    # without Gitleaks nothing is returned: fail closed
    closed, _ = code_client(tmp_path / "closed", leak_runner(None))
    res = closed.get(CODE.format(fid(1)))
    assert res.status_code == 422 and res.json()["error"] == "secret scanning unavailable"
    assert "line 42" not in res.text
    # unknown run and unknown finding are 404; the code has the cookie rule
    assert client.get("/api/runs/2026-01-01T00-00-00Z/findings/x/code").status_code == 404
    assert client.get(CODE.format("f" * 16)).status_code == 404
    anon, _ = make_client(repo, authed=False)
    assert anon.get(CODE.format(fid(1))).status_code == 401


def test_code_route_no_file_or_line_422(tmp_path: Path) -> None:
    client, _ = code_client(tmp_path, leak_runner("none-registered"))
    for n in (4, 5):  # an image finding; a file with no line
        res = client.get(CODE.format(fid(n)))
        assert res.status_code == 422
        assert "no file and line" in res.json()["error"]
    chat = (STATIC / "chat.js").read_text(encoding="utf-8")
    assert "t('no_excerpt')" in chat  # the page text for that 422, in the table of each language
    assert UI["pt-BR"]["no_excerpt"] == "este achado não tem trecho de código"
    assert UI["en"]["no_excerpt"] == "this finding has no code excerpt"


# -- review P1: the grid fills the viewport and each column scrolls on its own ---------------------


def test_the_dashboard_grid_fills_the_viewport_and_columns_scroll_alone() -> None:
    css = (
        squeeze(APP_CSS).replace("; ", ";").replace(": ", ":").replace(", ", ",").replace(" {", "{")
    )
    shell = re.search(r"(?:^|[}/])\s*\.shell\{([^}]*)\}", css)
    assert shell is not None
    assert "height:100vh" in shell.group(1) and "height:100dvh" in shell.group(1)
    assert "grid-template-rows:56px minmax(0,1fr)" in shell.group(1)
    col = " ".join(re.findall(r"(?:^|[}/])\s*\.main\{([^}]*)\}", css))
    assert "overflow:auto" in col and "min-height:0" in col
    css = squeeze(CSS).replace("; ", ";").replace(": ", ":").replace(" {", "{")
    chat = re.search(r"(?:^|\})\s*\.col-chat\{([^}]*)\}", css)
    assert chat is not None and "flex-direction:column" in chat.group(1)
    log = re.search(r"(?:^|\})\s*\.chat-log\{([^}]*)\}", css)
    assert log is not None
    assert "overflow:auto" in log.group(1) and "min-height:0" in log.group(1)
    assert "flex:1 1 auto" in log.group(1)  # the log takes the room, the composer stays below it
