"""web-redesign S1 (checks C1-C21): design system, shell and English by default. Written from the
checks. The pure rules are proved in Node (`tests/js/shell.test.mjs`, `layout.test.mjs`); the static
files are scanned here and the routes go through Starlette's TestClient. No browser, model or
Docker."""

from __future__ import annotations

import io
import re
from pathlib import Path

import pytest
from starlette.testclient import TestClient

from assay.web.app import STATIC, STATIC_FILES
from assay.web.deps import WebDeps
from assay.web.i18n import UI
from assay.web.security import CSP
from assay.web.server import run_web
from tests.chat_support import Scripts, chat_deps, say, wait_idle
from tests.js_support import run_node
from tests.web_support import (
    RUN_A,
    RUN_B,
    document,
    finding,
    make_client,
    make_repo,
    post_headers,
    write_hunt_config,
    write_run,
)

TOKENS = (STATIC / "tokens.css").read_text(encoding="utf-8")
APP_CSS = (STATIC / "app.css").read_text(encoding="utf-8")
SHELL_JS = (STATIC / "shell.js").read_text(encoding="utf-8")
INDEX = (STATIC / "index.html").read_text(encoding="utf-8")
SEVERITIES = ("critical", "high", "medium", "low", "info")


def squeeze(text: str) -> str:
    text = re.sub(r"\s+", " ", text)
    for old, new in ((" {", "{"), ("{ ", "{"), (" }", "}"), ("; ", ";"), (": ", ":"), (", ", ",")):
        text = text.replace(old, new)
    return text


def client_with(tmp_path: Path, lang: str | None = None) -> TestClient:
    client, _ = make_client(make_repo(tmp_path), WebDeps()) if lang is None else (None, None)
    if client is not None:
        return client
    from assay.web.app import create_app
    from assay.web.security import Auth, cookie_name
    from tests.web_support import ORIGIN, PORT

    auth = Auth()
    client = TestClient(
        create_app(make_repo(tmp_path), PORT, auth, WebDeps(), lang=lang), base_url=ORIGIN
    )
    client.cookies.set(cookie_name(PORT), auth.exchange(auth.token) or "")
    return client


# -- C1-C3: English by default ------------------------------------------------------------------


def test_english_default_and_pt_br_lang(tmp_path: Path) -> None:
    default = client_with(tmp_path / "a").get("/api/ui").json()
    assert default["lang"] == "en" and default["strings"]["nav_overview"] == "Overview"
    assert '<html lang="en"' in INDEX
    pt = client_with(tmp_path / "b", "pt-BR").get("/api/ui").json()
    assert pt["lang"] == "pt-BR" and pt["strings"]["nav_secrets"] == "Segredos"
    assert pt["strings"]["nav_runs"] == "Execuções"
    err = io.StringIO()
    code = run_web(str(make_repo(tmp_path / "c")), 0, False, io.StringIO(), err, lang="xx")
    assert code == 2 and "--lang must be one of: en, pt-BR" in err.getvalue()


def test_i18n_key_parity() -> None:
    assert set(UI["en"]) == set(UI["pt-BR"])
    assert all(UI["en"][k] and UI["pt-BR"][k] for k in UI["en"])
    for key in UI["en"]:
        assert re.findall(r"\{(\w+)\}", UI["en"][key]) == re.findall(r"\{(\w+)\}", UI["pt-BR"][key])
    # a planted key missing from one table is what the parity check would report
    broken = {**UI["pt-BR"]}
    del broken["nav_runs"]
    assert set(UI["en"]) != set(broken)


LETTERS = re.compile(r"[A-Za-z]{2,}")
LITERAL_TEXT = re.compile(
    r"""(?:\.textContent|\.title|\.placeholder|\.ariaLabel)\s*\+?=\s*(['"`])((?:\\.|(?!\1).)*)\1"""
    r"""|setAttribute\(\s*['"]aria-label['"]\s*,\s*(['"`])((?:\\.|(?!\3).)*)\3"""
)
PROPER_NOUNS = {"Assay"}


def untranslated(source: str) -> list[str]:
    """Literals of two or more letters given to textContent, title, placeholder or aria-label
    without going through `t(`; glyphs, `⌘` and proper names are allowed."""
    found = []
    for m in LITERAL_TEXT.finditer(source):
        text = m.group(2) if m.group(2) is not None else m.group(4)
        if LETTERS.search(text) and text.strip() not in PROPER_NOUNS:
            found.append(text)
    return found


def test_static_text_goes_through_t() -> None:
    planted = {
        "el.textContent = 'Overview';": "Overview",
        "el.title = 'Open';": "Open",
        'el.placeholder = "Search";': "Search",
        "el.setAttribute('aria-label', 'Menu');": "Menu",
        "el.textContent += `Hello`;": "Hello",
    }
    for snippet, text in planted.items():
        assert untranslated(snippet) == [text], snippet
    for fine in (
        "el.textContent = t('x');",
        "el.textContent = '⌘';",
        "el.textContent = 'Assay';",
        "el.textContent = '·';",
        "el.textContent = 'x';",
        "el.title = t('a') + ' b';",
        "el.setAttribute('aria-label', t('menu'));",
        "el.textContent = '';",
    ):
        assert untranslated(fine) == [], fine
    for path in sorted(STATIC.glob("*.js")):
        assert untranslated(path.read_text(encoding="utf-8")) == [], path.name


def test_chat_brief_language_line(tmp_path: Path) -> None:
    scripts = Scripts([say("ok"), say("again")])
    repo = make_repo(tmp_path)
    write_hunt_config(repo)
    write_run(repo, "2026-11-20T10-00-00Z", document([finding(1, "critical")]))
    client, _ = make_client(repo, WebDeps(chat_deps=chat_deps(scripts)))
    hub = client.app.state.web.deps.extras["chat_hub"]
    chat_id = client.post(
        "/api/chats", json={"run": "2026-11-20T10-00-00Z"}, headers=post_headers()
    ).json()["id"]
    chat = hub.get(chat_id)
    body = {"text": "explain"}
    assert client.post(f"/api/chats/{chat_id}/messages", json=body, headers=post_headers())
    wait_idle(chat)
    first = scripts.made[0].brief
    assert first.startswith("Reply in English.\n\nRun summary:")
    hub.lang = "pt-BR"
    client.post(f"/api/chats/{chat_id}/messages", json={"text": "de novo"}, headers=post_headers())
    wait_idle(chat)
    second = scripts.made[1].brief
    assert second.startswith("Reply in Brazilian Portuguese (pt-BR).\n\nRun summary:")
    # nothing else of the brief changed: the same text follows the language line
    assert (
        first.split("\n\n", 1)[1].split("Conversation so far")[0]
        == (second.split("\n\n", 1)[1].split("Conversation so far")[0])
    )


# -- C4, C5: tokens, no literal colours, no external resources ----------------------------------


def luminance(color: str) -> float:
    rgb = [int(color[i : i + 2], 16) / 255 for i in (1, 3, 5)]
    lin = [c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4 for c in rgb]
    return 0.2126 * lin[0] + 0.7152 * lin[1] + 0.0722 * lin[2]


def contrast(a: str, b: str) -> float:
    hi, lo = sorted((luminance(a), luminance(b)), reverse=True)
    return (hi + 0.05) / (lo + 0.05)


def theme_tokens(css: str) -> tuple[dict[str, str], dict[str, str]]:
    def read(block: str) -> dict[str, str]:
        return dict(re.findall(r"--([a-z0-9-]+):\s*(#[0-9a-fA-F]{6})\s*;", block))

    light = re.search(r"(?:^|[}/])\s*:root\s*\{(.*?)\n\}", css, re.S)
    dark = re.search(r':root\[data-theme="dark"\]\s*\{(.*?)\n\}', css, re.S)
    assert dark is not None and light is not None
    return read(light.group(1)), {**read(light.group(1)), **read(dark.group(1))}


PAIRS = [
    ("text", "bg", 4.5),
    ("text", "surface", 4.5),
    ("text-muted", "surface", 4.5),
    ("text-muted", "surface-2", 4.5),
    *[(f"sev-{s}-text", bg, 4.5) for s in SEVERITIES for bg in ("surface", "surface-2")],
    ("focus", "bg", 3.0),
]


def failing_pairs(css: str) -> list[str]:
    bad = []
    for name, theme in zip(("light", "dark"), theme_tokens(css), strict=True):
        for fg, bg, minimum in PAIRS:
            ratio = contrast(theme[fg], theme[bg])
            if ratio < minimum:
                bad.append(f"{name}: {fg} on {bg} is {ratio:.2f} (< {minimum})")
    return bad


def test_tokens_contrast_both_themes() -> None:
    light, dark = theme_tokens(TOKENS)
    assert len(PAIRS) == 15  # 15 pairs in 2 themes = the 30 of the coverage row
    assert failing_pairs(TOKENS) == []
    for theme in (dark, light):
        for token in [
            "bg",
            "surface",
            "surface-2",
            "border",
            "text",
            "text-muted",
            "accent",
            "focus",
            "sev-critical",
            "sev-high",
            "sev-medium",
            "sev-low",
            "sev-info",
        ]:
            assert token in theme, token
    css = squeeze(TOKENS)
    for token in map(
        squeeze,
        (
            "--ok:",
            "--warn:",
            "--bad:",
            "--space-1:4px",
            "--space-2:8px",
            "--space-3:12px",
            "--space-4:16px",
            "--space-5:24px",
            "--space-6:32px",
            "--radius:4px",
            "--shadow-1:",
            "--shadow-2:",
            "--text-xs:12px",
            "--text-sm:13px",
            "--text-md:14px",
            "--text-lg:16px",
            "--text-xl:20px",
            "--text-2xl:28px",
            '--font-head:"Geist", "Inter", system-ui, -apple-system, "Segoe UI", Roboto,'
            " sans-serif",
            '--font-sans:"Inter", system-ui, -apple-system, "Segoe UI", Roboto, sans-serif',
            '--font-mono:"JetBrains Mono", ui-monospace, "SF Mono", Menlo, monospace',
        ),
    ):
        assert token in css, token


def test_tokens_contrast_detects_4_2() -> None:
    muted = re.search(r":root \{.*?--text-muted:\s*(#[0-9a-f]{6})", TOKENS, re.S)
    assert muted is not None
    # a light-theme (default) --text-muted of 4.2:1 on the surface must make the check fail
    low = "#747c8b"
    assert 4.19 < contrast(low, "#ffffff") < 4.21
    assert any("text-muted" in line for line in failing_pairs(TOKENS.replace(muted.group(1), low)))


FORBIDDEN_CSS = {
    "#hex": re.compile(r"#[0-9a-fA-F]{3,8}\b(?![-\w])"),
    "rgb(": re.compile(r"\brgba?\s*\("),
    "hsl(": re.compile(r"\bhsla?\s*\("),
    "url(": re.compile(r"url\((?!\s*['\"]?data:)"),
}
EXTERNAL = re.compile(r"https?://(?!www\.w3\.org/2000/svg)")


def css_violations(text: str) -> list[str]:
    text = re.sub(r"/\*.*?\*/", "", text, flags=re.S)
    return [name for name, rx in FORBIDDEN_CSS.items() if rx.search(text)]


def test_no_literal_colors_or_external_urls() -> None:
    planted = {
        "a{color:#fff}": "#hex",
        "a{color:rgb(1 2 3)}": "rgb(",
        "a{color:rgba(1,2,3,.5)}": "rgb(",
        "a{color:hsl(1 2% 3%)}": "hsl(",
        "a{background:url(x.png)}": "url(",
    }
    for snippet, name in planted.items():
        assert name in css_violations(snippet), snippet
    assert css_violations("a{background:url(data:image/png;base64,AA)}") == []
    assert EXTERNAL.search("fetch('http://example.com/x')")
    assert EXTERNAL.search("x = 'https://cdn.example/x.js'")
    assert not EXTERNAL.search("const NS = 'http://www.w3.org/2000/svg'")
    for path in sorted(STATIC.glob("*.css")):
        if path.name != "tokens.css":
            assert css_violations(path.read_text(encoding="utf-8")) == [], path.name
    assert css_violations(TOKENS) != []  # the tokens are where the colours are
    for name, (path, _kind) in STATIC_FILES.items():
        if name == "report.css":  # the report's own stylesheet, not part of the dashboard
            continue
        assert EXTERNAL.search(path.read_text(encoding="utf-8")) is None, name
    assert EXTERNAL.search(INDEX) is None


# -- C6, C7: the theme --------------------------------------------------------------------------


def test_theme_default_light_and_toggle() -> None:
    run_node("shell.test.mjs", "theme default light and toggle")
    assert "data-theme" in SHELL_JS and "writeTheme" in SHELL_JS
    layout = (STATIC / "layout.js").read_text(encoding="utf-8")
    assert "return saved === 'dark' ? 'dark' : 'light';" in layout  # AD-500 supersedes AD-096


def test_theme_script_is_classic_in_head() -> None:
    run_node("shell.test.mjs", "theme.js applies light before first paint")
    head = INDEX.split("</head>", 1)[0]
    script = re.search(r'<script src="/static/theme\.js"></script>', head)
    assert script is not None and 'type="module"' not in script.group(0)
    assert head.index("theme.js") < head.index("<link")  # before the stylesheets, so no flash
    assert '<html lang="en" data-theme="light">' in INDEX


def test_theme_storage_throws() -> None:
    run_node("shell.test.mjs", "theme storage throws")


# -- C8-C11: the shell --------------------------------------------------------------------------


def test_shell_structure_and_widths() -> None:
    css = squeeze(APP_CSS)
    assert "grid-template-rows:56px minmax(0,1fr)" in css
    assert (
        "height:56px" in css and "--nav-w:220px" in css and ".shell.nav-rail{--nav-w:56px;}" in css
    )
    assert "var(--col-chat" not in css  # enterprise-ui: the assistant is a slide-over
    for part in (
        "'topbar'",
        "mark(22)",
        "targetName(",
        "shortCommit(",
        "paletteKeyLabel(",
        "'palette-btn'",
        "'theme-btn'",
        "chat-btn",  # enterprise-ui: the icon became the "Ask Assay" button
        "picker-select",
        "'nav'",
        "'main'",
    ):
        assert part in SHELL_JS, part
    assert "overflow:hidden" in css and ".main{" in css  # the page never scrolls sideways
    icons = (STATIC / "icons.js").read_text(encoding="utf-8")
    assert "export function mark" in icons and "createElementNS" in icons


def test_palette_key_label() -> None:
    run_node("shell.test.mjs", "palette key label")
    run_node("shell.test.mjs", "target and commit")


def test_run_picker_label_rows() -> None:
    run_node("shell.test.mjs", "run picker label rows")
    assert "runPickerLabel(run)" in SHELL_JS and "callbacks.pickRun(select.value)" in SHELL_JS
    dashboard = (STATIC / "dashboard.js").read_text(encoding="utf-8")
    assert "buildHash(state.view, state.id || null, params)" in dashboard  # ?run= in the hash


def test_runs_route_live_total_and_gate(tmp_path: Path) -> None:
    repo = make_repo(tmp_path)  # holds RUN_A and RUN_B already
    findings = [finding(n) for n in range(1, 6)]
    findings[3]["state"] = findings[4]["state"] = "rejected"
    write_run(repo, "2026-11-20T10-00-00Z", document(findings, exit_code=1))
    write_run(repo, "2026-11-20T11-00-00Z", document(findings[:1], exit_code=0))
    write_run(repo, "2026-11-20T12-00-00Z", document(findings[:2], exit_code=3))
    client, _ = make_client(repo)
    res = client.get("/api/runs")
    assert res.status_code == 200
    runs = {r["id"]: r for r in res.json()["runs"]}
    assert runs["2026-11-20T10-00-00Z"]["total"] == 5
    assert runs["2026-11-20T10-00-00Z"]["live_total"] == 3  # 2 of 5 rejected
    assert runs["2026-11-20T10-00-00Z"]["gate"] == "failed"
    assert runs["2026-11-20T11-00-00Z"]["gate"] == "passed"
    assert runs["2026-11-20T12-00-00Z"]["gate"] == "incomplete"
    assert {"id", "date", "exit_code", "exit_reason", "counts", "total"} <= set(runs[RUN_A])
    assert RUN_B in runs


def test_nav_items_order_badges_current() -> None:
    run_node("shell.test.mjs", "nav items order")
    for part in (
        "aria-current",
        "'page'",
        "setAttribute('aria-label', t('nav_label'))",
        "nav-badge",
        "t('nav_count'",
    ):
        assert part in SHELL_JS, part
    labels = [
        UI["en"][k]
        for k in (
            "nav_overview",
            "nav_findings",
            "nav_sast",
            "nav_secrets",
            "nav_sca",
            "nav_supply",
            "nav_containers",
            "nav_dast",
            "nav_runs",
        )
    ]
    assert labels == [
        "Overview",
        "Findings",
        "Code (SAST)",
        "Secrets",
        "Dependencies (SCA)",
        "Supply chain",
        "Containers",
        "Web (DAST)",
        "Runs",
    ]


def test_nav_mode_breakpoints() -> None:
    run_node("shell.test.mjs", "nav mode breakpoints")
    css = squeeze(APP_CSS)
    assert "@media (max-width:1099px)" in css  # 1099 is a drawer, 1100 is the rail


def test_nav_drawer_and_rail_hooks() -> None:
    assert "b.title = mode === 'rail'" in SHELL_JS  # the rail items carry a title
    assert "setAttribute('aria-label', t(item.label))" in SHELL_JS
    assert re.search(
        r"closeNav\(\);\n\s+callbacks\.navigate\(item\.id\);", SHELL_JS
    )  # choosing closes the drawer
    dashboard = (STATIC / "dashboard.js").read_text(encoding="utf-8")
    assert "case 'nav': ui.closeNav();" in dashboard  # Esc closes the drawer
    assert "'Escape'" in (STATIC / "shell-model.js").read_text(encoding="utf-8")


# -- C12-C14: routes and load states ------------------------------------------------------------


def test_router_parse_and_build_hash() -> None:
    run_node("shell.test.mjs", "router parse and build hash")


def test_router_missing_run_and_no_runs_states() -> None:
    run_node("shell.test.mjs", "router missing run and no runs states")
    dashboard = (STATIC / "dashboard.js").read_text(encoding="utf-8")
    for part in ("t('run_not_found')", "t('open_latest')", "t('no_runs_yet')", "renderRuns("):
        assert part in dashboard, part
    assert UI["en"]["run_not_found"] == "Run not found"
    assert UI["en"]["open_latest"] == "Open latest run"
    assert UI["en"]["no_runs_yet"] == "No runs yet" and UI["en"]["new_scan"] == "New scan"


def test_load_state_skeleton_401_and_retry() -> None:
    run_node("shell.test.mjs", "load state skeleton 401 and retry")
    router = (STATIC / "router.js").read_text(encoding="utf-8")
    assert "delay = 150" in router
    assert UI["en"]["session_expired"] == "Session expired. Reopen the link printed by assay web."
    assert UI["en"]["retry"] == "Retry"
    dashboard = (STATIC / "dashboard.js").read_text(encoding="utf-8")
    assert "guarded(load, paint)" in dashboard and "t('session_expired')" in dashboard


# -- C15-C17: palette and shortcuts -------------------------------------------------------------


def test_palette_dialog_hooks() -> None:
    palette = (STATIC / "palette.js").read_text(encoding="utf-8")
    for part in (
        "setAttribute('role', 'dialog')",
        "'aria-modal', 'true'",
        "ev.key === 'Escape'",
        "ev.key === 'Tab'",
        "before.focus()",
        "field.focus()",
        "'ArrowDown'",
        "'ArrowUp'",
        "ev.key === 'Enter'",
        "role', 'listbox'",
        "t('palette_none')",
    ):
        assert part in palette, part
    assert UI["en"]["palette_none"] == "No results"
    assert UI["en"]["go_to"] == "Go to {name}"


def test_palette_model_groups_and_empty() -> None:
    run_node("shell.test.mjs", "palette model groups and empty")


def test_palette_search_rules() -> None:
    run_node("shell.test.mjs", "palette search rules")


def test_shortcuts_model() -> None:
    run_node("shell.test.mjs", "shortcuts model")


def test_shortcuts_help_lists_all() -> None:
    model = (STATIC / "shell-model.js").read_text(encoding="utf-8")
    for keys in (
        "'⌘K', 'Ctrl K'",
        "'/'",
        "'j', 'k'",
        "'Enter'",
        "'Esc'",
        "'g o', 'g f', 'g r'",
        "'c'",
        "'?'",
    ):
        assert keys in model, keys
    for key in (
        "help_palette",
        "help_search",
        "help_rows",
        "help_open",
        "help_escape",
        "help_go",
        "help_chat",
        "help_help",
    ):
        assert key in UI["en"] and key in UI["pt-BR"]
    palette = (STATIC / "palette.js").read_text(encoding="utf-8")
    assert "SHORTCUTS" in palette and "export function openHelp" in palette
    assert "case 'help':" in (STATIC / "dashboard.js").read_text(encoding="utf-8")


# -- C18, C19: look and icons -------------------------------------------------------------------


def test_css_cards_focus_and_reduced_motion() -> None:
    css = squeeze(APP_CSS)
    card = re.search(r"\.card,\.panel\{([^}]*)\}", css)
    assert card is not None
    for part in (
        "border:1px solid var(--border)",
        "border-radius:var(--radius)",
        "box-shadow:var(--shadow-1)",
    ):
        assert part in card.group(1), part
    assert re.search(r":focus-visible\{outline:2px solid var\(--focus\)", css)
    for sheet in (APP_CSS, (STATIC / "dashboard.css").read_text(encoding="utf-8")):
        for m in re.finditer(r"transition:\s*([^;}]*)", sheet):
            for ms in re.findall(r"(\d+(?:\.\d+)?)(ms|s)\b", m.group(1)):
                millis = float(ms[0]) * (1000 if ms[1] == "s" else 1)
                assert millis <= 150, m.group(0)
    reduced = re.search(r"@media \(prefers-reduced-motion:reduce\)\{(.*?)\}\s*\}", css, re.S)
    assert reduced is not None
    assert "transition:none" in reduced.group(1) and "animation-duration:0s" in reduced.group(1)


def test_icons_whitelist_of_16() -> None:
    run_node("shell.test.mjs", "icons whitelist of 16")
    icons = (STATIC / "icons.js").read_text(encoding="utf-8")
    assert "createElementNS" in icons and "currentColor" in icons and "aria-hidden" in icons


# -- C20, C21: the assistant column and the static files ----------------------------------------


def test_chat_layout_kept() -> None:
    layout = (STATIC / "layout.js").read_text(encoding="utf-8")
    assert "chat: 300" in layout and "STEP = 16" in layout and "BREAKPOINT = 1100" in layout
    assert "'assay.ui.layout'" in layout
    for part in (
        "keyDelta('chat'",
        "saveLayout(",
        "collapseChat",
        "closeChatDrawer",
        "drawer-open",
    ):
        assert part in SHELL_JS, part
    chat = (STATIC / "chat.js").read_text(encoding="utf-8")
    assert "collapseAssistant()" in chat and "closeChatDrawer()" in chat


def test_node_layout_clamp_step_and_restore() -> None:
    run_node("layout.test.mjs", "layout clamp step and restore")
    run_node("layout.test.mjs", "layout collapse roundtrip")
    run_node("layout.test.mjs", "layout drawer breakpoint")


NEW_FILES = {
    "tokens.css": "text/css",
    "theme.js": "text/javascript",
    "router.js": "text/javascript",
    "icons.js": "text/javascript",
    "charts.js": "text/javascript",
    "chart-geometry.js": "text/javascript",
    "table-model.js": "text/javascript",
    "palette-model.js": "text/javascript",
    "overview.js": "text/javascript",
    "findings.js": "text/javascript",
    "finding-page.js": "text/javascript",
}


@pytest.mark.parametrize("assembly", ["create_app", "web_server"])
def test_static_allow_list_new_files(tmp_path: Path, assembly: str) -> None:
    if assembly == "web_server":  # `assay web` builds its app with the very same `create_app`
        import inspect

        from assay.web.server import WebServer

        assert "create_app(" in inspect.getsource(WebServer)
    client, _ = make_client(make_repo(tmp_path))
    for name, kind in NEW_FILES.items():
        res = client.get(f"/static/{name}")
        assert res.status_code == 200, name
        assert res.headers["content-type"].split(";")[0] == kind, name
    assert client.get("/static/server.py").status_code == 404
    assert client.get("/static/../app.py").status_code == 404
    anon, _ = make_client(make_repo(tmp_path / "anon"), authed=False)
    assert anon.get("/static/tokens.css").status_code == 401


def test_csp_unchanged(tmp_path: Path) -> None:
    expected = (
        "default-src 'self'; script-src 'self'; style-src 'self'; connect-src 'self'; "
        "img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'"
    )
    assert expected == CSP
    client, _ = make_client(make_repo(tmp_path))
    for path in ("/", "/static/tokens.css", "/static/theme.js", "/api/runs"):
        assert client.get(path).headers["content-security-policy"] == expected, path
