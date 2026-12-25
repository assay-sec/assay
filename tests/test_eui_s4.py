"""enterprise-ui S4 (criteria 14-18): drawer, palette, console and Investigate, no chat column."""

from __future__ import annotations

import re

from assay.web.app import STATIC, STATIC_FILES
from assay.web.i18n import UI
from tests.js_support import run_node

APP_CSS = (STATIC / "app.css").read_text(encoding="utf-8")
DASH_CSS = (STATIC / "dashboard.css").read_text(encoding="utf-8")
DASH = (STATIC / "dashboard.js").read_text(encoding="utf-8")
SHELL = (STATIC / "shell.js").read_text(encoding="utf-8")
CONSOLE = (STATIC / "console.js").read_text(encoding="utf-8")
INV = (STATIC / "investigate-view.js").read_text(encoding="utf-8")
CHAT = (STATIC / "chat.js").read_text(encoding="utf-8")


def test_console_and_palette_rules() -> None:
    run_node("console_c.test.mjs", ".")
    for name in ("console.js", "console-model.js", "investigate-view.js"):
        assert name in STATIC_FILES


def test_no_fixed_chat_column_at_any_width() -> None:  # criterion 14
    grid = re.search(r"\.shell \{[^}]*\}", APP_CSS).group(0)
    assert "var(--col-chat" not in grid and 'grid-template-areas: "top top" "nav main"' in grid
    assert ".col-chat {\n  display: none; position: fixed;" in DASH_CSS
    assert "const chatDrawer = () => true" in SHELL


def test_ask_button_opens_the_drawer() -> None:  # criterion 15 (the click wiring)
    assert "ui.chatButton.addEventListener('click', () => toggleChat())" in SHELL
    assert "function focusAssistant" in DASH and "ui.openChat()" in DASH


def test_escape_closes_nav_drawer_then_console() -> None:  # criteria 15, 17, Surface
    run_node("eui_behaviour.test.mjs", "Esc closes")
    assert "escapeTarget(" in DASH and "ui.console.toggle(false)" in DASH


def test_top_bar_items_and_no_word_wrap() -> None:  # criterion 5
    run_node("eui_behaviour.test.mjs", "top bar")


def test_palette_has_ask_goto_and_actions_groups() -> None:  # criterion 16
    assert "asks," in DASH and "onAsk: (text) =>" in DASH and "ui.openChat();" in DASH
    assert "suggestionKeys(state.view)" in DASH


def test_console_wiring() -> None:  # criterion 17 (state rules: console_c.test.mjs)
    assert "isConsoleKey(ev)" in CONSOLE and "'assay>'" in CONSOLE and "src-chip" in CONSOLE
    assert "assay:answer" in DASH and "assay:answer" in CHAT


def test_investigate_page_has_conversation_cited_findings_scope_and_limits() -> (
    None
):  # criterion 18
    for part in ("inv_cited", "inv_scope_run", "inv_driver", "citedFindings(", "ctx.chatCol"):
        assert part in INV, part
    assert "'investigate'" in (STATIC / "router.js").read_text(encoding="utf-8")
    assert "id: 'investigate'" in (STATIC / "shell-model.js").read_text(encoding="utf-8")
    # the chat route and its limits are the ones of the drawer: nothing new is sent
    assert "'/api/chats/'" in CHAT and "/api/chats" not in INV


def test_labels_in_both_languages() -> None:
    for key in (
        "nav_investigate",
        "palette_ask",
        "palette_goto",
        "console_title",
        "console_tab_logs",
        "console_sources",
        "inv_cited",
        "inv_driver",
    ):
        assert UI["en"][key] and UI["pt-BR"][key], key


def test_investigate_cites_the_kept_conversation_without_polling() -> None:  # criterion 18
    run_node("investigate.test.mjs", ".")
    assert "setInterval" not in INV
