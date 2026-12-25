"""enterprise-ui S1 (criteria 1-6): tokens, fonts, shell, overview."""

from __future__ import annotations

import re
from pathlib import Path

from assay.web.app import FONT_FILES, STATIC
from assay.web.security import CSP
from tests.js_support import run_node
from tests.web_support import make_client, make_repo

FONTS = STATIC / "fonts"
TOKENS = (STATIC / "tokens.css").read_text(encoding="utf-8")


def _block(selector: str) -> str:
    m = re.search(re.escape(selector) + r"\s*\{(.*?)\n\}", TOKENS, re.S)
    assert m is not None, selector
    return m.group(1)


def test_light_c_tokens_are_the_default() -> None:  # criterion 1
    light = _block(":root")
    for token, value in (
        ("--shell-nav", "#181a1f"),
        ("--shell-top", "#1e2028"),
        ("--bg", "#f4f5f7"),
        ("--surface", "#ffffff"),
        ("--border", "#e2e4e9"),
        ("--accent", "#2563eb"),
        ("--radius", "4px"),
    ):
        assert f"{token}: {value};" in light, token
    assert 'data-theme="light"' in (STATIC / "index.html").read_text(encoding="utf-8")


def test_dark_tokens_use_the_a_colours() -> None:  # criterion 2
    dark = _block(':root[data-theme="dark"]')
    for token, value in (
        ("--shell-nav", "#0e1116"),
        ("--bg", "#090b0e"),
        ("--surface", "#13171e"),
        ("--border", "#1e2430"),
        ("--accent", "#06b6d4"),
        ("--sev-critical", "#ef4444"),
    ):
        assert f"{token}: {value};" in dark, token


def test_fonts_are_packaged_with_licences_and_no_cdn() -> None:  # criterion 3
    names = {p.name for p in FONTS.iterdir()}
    assert {n for n in FONT_FILES} == names
    assert sum(p.stat().st_size for p in FONTS.iterdir()) < 600_000
    for licence in FONTS.glob("*-OFL.txt"):
        assert "SIL Open Font License, Version 1.1" in licence.read_text(encoding="utf-8")
    for font in FONTS.glob("*.woff2"):
        assert font.read_bytes()[:4] == b"wOF2"
    assert "https://" not in TOKENS
    assert "font-src" not in CSP and "default-src 'self'" in CSP  # fonts fall back to 'self'
    assert "tabular-nums" in (STATIC / "app.css").read_text(encoding="utf-8")


def test_font_route_serves_only_the_allowlist(tmp_path: Path) -> None:
    client, _ = make_client(make_repo(tmp_path))
    res = client.get("/static/fonts/Geist-Variable.woff2")
    assert res.status_code == 200 and res.headers["content-type"] == "font/woff2"
    assert res.content[:4] == b"wOF2"
    assert client.get("/static/fonts/Geist-OFL.txt").status_code == 200
    assert client.get("/static/fonts/..%2Fapp.css").status_code == 404
    assert client.get("/static/fonts/nope.woff2").status_code == 404


def test_overview_model_rules() -> None:  # criterion 6
    run_node("overview_c.test.mjs", ".")
