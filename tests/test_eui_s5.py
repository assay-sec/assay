"""enterprise-ui S5 (criteria 19-20): colours only in tokens.css, labels in both languages."""

from __future__ import annotations

import re

from assay.web.app import STATIC
from assay.web.i18n import UI
from assay.web.i18n_enterprise import ENTERPRISE_EN, ENTERPRISE_PT

COLOUR = re.compile(r"#[0-9a-fA-F]{3,8}\b|\b(?:rgba?|hsla?|hwb|lab|lch|oklab|oklch)\(")


def stray_colours(name: str, text: str) -> list[str]:
    """The colour literals of a stylesheet other than tokens.css (comments left out)."""
    if name == "tokens.css":
        return []
    body = re.sub(r"/\*.*?\*/", "", text, flags=re.S)
    return COLOUR.findall(body)


def test_the_check_itself_catches_a_hex_colour() -> None:
    assert stray_colours("views.css", ".a { color: #fff; }") == ["#fff"]
    assert stray_colours("views.css", ".a { color: rgb(0 0 0); }")
    assert stray_colours("views.css", ".a { color: var(--text); } /* #fff */") == []
    assert stray_colours("tokens.css", ":root { --x: #fff; }") == []


def test_no_stylesheet_but_tokens_holds_a_colour_literal() -> None:  # criterion 19
    sheets = sorted(STATIC.glob("*.css"))
    assert len(sheets) >= 10
    for sheet in sheets:
        found = stray_colours(sheet.name, sheet.read_text(encoding="utf-8"))
        assert found == [], f"{sheet.name}: {found}"


def test_no_script_sets_a_colour_literal() -> None:  # criterion 19
    for script in sorted(STATIC.glob("*.js")):
        body = re.sub(r"//.*|/\*.*?\*/", "", script.read_text(encoding="utf-8"), flags=re.S)
        assert not re.search(r"['\"]#[0-9a-fA-F]{3,8}['\"]", body), script.name


def test_every_enterprise_label_exists_in_both_languages() -> None:  # criterion 20
    assert set(ENTERPRISE_EN) == set(ENTERPRISE_PT)
    for key in ENTERPRISE_EN:
        assert UI["en"][key] and UI["pt-BR"][key], key
