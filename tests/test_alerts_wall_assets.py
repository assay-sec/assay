"""alert-panel S7, the page (criteria 57, 64, 65): the wall files are served, both languages carry
the
same keys, every text key the wall uses exists, the CSS uses only the `wl-` prefix, every text pair
of the wall tokens has a contrast of 4.5:1 or more in both themes, and the wall uses no remote
resource, inline handler or link write. The Node tests of the wall run here."""

from __future__ import annotations

import re
from pathlib import Path

from assay.web.app import STATIC, STATIC_FILES
from assay.web.i18n import UI
from assay.web.i18n_wall import WALL_EN, WALL_PT
from tests.js_support import run_node
from tests.web_support import make_client

FIELDS = re.compile(r"\{(\w+)\}")
SOURCES = ("wall-view.js", "wall-model.js")


def test_wall_files_are_served(tmp_path: Path) -> None:
    client, _ = make_client(tmp_path)
    for name in (*SOURCES, "wall.css"):
        assert name in STATIC_FILES and (STATIC / name).is_file()
        assert client.get(f"/static/{name}").status_code == 200
    assert "/static/wall.css" in client.get("/").text


def test_both_languages_carry_the_same_keys_and_fields() -> None:
    assert WALL_EN.keys() == WALL_PT.keys()
    for key in WALL_EN:
        assert set(FIELDS.findall(WALL_EN[key])) == set(FIELDS.findall(WALL_PT[key])), key
        assert WALL_EN[key].strip() and WALL_PT[key].strip(), key
        assert UI["en"][key] == WALL_EN[key] and UI["pt-BR"][key] == WALL_PT[key]
    assert WALL_EN["wl_state_stale"] == "STALE"


def test_every_text_key_the_wall_uses_exists() -> None:
    used: set[str] = set()
    for name in (*SOURCES, "alerts-view.js"):
        text = (STATIC / name).read_text(encoding="utf-8")
        used |= {k for k in re.findall(r"""['"]((?:wl|al_wall)[a-z_]*)['"]""", text) if k != "wl_"}
    for prefix, values in {
        "wl_state_": ("critical", "attention", "notice", "ok", "stale"),
        "wl_age_": ("never", "seconds", "minutes", "hours", "days"),
        "wl_counter_": ("new", "malware", "kev", "epss", "eol", "projects", "sources"),
        "wl_type_": ("malware", "kev", "advisory", "eol", "epss", "action"),
        "wl_group_": ("software", "servers", "packages", "exploited", "government", "community"),
    }.items():
        used |= {prefix + v for v in values}
    used = {k for k in used if not k.endswith("_")}
    for lang in ("en", "pt-BR"):
        assert sorted(k for k in used if k not in UI[lang]) == [], lang


def test_wall_css_uses_only_the_wl_prefix_and_no_other_sheet_does() -> None:
    from tests.test_web_css_collisions import _classes

    mine = _classes(STATIC / "wall.css")
    assert mine and all(c.startswith("wl-") for c in mine)
    for css in STATIC.glob("*.css"):
        if css.name != "wall.css":
            assert not {c for c in _classes(css) if c.startswith("wl-")}, css.name


def test_wall_has_no_remote_resource_inline_handler_or_link_write() -> None:
    css = (STATIC / "wall.css").read_text(encoding="utf-8")
    assert "url(" not in css and "@import" not in css and "http" not in css
    for name in SOURCES:
        text = (STATIC / name).read_text(encoding="utf-8")
        assert not re.search(r"\.href\s*=|\.src\s*=|srcdoc|innerHTML|insertAdjacentHTML", text)
        assert not re.search(r"\bon[a-z]+\s*=|setAttribute\('on|fetch\(|https?://", text), name
    view = (STATIC / "wall-view.js").read_text(encoding="utf-8")
    assert "/api/alerts/update" not in view
    assert set(re.findall(r"api\('(\w+)', '([^']*)'", view)) == {("GET", "/api/alerts/wall")}


def _tokens(block: str) -> dict[str, str]:
    return dict(re.findall(r"--(wl-[a-z0-9-]+):\s*(#[0-9a-fA-F]{6})", block))


def _luminance(color: str) -> float:
    rgb = [int(color[i : i + 2], 16) / 255 for i in (1, 3, 5)]
    lin = [c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4 for c in rgb]
    return 0.2126 * lin[0] + 0.7152 * lin[1] + 0.0722 * lin[2]


def _ratio(a: str, b: str) -> float:
    hi, lo = sorted((_luminance(a), _luminance(b)), reverse=True)
    return (hi + 0.05) / (lo + 0.05)


def test_every_text_pair_of_the_wall_tokens_has_4_5_to_1_in_both_themes() -> None:
    css = (STATIC / "tokens.css").read_text(encoding="utf-8")  # the one file with colour literals
    light = _tokens(css.split(":root[data-theme", 1)[0])  # light is the default since enterprise-ui
    dark = {**light, **_tokens(css.split(":root[data-theme", 1)[1])}
    assert "wl-crit" in dark and "wl-crit" in light
    for name, tokens in (("dark", dark), ("light", light)):
        t = tokens
        pairs = []
        for fill in ("wl-crit", "wl-attn", "wl-note", "wl-ok", "wl-stale"):
            pairs.append((t["wl-on"], t[fill], f"on {fill}"))  # text on a state fill
            for ground in ("wl-bg", "wl-surface", "wl-surface-2"):
                pairs.append((t[fill], t[ground], f"{fill} text on {ground}"))
        for ground in ("wl-bg", "wl-surface", "wl-surface-2"):
            for ink in ("wl-text", "wl-muted", "wl-info"):
                pairs.append((t[ink], t[ground], f"{ink} on {ground}"))
        for fg, bg, label in pairs:
            assert _ratio(fg, bg) >= 4.5, f"{name}: {label} is {_ratio(fg, bg):.2f}"


def test_a_clipped_wall_list_has_a_more_counter() -> None:
    """Nothing is cut silently: a `.wl-*` list container that clips (`overflow: hidden`) is drawn
    by a function that also draws the `wl-more` counter that says what the clip hides."""
    css = (STATIC / "wall.css").read_text(encoding="utf-8")
    view = (STATIC / "wall-view.js").read_text(encoding="utf-8")
    clipped = set()
    for selectors, body in re.findall(r"([^{}]+)\{([^{}]*)\}", css):
        if re.search(r"overflow:\s*hidden", body):
            clipped |= set(re.findall(r"\.(wl-(?:tiles|rows|groups|items|list)[a-z-]*)", selectors))
    assert {"wl-tiles", "wl-rows", "wl-groups"} <= clipped
    draws = re.split(r"\n  function draw", view)[1:]
    for name in clipped:
        owners = [d for d in draws if f"'{name}'" in d]
        assert owners, f"{name} clips but no draw function builds it"
        assert all("wl-more" in d for d in owners), f"{name} clips without a wl-more counter"


def test_node_tests_of_the_wall() -> None:
    run_node("wall.test.mjs", ".")
