"""alert-panel S4, the page (criteria 32-39): the files of the Alerts view are served, both
languages carry the same keys and `{fields}` and every text key the view uses exists (criterion
39), the CSS uses only the `al-` prefix and no other stylesheet defines it, and the Node tests of
the view pass."""

from __future__ import annotations

import re
from pathlib import Path

from assay.web.app import STATIC, STATIC_FILES
from assay.web.i18n import UI
from assay.web.i18n_alerts import ALERTS_EN, ALERTS_PT
from tests.js_support import run_node
from tests.web_support import make_client

FIELDS = re.compile(r"\{(\w+)\}")
SOURCES = ("alerts-view.js", "alerts-model.js")


def test_alerts_files_are_served(tmp_path: Path) -> None:
    client, _ = make_client(tmp_path)
    for name in (*SOURCES, "alerts.css"):
        assert name in STATIC_FILES and (STATIC / name).is_file()
        assert client.get(f"/static/{name}").status_code == 200
    assert "/static/alerts.css" in client.get("/").text


def test_both_languages_carry_the_same_keys_and_fields() -> None:
    assert ALERTS_EN.keys() == ALERTS_PT.keys()
    for key in ALERTS_EN:
        assert set(FIELDS.findall(ALERTS_EN[key])) == set(FIELDS.findall(ALERTS_PT[key])), key
        assert ALERTS_EN[key].strip() and ALERTS_PT[key].strip(), key
    for key in ALERTS_EN:
        assert UI["en"][key] == ALERTS_EN[key] and UI["pt-BR"][key] == ALERTS_PT[key]
    assert UI["en"]["nav_alerts"] == "Alerts" and UI["pt-BR"]["nav_alerts"] == "Alertas"


def test_every_text_key_the_view_uses_exists() -> None:
    used: set[str] = set()
    for name in SOURCES:
        text = (STATIC / name).read_text(encoding="utf-8")
        used |= {k for k in re.findall(r"""['"](al_[a-z_]+)['"]""", text) if not k.endswith("_")}
    # keys built from a prefix and a closed list
    for prefix, values in {
        "al_state_": ("open", "new", "seen", "dismissed", "resolved", "all"),
        "al_type_": ("malware", "kev", "advisory", "eol", "epss", "action"),
        "al_counter_": ("new", "malware", "kev", "epss", "projects"),
        "al_what_": ("malware", "kev", "advisory", "eol", "epss", "action", "other"),
        "al_link_": ("nvd", "cve", "ghsa", "osv", "endoflife", "cwe", "other"),
    }.items():
        used |= {prefix + v for v in values}
    for lang in ("en", "pt-BR"):
        assert sorted(k for k in used if k not in UI[lang]) == [], lang


def test_alerts_css_uses_only_the_al_prefix_and_no_other_sheet_does() -> None:
    from tests.test_web_css_collisions import _classes

    mine = _classes(STATIC / "alerts.css")
    assert mine and all(c.startswith("al-") for c in mine), sorted(
        c for c in mine if not c.startswith("al-")
    )
    for css in STATIC.glob("*.css"):
        if css.name != "alerts.css":
            assert not {c for c in _classes(css) if c.startswith("al-")}, css.name


def test_alerts_view_never_calls_an_update_route() -> None:
    text = (STATIC / "alerts-view.js").read_text(encoding="utf-8")
    assert "/api/alerts/update" not in text and "fetch(" not in text
    assert set(re.findall(r"api\('(\w+)', '([^']*)'", text)) >= {
        ("GET", "/api/alerts/affected?id=")
    }


def test_node_tests_of_the_view() -> None:
    run_node("alerts.test.mjs", ".")
