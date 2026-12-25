"""findings-history S2 and S3 (criteria 14-25): the files of the History view are served, both
languages carry the same keys, the navigation has the entry, and the Node tests of the view pass.
Written from the plan's criteria."""

from __future__ import annotations

import re
from pathlib import Path

from assay.web.app import STATIC, STATIC_FILES
from assay.web.i18n import UI
from assay.web.i18n_history import HISTORY_EN, HISTORY_PT
from tests.js_support import run_node
from tests.web_support import make_client

FIELDS = re.compile(r"\{(\w+)\}")


def test_history_files_are_served(tmp_path: Path) -> None:
    client, _ = make_client(tmp_path)
    for name in ("history-view.js", "history-model.js"):
        assert name in STATIC_FILES
        assert (STATIC / name).is_file()
        got = client.get(f"/static/{name}")
        assert got.status_code == 200 and got.headers["content-type"].startswith("text/javascript")


def test_history_strings_in_both_languages_with_the_same_fields() -> None:
    assert HISTORY_EN.keys() == HISTORY_PT.keys()
    for key in HISTORY_EN:
        assert FIELDS.findall(HISTORY_EN[key]) == FIELDS.findall(HISTORY_PT[key]), key
        assert HISTORY_EN[key] != HISTORY_PT[key] or key == "x", key
        assert UI["en"][key] == HISTORY_EN[key] and UI["pt-BR"][key] == HISTORY_PT[key]


def test_every_literal_key_of_the_view_exists() -> None:
    source = (STATIC / "history-view.js").read_text(encoding="utf-8") + (
        STATIC / "history-model.js"
    ).read_text(encoding="utf-8")
    keys = set(re.findall(r"\bt\('([a-z_]+)'[,)]", source)) | set(
        re.findall(r"key: '([a-z_]+)'", source)
    )
    keys |= {"severity_" + s for s in ("critical", "high", "medium", "low", "info")}
    keys |= {"hist_status_" + k for k in ("open", "fixed", "unverified", "rejected")}
    keys |= {"hist_b_" + k for k in ("suppressed", "expired", "noise", "rejected")}
    keys |= {"hist_b_reappeared", "hist_b_before"}
    keys |= {
        f"hist_{k}{one}"
        for k in ("trunc", "scoped", "unreadable", "skipped")
        for one in ("", "_one")
    }
    keys |= {"gate_" + g for g in ("passed", "failed", "incomplete")}
    missing = {k for k in keys if k not in UI["en"] or k not in UI["pt-BR"]}
    assert missing == set()


def test_navigation_and_route_know_the_view() -> None:
    nav = (STATIC / "shell-model.js").read_text(encoding="utf-8")
    assert (
        "{ id: 'history', group: 'operations', icon: 'history', label: 'nav_history', kinds: null }"
        in nav
    )
    assert "'history'" in (STATIC / "router.js").read_text(encoding="utf-8")
    assert UI["en"]["nav_history"] == "History" and UI["pt-BR"]["nav_history"] == "Histórico"


def test_node_view_tests() -> None:
    run_node("history.test.mjs", ".")


def test_history_load_goes_through_the_guarded_loader_with_retry() -> None:
    """The skeleton, the error with Retry and the 401 notice are `guarded`'s (criterion 16)."""
    source = (STATIC / "dashboard.js").read_text(encoding="utf-8")
    assert "api('GET', '/api/history')" in source
    assert "state.view === 'history'" in source
    assert "showError(err, () => guarded(load, paint), false)" in source
    assert "hist_failed" not in "".join(HISTORY_EN) and "hist_failed" not in source
