"""enterprise-ui S2 (criteria 7-10): the findings list, its preview drawer and its bulk bar."""

from __future__ import annotations

import re

from assay.web.app import STATIC, STATIC_FILES
from assay.web.i18n import UI
from tests.js_support import run_node

TABLE = (STATIC / "table-view.js").read_text(encoding="utf-8")
LIST = (STATIC / "findings.js").read_text(encoding="utf-8")
PREVIEW = (STATIC / "findings-preview.js").read_text(encoding="utf-8")
TABLE_CSS = (STATIC / "table.css").read_text(encoding="utf-8")
EXTRA_CSS = (STATIC / "enterprise.css").read_text(encoding="utf-8")


def test_list_model_rules() -> None:
    run_node("findings_c.test.mjs", ".")


def test_new_files_are_served() -> None:
    for name in ("findings-model.js", "findings-preview.js", "enterprise.css"):
        assert name in STATIC_FILES and (STATIC / name).is_file()


def test_toolbar_has_every_filter_saved_views_and_export() -> None:  # criterion 7, wiring only
    for part in (
        "'filter_severity'",
        "'filter_state'",
        "'filter_kind'",
        "'filter_tool'",
        "'filter_tactic'",
    ):
        assert part in LIST, part
    for part in ("new_since_last", "export_csv", "saved_filters", "countBy(live, 'severity')"):
        assert part in LIST, part
    assert "ctx.setParams(params, ctx.view)" in LIST  # wired to the hash (behaviour: eui_behaviour)


def test_columns_hash_filters_and_preview_behaviour() -> None:  # criteria 7, 8, 9
    run_node("eui_behaviour.test.mjs", "column|hash|preview|stylesheet drops")


def test_row_height_is_36() -> None:  # criterion 8
    assert "ROW_HEIGHT = 36" in (STATIC / "table-model.js").read_text(encoding="utf-8")


def test_preview_drawer_is_560_wide() -> None:  # criterion 9 (the width is a CSS value)
    assert "min(560px" in EXTRA_CSS


def test_bulk_bar_only_offers_existing_actions() -> None:  # criterion 10
    keys = set(re.findall(r"t\('(bulk_[a-z_]+)'", LIST))
    assert keys == {"bulk_selected", "bulk_ask", "bulk_copy_ids", "bulk_clear"}
    assert "ctx.ask(" in LIST and "MAX_BULK_ASK" in LIST


def test_new_labels_exist_in_both_languages() -> None:
    for key in (
        "col_cwe",
        "col_attack",
        "col_first_seen",
        "filter_tactic",
        "open_finding",
        "bulk_ask",
    ):
        assert UI["en"][key] and UI["pt-BR"][key], key
