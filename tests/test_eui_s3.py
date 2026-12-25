"""enterprise-ui S3 (criteria 11-13): the finding page header, tabs and right column."""

from __future__ import annotations

from assay.web.app import STATIC, STATIC_FILES
from assay.web.i18n import UI
from tests.js_support import run_node

PAGE = (STATIC / "finding-page.js").read_text(encoding="utf-8")


def test_tab_rules() -> None:
    run_node("finding_tabs.test.mjs", ".")
    assert "finding-tabs.js" in STATIC_FILES


def test_header_has_breadcrumb_chips_and_the_four_actions() -> None:  # criterion 11
    for part in (
        "crumbs(ctx, f)",
        "badges(f, group)",
        "t('finding_ask')",
        "t('sup_open')",
        "t('fp_add_note')",
        "t('fp_copy_link')",
        "copyText(String(window.location)",
    ):
        assert part in PAGE, part


def test_five_tabs_follow_the_evidence_and_no_code_request_without_a_file() -> None:  # 12, 21
    run_node("eui_behaviour.test.mjs", "tab list|code route|code card")
    for tab in ("proof", "exchanges", "found", "code", "history"):
        assert f"id: '{tab}'" in PAGE, tab
    assert "tabs.refresh()" in PAGE  # a tab that stays empty after the proof loads is hidden


def test_right_column_holds_details_signals_notes_suppression() -> None:  # criterion 13
    side = PAGE[PAGE.index("fp-col fp-side") :]
    order = ["descriptionCard(f)", "attackMapCard(f", "noiseCard(ctx, f, occ)", "notes", "suppress"]
    positions = [side.index(x) for x in order]
    assert positions == sorted(positions)
    assert "t('note_choose')" in PAGE and "save.disabled = sel.value === ''" in PAGE


def test_labels_in_both_languages() -> None:
    for key in (
        "sec_details",
        "fp_tab_proof",
        "fp_tab_exchanges",
        "fp_tab_found",
        "fp_tab_code",
        "fp_tab_history",
        "fp_add_note",
        "fp_copy_link",
    ):
        assert UI["en"][key] and UI["pt-BR"][key], key
