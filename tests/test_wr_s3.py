"""web-redesign S3 (criteria 38-51): the findings table and the tabs by kind. The pure rules are
proved in Node (`tests/js/table.test.mjs`); here the static files are scanned for the hooks the
criteria name and the routes the table relies on go through Starlette's TestClient."""

from __future__ import annotations

from pathlib import Path

from assay.web.app import STATIC, STATIC_FILES
from assay.web.i18n import UI
from tests.js_support import run_node
from tests.web_support import document, finding, make_client, write_run

FINDINGS = (STATIC / "findings.js").read_text(encoding="utf-8")
TABLE = (STATIC / "table-view.js").read_text(encoding="utf-8")
CSS = (STATIC / "table.css").read_text(encoding="utf-8")
DASH = (STATIC / "dashboard.js").read_text(encoding="utf-8")


def test_new_files_are_served() -> None:
    for name in ("table-view.js", "saved-filters.js", "table-model.js", "table.css"):
        assert name in STATIC_FILES


def test_node_table_rules() -> None:
    for pattern in (
        "filter",
        "sort",
        "window",
        "keyboard",
        "rows from",
        "saved",
        "palette",
        "router",
    ):
        run_node("table.test.mjs", pattern)


def test_table_is_virtualized_without_style_attributes() -> None:
    assert "windowRows" in TABLE and "createElementNS" in TABLE
    assert "aria-selected" in TABLE and "aria-sort" in TABLE and "'assay:row'" in TABLE
    for forbidden in (".style", "innerHTML", "cssText"):
        assert forbidden not in TABLE and forbidden not in FINDINGS
    model = (STATIC / "table-model.js").read_text(encoding="utf-8")
    assert "ROW_HEIGHT = 36" in model and "MAX_ROW_ELEMENTS = 60" in model
    assert "VIRTUAL_FROM = 100" in model


def test_findings_view_hooks() -> None:
    for hook in (
        "type = 'search'",
        "show_rejected",
        "none_match",
        "none_in_run",
        "none_kind",
        "setParams",
        "change_none",
        "change_showing",
        "saved_limit",
        "aria-pressed",
    ):
        assert hook in FINDINGS, hook
    # enterprise-ui: a click opens the preview (opts.onOpen); Enter still opens the finding page
    assert "ctx.go('finding', { id: model.rows[i].id })" in TABLE and "opts.onOpen(r)" in TABLE
    assert "ctx.ask(" in TABLE and "kind: 'finding'" in TABLE  # the 💬 chip, no navigation
    assert "stopPropagation" in TABLE


def test_mobile_cards_and_no_horizontal_scroll() -> None:
    assert "max-width: 700px" in CSS and "height: 72px" in CSS
    assert "overflow-x: auto" in CSS  # the pills scroll sideways, not the page


def test_dashboard_wires_palette_and_change_filter() -> None:
    assert "findingMatches" in DASH and "onFinding" in DASH
    assert "/diff/" in DASH and "loadChange" in DASH
    assert "history.replaceState" in DASH


def test_table_strings_in_both_languages() -> None:
    for key in (
        "none_match",
        "none_in_run",
        "none_kind",
        "show_rejected",
        "saved_limit",
        "change_none",
        "fstate_needs_validation",
        "noun_containers",
    ):
        assert UI["en"][key] and UI["pt-BR"][key], key
    assert UI["en"]["none_match"] == "No findings match these filters"
    assert UI["en"]["clear_filters"] == "Clear filters"
    assert UI["en"]["saved_limit"] == "At most 10 saved filters"
    assert UI["en"]["change_none"] == "No previous run to compare"
    assert UI["en"]["none_kind"].format(kind=UI["en"]["noun_containers"]) == "No container findings"


def test_run_view_keeps_every_finding_for_the_table(tmp_path: Path) -> None:
    """The table is fed by the report data: every finding is in `occurrences` or `extra`, with the
    note, the tools and the group's kind."""
    repo = tmp_path / "repo"
    repo.mkdir()
    findings = [finding(n, "high" if n % 2 else "low") for n in range(1, 41)]
    findings[3]["state"] = "rejected"
    write_run(repo, "2026-11-19T10-00-00Z", document(findings))
    client, _ = make_client(repo)
    data = client.get("/api/runs/2026-11-19T10-00-00Z").json()["data"]
    seen = [o["id"] for g in data["groups"] for o in g["occurrences"] + g["extra"]]
    assert len(seen) == 40 and len(set(seen)) == 40
    states = {o["state"] for g in data["groups"] for o in g["occurrences"] + g["extra"]}
    assert "rejected" in states  # hidden by the table, counted by the data
    assert all("tools" in o for g in data["groups"] for o in g["occurrences"])
