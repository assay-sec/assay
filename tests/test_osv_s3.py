"""osv-native S3: the Upgrades section of report.html and the dashboard view (criteria 21-23)."""

from __future__ import annotations

import json
from pathlib import Path

from assay.osvscan import remedy
from assay.report.data import build_report_data
from assay.report.i18n import UI
from assay.report.render import render_html
from assay.web.i18n import UI as WEB_UI
from tests.js_support import run_node
from tests.test_osv_s2 import FACTS, sca
from tests.web_support import RUN_A, document, make_client, make_repo, write_run


def doc_with(items, findings):
    out = document(findings)
    if items is not None:
        out["remediation"] = items
    return out


# ---- criterion 21: report.html


def test_c21_the_report_lists_each_item_in_order(tmp_path: Path):
    findings = [sca(i) for i in range(14)] + [sca(30, "rack", "3.0.8", "4.0.0")]
    items = remedy.build(findings, FACTS)
    data = build_report_data(doc_with(items, findings), tmp_path / "findings.json")
    assert data["fixes"]["header"] == "fix first (2 upgrades close 15 of 15 advisories):"
    assert data["fixes"]["lines"] == [
        "addressable 2.9.2 -> 2.10.0 (fixes 14)",
        "rack 3.0.8 -> 4.0.0 (fixes 1, major, via rails)",
    ]
    html = render_html(data)
    assert "Upgrades" in html and "fixesSection" in html
    assert "addressable 2.9.2" in html and "fixes 14" in html


def test_c21_no_section_when_the_list_is_empty_or_absent(tmp_path: Path):
    assert "fixes" not in build_report_data(doc_with([], []), tmp_path / "findings.json")
    assert "fixes" not in build_report_data(doc_with(None, []), tmp_path / "findings.json")


def test_c21_the_section_title_exists_in_both_languages():
    assert UI["en"]["fix_title"] == "Upgrades" and UI["pt-BR"]["fix_title"]


# ---- criterion 22: the dashboard view


def test_c22_labels_in_en_and_pt_br_and_the_view_is_served():
    keys = {k for k in WEB_UI["en"] if k.startswith("fixes_") or k == "nav_fixes"}
    assert "fixes_empty" in keys and keys == {
        k for k in WEB_UI["pt-BR"] if k.startswith("fixes_") or k == "nav_fixes"
    }
    assert WEB_UI["en"]["fixes_empty"] == "No dependency upgrades needed for this run"


def test_c22_the_view_script_is_served(tmp_path: Path):
    client, _ = make_client(make_repo(tmp_path))
    res = client.get("/static/fixes-view.js")
    assert res.status_code == 200 and "renderFixes" in res.text


def test_c22_the_view_in_node():
    run_node("fixes.test.mjs", ".")


# ---- criterion 23: GET /api/runs/{run}/fixes


def test_c23_the_route_answers_with_items_and_computed(tmp_path: Path):
    repo = make_repo(tmp_path)
    findings = [sca(i) for i in range(14)]
    write_run(repo, RUN_A, doc_with(remedy.build(findings), findings))
    client, _ = make_client(repo)
    body = client.get(f"/api/runs/{RUN_A}/fixes").json()
    assert body["run"] == RUN_A and body["computed"] == "scan"
    assert body["items"][0]["fix_version"] == "2.10.0" and len(body["items"][0]["fixes"]) == 14


def test_c23_an_older_run_is_computed_on_read(tmp_path: Path):
    repo = make_repo(tmp_path)
    write_run(repo, RUN_A, doc_with(None, [sca(1)]))
    body = make_client(repo)[0].get(f"/api/runs/{RUN_A}/fixes").json()
    assert body["computed"] == "read" and body["items"][0]["package"] == "addressable"


def test_c23_unknown_run_is_404_and_no_token_is_401(tmp_path: Path):
    repo = make_repo(tmp_path)
    client, _ = make_client(repo)
    assert client.get("/api/runs/2020-01-01T00-00-00Z/fixes").status_code == 404
    anon, _ = make_client(repo, authed=False)
    assert anon.get(f"/api/runs/{RUN_A}/fixes").status_code == 401


def test_c23_the_answer_is_json_the_cli_prints(tmp_path: Path):
    repo = make_repo(tmp_path)
    write_run(repo, RUN_A, doc_with(None, [sca(1)]))
    from assay import fixes

    via_web = make_client(repo)[0].get(f"/api/runs/{RUN_A}/fixes").json()
    via_cli = fixes.load(repo / ".assay" / "runs" / RUN_A / "findings.json")
    assert json.dumps(via_web, sort_keys=True) == json.dumps(via_cli, sort_keys=True)
