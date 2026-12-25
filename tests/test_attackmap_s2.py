"""attack-map S2: the tactic matrix in `assay attack`, the route, the dashboard view and
report.html (criteria 9-13)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from typer.testing import CliRunner

from assay.attackmap import build, matrix
from assay.cli import app
from assay.report.data import build_report_data
from assay.report.i18n import UI
from assay.report.render import render_html
from assay.web.i18n import UI as WEB_UI
from tests import attackmap_support as sup
from tests.js_support import run_node
from tests.web_support import RUN_A, document, fid, finding, make_client, make_repo, write_run

CLI = CliRunner()
T1190 = {"id": "T1190", "name": "Exploit Public-Facing Application", "tactics": ["initial-access"]}
T1059 = {"id": "T1059.007", "name": "JavaScript", "tactics": ["execution"], "capec": ["CAPEC-63"]}


def mapped(n: int, *techniques: dict[str, Any], cwe: str = "CWE-89") -> dict[str, Any]:
    items = [{"capec": ["CAPEC-66"], **t} for t in techniques]
    return finding(n, references={"cve": None, "cwe": [cwe]}, attack_techniques=items)


# ---- criterion 9 and 10


def test_c9_counts_distinct_findings_per_technique_in_kill_chain_order() -> None:
    findings = [mapped(1, T1190), mapped(2, T1190), mapped(3, T1059)]
    got = matrix.build_matrix(findings)
    assert [x["tactic"] for x in got["tactics"]] == ["initial-access", "execution"]
    first = got["tactics"][0]["techniques"][0]
    assert (first["id"], first["count"]) == ("T1190", 2)
    assert first["finding_ids"] == [fid(1), fid(2)]
    second = got["tactics"][1]["techniques"][0]
    assert (second["id"], second["count"]) == ("T1059.007", 1)
    assert got["computed"] == "scan"


def test_c9_unmapped_and_no_cwe_totals() -> None:
    findings = [
        mapped(1, T1190),
        finding(2, references={"cve": None, "cwe": ["CWE-1004"]}),  # a CWE, no technique
        finding(3),
        finding(4),
    ]
    got = matrix.build_matrix(findings)
    assert (got["unmapped"], got["no_cwe"]) == (1, 2)


def test_c9_text_prints_tactics_then_the_totals() -> None:
    got = matrix.build_matrix([mapped(1, T1190), mapped(2, T1190), mapped(3, T1059), finding(4)])
    assert matrix.render({"run": "r", **got}).splitlines() == [
        "Initial Access",
        "  T1190 Exploit Public-Facing Application  (2)",
        "Execution",
        "  T1059.007 JavaScript  (1)",
        "unmapped: 0",
        "no CWE: 1",
    ]


def test_c10_a_technique_under_several_tactics_appears_under_each_with_the_same_count() -> None:
    both = {
        "id": "T1574.006",
        "name": "Dynamic Linker Hijacking",
        "tactics": ["persistence", "stealth"],
    }
    got = matrix.build_matrix([mapped(1, both), mapped(2, both)])
    assert [x["tactic"] for x in got["tactics"]] == ["persistence", "stealth"]
    assert [x["techniques"][0]["count"] for x in got["tactics"]] == [2, 2]


def test_c9_tactic_order_is_the_kill_chain() -> None:
    names = [s for s, _ in build.TACTICS]
    assert names[:4] == ["reconnaissance", "resource-development", "initial-access", "execution"]
    assert names[-1] == "impact" and names.index("defense-evasion") < names.index(
        "credential-access"
    )


def test_a_suppressed_finding_is_not_counted() -> None:
    held = mapped(2, T1190)
    held["suppression"] = {"status": "accepted", "state": "active", "reason": "x", "owner": "o"}
    got = matrix.build_matrix([mapped(1, T1190), held])
    assert got["tactics"][0]["techniques"][0]["count"] == 1
    held["suppression"]["state"] = "expired"  # an expired one counts again
    assert (
        matrix.build_matrix([mapped(1, T1190), held])["tactics"][0]["techniques"][0]["count"] == 2
    )


def test_c9_cli_text_and_json_and_unknown_run(tmp_path: Path) -> None:
    repo = make_repo(tmp_path)
    write_run(repo, RUN_A, document([mapped(1, T1190), mapped(2, T1190)]))
    text = CLI.invoke(app, ["attack", RUN_A, "--repo", str(repo)])
    assert text.exit_code == 0, text.output
    assert "T1190 Exploit Public-Facing Application  (2)" in text.output
    body = json.loads(CLI.invoke(app, ["attack", RUN_A, "--repo", str(repo), "--json"]).output)
    assert body["run"] == RUN_A and body["tactics"][0]["techniques"][0]["count"] == 2
    assert CLI.invoke(app, ["attack", "nope", "--repo", str(repo)]).exit_code == 2


# ---- criterion 13


def test_c13_fixture_link_an_older_run_is_computed_on_read_from_the_cwe(tmp_path: Path) -> None:
    sup.seed_map()
    repo = make_repo(tmp_path)
    write_run(repo, RUN_A, document([finding(1, references={"cve": None, "cwe": ["CWE-89"]})]))
    body = make_client(repo)[0].get(f"/api/runs/{RUN_A}/attack").json()
    assert body["computed"] == "read" and body["run"] == RUN_A
    assert body["tactics"][0]["techniques"][0]["id"] == "T1190"


def test_c13_without_the_index_the_matrix_is_empty(tmp_path: Path) -> None:
    repo = make_repo(tmp_path)
    write_run(repo, RUN_A, document([finding(1, references={"cve": None, "cwe": ["CWE-89"]})]))
    body = make_client(repo)[0].get(f"/api/runs/{RUN_A}/attack").json()
    assert body["computed"] == "read" and body["tactics"] == [] and body["unmapped"] == 1
    out = CLI.invoke(app, ["attack", RUN_A, "--repo", str(repo)])
    assert "No ATT&CK mapping for this run (run assay intel update --source capec" in out.output


def test_route_unknown_run_404_and_no_token_401(tmp_path: Path) -> None:
    repo = make_repo(tmp_path)
    client, _ = make_client(repo)
    assert client.get("/api/runs/2020-01-01T00-00-00Z/attack").status_code == 404
    anon, _ = make_client(repo, authed=False)
    assert anon.get(f"/api/runs/{RUN_A}/attack").status_code == 401


# ---- criterion 11


def test_c11_labels_in_both_languages_and_the_view_is_served(tmp_path: Path) -> None:
    keys = {k for k in WEB_UI["en"] if k.startswith("attackview_") or k == "nav_attack"}
    assert keys == {k for k in WEB_UI["pt-BR"] if k.startswith("attackview_") or k == "nav_attack"}
    assert WEB_UI["en"]["attackview_empty"] == (
        "No ATT&CK mapping for this run (run assay intel update --source capec --source attack)"
    )
    client, _ = make_client(make_repo(tmp_path))
    assert "renderAttackMap" in client.get("/static/attackmap-view.js").text


def test_c11_the_view_in_node() -> None:
    run_node("attackmap.test.mjs", ".")


# ---- criterion 12


def test_c12_the_report_has_the_matrix_section(tmp_path: Path) -> None:
    doc = document([mapped(1, T1190), mapped(2, T1190), mapped(3, T1059)])
    data = build_report_data(doc, tmp_path / "findings.json")
    assert data["attack"]["tactics"][0]["techniques"] == [
        {"id": "T1190", "name": "Exploit Public-Facing Application", "count": 2}
    ]
    html = render_html(data)
    assert "attackSection" in html and "T1190" in html
    assert UI["en"]["atk_title"] and UI["pt-BR"]["atk_t_initial-access"] == "Acesso inicial"


def test_c12_no_section_without_the_field(tmp_path: Path) -> None:
    data = build_report_data(document([finding(1)]), tmp_path / "findings.json")
    assert "attack" not in data


# review fix pass ------------------------------------------------------------------------------


def test_an_unknown_tactic_sorts_after_impact_and_is_title_cased() -> None:
    new = {"id": "T1999", "name": "New", "tactics": ["brand-new"]}
    got = matrix.build_matrix(
        [mapped(1, new), mapped(2, T1190), mapped(3, {**T1190, "tactics": ["impact"]})]
    )
    assert [x["tactic"] for x in got["tactics"]] == ["initial-access", "impact", "brand-new"]
    assert got["tactics"][-1]["name"] == "Brand-new" or got["tactics"][-1]["name"] == "Brand New"
    assert build.tactic_name("brand-new") == got["tactics"][-1]["name"]


def test_the_matrix_says_why_findings_are_unmapped() -> None:
    plain = finding(9, references={"cve": None, "cwe": ["CWE-79"]})
    text = matrix.render(matrix.build_matrix([mapped(1, T1190), plain]))
    assert "unmapped: 1" in text
    assert "1 unmapped: findings with a CWE that MITRE does not link to ATT&CK" in text
    quiet = matrix.render(matrix.build_matrix([mapped(1, T1190)]))
    assert "does not link" not in quiet


def test_the_report_and_view_carry_the_unmapped_hint(tmp_path: Path) -> None:
    for table in (UI, WEB_UI):
        for lang in ("en", "pt-BR"):
            key = "atk_unmapped_hint" if table is UI else "attackview_unmapped_hint"
            assert "{n}" in table[lang][key]
    assert "attackview_unmapped_hint" in Path("src/assay/web/static/attackmap-view.js").read_text()
    assert "atk_unmapped_hint" in Path("src/assay/report/assets/report.js").read_text()
