"""cve-enrichment S2 (criteria 26-32): the readers show the intel block and never change a count.
The documents come from a real `scan --intel` over the seeded vulndb."""

from __future__ import annotations

import json
import socket
from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest

from assay.insight.finding import build_finding_detail, render_finding
from assay.insight.overview import build_overview
from assay.intel import view
from assay.model import Source
from assay.pr_comment import build as pr_build
from assay.pr_comment import render as pr_render
from assay.report.data import build_report_data
from assay.sarif import to_sarif
from tests import intel_support as sup
from tests.intel_support import NOW, scan, seed
from tests.js_support import run_node
from tests.test_s8_sarif import validate_sarif


@pytest.fixture(autouse=True)
def _no_sockets(monkeypatch: pytest.MonkeyPatch) -> None:
    def refuse(*_a: Any, **_k: Any) -> Any:
        raise AssertionError("socket used by an offline test")

    monkeypatch.setattr(socket, "create_connection", refuse)
    monkeypatch.setattr(socket.socket, "connect", refuse)


def make_doc(tmp_path: Path, when: Any = NOW, extra: list | None = None) -> tuple[dict, Path]:
    seed()
    repo = tmp_path / "repo"
    repo.mkdir(exist_ok=True)
    github = sup.supply(3)
    github.sources = [Source("github", sup.GHSA)]
    findings = [sup.sca(1), sup.supply(2), github, *(extra or [])]
    _, doc = scan(repo, findings, intel=True, now=when)
    return doc, repo / "findings.json"


def data_for(doc: dict, path: Path) -> dict:
    return build_report_data(doc, path)


def occ(data: dict, n: int) -> dict:
    for g in data["groups"]:
        for o in g["occurrences"] + g["extra"]:
            if o["id"] == f"{n:016x}":
                return o
    raise AssertionError(n)


# criterion 26 --------------------------------------------------------------------------------


def test_report_card_data_has_canonical_kev_epss_cvss_fix_and_affected(tmp_path: Path) -> None:
    doc, path = make_doc(tmp_path)
    block = occ(data_for(doc, path), 1)["intel"]
    assert block["canonical"] == "CVE-2021-44228"
    assert block["kev"] == {
        "listed": True,
        "added": "2021-12-10",
        "due": "2021-12-24",
        "ransomware": "known",
    }
    assert block["epss"]["score"] == 0.94358
    assert block["cvss"][0]["score"] == 10.0
    assert block["fixed_in"][0]["versions"] == ["2.3.1", "2.12.2", "2.15.0"]
    assert block["affected_check"] == "yes"
    assert block["as_of"] == "2026-11-21"
    assert {link["url"] for link in block["links"]} >= {
        "https://nvd.nist.gov/vuln/detail/CVE-2021-44228"
    }


def test_report_card_stale_status_carries_the_age(tmp_path: Path) -> None:
    doc, path = make_doc(tmp_path)
    for f in doc["findings"]:
        f["intel"]["status"] = "offline_stale"
        f["intel"]["as_of"] = (NOW - timedelta(days=9)).date().isoformat()
    doc["run"]["finished_at"] = NOW.isoformat()
    block = occ(data_for(doc, path), 1)["intel"]
    assert block["age_days"] == 9


def test_report_card_text_is_data_and_links_come_from_ids_only(tmp_path: Path) -> None:
    doc, path = make_doc(tmp_path)
    block = next(f for f in doc["findings"] if f["id"] == f"{1:016x}")["intel"]
    block["summary"] = "<img src=x onerror=alert(1)>"
    block["links"] = [{"kind": "nvd", "id": "CVE-2021-44228", "url": "http://evil.example/x"}]
    block["aliases"].append("javascript:alert(1)")
    shown = occ(data_for(doc, path), 1)["intel"]
    assert shown["summary"] == "<img src=x onerror=alert(1)>"  # text; the page sets textContent
    assert all(link["url"].startswith("https://") for link in shown["links"])
    assert "evil.example" not in json.dumps(shown)
    assert "javascript" not in json.dumps(shown)


def test_report_html_embeds_no_raw_markup_from_a_summary(tmp_path: Path) -> None:
    from assay.report.render import render_html

    doc, path = make_doc(tmp_path)
    next(f for f in doc["findings"] if f["id"] == f"{1:016x}")["intel"]["summary"] = (
        "</script><img src=x onerror=alert(1)>"
    )
    html = render_html(data_for(doc, path))
    assert "<img src=x" not in html


def test_report_script_renders_the_card_with_text_nodes() -> None:
    run_node("intel.test.mjs", "report intel")


# criterion 27 --------------------------------------------------------------------------------


def test_report_same_advisory_row_names_three_sources_and_counts_stay(tmp_path: Path) -> None:
    doc, path = make_doc(tmp_path)
    data = data_for(doc, path)
    rows = data["same_advisory"]
    assert len(rows) == 1
    assert rows[0]["canonical"] == "CVE-2021-44228"
    assert (rows[0]["package"], rows[0]["version"]) == (sup.LOG4J, "2.14.1")
    assert sorted(rows[0]["tools"]) == ["github", "supply-chain", "trivy"]
    assert sorted(f["severity"] for f in rows[0]["findings"]) == ["critical", "critical", "low"]
    assert data["counts"]["total"] == 3
    run_node("intel.test.mjs", "report same-advisory")


# criterion 28 --------------------------------------------------------------------------------


def test_web_payload_carries_the_closed_view_with_rebuilt_links(tmp_path: Path) -> None:
    doc, path = make_doc(tmp_path)
    doc["findings"][0]["intel"]["links"] = [
        {"kind": "nvd", "id": "CVE-2021-44228", "url": "javascript:alert(1)"}
    ]
    path.write_text(json.dumps(doc), encoding="utf-8")
    detail = build_finding_detail(tmp_path / "repo", path, f"{1:016x}")
    links = detail["finding"]["intel"]["links"]
    assert links and all(link["url"].startswith("https://") for link in links)
    assert detail["finding"]["intel"]["age_days"] == 0


def test_web_page_renders_with_textcontent_and_checks_links() -> None:
    run_node("intel.test.mjs", "finding page model")


def test_web_page_source_never_uses_innerhtml_for_intel() -> None:
    source = (Path(__file__).parent.parent / "src/assay/web/static/finding-page.js").read_text()
    assert "innerHTML" not in source


# criterion 29 --------------------------------------------------------------------------------


def sast_doc() -> dict:
    return {
        "schema_version": 1,
        "run": {"assay_version": "0.1.0", "exit_code": 0, "exit_reason": "x"},
        "target": {"source": "/repo", "commit": None},
        "tools": [],
        "coverage": [],
        "findings": [
            {
                "id": "a" * 16,
                "kind": "sast",
                "severity": "high",
                "state": "confirmed",
                "title": "xss",
                "rule_id": "r.xss",
                "sources": [{"tool": "semgrep", "rule_id": "r"}],
                "location": {"path": "a.js", "line": 3},
                "references": {"cve": None, "cwe": ["CWE-79"]},
                "intel": {
                    "v": 1,
                    "status": "found",
                    "as_of": "2026-11-21",
                    "canonical": "CWE-79",
                    "ids": {"cwe": ["CWE-79"]},
                    "aliases": [],
                    "cvss": [],
                    "kev": None,
                    "epss": None,
                    "fixed_in": [],
                    "affected_check": "unknown",
                    "cwe_names": {"CWE-79": "Improper Neutralization of Input"},
                    "same_as": [],
                    "sources": [],
                },
            }
        ],
    }


def test_sarif_maps_taxonomy_taxa_help_uri_and_leaves_security_severity(tmp_path: Path) -> None:
    sarif = to_sarif(sast_doc())
    validate_sarif(sarif)
    run = sarif["runs"][0]
    assert run["taxonomies"][0]["taxa"][0]["id"] == "CWE-79"
    assert run["taxonomies"][0]["taxa"][0]["name"] == "Improper Neutralization of Input"
    assert run["results"][0]["taxa"][0]["id"] == "CWE-79"
    assert run["results"][0]["taxa"][0]["toolComponent"] == {"name": "CWE"}
    assert run["results"][0]["properties"]["security-severity"] == "8.0"

    doc, _ = make_doc(tmp_path)
    sarif = to_sarif(doc)
    validate_sarif(sarif)
    rule = next(r for r in sarif["runs"][0]["tool"]["driver"]["rules"] if r["id"] == sup.GHSA)
    assert rule["helpUri"] == "https://nvd.nist.gov/vuln/detail/CVE-2021-44228"
    assert rule["properties"]["security-severity"] == "9.5"
    props = sarif["runs"][0]["results"][0]["properties"]["intel"]
    assert props["canonical"] == "CVE-2021-44228" and props["kev"] is True
    assert props["epss"] == 0.94358 and props["cvss"][0]["score"] == 10.0


def test_sarif_without_intel_is_unchanged(tmp_path: Path) -> None:
    doc, _ = make_doc(tmp_path)
    plain = json.loads(json.dumps(doc))
    for f in plain["findings"]:
        f.pop("intel")
    run = to_sarif(plain)["runs"][0]
    assert "taxonomies" not in run
    assert all("helpUri" not in r for r in run["tool"]["driver"]["rules"])
    assert all("intel" not in r["properties"] and "taxa" not in r for r in run["results"])


def test_sarif_help_uri_by_canonical_kind() -> None:
    doc = sast_doc()
    for canonical, uri in (
        ("GHSA-jfh8-c2jp-5v3q", "https://github.com/advisories/GHSA-jfh8-c2jp-5v3q"),
        ("MAL-2024-1", "https://osv.dev/vulnerability/MAL-2024-1"),
    ):
        doc["findings"][0]["intel"]["canonical"] = canonical
        rule = to_sarif(doc)["runs"][0]["tool"]["driver"]["rules"][0]
        assert rule["helpUri"] == uri


# criterion 30 --------------------------------------------------------------------------------


def test_pr_comment_line_has_the_fields_present_and_a_link(tmp_path: Path) -> None:
    doc, _ = make_doc(tmp_path)
    text = pr_render(pr_build("r1", doc))
    assert (
        "  - [CVE-2021-44228](https://nvd.nist.gov/vuln/detail/CVE-2021-44228): "
        "KEV | EPSS 94% | CVSS 10.0 | fix 2.3.1, 2.12.2, 2.15.0" in text
    )
    doc["findings"][0]["intel"]["kev"] = None
    assert "[CVE-2021-44228](https://nvd.nist.gov/vuln/detail/CVE-2021-44228): EPSS" in pr_render(
        pr_build("r1", doc)
    )


def test_pr_comment_without_intel_is_unchanged_and_order_is_kept(tmp_path: Path) -> None:
    doc, _ = make_doc(tmp_path)
    plain = json.loads(json.dumps(doc))
    for f in plain["findings"]:
        f.pop("intel")
    a, b = pr_build("r1", plain), pr_build("r1", doc)
    assert "CVE-2021-44228" not in pr_render(a)
    strip = lambda m: [i["id"] for i in m["top"]]  # noqa: E731
    assert strip(a) == strip(b)
    assert [i["id"] for i in a["new"]] == [i["id"] for i in b["new"]]


def test_pr_comment_drops_the_intel_line_first(tmp_path: Path) -> None:
    doc, _ = make_doc(tmp_path)
    full = pr_render(pr_build("r1", doc))
    plain = json.loads(json.dumps(doc))
    for f in plain["findings"]:
        f.pop("intel")
    size = len(pr_render(pr_build("r1", plain)))
    fitted = pr_build(
        "r1",
        doc,  # the short `(KEV, EPSS 0.61)` of a line stays, so a little more than without intel
        max_chars=max(size + 100, 1000) if size + 100 < len(full) else len(full) - 1,
    )
    text = pr_render(fitted)
    assert "KEV |" not in text and "Truncated" not in text
    assert fitted["truncated"] is False


# criterion 31 --------------------------------------------------------------------------------


def test_overview_top_entries_carry_intel_without_reordering(tmp_path: Path) -> None:
    doc, path = make_doc(tmp_path)
    path.write_text(json.dumps(doc), encoding="utf-8")
    top = build_overview(tmp_path / "repo", path)["top"]
    withs = [t for t in top if "intel" in t]
    assert withs[0]["intel"] == {
        "canonical": "CVE-2021-44228",
        "kev": True,
        "epss": 0.94358,
        "cvss_max": 10.0,
    }
    plain = json.loads(json.dumps(doc))
    for f in plain["findings"]:
        f.pop("intel")
    path.write_text(json.dumps(plain), encoding="utf-8")
    base = build_overview(tmp_path / "repo", path)["top"]
    assert [t["id"] for t in base] == [t["id"] for t in top]
    assert all("intel" not in t for t in base)


# criterion 32 --------------------------------------------------------------------------------


def test_advisory_fields_stay_beside_the_block(tmp_path: Path) -> None:
    doc, path = make_doc(tmp_path)
    supply = next(f for f in doc["findings"] if f["id"] == f"{2:016x}")
    assert supply["references"]["advisory"] == sup.GHSA
    assert supply["references"]["advisory_published"]
    assert to_sarif(doc)["runs"][0]["results"][1]["properties"]["advisory"] == sup.GHSA
    detail = build_finding_detail(tmp_path / "repo", path, f"{2:016x}")
    assert detail["finding"]["references"]["advisory"] == sup.GHSA
    assert "intel" in detail["finding"]
    assert "advisory: CVE-2021-44228" in render_finding(detail)


def test_view_drops_a_bad_block_and_keeps_closed_fields_only() -> None:
    assert view.safe({"v": 2}) is None
    assert view.safe({"v": 1, "canonical": "javascript:1"}) is None
    out = view.safe({"v": 1, "canonical": "CVE-2021-44228", "extra": "x", "kev": {"listed": "yes"}})
    assert out is not None and "extra" not in out and out["kev"] is None


def test_findings_schema_accepts_the_annotated_document(tmp_path: Path) -> None:
    from assay.output import validate

    doc, _ = make_doc(tmp_path)
    validate(doc)


def test_official_link_is_the_only_script_that_writes_a_link() -> None:
    from tests.js_support import ALLOWED_HREF_WRITE, OFFICIAL_LINK_FILE

    static = Path(__file__).parent.parent / "src/assay/web/static"
    run_node("intel.test.mjs", "official link")
    text = (static / OFFICIAL_LINK_FILE).read_text()
    from tests.js_support import ALLOWED_ANCHOR

    assert text.count(".href =") == 1 and ALLOWED_HREF_WRITE in text
    assert text.count("createElement('a')") == 1 and ALLOWED_ANCHOR in text
    assert text.index("isOfficialUrl(link.url)") < text.index(ALLOWED_HREF_WRITE.strip())
    for path in static.glob("*.js"):
        if path.name != OFFICIAL_LINK_FILE:
            assert ".href =" not in path.read_text(), path.name
