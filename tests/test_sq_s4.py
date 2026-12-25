"""sqlmap-dast S4 (criteria 31-34): the finding shows where a ZAP one does, and the docs say what
the tool does and does not do."""

from __future__ import annotations

import json
import re
from pathlib import Path

from assay import runlog
from assay.report.data import build_report_data
from assay.report.groups import _rule_url, where
from assay.report.render import render_html
from assay.sarif import to_sarif
from tests.test_s5_dynamic import FakeClock
from tests.test_sq_s2 import INJECTABLE, TOOLS, SqlmapDocker, _scan

ROOT = Path(__file__).parents[1]


def _document(sq_recipe: Path, tmp_path: Path) -> tuple[dict, Path]:
    docker = SqlmapDocker(answers={"/search": INJECTABLE}, clock=FakeClock())
    doc, _ = _scan(sq_recipe, tmp_path, docker, tools=TOOLS)
    (finding,) = [f for f in doc["findings"] if f["sources"][0]["tool"] == "sqlmap"]
    return finding, tmp_path / "f.json"


def test_c31_sarif_maps_it_like_the_other_dast_findings(sq_recipe: Path, tmp_path: Path, sq_tree):
    finding, path = _document(sq_recipe, tmp_path)
    sarif = to_sarif(json.loads(path.read_text()))
    result = next(r for r in sarif["runs"][0]["results"] if r["ruleId"] == "sqlmap-sqli")
    assert result["level"] == "error"
    logical = result["locations"][0]["logicalLocations"][0]
    assert logical["kind"] == "resource" and "/search?q=apple" in logical["fullyQualifiedName"]
    assert finding["location"] == {
        "method": "GET",
        "url": "http://web:80/search?q=apple",
        "param": "q",
    }


def test_c31_report_and_where_show_the_request_evidence_and_poc(
    sq_recipe: Path, tmp_path: Path, sq_tree
):
    finding, path = _document(sq_recipe, tmp_path)
    assert where(finding) == "GET http://web:80/search?q=apple (q)"
    data = build_report_data(json.loads(path.read_text()), path)
    occurrences = [o for g in data["groups"] for o in g["occurrences"] if o["id"] == finding["id"]]
    (occ,) = occurrences
    assert occ["poc"]["content"].startswith("#!/bin/sh")
    assert "sqlmap -u 'http://web:80/search?q=apple' -p q --batch" in occ["poc"]["content"]
    assert occ["evidence"].startswith("param q (GET); DBMS SQLite;")
    html = render_html(data)
    assert "sqlmap" in html


def test_c32_no_per_rule_page_is_invented() -> None:
    assert _rule_url({"rule_id": "sqlmap-sqli", "sources": [{"tool": "sqlmap"}]}) is None


def test_c33_the_log_source_exists_and_the_live_view_lists_it() -> None:
    assert "sqlmap" in runlog.SOURCES
    js = (ROOT / "src/assay/web/static/live-view.js").read_text()
    listed = re.search(r"const SOURCES = \[(.*?)\];", js, re.S).group(1)
    assert set(re.findall(r"'([a-z-]+)'", listed)) == set(runlog.SOURCES)


def _read(*parts: str) -> str:
    return ROOT.joinpath(*parts).read_text(encoding="utf-8")


def test_c34_docs_describe_the_tool() -> None:
    readme = _read("docs", "scanners.md")
    assert "sqlmap" in readme and "--tools sqlmap" in readme and "GPL-2.0" in readme
    start = " ".join(_read("docs", "getting-started.md").split())
    for needle in (
        "assay install --tools sqlmap",
        "run.sqlmap",
        "incomplete:",
        "GET query parameters",
        "level 3",
    ):
        assert needle in start, needle
    reference = _read("docs", "reference.md")
    assert "sqlmap-sqli" in reference and "dast/sqlmap" in reference
    architecture = _read("docs", "architecture.md")
    assert "sqlmap_stage" in architecture and "check_argv" in architecture
    assert "sqlmap" in _read("docker", "assay", "NOTICE.md")
    assert "sqlmap" in " ".join(_read("AGENTS.md").split())
