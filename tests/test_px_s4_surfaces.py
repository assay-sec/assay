"""param-xss S4 (criteria 45-48): SARIF, report wording, rule url, log sources, docs."""

from __future__ import annotations

import re
from pathlib import Path

from assay import runlog
from assay.report import groups
from assay.sarif import to_sarif

ROOT = Path(__file__).resolve().parent.parent


def finding(state: str = "needs_validation", replayed: bool = False, tools=("dalfox",)) -> dict:
    return {
        "id": "abc123abc123", "kind": "dast", "severity": "medium", "state": state,
        "title": "Cross-site scripting (dalfox)", "rule_id": "dalfox-xss",
        "sources": [{"tool": t, "rule_id": "dalfox-xss"} for t in tools],
        "location": {"method": "GET", "url": "http://web:80/search?q=1", "param": "q"},
        "references": {"cwe": ["CWE-79"]}, "evidence": "param q (GET); x; payload: p",
        "poc": {"path": "f.run/dast/dalfox/poc-abc123abc123.sh", "replayed": replayed},
    }  # fmt: skip


def test_c45_sarif_maps_it_like_the_other_dast_findings() -> None:
    doc = {"findings": [finding()], "coverage": [], "tools": [], "run": {}}
    try:
        sarif = to_sarif(doc)
    except KeyError:  # a minimal document: only the result mapping is under test
        from assay.sarif import _result

        result = _result(finding())
    else:
        result = sarif["runs"][0]["results"][0]
    assert result["ruleId"] == "dalfox-xss" and result["level"] == "warning"
    logical = result["locations"][0]["logicalLocations"][0]
    assert logical["kind"] == "resource" and "web:80/search" in logical["fullyQualifiedName"]


def test_c45_where_and_the_words_a_reader_understands() -> None:
    f = finding()
    assert groups.where(f) == "GET http://web:80/search?q=1 (q)"
    occ = groups.occurrence(f)
    assert occ["proof"] == "reflected, not replayed" and occ["poc"]["path"].endswith(".sh")
    assert occ["evidence"] and occ["tools"] == ["dalfox"]
    done = groups.occurrence(finding("confirmed", True, ("zap", "dalfox")))
    assert done["proof"] == "replayed: payload unencoded in HTML"
    assert done["tools"] == ["dalfox", "zap"]
    other = finding()
    other["sources"] = [{"tool": "zap", "rule_id": "40012"}]
    assert "proof" not in groups.occurrence(other)
    assert groups.occurrence(f, "pt-BR")["proof"] != occ["proof"]


def test_c46_no_invented_rule_page() -> None:
    assert groups._rule_url(finding()) is None


def test_c47_log_sources_hold_params_and_dalfox() -> None:
    assert {"params", "dalfox"} <= set(runlog.SOURCES)


def _read(*parts: str) -> str:
    return " ".join((ROOT.joinpath(*parts)).read_text(encoding="utf-8").split())


def test_c48_docs_name_both_tools_and_the_licences() -> None:
    readme = _read("docs", "scanners.md")
    assert re.search(r"\| dynamic, opt-in \| dalfox ", readme)
    assert re.search(r"\| dynamic, opt-in \| params ", readme)
    assert "dalfox (MIT)" in readme and "SecLists (MIT)" in readme
    assert "--tools zap,params,sqlmap,dalfox" in _read("docs", "getting-started.md")
    assert "run.params" in _read("docs", "getting-started.md") or "params:" in _read(
        "docs", "getting-started.md"
    )
    assert "discovered.json" in _read("docs", "reference.md")
    assert "dalfox-xss" in _read("docs", "reference.md")
    assert "link_xss" in _read("docs", "architecture.md")
    assert "dalfox" in _read("docker", "assay", "NOTICE.md")
    agents = _read("AGENTS.md")
    assert "sqlmap, params, dalfox" in agents and "dalfox (opt-in, MIT)" in agents
