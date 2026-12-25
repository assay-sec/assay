"""html-report S1: `assay report` (checks C1-C12, C24, C25). Written from the checks, no network."""

from __future__ import annotations

import io
import json
import re
from pathlib import Path
from typing import Any

from typer.testing import CliRunner

from assay.cli import app
from assay.report.data import build_report_data
from assay.report.groups import MAX_OCCURRENCES, build_groups, counts, filter_groups, group_key
from assay.report.render import embed_json
from assay.report.run import run_report

XSS = "<img src=x onerror=alert(1)>"


def fid(n: int) -> str:
    return f"{n:016x}"


def finding(n: int, kind: str = "sast", severity: str = "high", **kw: Any) -> dict[str, Any]:
    default_tool = {"sca": "trivy", "image": "trivy", "iac": "trivy", "secret": "gitleaks"}
    tool = kw.pop("tool", default_tool.get(kind, "semgrep"))
    rule = kw.pop("rule_id", "rule.x")
    base: dict[str, Any] = {
        "id": fid(n),
        "kind": kind,
        "severity": severity,
        "state": "needs_validation",
        "title": f"title {n}",
        "rule_id": rule,
        "sources": [{"tool": tool, "rule_id": rule}],
        "location": {"path": f"src/f{n}.py", "line": n},
        "references": {"cve": None, "cwe": []},
    }
    base.update(kw)
    return base


def doc(findings: list[dict[str, Any]], coverage: list[dict[str, Any]] | None = None):
    return {
        "schema_version": 1,
        "run": {
            "assay_version": "0.1.0",
            "started_at": "2026-11-19T10:00:00+00:00",
            "finished_at": "2026-11-19T10:05:00+00:00",
            "exit_code": 1,
            "exit_reason": "gate failed: 2 finding(s) at or above high",
        },
        "target": {"source": "/work/app", "commit": "abc1234def", "ref": None},
        "tools": [{"name": "semgrep", "version": "1"}],
        "findings": findings,
        "coverage": coverage
        if coverage is not None
        else [{"tool": "semgrep", "kind": "sast", "status": "ran", "reason": None}],
    }


def write(tmp_path: Path, document: dict[str, Any]) -> Path:
    path = tmp_path / "findings.json"
    path.write_text(json.dumps(document), encoding="utf-8")
    return path


def report(tmp_path: Path, document: dict[str, Any], **kw: Any) -> tuple[int, str, str, str]:
    path = write(tmp_path, document)
    out, err = io.StringIO(), io.StringIO()
    code = run_report(path, kw.pop("out", None), stdout=out, stderr=err, **kw)
    html = (tmp_path / "report.html").read_text(encoding="utf-8") if code == 0 else ""
    return code, out.getvalue(), err.getvalue(), html


def data_of(html: str) -> dict[str, Any]:
    m = re.search(r'<script id="data" type="application/json">(.*?)</script>', html, re.S)
    assert m
    return json.loads(m.group(1))


def test_c1_writes_report_beside_findings_and_prints_the_path(tmp_path: Path) -> None:
    code, out, _, html = report(tmp_path, doc([finding(1)]))
    assert code == 0
    assert out.strip() == f"report: {tmp_path / 'report.html'}"
    assert html.startswith("<!doctype html>")
    elsewhere = tmp_path / "sub" / "r.html"
    path = write(tmp_path, doc([finding(1)]))
    result = CliRunner().invoke(app, ["report", str(path), "--out", str(elsewhere)])
    assert result.exit_code == 0
    assert elsewhere.is_file()
    assert str(elsewhere) in result.output


def test_c2_invalid_inputs_exit_2_and_write_nothing(tmp_path: Path) -> None:
    out, err = io.StringIO(), io.StringIO()
    assert run_report(tmp_path / "missing.json", None, stdout=out, stderr=err) == 2
    assert err.getvalue().count("\n") == 1
    bad = tmp_path / "bad.json"
    bad.write_text("{not json")
    err = io.StringIO()
    assert run_report(bad, None, stdout=out, stderr=err) == 2
    assert err.getvalue().count("\n") == 1
    invalid = tmp_path / "invalid.json"
    invalid.write_text(json.dumps({"schema_version": 1}))
    err = io.StringIO()
    assert run_report(invalid, None, stdout=out, stderr=err) == 2
    assert err.getvalue().count("\n") == 1 and "findings.v1" in err.getvalue()
    assert not (tmp_path / "report.html").exists()


def test_c3_no_external_resource(tmp_path: Path) -> None:
    findings = [
        finding(1, "dast", location={"method": "GET", "url": "http://x:1/a"}),
        finding(2, "iac", title="see https://evil.example/x"),
    ]
    _, _, _, html = report(tmp_path, doc(findings))
    assert not re.search(r"""(src|href)\s*=\s*["']?https?://""", html)
    assert not re.search(r"""url\(\s*["']?(https?:)?//""", html)
    assert "<link" not in html and not re.search(r"<script[^>]*\ssrc=", html)
    assert "@import" not in html


def test_c4_header_and_counts(tmp_path: Path) -> None:
    sevs = ["critical", "high", "high", "medium", "low", "info", "info"]
    findings = [finding(i + 1, "sast", s) for i, s in enumerate(sevs)]
    findings[3]["kind"] = "iac"
    findings[3]["sources"] = [{"tool": "trivy", "rule_id": "DS-1"}]
    _, _, _, html = report(tmp_path, doc(findings))
    d = data_of(html)
    assert d["header"] == {
        "target": "/work/app",
        "commit": "abc1234def",
        "ref": None,
        "date": "2026-11-19T10:05:00+00:00",
        "exit_code": 1,
        "exit_reason": "gate failed: 2 finding(s) at or above high",
    }
    assert d["counts"]["severity"] == {"critical": 1, "high": 2, "medium": 1, "low": 1, "info": 2}
    assert list(d["counts"]["kind"]) == [
        "sca",
        "secret",
        "sast",
        "iac",
        "image",
        "dast",
        "supply-chain",
        "agent-config",
        "license",  # added by F6: licences are their own kind
    ]
    assert d["counts"]["kind"]["sast"] == 6 and d["counts"]["kind"]["iac"] == 1
    assert sum(d["counts"]["kind"].values()) == d["counts"]["total"] == 7
    assert sum(d["counts"]["severity"].values()) == 7
    assert counts([])["total"] == 0


def test_c5_coverage_rows(tmp_path: Path) -> None:
    cov = [
        {"tool": "semgrep", "kind": "sast", "status": "ran", "reason": None},
        {"tool": "zap", "kind": "dast", "status": "skipped", "reason": "no recipe"},
        {"tool": "codeql", "kind": "sast", "status": "failed", "reason": "timeout"},
    ]
    _, _, _, html = report(tmp_path, doc([finding(1)], cov))
    rows = [(c["tool"], c["kind"], c["status"], c["reason"]) for c in data_of(html)["coverage"]]
    assert rows == [
        ("semgrep", "sast", "ran", None),
        ("zap", "dast", "skipped", "no recipe"),
        ("codeql", "sast", "failed", "timeout"),
    ]


def make_groups() -> list[dict[str, Any]]:
    return build_groups(
        [
            finding(1, "sast", "critical", title="eval use", rule_id="r.eval"),
            finding(2, "sast", "low", title="print", rule_id="r.print"),
            finding(3, "iac", "high", title="root user", rule_id="DS-2"),
            finding(4, "secret", "medium", title="Secret: key", rule_id="generic"),
        ]
    )


def test_c6_filters_keep_only_matches_and_counts_follow() -> None:
    groups = make_groups()
    assert [g["severity"] for g in filter_groups(groups, severity="high")] == ["high"]
    assert len(filter_groups(groups, severity="info")) == 0
    assert {g["kind"] for g in filter_groups(groups, kind="sast")} == {"sast"}
    assert len(filter_groups(groups, kind="sast")) == 2
    assert len(filter_groups(groups, tool="gitleaks")) == 1
    assert len(filter_groups(groups, tool="nope")) == 0
    assert [g["title"] for g in filter_groups(groups, text="ROOT")] == ["root user"]
    assert len(filter_groups(groups, text="zzz")) == 0
    # a search that matches one occurrence's file narrows the group and its count
    many = build_groups([finding(i, "sast", "high") for i in range(1, 6)])
    narrowed = filter_groups(many, text="f3.py")
    assert narrowed[0]["count"] == 1 and len(narrowed[0]["occurrences"]) == 1
    assert many[0]["count"] == 5


def test_c7_grouping_and_order() -> None:
    findings = [finding(i, "sast", "medium", rule_id="py.rule") for i in range(1, 41)]
    groups = build_groups(findings)
    assert len(groups) == 1 and groups[0]["count"] == 40
    lodash = [
        finding(
            100 + i,
            "sca",
            "high",
            title=f"CVE {i}",
            rule_id=f"CVE-2020-{i}",
            location={
                "path": "package-lock.json",
                "package": "lodash",
                "installed_version": "4.17.15",
                "fixed_version": "4.17.21",
            },
        )
        for i in range(3)
    ]
    assert len(build_groups(lodash)) == 1
    # order: highest severity, then more findings, then key (stable tie)
    mixed = [
        finding(200, "sast", "low", rule_id="a"),
        finding(201, "sast", "high", rule_id="b"),
        finding(202, "sast", "high", rule_id="c"),
        finding(203, "sast", "high", rule_id="c"),
        finding(204, "sast", "critical", rule_id="z"),
        finding(205, "sast", "high", rule_id="a2"),
    ]
    order = [(g["severity"], g["rule_id"], g["count"]) for g in build_groups(mixed)]
    assert order == [
        ("critical", "z", 1),
        ("high", "c", 2),
        ("high", "a2", 1),
        ("high", "b", 1),
        ("low", "a", 1),
    ]
    assert order == [
        (g["severity"], g["rule_id"], g["count"]) for g in build_groups(list(reversed(mixed)))
    ]


def sca(n: int, fixed: str | None, **kw: Any) -> dict[str, Any]:
    return finding(
        n,
        "sca",
        "high",
        rule_id="CVE-1",
        location={
            "path": "package-lock.json",
            "package": "lodash",
            "installed_version": "4.17.15",
            "fixed_version": fixed,
        },
        references={"cve": "CVE-1", "cwe": [], **kw},
    )


def test_c8_deterministic_fix() -> None:
    assert build_groups([sca(1, "4.17.19")])[0]["fix"]["text"] == (
        "upgrade lodash from 4.17.15 to 4.17.19"
    )
    no_fix = build_groups([sca(2, None, advisory="https://github.com/advisories/GHSA-1")])[0]["fix"]
    assert no_fix["text"].startswith("no fixed version published; see ")
    assert "GHSA-1" in no_fix["text"]
    image = finding(
        3,
        "image",
        location={
            "image": "app:1",
            "package": "certifi",
            "installed_version": "1",
            "fixed_version": "2",
        },
    )
    assert build_groups([image])[0]["fix"]["text"] == "upgrade certifi from 1 to 2"


def test_c9_title_is_text_never_markup(tmp_path: Path) -> None:
    findings = [finding(1, title=XSS), finding(2, title="</script><!-- x", rule_id="r2")]
    _, _, _, html = report(tmp_path, doc(findings))
    assert XSS not in html and "<img" not in html
    assert html.count("</script>") == 2 and html.count("<!--") == 0
    assert data_of(html)["groups"][0]["title"] in (XSS, "</script><!-- x")
    titles = {g["title"] for g in data_of(html)["groups"]}
    assert titles == {XSS, "</script><!-- x"}
    page_js = html.split("<script>")[-1]
    for sink in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval("):
        assert sink not in page_js
    assert "textContent" in page_js
    assert embed_json({"a": "<>&"}) == '{"a":"\\u003c\\u003e\\u0026"}'


def test_c10_secret_value_never_in_html(tmp_path: Path) -> None:
    from assay.redact import Redactor

    secret = "AKIAIOSFODNN7EXAMPLE1234"
    findings = [finding(1, "secret", evidence=f"key={secret}", title=f"Secret {secret}")]
    path = write(tmp_path, doc(findings))
    d = build_report_data(json.loads(path.read_text()), path, redactor=Redactor([secret]))
    text = json.dumps(d)
    assert secret not in text and "[REDACTED]" in text
    # a query-string token in a URL is masked too
    dast = finding(2, "dast", location={"method": "GET", "url": "http://t/a?token=abcdef123456"})
    d2 = build_report_data(doc([dast]), path)
    assert "abcdef123456" not in json.dumps(d2)


def test_c11_poc_and_triage_are_shown(tmp_path: Path) -> None:
    (tmp_path / "findings.run" / "hunt" / "pocs").mkdir(parents=True)
    (tmp_path / "findings.run" / "hunt" / "pocs" / f"{fid(7)}.sh").write_text("curl -s $URL/x\n")
    hunter = finding(
        7,
        "dast",
        sources=[{"tool": "hunter", "rule_id": None}],
        rule_id=None,
        location={"method": "GET", "url": "/x"},
        references={"cve": None, "cwe": ["CWE-89"]},
        poc={"path": f"findings.run/hunt/pocs/{fid(7)}.sh", "replayed": True},
    )
    sc = finding(
        8,
        "supply-chain",
        sources=[{"tool": "supply-chain", "rule_id": "install-script"}],
        triage={
            "verdict": "likely_malicious",
            "reasoning": "reads ~/.npmrc",
            "sources": ["steal.js"],
            "model": "m",
        },
        location={"package": "evil", "version": "1"},
        references={"cve": None, "cwe": [], "signal": "install-script"},
    )
    _, _, _, html = report(tmp_path, doc([hunter, sc]))
    occ = {o["id"]: o for g in data_of(html)["groups"] for o in g["occurrences"]}
    assert occ[fid(7)]["poc"]["path"].endswith(f"{fid(7)}.sh")
    assert occ[fid(7)]["poc"]["content"] == "curl -s $URL/x\n"
    assert occ[fid(8)]["triage"]["verdict"] == "likely_malicious"
    assert occ[fid(8)]["triage"]["sources"] == ["steal.js"]
    # a PoC path that escapes the folder is not read
    hunter["poc"]["path"] = "../../etc/passwd"
    _, _, _, html2 = report(tmp_path, doc([hunter]))
    o = data_of(html2)["groups"][0]["occurrences"][0]
    assert o["poc"]["content"] is None


def test_c12_theme_and_narrow_layout(tmp_path: Path) -> None:
    _, _, _, html = report(tmp_path, doc([finding(1)]))
    assert "prefers-color-scheme:dark" in html.replace(" ", "")
    assert "data-theme" in html and "matchMedia" in html
    assert 'name="viewport" content="width=device-width, initial-scale=1"' in html
    assert "overflow-x:auto" in html and "overflow-wrap:anywhere" in html
    widths = [int(w) for w in re.findall(r"(?<![-\w])width:(\d+)px", html)]
    assert all(w <= 375 for w in widths)


def test_c24_group_key_per_kind() -> None:
    assert group_key(sca(1, "4.17.21")) == "sca|lodash|4.17.15|4.17.21"
    image = finding(
        2, "image", location={"package": "p", "installed_version": "1", "fixed_version": None}
    )
    assert group_key(image) == "image|p|1|"
    assert group_key(finding(3, "secret", rule_id="aws")) == "secret|aws"
    assert group_key(finding(4, "sast", rule_id="r")) == "sast|r"
    assert group_key(finding(5, "iac", rule_id="DS-1")) == "iac|DS-1"
    assert group_key(finding(6, "dast", rule_id="10055")) == "dast|10055"
    signal = finding(7, "supply-chain", references={"cve": None, "cwe": [], "signal": "s1"})
    assert group_key(signal) == "supply-chain|s1"
    advisory = finding(8, "supply-chain", references={"cve": None, "cwe": [], "advisory": "MAL-1"})
    assert group_key(advisory) == "supply-chain|MAL-1"
    hunter = finding(
        9,
        "dast",
        sources=[{"tool": "hunter", "rule_id": None}],
        location={"method": "GET", "url": "/a", "line": 4},
        references={"cve": None, "cwe": ["CWE-89"]},
    )
    assert group_key(hunter) == "dast|CWE-89|/a"
    # a different tool or CWE stays in the same group for sast
    other = finding(
        10, "sast", rule_id="r", tool="codeql", references={"cve": None, "cwe": ["CWE-1"]}
    )
    assert group_key(other) == group_key(finding(4, "sast", rule_id="r"))


def test_c25_at_most_50_occurrences_then_more() -> None:
    findings = [finding(i, "sast", "high") for i in range(1, 121)]
    g = build_groups(findings)[0]
    assert g["count"] == 120
    assert len(g["occurrences"]) == MAX_OCCURRENCES == 50
    assert len(g["extra"]) == 70
    assert {o["id"] for o in g["occurrences"] + g["extra"]} == {fid(i) for i in range(1, 121)}
