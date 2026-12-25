"""Regression tests for Sprint A finding accuracy, deduplication, priority, and evidence fixes."""

from __future__ import annotations

import json
from pathlib import Path

from assay.attackmap import annotate as attackmap_annotate
from assay.insight import evidence, evidence_tools, priority
from assay.intel import cvss
from assay.merge import link_osv, merge_by_id
from assay.model import Finding, Source
from assay.noise import facts, priors
from assay.tools import sqlmap


def test_link_osv_deduplicates_go_v_prefix_and_pypi_case_and_preserves_aliases() -> None:
    trivy_go = Finding(
        id="trivy-go",
        kind="sca",
        severity="high",
        state="confirmed",
        title="Go vuln",
        rule_id="CVE-2024-1111",
        sources=[Source("trivy", "CVE-2024-1111")],
        location={"path": "go.mod", "package": "golang.org/x/net", "installed_version": "v0.20.0"},
        cve="CVE-2024-1111",
    )
    osv_go = Finding(
        id="osv-go",
        kind="sca",
        severity="high",
        state="confirmed",
        title="Go vuln OSV",
        rule_id="GO-2024-9999",
        sources=[Source("osv", "GO-2024-9999")],
        location={"path": "go.sum", "package": "golang.org/x/net", "installed_version": "0.20.0"},
        cve="CVE-2024-1111",
        references={"aliases": ["GO-2024-9999", "GHSA-aaaa-bbbb-cccc"]},
    )
    trivy_py = Finding(
        id="trivy-py",
        kind="sca",
        severity="high",
        state="confirmed",
        title="PyYAML vuln",
        rule_id="CVE-2024-2222",
        sources=[Source("trivy", "CVE-2024-2222")],
        location={"path": "requirements.txt", "package": "PyYAML", "installed_version": "6.0"},
        cve="CVE-2024-2222",
    )
    osv_py = Finding(
        id="osv-py",
        kind="sca",
        severity="high",
        state="confirmed",
        title="pyyaml OSV",
        rule_id="PYSEC-2024-1",
        sources=[Source("osv", "PYSEC-2024-1")],
        location={"path": "requirements.txt", "package": "pyyaml", "installed_version": "6.0"},
        cve="CVE-2024-2222",
        references={"aliases": ["PYSEC-2024-1"]},
    )
    merged = merge_by_id(link_osv([trivy_go, osv_go, trivy_py, osv_py]))
    assert len(merged) == 2
    by_id = {f.id: f for f in merged}
    assert {s.tool for s in by_id["trivy-go"].sources} == {"trivy", "osv"}
    assert "GHSA-aaaa-bbbb-cccc" in by_id["trivy-go"].references["aliases"]
    assert {s.tool for s in by_id["trivy-py"].sources} == {"trivy", "osv"}


def test_priority_reads_references_cve_and_replayed_hunter_poc() -> None:
    sca_finding = {
        "kind": "sca",
        "severity": "high",
        "state": "confirmed",
        "location": {"package": "foo", "installed_version": "1.0.0"},
        "references": {"cve": "CVE-2024-1234"},
    }
    res = priority.priority(sca_finding)
    assert any(w["text"] == priority.NOT_LOADED for w in res["why"])

    hunter_finding = {
        "kind": "dast",
        "severity": "high",
        "state": "needs_validation",
        "poc": {"path": "findings.run/hunt/pocs/abc.sh", "replayed": True},
    }
    res_h = priority.priority(hunter_finding)
    assert res_h["score"] == priority.BASE["high"] + priority.POC_POINTS


def test_codeql_flow_parses_multi_language_concatenated_sarif(tmp_path: Path) -> None:
    tools_dir = tmp_path / "findings.run" / "tools"
    tools_dir.mkdir(parents=True)
    sarif_py = {"runs": [{"results": []}]}
    sarif_js = {
        "runs": [
            {
                "results": [
                    {
                        "ruleId": "js/sql-injection",
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": "src/app.js"},
                                    "region": {"startLine": 42},
                                }
                            }
                        ],
                        "codeFlows": [
                            {
                                "threadFlows": [
                                    {
                                        "locations": [
                                            {
                                                "location": {
                                                    "physicalLocation": {
                                                        "artifactLocation": {"uri": "src/app.js"},
                                                        "region": {"startLine": 10},
                                                    },
                                                    "message": {"text": "req.query"},
                                                }
                                            },
                                            {
                                                "location": {
                                                    "physicalLocation": {
                                                        "artifactLocation": {"uri": "src/app.js"},
                                                        "region": {"startLine": 42},
                                                    },
                                                    "message": {"text": "db.query"},
                                                }
                                            },
                                        ]
                                    }
                                ]
                            }
                        ],
                    }
                ]
            }
        ]
    }
    (tools_dir / "codeql.out").write_text(
        json.dumps(sarif_py) + "\n" + json.dumps(sarif_js) + "\n", encoding="utf-8"
    )
    finding = {
        "id": "f-js",
        "rule_id": "js/sql-injection",
        "sources": [{"tool": "codeql", "rule_id": "js/sql-injection"}],
        "location": {"path": "src/app.js", "line": 42},
    }
    steps = evidence_tools.codeql_flow(tmp_path, finding)
    assert steps is not None and len(steps) == 2
    assert steps[0]["line"] == 10 and steps[1]["line"] == 42


def test_tool_of_prefers_sqlmap_over_zap_and_trufflehog_over_gitleaks() -> None:
    assert (
        evidence_tools.tool_of(
            {"sources": [{"tool": "zap", "rule_id": "1"}, {"tool": "sqlmap", "rule_id": "sqli"}]}
        )
        == "sqlmap"
    )
    assert (
        evidence_tools.tool_of(
            {
                "sources": [
                    {"tool": "gitleaks", "rule_id": "g"},
                    {"tool": "trufflehog", "rule_id": "t"},
                ]
            }
        )
        == "trufflehog"
    )


def test_merged_hunter_finding_resolves_candidate_id_for_proof() -> None:
    finding = {
        "id": "scanner-123",
        "poc": {
            "path": "findings.run/hunt/pocs/cand-999.sh",
            "candidate_id": "cand-999",
            "replayed": True,
        },
    }
    assert evidence._hunter_id(finding) == "cand-999"


def test_attackmap_cwes_include_intel_ids() -> None:
    finding = {
        "references": {"cve": "CVE-2024-1234"},
        "intel": {"ids": {"cwe": ["CWE-89", "CWE-79"]}},
    }
    assert attackmap_annotate.cwes_of(finding) == ["CWE-89", "CWE-79"]


def test_noise_facts_url_path_does_not_mark_real_secret_as_placeholder() -> None:
    assert facts.is_placeholder("postgres://admin:S3cur3Pr0d!@db.internal/test") is False
    assert facts.is_placeholder("https://user:Zx9Qm4Lp2Rt7@api.corp.com/v1/test/hook") is False
    assert facts.is_placeholder("https://user:dummy@api.corp.com/v1/prod") is True


def test_noise_priors_prefers_exact_tool_rule_over_wildcard() -> None:
    finding = {
        "rule_id": "my-rule",
        "sources": [{"tool": "semgrep", "rule_id": "my-rule"}],
    }
    rules = [
        {"tool": "*", "rule_id": "my-rule", "noise": 5, "real": 0, "marked": 5},
        {"tool": "semgrep", "rule_id": "my-rule", "noise": 0, "real": 10, "marked": 10},
    ]
    sig = priors.prior_signal(finding, rules)
    assert sig is not None and sig.code == "rule_marked_real"


def test_cvss_31_scope_changed_formula_matches_first_spec() -> None:
    score = cvss.base_score("CVSS:3.1/AV:P/AC:H/PR:L/UI:N/S:C/C:L/I:H/A:H")
    assert score == 6.9
    assert cvss.severity_of(score) == "medium"


def test_sqlmap_post_target_uses_post_method() -> None:
    target = sqlmap.Target("http://web/login", ("user",), body="user=a&pass=b")
    req = sqlmap.request_file(target, "Cookie: sid=1")
    assert req.startswith("POST /login HTTP/1.1\n")
    assert req.endswith("\n\nuser=a&pass=b")

    parsed = sqlmap.Parsed(
        verdict="injectable",
        points=(
            sqlmap.Point(
                parameter="user",
                place="POST",
                techniques=(sqlmap.Technique("boolean-based blind", "t", "p"),),
            ),
        ),
        dbms="MySQL",
    )
    findings, _artifacts = sqlmap.to_findings(parsed, target, sqlmap.Limits())
    assert findings[0].location["method"] == "POST"
