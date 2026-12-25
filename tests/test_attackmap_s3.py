"""attack-map S3: `attack/<id>` tags in SARIF (criterion 14)."""

from __future__ import annotations

from typing import Any

from assay.sarif import to_sarif
from tests.test_s8_sarif import validate_sarif
from tests.web_support import document, finding

TECHNIQUES = [
    {"id": "T1059.007", "name": "JavaScript", "tactics": ["execution"], "capec": ["CAPEC-63"]},
    {
        "id": "T1190",
        "name": "Exploit Public-Facing Application",
        "tactics": ["initial-access"],
        "capec": ["CAPEC-66"],
    },
]


def sarif_of(*findings: dict[str, Any]) -> dict[str, Any]:
    doc = document(list(findings))
    doc["findings"][0].setdefault("sources", [{"tool": "semgrep", "rule_id": "rule.x"}])
    return to_sarif(doc)


def test_c14_a_result_and_its_rule_carry_the_attack_tags() -> None:
    with_tags = finding(1, attack_techniques=TECHNIQUES)
    other = finding(2, attack_techniques=TECHNIQUES[1:], rule_id="rule.y")
    out = sarif_of(with_tags, other)
    run = out["runs"][0]
    first, second = run["results"]
    assert first["properties"]["tags"] == ["attack/T1059.007", "attack/T1190"]
    assert second["properties"]["tags"] == ["attack/T1190"]
    rules = {r["id"]: r for r in run["tool"]["driver"]["rules"]}
    assert rules["rule.x"]["properties"]["tags"] == [
        "security",
        "sast",
        "attack/T1059.007",
        "attack/T1190",
    ]
    assert rules["rule.y"]["properties"]["tags"] == ["security", "sast", "attack/T1190"]


def test_c14_level_and_rule_id_do_not_change() -> None:
    plain = sarif_of(finding(1))["runs"][0]["results"][0]
    tagged = sarif_of(finding(1, attack_techniques=TECHNIQUES))["runs"][0]["results"][0]
    assert (plain["level"], plain["ruleId"]) == (tagged["level"], tagged["ruleId"])
    assert "tags" not in plain["properties"]


def test_c14_a_forged_technique_is_not_a_tag_and_the_document_stays_valid() -> None:
    forged = [{"id": "x/../y", "name": "a", "tactics": [], "capec": []}, *TECHNIQUES[1:]]
    out = sarif_of(finding(1, attack_techniques=forged))
    assert out["runs"][0]["results"][0]["properties"]["tags"] == ["attack/T1190"]
    validate_sarif(out)
