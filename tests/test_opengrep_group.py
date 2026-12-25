"""Opengrep (criteria 7-9): equal Semgrep and Opengrep findings are one, never dropped."""

from __future__ import annotations

import json
from pathlib import Path

from assay.gate import decide
from assay.merge import link_sast, merge_by_id, rule_key, rule_name
from assay.model import CoverageEntry
from assay.tools import opengrep, semgrep

FIX = Path(__file__).parent / "fixtures" / "opengrep"
HONORING = (FIX / "opengrep-1.33.1-honoring.json").read_text(encoding="utf-8")
SHELL = "python.lang.security.audit.subprocess-shell-true"


def semgrep_output(rule: str, path: str, line: int, severity: str = "ERROR") -> str:
    item = {
        "check_id": rule,
        "path": path,
        "start": {"line": line},
        "extra": {"message": "shell=True", "severity": severity, "metadata": {"cwe": ["CWE-78"]}},
    }
    return json.dumps({"results": [item], "errors": []})


def grouped(semgrep_json: str) -> list:
    both = semgrep.parse(semgrep_json) + opengrep.parse(HONORING)
    return merge_by_id(link_sast(both))


def test_rule_name_is_the_rules_own_id() -> None:
    assert rule_name(SHELL + ".subprocess-shell-true") == "subprocess-shell-true"
    assert rule_name(SHELL) == "subprocess-shell-true"
    assert rule_name(None) == ""


def test_equal_finding_is_one_with_two_sources() -> None:
    out = grouped(semgrep_output(SHELL + ".subprocess-shell-true", "app.py", 6, "WARNING"))
    assert len(out) == 4  # 1 semgrep + 4 opengrep, the shared one counted once
    one = next(f for f in out if f.location == {"path": "app.py", "line": 6} and "shell" in f.title)
    assert sorted(s.tool for s in one.sources) == ["opengrep", "semgrep"]
    assert one.severity == "high"  # the higher of WARNING (medium) and ERROR (high)
    assert one.rule_id == SHELL + ".subprocess-shell-true"  # the Semgrep finding is kept


def test_different_line_path_or_rule_stays_separate() -> None:
    for rule, path, line in (
        (SHELL + ".subprocess-shell-true", "app.py", 7),
        (SHELL + ".subprocess-shell-true", "other.py", 6),
        ("python.lang.security.audit.other-rule.other-rule", "app.py", 6),
    ):
        out = grouped(semgrep_output(rule, path, line))
        assert len(out) == 5, (rule, path, line)  # nothing merged, nothing dropped


def test_gate_counts_a_grouped_finding_once() -> None:
    out = grouped(semgrep_output(SHELL + ".subprocess-shell-true", "app.py", 6))
    cov = [
        CoverageEntry("semgrep", "sast", "ran", None, []),
        CoverageEntry("opengrep", "sast", "ran", None, []),
    ]
    verdict = decide([f for f in out if f.severity == "high"], cov, "high")
    # opengrep alone reports 2 high findings on line 6; semgrep's join one of them: 2 in all, not 3
    assert "2 finding(s)" in verdict.reason


def test_opengrep_alone_keeps_its_own_id() -> None:
    alone = opengrep.parse(HONORING)
    assert [f.id for f in link_sast(opengrep.parse(HONORING))] == [f.id for f in alone]


def test_rule_key_matches_the_real_ids_of_both_engines() -> None:
    real = (
        "home.user.assay.tools.opengrep.1.33.1.rules."
        "opengrep-rules-f1d2b562b414783763fd02a6ed2736eaed622efa."
    )
    assert rule_key(
        real + SHELL.split(".", 1)[0] + ".lang.security.audit.subprocess-shell-true"
    ) == (rule_key(SHELL + ".subprocess-shell-true"))
    assert rule_key(SHELL + ".subprocess-shell-true") == "python.subprocess-shell-true"
    # Semgrep's file name in front of a differently named rule id still ends in the rule
    assert rule_key("javascript.a.b.file-name.express-rule") == rule_key(
        real + "javascript.a.b.express-rule"
    )


def test_same_leaf_in_another_folder_is_not_the_same_rule() -> None:
    out = grouped(semgrep_output("javascript.lang.security.subprocess-shell-true", "app.py", 6))
    assert len(out) == 5  # same path, line and leaf, other language folder: two findings


def test_grouped_finding_keeps_the_opengrep_rule_id_and_message() -> None:
    out = grouped(semgrep_output(SHELL + ".subprocess-shell-true", "app.py", 6))
    one = next(f for f in out if f.location == {"path": "app.py", "line": 6} and "shell" in f.title)
    og = next(s for s in one.sources if s.tool == "opengrep")
    assert og.rule_id.endswith("python.lang.security.audit.subprocess-shell-true")
    assert one.evidence and "opengrep " in one.evidence and og.rule_id in one.evidence
