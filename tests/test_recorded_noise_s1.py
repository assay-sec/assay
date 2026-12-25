"""noise S1 (criteria 1-8): a Semgrep or Opengrep result of a non-security rule is `low`."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from assay import severity
from assay.gate import decide
from assay.merge import link_sast, merge_by_id
from assay.model import CoverageEntry
from assay.sarif import _result
from assay.tools import opengrep, semgrep

FIX = Path(__file__).parent / "fixtures" / "opengrep"
HONORING = (FIX / "opengrep-1.33.1-honoring.json").read_text(encoding="utf-8")
INNER = (FIX / "opengrep-1.33.1-useless-inner-function.json").read_text(encoding="utf-8")
SEMGREP_P_DEFAULT = Path(__file__).parent / "fixtures" / "semgrep" / "p-default.json"


def note(category: str) -> str:
    return f"rule category: {category} (not a security rule); severity capped at low"


def result(rule: str, sev: str, category: object = "absent", line: int = 3, path: str = "a.py"):
    metadata: dict = {} if category == "absent" else {"category": category}
    return {
        "check_id": rule,
        "path": path,
        "start": {"line": line},
        "extra": {"message": "m", "severity": sev, "metadata": metadata},
    }


def doc(*items: dict) -> str:
    return json.dumps({"results": list(items), "errors": []})


# -- criterion 1 ----------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("sev", "category", "want", "named"),
    [
        ("ERROR", "maintainability", "low", "maintainability"),
        ("ERROR", "correctness", "low", "correctness"),
        ("ERROR", "compatibility", "low", "compatibility"),
        ("WARNING", "best-practice", "low", "best-practice"),
        ("ERROR", "Performance ", "low", "performance"),
        ("INFO", "portability", "low", "portability"),
    ],
)
def test_a_non_security_category_caps_at_low(
    sev: str, category: str, want: str, named: str
) -> None:
    assert severity.semgrep_result(sev, category) == (want, note(named))


# -- criterion 2 ----------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("sev", "category", "want"),
    [
        ("ERROR", "security", "high"),
        ("ERROR", "Security", "high"),
        ("ERROR", None, "high"),
        ("ERROR", "", "high"),
        ("ERROR", "  ", "high"),
        ("ERROR", ["security"], "high"),
        ("ERROR", 7, "high"),
        ("WARNING", None, "medium"),
    ],
)
def test_security_or_no_category_keeps_the_old_mapping(sev: str, category: object, want: str):
    assert severity.semgrep_result(sev, category) == (want, None)
    assert want == severity.semgrep(sev)


def test_an_unknown_severity_with_a_category_is_low() -> None:
    assert severity.semgrep_result("SOMETHING", "maintainability")[0] == "low"


# -- criterion 3 ----------------------------------------------------------------------------------


def test_opengrep_caps_and_only_severity_and_evidence_differ() -> None:
    rule = "python.lang.maintainability.useless-inner-function"
    capped = opengrep.parse(doc(result(rule, "ERROR", "maintainability")))[0]
    plain = opengrep.parse(doc(result(rule, "ERROR")))[0]
    assert (capped.severity, capped.evidence) == ("low", note("maintainability"))
    assert (plain.severity, plain.evidence) == ("high", None)
    for field in ("id", "rule_id", "kind", "state", "location", "sources"):
        assert getattr(capped, field) == getattr(plain, field), field


def test_semgrep_caps_and_only_severity_and_evidence_differ() -> None:
    rule = "python.lang.compatibility.python37-compatibility-importlib2"
    capped = semgrep.parse(doc(result(rule, "ERROR", "compatibility")))[0]
    plain = semgrep.parse(doc(result(rule, "ERROR")))[0]
    assert (capped.severity, capped.evidence) == ("low", note("compatibility"))
    assert plain.severity == "high"
    for field in ("id", "rule_id", "kind", "state", "location", "sources"):
        assert getattr(capped, field) == getattr(plain, field), field


# -- criterion 4 ----------------------------------------------------------------------------------


def test_recorded_security_error_stays_high_and_best_practice_warning_is_low() -> None:
    found = {f.rule_id.rsplit(".", 1)[-1]: f for f in opengrep.parse(HONORING)}
    shell = found["subprocess-shell-true"]
    assert shell.severity == "high" and shell.evidence is None
    audit = found["changed-semgrepignore"]  # recorded WARNING + best-practice
    assert audit.severity == "low" and audit.evidence == note("best-practice")


# -- criterion 5 ----------------------------------------------------------------------------------


def test_a_grouped_pair_of_non_security_results_is_one_low_finding() -> None:
    rule = "python.lang.maintainability.useless-inner-function"
    both = semgrep.parse(doc(result(rule, "ERROR", "maintainability"))) + opengrep.parse(
        doc(result(rule, "ERROR", "maintainability"))
    )
    out = merge_by_id(link_sast(both))
    assert len(out) == 1 and out[0].severity == "low"
    assert out[0].evidence.count(note("maintainability")) == 1
    assert f"opengrep {rule}: m" in out[0].evidence and len(out[0].evidence) <= 500


def test_a_pair_where_only_one_engine_has_the_category_keeps_the_higher_severity() -> None:
    rule = "python.lang.maintainability.useless-inner-function"
    both = semgrep.parse(doc(result(rule, "ERROR"))) + opengrep.parse(
        doc(result(rule, "ERROR", "maintainability"))
    )
    out = merge_by_id(link_sast(both))
    assert len(out) == 1 and out[0].severity == "high"


# -- criterion 6 ----------------------------------------------------------------------------------

RAN = [CoverageEntry("semgrep", "sast", "ran", None, [])]
THREE = [
    result("r.maintainability.a", "ERROR", "maintainability", 1),
    result("r.correctness.b", "ERROR", "correctness", 2),
    result("r.compatibility.c", "ERROR", "compatibility", 3),
]


def test_three_non_security_errors_do_not_gate_and_stay_counted() -> None:
    found = semgrep.parse(doc(*THREE))
    assert len(found) == 3 and {f.severity for f in found} == {"low"}
    assert decide(found, RAN, "high").code == 0


def test_one_security_error_gates_alone() -> None:
    found = semgrep.parse(doc(*THREE, result("r.security.d", "ERROR", "security", 4)))
    verdict = decide(found, RAN, "high")
    assert verdict.code == 1 and "1 finding(s)" in verdict.reason


# -- criterion 7 ----------------------------------------------------------------------------------


def test_a_capped_finding_gets_the_sarif_level_of_any_low_sast_finding() -> None:
    capped = semgrep.parse(doc(result("r.maintainability.a", "ERROR", "maintainability")))[0]
    low = semgrep.parse(doc(result("r.x.b", "INFO")))[0]
    assert low.severity == "low"
    assert _result(capped.to_json())["level"] == _result(low.to_json())["level"] == "note"
    assert capped.to_json()["evidence"] == note("maintainability")


# -- criterion 8 ----------------------------------------------------------------------------------


def test_recorded_useless_inner_function_is_low_with_the_note() -> None:
    raw = json.loads(INNER)["results"][0]["extra"]
    assert raw["metadata"]["category"] == "maintainability" and raw["severity"] == "ERROR"
    found = opengrep.parse(INNER)
    assert len(found) == 1 and found[0].rule_id == "useless-inner-function"
    assert (found[0].severity, found[0].evidence) == ("low", note("maintainability"))


def test_a_long_category_cuts_the_category_not_the_sentence() -> None:
    long = "x" * 200
    got = semgrep.parse(doc(result("r.long.a", "ERROR", long)))[0].evidence
    assert len(got) <= 120 and got.endswith("(not a security rule); severity capped at low")
