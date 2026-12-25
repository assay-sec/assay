"""oracle-precision S4 (criteria 24-29): `forbidden` in the bench case file, matched with the
`expected` machinery, counted per hunter run and gating the exit code only when a hunt ran.
Hand-made findings documents and fake scan and hunt runners; no Docker, no model."""

from __future__ import annotations

import io
import json
from pathlib import Path
from typing import Any

import pytest
import yaml

from assay.bench import Forbidden, HunterRun, _hunter_run, load_case, run_bench
from assay.config import HuntConfig, UsageError
from tests.test_s6_bench import FakeScan
from tests.test_s6_bench_hunt import CFG, FakeHunt, hunter_finding

SQLI = {"kind": "dast", "match": {"cwe": "CWE-89"}, "needs": "hunter"}
ANY_DAST = {"kind": "dast", "match": {}}
H_SQL_NAME = "dast cwe=CWE-89"


def write_case(root: Path, forbidden: list[dict[str, Any]] | None, name: str = "a") -> None:
    case = root / name
    case.mkdir(parents=True)
    (case / "compose.yaml").write_text("services:\n  web:\n    image: nginx:1\n")
    doc: dict[str, Any] = {
        "repo": f"https://example.com/org/{name}",
        "commit": "1" * 40,
        "run": {"compose": "compose.yaml", "base_url": "http://web:80"},
        "expected": [{"kind": "sca", "match": {"package": "lodash", "advisory": "CVE-1"}}],
    }
    if forbidden is not None:
        doc["forbidden"] = forbidden
    (case / "case.yaml").write_text(yaml.safe_dump(doc))


def sql_finding(title: str, result: str | None = "corroborated") -> dict[str, Any]:
    f = hunter_finding("dast", title, url="http://web/search")
    f["references"]["cwe"] = ["CWE-89"]
    if result:
        f["poc"] = {"oracle": {"result": result, "check": "sql_error_signature", "detail": None}}
    return f


def run(tmp_path: Path, forbidden, scan=None, hunt=None, cfg: HuntConfig = CFG):
    write_case(tmp_path / "cases", forbidden)
    out = io.StringIO()
    code = run_bench(
        tmp_path / "cases",
        tmp_path / "out",
        scan or FakeScan(),
        stdout=out,
        hunt=hunt,
        hunt_config=cfg if hunt else None,
    )
    return code, out.getvalue(), json.loads((tmp_path / "out" / "bench.json").read_text())


# -- criterion 24: loading --


def test_c24_items_take_a_subset_of_keys_including_none(tmp_path: Path) -> None:
    write_case(
        tmp_path,
        [ANY_DAST, {"kind": "dast", "match": {"cwe": "CWE-89", "url_path": "/search"}}, SQLI],
    )
    case = load_case(tmp_path / "a")
    assert [f.match for f in case.forbidden] == [
        {},
        {"cwe": "CWE-89", "url_path": "/search"},
        {"cwe": "CWE-89"},
    ]
    assert case.forbidden[2].needs == "hunter"


@pytest.mark.parametrize(
    ("item", "word"),
    [
        ({"kind": "nope", "match": {}}, "unknown kind"),
        ({"kind": "dast", "match": {"colour": "red"}}, "colour"),
        ({"kind": "dast", "match": {}, "extra": 1}, "extra"),
        ({"kind": "dast", "match": {}, "needs": "model"}, "needs"),
    ],
)
def test_c24_an_unknown_kind_or_key_is_a_usage_error_naming_file_and_key(
    tmp_path: Path, item: dict[str, Any], word: str
) -> None:
    write_case(tmp_path, [item])
    with pytest.raises(UsageError) as err:
        load_case(tmp_path / "a")
    assert "case.yaml" in str(err.value) and word in str(err.value)


# -- criterion 25: a scan finding --


def test_c25_a_scan_finding_on_a_forbidden_item_lists_it_and_exits_1(tmp_path: Path) -> None:
    dast = {"kind": "dast", "rule_id": None, "location": {"url": "http://web/x"}, "references": {}}
    scan = FakeScan(
        [*FakeScan().findings, dast], ran=["sca", "dast"]
    )  # sca found, so only `forbidden` can fail
    code, text, doc = run(tmp_path, [ANY_DAST], scan)
    assert code == 1
    assert doc["cases"]["a"]["forbidden"] == ["dast"]
    assert "forbidden hits 1" in text


def test_c25_no_forbidden_finding_keeps_exit_0(tmp_path: Path) -> None:
    code, _, doc = run(tmp_path, [ANY_DAST])
    assert code == 0 and doc["cases"]["a"]["forbidden"] == []


def test_c25_an_item_that_needs_the_hunter_does_not_read_the_scan(tmp_path: Path) -> None:
    dast = {"kind": "dast", "location": {}, "references": {"cwe": ["CWE-89"]}}
    scan = FakeScan([*FakeScan().findings, dast], ran=["sca", "dast"])
    code, _, doc = run(tmp_path, [SQLI], scan)
    assert code == 0 and doc["cases"]["a"]["forbidden"] == []


# -- criterion 26: hunter findings --


def test_c26_hits_corroborated_and_the_rate_per_100_candidates() -> None:
    mine = [sql_finding("a"), sql_finding("b", "not_corroborated"), sql_finding("c", None)]
    doc = {
        "findings": mine,
        "coverage": [{"tool": "hunter", "status": "ran", "candidates": 12, "discarded": 0}],
    }
    got = _hunter_run(doc, [], [Forbidden(**SQLI)])
    assert got.forbidden_hits == ["a", "b", "c"] and got.forbidden_corroborated == 1
    assert got.false_positives_per_100_candidates == 25.0


def test_c26_no_candidates_is_a_null_rate() -> None:
    doc = {
        "findings": [sql_finding("a")],
        "coverage": [{"tool": "hunter", "status": "ran", "candidates": 0}],
    }
    got = _hunter_run(doc, [], [Forbidden(**SQLI)])
    assert got.forbidden_hits == ["a"] and got.false_positives_per_100_candidates is None


def test_c26_only_hunter_findings_count() -> None:
    scan_finding = sql_finding("scan")
    scan_finding["sources"] = [{"tool": "zap"}]
    doc = {
        "findings": [scan_finding],
        "coverage": [{"tool": "hunter", "status": "ran", "candidates": 4}],
    }
    assert _hunter_run(doc, [], [Forbidden(**SQLI)]).forbidden_hits == []


# -- criteria 27 and 28: the exit code --


def hunt_of(findings: list[dict[str, Any]], status: str = "ran") -> FakeHunt:
    return FakeHunt([{"findings": findings, "status": status, "reason": None}])


def test_c27_a_failed_hunt_has_empty_fields_and_changes_no_exit_code(tmp_path: Path) -> None:
    code, _, doc = run(tmp_path, [SQLI], hunt=hunt_of([sql_finding("a")], status="failed"))
    h = doc["cases"]["a"]["hunter"]
    assert code == 0
    assert h["forbidden_hits"] == [] and h["false_positives_per_100_candidates"] is None
    assert h["runs"][0]["forbidden_hits"] == []


def test_c27_a_hunt_that_crashed_changes_nothing(tmp_path: Path) -> None:
    class Crash:
        def __call__(self, job: Any) -> int:
            raise RuntimeError("boom")

    code, _, doc = run(tmp_path, [SQLI], hunt=Crash())
    assert code == 0 and doc["cases"]["a"]["hunter"]["forbidden_hits"] == []


def test_c28_a_hunter_finding_on_a_forbidden_item_exits_1(tmp_path: Path) -> None:
    code, _, doc = run(tmp_path, [SQLI], hunt=hunt_of([sql_finding("a")]))
    assert code == 1
    assert doc["cases"]["a"]["hunter"]["forbidden_hits"] == ["a"]


def test_c28_a_hunt_that_found_nothing_forbidden_keeps_exit_0(tmp_path: Path) -> None:
    code, _, _ = run(tmp_path, [SQLI], hunt=hunt_of([]))
    assert code == 0


# -- criterion 29: the text and the JSON --


def test_c29_text_and_json_carry_the_same_numbers(tmp_path: Path) -> None:
    found = [sql_finding("a"), sql_finding("b", "not_corroborated")]
    _, text, doc = run(tmp_path, [SQLI], hunt=hunt_of(found))
    assert "forbidden hits 2 (corroborated 1)" in text
    h = doc["cases"]["a"]["hunter"]
    assert (h["forbidden_hits"], h["forbidden_corroborated"]) == (["a", "b"], 1)
    assert h["false_positives_per_100_candidates"] == pytest.approx(100 * 2 / 3)
    assert h["runs"][0]["false_positives_per_100_candidates"] == pytest.approx(100 * 2 / 3)


def test_c29_a_case_without_a_forbidden_list_prints_and_carries_nothing_new(
    tmp_path: Path,
) -> None:
    _, text, doc = run(tmp_path, None)
    assert "forbidden" not in text and "forbidden" not in doc["cases"]["a"]


def test_the_run_record_defaults_are_empty() -> None:
    r = HunterRun("ran")
    assert r.forbidden_hits == [] and r.forbidden_corroborated == 0
