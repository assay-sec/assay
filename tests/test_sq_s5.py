"""sqlmap-dast S5 (criteria 35-37): the output of a real Assay run, and what it measured."""

from __future__ import annotations

from pathlib import Path

from assay.tools import sqlmap as sm
from tests.conftest import fixture

CASES = Path(__file__).parents[1] / "benchmark"
PIPELINE = fixture("sqlmap", "juice-shop-search-injectable-pipeline.txt")


def test_c35_the_output_of_the_real_assay_run_parses() -> None:
    """Recorded 2026-11-21 by `assay scan --tools zap,sqlmap` (run.sqlmap.level 3) against the
    juice-shop v20.4.0 container Assay started: the section of `tools/sqlmap.out` for the target."""
    parsed = sm.parse_output(PIPELINE)
    assert parsed.verdict == "injectable" and parsed.dbms == "SQLite"
    (point,) = parsed.points
    assert (point.parameter, point.place) == ("q", "GET")
    assert {t.type for t in point.techniques} >= {"boolean-based blind", "error-based"}
    (finding,), files = sm.to_findings(
        parsed,
        sm.Target("http://juice-shop:3000/rest/products/search?q=1", ("q",)),
        sm.Limits(3, 1),
    )
    assert finding.state == "confirmed" and "--level 3" in files[finding.poc["path"]]


def test_c37_crapi_gives_zero_targets_from_the_recorded_zap_list() -> None:
    """The recorded crAPI scan (`.tools/bench-out/crapi`, ZAP baseline) exported one URL, the front
    page, so sqlmap has nothing to test: the ledger would say `skipped ... (0 targets)`, not clean.
    The list is copied here because `.tools/` is not in git."""
    selection = sm.select_targets("http://crapi-web:80\n", "http://crapi-web:80", 10)
    assert selection.targets == [] and selection.skipped == [] and selection.ignored == 1


def test_c37_the_benchmark_cases_have_no_sqlmap_expectation() -> None:
    """The gate items and the false-positive bars are not changed by this feature."""
    for case in ("juice-shop", "crapi"):
        text = (CASES / case / "case.yaml").read_text()
        assert "sqlmap" not in text
