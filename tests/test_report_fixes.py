"""html-report review fix pass: one test per review problem (P1-P8). Each one fails on the code
before its fix. Written from criteria 6, 10, 17, 18 and door 4, not from the code."""

from __future__ import annotations

import io
from pathlib import Path

from assay.report.groups import SEVERITIES, build_groups, counts, filtered_counts
from assay.report.run import run_report
from tests.test_report_s1 import doc, finding, write


def test_p5_out_equal_to_the_findings_file_exits_2_and_keeps_it(tmp_path: Path) -> None:
    path = write(tmp_path, doc([finding(1)]))
    before = path.read_text(encoding="utf-8")
    out, err = io.StringIO(), io.StringIO()
    assert run_report(path, path, stdout=out, stderr=err) == 2
    assert path.read_text(encoding="utf-8") == before
    assert err.getvalue().count("\n") == 1 and "overwritten" in err.getvalue()
    # the same file through another spelling of the path
    other = tmp_path / "sub" / ".." / "findings.json"
    (tmp_path / "sub").mkdir()
    assert run_report(path, other, stdout=io.StringIO(), stderr=io.StringIO()) == 2
    assert path.read_text(encoding="utf-8") == before


def test_p4_header_counts_follow_the_filters() -> None:
    groups = build_groups(
        [
            finding(1, "sast", "critical", rule_id="r.a"),
            finding(2, "sast", "low", rule_id="r.b"),
            finding(3, "sast", "low", rule_id="r.b"),
            finding(4, "iac", "high", rule_id="DS-2"),
            finding(5, "secret", "medium", rule_id="generic"),
        ]
    )
    whole = filtered_counts(groups)
    assert whole == counts(
        [
            finding(i, k, s)
            for i, k, s in [
                (1, "sast", "critical"),
                (2, "sast", "low"),
                (3, "sast", "low"),
                (4, "iac", "high"),
                (5, "secret", "medium"),
            ]
        ]
    )
    sast = filtered_counts(groups, kind="sast")
    assert sast["total"] == 3 and sast["kind"]["sast"] == 3 and sast["kind"]["iac"] == 0
    assert sast["severity"]["critical"] == 1 and sast["severity"]["low"] == 2
    assert sast["severity"]["high"] == 0
    crit = filtered_counts(groups, severity="critical")
    assert crit["total"] == 1 and crit["kind"]["sast"] == 1
    assert [s for s in SEVERITIES if crit["severity"][s]] == ["critical"]
    # a search narrows to the matching occurrences only
    many = build_groups([finding(i, "sast", "high") for i in range(1, 6)])
    assert filtered_counts(many, text="f3.py")["total"] == 1
    assert filtered_counts(many, tool="nope")["total"] == 0


def test_p8_guide_code_block_is_capped_at_20_lines() -> None:
    from assay.report.markdown import truncate_guide

    long = (
        "1. Do it.\n\n```python\n" + "\n".join(f"line{i}" for i in range(1, 61)) + "\n```\nAfter."
    )
    cut = truncate_guide(long)
    body = cut.split("```python\n")[1].split("\n```")[0]
    assert len(body.splitlines()) == 20 and "line20" in body and "line21" not in body
    assert cut.count("```") == 2 and cut.endswith("(truncated)")
    exact = "```\n" + "\n".join(f"l{i}" for i in range(20)) + "\n```"
    assert truncate_guide(exact) == exact
