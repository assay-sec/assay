"""The top of the pull request comment: what blocks, one row a package, and how to fix it; and the
severity of a leaked key nobody verified."""

from __future__ import annotations

from typing import Any

import pytest

from assay import severity
from assay.gate import Baseline
from assay.noise.common import is_real_key
from assay.noise.facts import facts_of
from assay.osvscan.remedy import advisory_fixes, version_for_all
from assay.pr_comment import build, render

# made up for this file, in the format of a provider
KEY = "AKIA" + "Q7RZ2MW5KTX3VB6N"


def finding(n: int, kind: str = "sast", sev: str = "high", **extra: Any) -> dict[str, Any]:
    return {
        "id": f"{n:016x}",
        "kind": kind,
        "severity": sev,
        "state": "needs_validation",
        "title": f"title {n}",
        "rule_id": f"rule-{n}",
        "sources": [{"tool": "semgrep", "rule_id": f"rule-{n}"}],
        "location": {"path": f"f{n}.py", "line": n},
        **extra,
    }


def cve(n: int, sev: str = "high", package: str = "jinja2", **loc: Any) -> dict[str, Any]:
    location = {"package": package, "installed_version": "2.10", "path": "requirements.txt", **loc}
    return finding(n, "sca", sev, location=location, sources=[{"tool": "trivy"}])


def document(findings: list[dict[str, Any]], code: int = 1, **run: Any) -> dict[str, Any]:
    run = {"exit_code": code, "exit_reason": "the reason", "fail_on": "high", **run}
    return {"findings": findings, "coverage": [], "run": run, "target": {"commit": "a"}}


def comment(findings: list[dict[str, Any]], base: list[dict[str, Any]] | None = None, **kw: Any):
    run = kw.pop("run", {})
    if base is not None:  # the scan had the same baseline, as in the Action
        known = {f["id"] for f in base}
        new = [f["id"] for f in findings if f["id"] not in known]
        run = {"baseline": {"id": "b", "commit": None, "new_ids": new}, **run}
    doc = document(findings, **run)
    doc.update(kw)
    return build("r", doc, Baseline("b", document(base, 0)) if base is not None else None)


def table(text: str) -> list[str]:
    return [line for line in text.splitlines() if line.startswith("| ")][1:]


def test_a_package_is_one_row_with_its_blocking_advisories_and_the_command() -> None:
    upgrade = {
        "package": "jinja2",
        "installed_version": "2.10",
        "fix_version": "3.1.6",
        "path": "requirements.txt",
        "ecosystem": "PyPI",
        "fixes": ["a", "b", "c"],
    }
    found = [cve(n, sev, fixed_version="3.1.6") for n, sev in enumerate(("high", "high", "low"))]
    model = comment(found, [], remediation=[upgrade])
    text = render(model)
    assert text.splitlines()[1] == "## Assay: failed ❌ 1 new problem to fix"
    assert table(text) == [
        "| 🟠 high | `jinja2` `2.10`: 3 known vulnerabilities, 2 blocking | `requirements.txt` "
        '| Run `pip install "jinja2>=3.1.6"` |'
    ]
    assert text.count("pip install") == 1  # not said again under Suggested upgrades


def test_only_what_the_gate_counts_is_in_the_table() -> None:
    marks = {"id": "sup-1", "state": "active", "until": "2099-01-01"}
    findings = [
        finding(1),
        finding(2, sev="medium"),
        finding(3, suppression=marks),
        finding(4),  # already in the base
        finding(5),  # left out by the recorded noise policy
        finding(6, "secret", "low", state="confirmed"),
    ]
    policy = {"gate_ignore_below": 10, "ignored_ids": [f"{5:016x}"]}
    model = comment(findings, [finding(4)], run={"noise": {"policy": policy}})
    assert [r["title"] for r in model["blocking"]] == ["title 1", "title 6"]


@pytest.mark.parametrize("run", [{"code": 0}, {"code": 3}, {"fail_on": "never"}, {"fail_on": None}])
def test_without_a_failed_gate_there_is_no_table_and_the_reason_is_on_top(run: dict) -> None:
    text = render(comment([finding(1)], run=run))
    assert table(text) == [] and "to fix" not in text
    assert text.index("`the reason`") < text.index("<details>")


def test_a_comment_without_its_baseline_uses_the_ids_the_run_recorded() -> None:
    recorded = {"id": "b", "commit": None, "new_ids": [f"{2:016x}"]}
    model = comment([finding(1), finding(2)], run={"baseline": recorded})
    assert [r["title"] for r in model["blocking"]] == ["title 2"]


def test_a_baseline_given_only_to_the_comment_does_not_hide_what_the_gate_counted() -> None:
    doc = document([finding(1), finding(2), finding(3)])  # scanned without a baseline
    text = render(build("r", doc, Baseline("b", document([finding(1), finding(2)], 0))))
    assert len(table(text)) == 3 and "failed ❌ 3 problems to fix" in text
    assert "2 already there" in text and "not counted" not in text


def test_a_finding_nobody_checked_again_is_not_said_to_be_not_counted() -> None:
    ran = {"tool": "semgrep", "kind": "sast", "status": "ran", "reason": None}
    off = {**ran, "status": "skipped", "reason": "no run recipe"}
    before = {**document([finding(1)], 0), "coverage": [ran]}
    now = document([], baseline={"id": "b", "commit": None, "new_ids": []})
    text = render(build("r", {**now, "coverage": [off]}, Baseline("b", before)))
    top = text.split("<details>")[0]
    assert "Not re-checked: 1 finding(s) of semgrep" in top and "already there" not in top
    assert "`the reason`" in top


def test_the_number_of_fixed_findings_survives_the_cut() -> None:
    doc = document([], 0, baseline={"id": "b", "commit": None, "new_ids": []})
    base = Baseline("b", document([finding(n) for n in range(1, 31)], 0))
    assert "Fixes 30" in render(build("r", doc, base, 1000))


def test_a_secret_says_to_revoke_it_and_other_findings_name_the_command() -> None:
    secret = finding(1, "secret", title="Secret: aws-access-token", rule_id="aws-access-token")
    rows = table(render(comment([secret, finding(2)])))
    assert "Revoke it ([AWS IAM](https://docs.aws.amazon.com/" in rows[0]
    assert "then remove it from the code and git history" in rows[0]
    assert f"Run `assay finding {2:016x}` for the details" in rows[1]


def test_a_package_without_a_fix_says_so() -> None:
    rows = table(render(comment([cve(1), cve(2, package="lib", fixed_version="2.11")])))
    assert "No fixed version known" in rows[0] and "Upgrade to `2.11`" in rows[1]


def test_the_fallback_version_fixes_every_blocking_advisory_of_the_row() -> None:
    def image(n: int, sev: str, fixed: str | None) -> dict[str, Any]:
        loc = {"image": "web:1", "package": "openssl", "installed_version": "1.0"}
        return finding(n, "image", sev, location={**loc, "fixed_version": fixed})

    rows = table(render(comment([image(1, "critical", "1.1"), image(2, "high", "3.0")])))
    assert len(rows) == 1 and "Upgrade to `3.0` |" in rows[0]
    # one fix per maintained branch: 1.1.1 is on the 1.1 branch, where the first needs 1.1.4
    rows = table(render(comment([image(1, "high", "1.1.4, 1.0.9"), image(2, "high", "1.1.1")])))
    assert "Upgrade to `1.1.4` |" in rows[0]
    rows = table(render(comment([image(1, "critical", "1.1"), image(2, "high", None)])))
    assert "Upgrade to `1.1` (1 without a fixed version) |" in rows[0]


def test_a_debian_security_update_is_a_fix() -> None:
    loc = {"image": "web:1", "package": "libc6", "installed_version": "2.36-9+deb12u3"}
    found = [
        finding(n, "image", location={**loc, "fixed_version": f"2.36-9+deb12u{u}"})
        for n, u in ((1, 4), (2, 10), (3, 6))
    ]
    rows = table(render(comment(found)))
    assert len(rows) == 1 and "Upgrade to `2.36-9+deb12u10` |" in rows[0]


@pytest.mark.parametrize(
    ("installed", "fixed", "expected"),
    [
        ("3.2.1", ["4.0.4, 3.2.13", "4.0.1"], "4.0.4"),
        ("2.2.1", ["2.2.28, 3.2.13, 4.0.4", "3.2.1"], "3.2.13"),
        # 8.0.1 is still inside the range of the first one, which ends at 8.17.1
        ("7.0.0", ["5.2.4, 6.2.3, 7.5.10, 8.17.1", "8.0.1"], "8.17.1"),
        ("4.1.0", ["4.2.15, 5.0.7", "5.1.0"], "5.1.0"),  # 5.0.7 is already behind it
        ("1.0.0", ["1.0.1", "9.0.0"], "9.0.0"),
        ("1.0.0", ["", "< 2.0.0"], None),
    ],
)
def test_the_version_that_fixes_every_advisory(installed, fixed, expected) -> None:
    lists = [advisory_fixes(installed, f) for f in fixed]
    assert version_for_all(lists) == version_for_all(reversed(lists)) == expected


def test_target_text_cannot_end_a_cell_or_become_markdown() -> None:
    nasty = finding(1, title="a | b ` @octocat\n| x | [c](http://evil)", location={"path": "p|q"})
    rows = table(render(comment([nasty])))
    assert len(rows) == 1 and rows[0].count("|") == 5
    assert "`a ¦ b ' @octocat ¦ x ¦ [c](http://evil)`" in rows[0] and "`p¦q`" in rows[0]


def test_ten_rows_at_most_and_the_rest_is_counted() -> None:
    text = render(comment([finding(n) for n in range(1, 14)]))
    assert len(table(text)) == 10 and "+3 more that block, see findings.json" in text
    assert "failed ❌ 13 problems to fix" in text


def test_a_failed_tool_and_a_scope_notice_are_never_inside_the_closed_block() -> None:
    failed = {"tool": "trivy", "kind": "sca", "status": "failed", "reason": "boom"}
    off = {"tool": "zap", "kind": "dast", "status": "skipped", "reason": "disabled"}
    scope = {"ignored_skipped": 4}
    text = render(comment([finding(1)], coverage=[off, failed], scope=scope))
    top = text.split("<details>")[0]
    assert "`trivy failed: boom`" in top and "- Not selected: `zap`" in top
    assert "Scope: 4 git-ignored paths not scanned" in top


def test_the_details_open_and_close_once_at_every_size() -> None:
    doc = document([finding(n, title="t" * 90) for n in range(1, 60)])
    for limit in range(1000, 9000, 250):
        text = render(build("r", doc, None, limit))
        assert len(text) <= limit
        assert text.count("<details>") == text.count("</details>") == 1


@pytest.mark.parametrize(
    ("value", "path", "expected"),
    [
        (KEY, "app.py", "high"),
        *((KEY, f"{d}/a.py", "high") for d in ("crates/x", "docs", "examples", "src")),
        (KEY, "app/types.pyi", "high"),
        # fixtures hold made-up keys of a real shape
        *((KEY, f"{d}/a.py", "medium") for d in ("tests", "test", "spec", "__tests__", "testdata")),
        *((KEY, p, "medium") for p in ("src/test/java/A.java", "src/a.test.ts", "test_app.py")),
        ("AKIAIOSFODNN7EXAMPLE", "app.py", "medium"),  # the provider's documented example
        ("s3cr3t-Value-9921-abcd", "app.py", "medium"),  # no provider format
    ],
)
def test_an_unverified_secret_is_high_only_with_a_real_format(
    value: str, path: str, expected: str
) -> None:
    assert severity.secret(False, is_real_key(facts_of(value), path)) == expected


def test_a_verified_secret_is_critical_wherever_it_is() -> None:
    assert severity.secret(True) == severity.secret(True, False) == "critical"
