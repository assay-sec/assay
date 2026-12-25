"""hunt-proof S3 (criteria 23-26): refusals that name the rule and what is allowed."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from assay.hunt.caps import Caps
from assay.hunt.tools import HuntLog, HuntTools
from assay.redact import Redactor
from tests.test_h2_hunt_replay import BASE, args


class _Session:
    def box_exec(self, command: str, timeout_s: int) -> tuple[int, str, str]:
        return 127, "", "sh: nosuchprogram: not found"


def tools(tmp_path: Path, **kw: Any) -> HuntTools:
    t = HuntTools(
        _Session(), HuntLog(tmp_path / "hunt", Redactor()), kw.pop("steps", 30), base_url=BASE
    )  # type: ignore[arg-type]
    return t


# -- criterion 23 ----------------------------------------------------------------------------


def test_c23_step_ceiling_names_rule_limit_and_what_is_allowed(tmp_path: Path) -> None:
    t = tools(tmp_path, steps=30)
    t.steps = 30
    assert t.box_exec("id") == {
        "error": "step limit reached (30): no further tool call runs; reply with your summary"
    }
    assert t.report_finding(**args())["error"].startswith("step limit reached (30): ")


def test_c23_time_and_budget_refusals(tmp_path: Path) -> None:
    now = {"t": 0.0}
    t = tools(tmp_path)
    t.caps = Caps(None, 2, 30, 0.0, lambda: None, clock=lambda: now["t"])
    now["t"] = 121.0
    msg = t.box_exec("id")["error"]
    assert msg.startswith("time limit reached: ") and "max_minutes 2" in msg
    assert msg.endswith("no further tool call runs; reply with your summary")
    t2 = tools(tmp_path)
    t2.caps = Caps(1.0, 30, 30, 0.0, lambda: 1.5, clock=lambda: 0.0)
    msg = t2.box_exec("id")["error"]
    assert msg.startswith("budget reached: ") and "max_usd 1.00" in msg
    assert msg.endswith("reply with your summary")
    assert t2.limit_hit == "budget reached"


# -- criteria 24 and 25 ----------------------------------------------------------------------


def test_c24_c25_report_finding_refusals_keep_the_key_and_add_the_rule(tmp_path: Path) -> None:
    t = tools(tmp_path)
    kind = t.report_finding(**args(kind="cats"))
    assert kind["rejected"] == "kind"  # the old key and value (criterion 25)
    assert kind["rule"].startswith("kind is one of sca, secret, sast, iac, image, dast")
    assert set(kind) == {"rejected", "rule"}
    cwe = t.report_finding(**args(cwe="89"))
    assert cwe["rejected"] == "cwe" and cwe["rule"].startswith("cwe looks like CWE-89")
    poc = t.report_finding(**args(poc="x" * 20_001))
    assert poc == {"rejected": "poc", "rule": "poc is at most 20000 characters"}
    outside = t.report_finding(
        **args(location={"method": "GET", "url": "http://evil:80/x", "param": "q"})
    )
    assert outside == {"rejected": "location", "rule": "url must start with $TARGET_URL"}


def test_c24_the_other_refusals_have_a_rule_too(tmp_path: Path) -> None:
    t = tools(tmp_path)
    assert "accepted" in t.report_finding(**args())
    dup = t.report_finding(**args())
    assert dup["rejected"] == "duplicate" and "already reported" in dup["rule"]
    shape = t.report_finding(**args(location={"nope": 1}))
    assert shape["rejected"] == "location" and "{path, line}" in shape["rule"]
    snip = t.report_finding(**args(), snippet="x" * 2001)
    assert snip["rejected"] == "snippet" and "2000 characters" in snip["rule"]
    for field in ("title", "description"):
        got = t.report_finding(**args(**{field: " "}))
        assert got["rejected"] == field and field in got["rule"]
    sev = t.report_finding(**args(severity="urgent"))
    assert sev["rule"] == "severity is one of critical, high, medium, low, info"


@pytest.mark.parametrize("n", [20])
def test_c24_the_limit_has_a_rule(tmp_path: Path, n: int) -> None:
    t = tools(tmp_path, steps=99)
    for i in range(n + 1):
        loc = {"method": "GET", "url": f"http://web:80/p{i}", "param": "q"}
        last = t.report_finding(**args(location=loc))
    assert last == {"rejected": "limit", "rule": "at most 20 candidates are accepted per hunt"}


def test_the_21st_call_is_judged_on_its_fields_before_the_limit(tmp_path: Path) -> None:
    t = tools(tmp_path, steps=99)
    for i in range(20):
        loc = {"method": "GET", "url": f"http://web:80/p{i}", "param": "q"}
        assert "accepted" in t.report_finding(**args(location=loc))
    bad = t.report_finding(**args(severity="urgent"))
    assert bad["rejected"] == "severity" and bad["rule"].startswith("severity is one of")
    fine = t.report_finding(
        **args(location={"method": "GET", "url": "http://web:80/z", "param": "q"})
    )
    assert fine["rejected"] == "limit"


# -- criterion 26 ----------------------------------------------------------------------------


def test_c26_box_exec_adds_no_command_refusal(tmp_path: Path) -> None:
    t = tools(tmp_path)
    got = t.box_exec("nosuchprogram")
    assert got["exit_code"] == 127 and "not found" in got["stderr"] and "rule" not in got
