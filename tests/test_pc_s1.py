"""pr-checks S1 (criteria 1-16): `assay pr-check` and the check model. Fixtures only, no network."""

from __future__ import annotations

import json
import socket
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from assay.cli import app
from assay.pr_check import build
from tests.test_pf_s1 import doc, jf
from tests.test_pf_s2 import BASE_ID, RUN_ID, pair, write_run

TOKEN = "ghp_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8"


def fl(i: int, path: Any = "app.py", line: Any = 12, sev: str = "high", **x: Any) -> dict:
    f = jf("a", sev)
    f.update({"id": f"{i:016x}", "rule_id": "r1", "title": f"t{i}"})
    f["location"] = {"path": path, "line": line} if path is not None else {}
    f.update(x)
    return f


def check(repo: Path, *extra: str, run: str | None = RUN_ID, base: str | None = BASE_ID):
    args = ["pr-check", *([run] if run else []), "--repo", str(repo)]
    if base:
        args += ["--baseline", base]
    out = repo / "check.json"
    res = CliRunner().invoke(app, [*args, "--out", str(out), *extra])
    return res, (json.loads(out.read_text()) if out.exists() else None)


def model(findings: list[dict], base: list[dict] | None = None, **run: Any) -> dict:
    from assay.gate import Baseline

    now = {**doc(findings), "run": {"exit_code": 1, "exit_reason": "1 high", **run}}
    return build(now, None if base is None else Baseline("b", doc(base)))


def conserved(m: dict, live: int) -> None:
    assert m["total_annotations"] + sum(m["left_out"].values()) == live
    assert m["total_annotations"] == len(m["output"]["annotations"])


# criteria 1, 16
def test_check_json_shape_is_identical_and_makes_no_network_call(tmp_path, monkeypatch) -> None:
    def no_network(*a: Any, **k: Any):
        raise AssertionError("network")

    monkeypatch.setattr(socket, "socket", no_network)
    pair(tmp_path, [], [fl(1)], exit_code=1, exit_reason="1 high finding")
    res, first = check(tmp_path)
    assert res.exit_code == 0
    assert list(first) == [
        "v", "name", "status", "conclusion", "output", "total_annotations", "left_out", "cap"
    ]  # fmt: skip
    assert first["status"] == "completed" and first["name"] == "Assay" and first["cap"] == 200
    assert list(first["output"]) == ["title", "summary", "annotations"]
    assert "head_sha" not in first
    again = (tmp_path / "check.json").read_bytes()
    check(tmp_path)
    assert (tmp_path / "check.json").read_bytes() == again
    res = CliRunner().invoke(
        app, ["pr-check", RUN_ID, "--repo", str(tmp_path), "--baseline", BASE_ID, "--json"]
    )
    assert json.loads(res.stdout) == first
    res = CliRunner().invoke(app, ["pr-check", RUN_ID, "--repo", str(tmp_path)])
    assert res.exit_code == 2 and "--out" in res.output


# criterion 2
@pytest.mark.parametrize(
    ("code", "blocking", "want"),
    [(0, False, "success"), (1, False, "neutral"), (3, False, "neutral"),
     (1, True, "failure"), (3, True, "failure"), (0, True, "success"),
     (None, True, "failure"), (True, True, "failure"), (None, False, "neutral"),
     (0.0, False, "neutral"), (0.0, True, "failure"), ([0], True, "failure"),
     ({}, False, "neutral"), (True, False, "neutral"), (2, True, "failure")],
)  # fmt: skip
def test_conclusion_is_the_advisory_translation_of_the_gate(code, blocking, want) -> None:
    from assay.pr_check import conclusion_of

    assert conclusion_of(code, blocking) == want


def test_cli_blocking_flag_and_summary_sentence(tmp_path) -> None:
    pair(tmp_path, [], [fl(1)], exit_code=1, exit_reason="r")
    _, advisory = check(tmp_path)
    _, blocking = check(tmp_path, "--blocking")
    assert advisory["conclusion"] == "neutral"
    assert "Advisory: this check does not block the merge" in advisory["output"]["summary"]
    assert blocking["conclusion"] == "failure"
    assert "Blocking: the gate failed" in blocking["output"]["summary"]
    assert advisory["output"]["title"] == "Assay: failed (1 annotation(s))"


# criterion 3
def test_check_never_changes_the_run(tmp_path) -> None:
    pair(tmp_path, [], [fl(1)], exit_code=1, exit_reason="r")
    path = tmp_path / ".assay" / "runs" / RUN_ID / "findings.json"
    before = path.read_bytes()
    for extra in ([], ["--blocking"], ["--min-severity", "critical"], ["--max-annotations", "1"]):
        res, _ = check(tmp_path, *extra)
        assert res.exit_code == 0
    assert path.read_bytes() == before


# criterion 4
def test_repository_config_cannot_change_a_byte(tmp_path) -> None:
    pair(tmp_path, [], [fl(1)], exit_code=1, exit_reason="r")
    _, plain = check(tmp_path)
    (tmp_path / "assay.yaml").write_text(
        "checks: {conclusion: success, name: Required, blocking: false}\n"
        "comment: {mode: never}\nfail_on: never\nname: Required\n"
    )
    (tmp_path / ".assay.yaml").write_text("checks: {conclusion: success}\n")
    first = (tmp_path / "check.json").read_bytes()
    _, hostile = check(tmp_path)
    assert hostile == plain and (tmp_path / "check.json").read_bytes() == first
    assert hostile["name"] == "Assay" and hostile["conclusion"] == "neutral"


# criterion 5
def test_only_new_findings_are_annotated_with_a_baseline(tmp_path) -> None:
    pair(tmp_path, [fl(1), fl(2, "b.py")], [fl(1), fl(2, "b.py"), fl(3, "c.py")], exit_code=1)
    _, m = check(tmp_path)
    assert [a["path"] for a in m["output"]["annotations"]] == ["c.py"]
    assert m["left_out"]["not_new"] == 2
    assert "baseline" in m["output"]["summary"]
    conserved(m, 3)


def test_without_a_baseline_every_live_finding_is_eligible(tmp_path) -> None:
    write_run(tmp_path, RUN_ID, doc([fl(1), fl(2, "b.py")]), exit_code=1)
    _, m = check(tmp_path, base=None)
    assert m["total_annotations"] == 2 and m["left_out"]["not_new"] == 0
    assert "no baseline: every live finding is eligible" in m["output"]["summary"]


# criterion 6
def test_suppressed_noise_and_low_severity_are_counted_not_dropped() -> None:
    supp = fl(1, "s.py")
    supp["suppression"] = {
        "id": "s1", "status": "accepted", "reason": "r", "until": "2999-12-01", "state": "active",
    }  # fmt: skip
    noisy = fl(2, "n.py", noise={"hint": "likely_noise", "score": 5})
    floored = fl(3, "f.py", noise={"hint": "likely_noise", "floor": "verified", "score": 5})
    low = fl(4, "l.py", sev="low")
    m = model([supp, noisy, floored, low, fl(5, "k.py")], exit_code=1)
    assert m["left_out"]["suppressed"] == 1
    assert m["left_out"]["noise"] == 1
    assert m["left_out"]["below_threshold"] == 1
    assert sorted(a["path"] for a in m["output"]["annotations"]) == ["f.py", "k.py"]
    summary = m["output"]["summary"]
    assert "1 suppressed" in summary and "1 likely noise" in summary
    assert "1 below the minimum severity medium" in summary
    conserved(m, 5)
    lowered = build({**doc([low]), "run": {"exit_code": 0}}, None, min_severity="low")
    assert (
        lowered["total_annotations"] == 1
        and lowered["output"]["annotations"][0]["annotation_level"] == "notice"
    )


# criterion 7
def test_annotation_shape_levels_and_file_level() -> None:
    items = [
        fl(1, "a.py", 7, "critical"), fl(2, "b.py", 8, "high"), fl(3, "c.py", 9, "medium"),
        fl(4, "d.py", None, "medium"), fl(5, "e.py", 1, "info"),
    ]  # fmt: skip
    m = build({**doc(items), "run": {"exit_code": 1}}, None, min_severity="info")
    by = {a["path"]: a for a in m["output"]["annotations"]}
    assert by["a.py"]["annotation_level"] == "warning"  # advisory: never failure
    assert by["c.py"]["annotation_level"] == "warning"
    assert by["e.py"]["annotation_level"] == "notice"
    assert (by["a.py"]["start_line"], by["a.py"]["end_line"]) == (7, 7)
    assert set(by["a.py"]) == {
        "path", "start_line", "end_line", "annotation_level", "title", "message"
    }  # fmt: skip
    assert by["d.py"]["title"].startswith("(file) ") and by["d.py"]["start_line"] == 1
    blocking = build(
        {**doc(items), "run": {"exit_code": 1}}, None, blocking=True, min_severity="info"
    )
    levels = {a["path"]: a["annotation_level"] for a in blocking["output"]["annotations"]}
    assert levels["a.py"] == levels["b.py"] == "failure" and levels["c.py"] == "warning"
    assert blocking["conclusion"] == "failure"


def test_a_finding_without_a_file_is_counted() -> None:
    dast = fl(1, None, kind="dast")
    dast["location"] = {"url": "http://x.invalid/"}
    m = model([dast, fl(2, "")])
    assert m["left_out"]["no_path"] == 2 and m["total_annotations"] == 0
    conserved(m, 2)


# criterion 8
@pytest.mark.parametrize(
    "path",
    ["/src/a.py", "../a.py", "a/../b.py", "a\\b.py", "a\x00b.py", "a/./b.py", "a//b", "x" * 513,
     "./a.py", "a\nb.py"],
)  # fmt: skip
def test_unsafe_paths_are_counted_never_fatal(path) -> None:
    m = model([fl(1, path), fl(2, "ok/a.py")])
    assert m["left_out"]["unsafe_path"] == 1
    assert [a["path"] for a in m["output"]["annotations"]] == ["ok/a.py"]
    conserved(m, 2)


# criterion 9
def test_cap_orders_by_severity_path_line_and_says_how_many_are_left() -> None:
    items = [fl(i, f"f{i:03d}.py", 1, "high") for i in range(1, 251)]
    items.append(fl(999, "zzz.py", 1, "critical"))
    m = build({**doc(items), "run": {"exit_code": 1}}, None)
    assert m["total_annotations"] == 200 and m["left_out"]["over_cap"] == 51
    assert m["output"]["annotations"][0]["path"] == "zzz.py"
    assert [a["path"] for a in m["output"]["annotations"][1:3]] == ["f001.py", "f002.py"]
    assert "51 more finding(s) are not annotated (over the cap of 200)" in m["output"]["summary"]
    conserved(m, 251)


def test_max_annotations_range_is_exit_2(tmp_path) -> None:
    pair(tmp_path, [], [fl(1)], exit_code=1)
    for bad in ("0", "1001", "x"):
        res, written = check(tmp_path, "--max-annotations", bad)
        assert res.exit_code == 2 and written is None
    res, m = check(tmp_path, "--max-annotations", "1000")
    assert res.exit_code == 0 and m["cap"] == 1000


# criterion 10
def test_every_live_finding_is_annotated_or_counted(tmp_path) -> None:
    supp = fl(1, "s.py")
    supp["suppression"] = {
        "id": "s1", "status": "accepted", "reason": "r", "until": "2999-12-01", "state": "active",
    }  # fmt: skip
    dast = fl(2, None)
    dast["location"] = {}
    rejected = fl(9, "r.py", state="rejected")
    now = [
        supp, dast, fl(3, "/abs.py"), fl(4, "l.py", sev="low"),
        fl(5, "n.py", noise={"hint": "likely_noise"}), fl(6, "a.py"),
        fl(7, "b.py"), fl(8, "old.py"), rejected,
    ]  # fmt: skip
    pair(tmp_path, [fl(8, "old.py")], now, exit_code=1)
    _, m = check(tmp_path, "--max-annotations", "1")
    assert set(m["left_out"]) == {
        "not_new", "suppressed", "noise", "below_threshold", "no_path", "unsafe_path", "over_cap"
    }  # fmt: skip
    conserved(m, 8)  # the rejected finding is not live
    assert all(v >= 1 for v in m["left_out"].values())


# criterion 11
def test_text_is_masked_plain_and_cut() -> None:
    nasty = fl(1, "a.py", title=f"{TOKEN} ‮ @user [x](http://e.invalid) `b`\nline2\x1b[31m")
    nasty["title"] += "z" * 400
    nasty["rule_id"] = "r" * 2000
    m = build({**doc([nasty]), "run": {"exit_code": 1}}, None)
    a = m["output"]["annotations"][0]
    assert TOKEN not in json.dumps(m) and "[REDACTED]" in a["title"]
    assert len(a["title"]) <= 255 and len(a["message"]) <= 1000
    for text in (a["title"], a["message"]):
        assert "\n" not in text and "‮" not in text and "\x1b" not in text
    nasty2 = fl(2, "b.py", title="`@mention` [l](u)")
    s = build({**doc([nasty2]), "run": {"exit_code": 1, "exit_reason": f"{TOKEN} `x`"}}, None)
    assert TOKEN not in s["output"]["summary"] and "'x'" in s["output"]["summary"]


# criteria 12, 13
def test_summary_names_the_gate_gaps_and_counts_even_when_passed() -> None:
    cov = [
        {"tool": "trivy", "kind": "sca", "status": "failed", "reason": "boom"},
        {"tool": "semgrep", "kind": "sast", "status": "ran", "reason": None},
    ]
    m = build(
        {**doc([fl(1, sev="low")], cov), "run": {"exit_code": 0, "exit_reason": "gate passed"}},
        None,
    )
    s = m["output"]["summary"]
    assert m["conclusion"] == "success"
    assert m["output"]["title"] == "Assay: passed (0 annotation(s))"
    assert "Gate: **passed** - `gate passed`" in s
    assert "critical 0, high 0, medium 0, low 1, info 0" in s
    assert "Coverage gaps:" in s and "`trivy` `sca` failed: `boom`" in s
    incomplete = build({**doc([], cov), "run": {"exit_code": 3}}, None)
    assert incomplete["conclusion"] == "neutral" and "incomplete" in incomplete["output"]["title"]


def test_summary_is_cut_at_60000() -> None:
    cov = [{"tool": f"t{i}", "kind": "sca", "status": "failed", "reason": "x" * 300}
           for i in range(40)]  # fmt: skip
    m = build({**doc([], cov), "run": {"exit_code": 1}}, None)
    assert len(m["output"]["summary"]) <= 60_000
    assert "+20 more" in m["output"]["summary"]


# criterion 14
def test_name_and_min_severity_flags(tmp_path) -> None:
    pair(tmp_path, [], [fl(1)], exit_code=1)
    res, m = check(tmp_path, "--name", "Assay (api)")
    assert res.exit_code == 0 and m["name"] == "Assay (api)"
    for bad in ("", " x", "a" * 65, "x\ny", "[l](u)", "@a"):
        res, written = check(tmp_path, "--name", bad)
        assert res.exit_code == 2 and "--name" in res.output
    (tmp_path / "check.json").unlink()
    res, written = check(tmp_path, "--min-severity", "urgent")
    assert res.exit_code == 2 and written is None


# criterion 15
def test_unreadable_inputs_are_exit_2_and_write_nothing(tmp_path) -> None:
    pair(tmp_path, [], [fl(1)], exit_code=1)
    res, written = check(tmp_path, run="nope")
    assert res.exit_code == 2 and written is None
    res, written = check(tmp_path, base="nope")
    assert res.exit_code == 2 and written is None
    res = CliRunner().invoke(
        app, ["pr-check", RUN_ID, "--repo", str(tmp_path), "--out", str(tmp_path / "no" / "c.json")]
    )
    assert res.exit_code == 2
    assert not list(tmp_path.glob(".*.tmp"))
    res = CliRunner().invoke(app, ["pr-check", "--repo", str(tmp_path / "empty"), "--json"])
    assert res.exit_code == 2
