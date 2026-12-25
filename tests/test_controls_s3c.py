"""app-controls S3c (criteria 39-46): the report section, the PR comment line and `assay controls`.
Written from the criteria; no network."""

from __future__ import annotations

import json
import re
from datetime import date
from pathlib import Path
from typing import Any

import jsonschema
import pytest
from typer.testing import CliRunner

from assay import pr_comment
from assay.cli import app
from assay.controls import view as cv
from assay.controls.catalogue import CATALOGUE, docs_table
from assay.report.data import build_report_data
from assay.report.i18n import UI
from assay.report.render import render_html

ROOT = Path(__file__).resolve().parents[1]
HOSTILE = "<img src=x onerror=alert(1)></script><script>alert(2)</script>"
RUN = "2026-11-23T10-00-00Z"


def res(
    cid: str,
    asvs: str,
    status: str,
    level: int = 1,
    reason: str | None = None,
    evidence: list[dict[str, Any]] | None = None,
    accepted: dict[str, str] | None = None,
    **extra: Any,
) -> dict[str, Any]:
    return {
        "id": cid,
        "asvs": asvs,
        "level": level,
        "title": f"title of {asvs}",
        "status": status,
        "evidence": evidence or [],
        "reason": reason,
        "accepted": accepted,
        **extra,
    }


def ev(path: str | None = "src/app.js", line: int | None = 12, **kw: Any) -> dict[str, Any]:
    return {
        "path": path,
        "line": line,
        "url_path": None,
        "tool": "controls",
        "rule": "controls-no-rate-limit",
        "finding_id": None,
        **kw,
    }


def block(results: list[dict[str, Any]] | None = None, **extra: Any) -> dict[str, Any]:
    rows = (
        results
        if results is not None
        else [
            res("CTRL-V6.3.1-1", "V6.3.1", "failed", evidence=[ev()], reason="no limiter"),
            res("CTRL-V6.2.1-1", "V6.2.1", "passed", evidence=[ev(rule=None, line=3)]),
            res("CTRL-V3.4.2-1", "V3.4.2", "unknown", reason="no detector for koa"),
            res("CTRL-V9.1.1-1", "V9.1.1", "unknown", reason="no detector for koa"),
            res("CTRL-V3.3.1-1", "V3.3.1", "unknown", reason="no auth route detected"),
            res(
                "CTRL-V9.1.2-1",
                "V9.1.2",
                "failed",
                accepted={"reason": "gateway", "expires": "2099-12-31", "source": "global"},
            ),
            res("CTRL-V11.4.2-1", "V11.4.2", "failed", level=2, reason="md5 before insert"),
        ]
    )
    return {
        "standard": "ASVS 5.0.0",
        "level": 1,
        "counts": {"passed": 1, "failed": 2, "unknown": 3, "accepted": 1},
        "results": rows,
        **extra,
    }


def doc(controls: Any = "absent") -> dict[str, Any]:
    d: dict[str, Any] = {
        "schema_version": 1,
        "run": {
            "assay_version": "0.1.0",
            "started_at": "2026-11-23T10:00:00+00:00",
            "finished_at": "2026-11-23T10:05:00+00:00",
            "exit_code": 0,
            "exit_reason": "gate passed",
        },
        "target": {"source": "/work/app", "commit": "abc1234", "ref": None},
        "tools": [{"name": "controls", "version": "1"}],
        "findings": [],
        "coverage": [{"tool": "controls", "kind": "sast", "status": "ran", "reason": None}],
    }
    if controls != "absent":
        d["controls"] = controls
    return d


def data(document: dict[str, Any], tmp_path: Path, lang: str = "en") -> dict[str, Any]:
    return build_report_data(document, tmp_path / "findings.json", lang)


# criteria 39 and 40: the report section


def test_39_the_section_counts_level_one_only_and_lists_one_row_per_control(
    tmp_path: Path,
) -> None:
    c = data(doc(block()), tmp_path)["controls"]
    assert c["counts"] == {"passed": 1, "failed": 1, "unknown": 3, "accepted": 1}
    assert [r["id"] for r in c["l1"]] == [
        "CTRL-V6.3.1-1",
        "CTRL-V6.2.1-1",
        "CTRL-V3.4.2-1",
        "CTRL-V9.1.1-1",
        "CTRL-V3.3.1-1",
        "CTRL-V9.1.2-1",
    ]
    assert [r["id"] for r in c["l2"]] == ["CTRL-V11.4.2-1"]  # a separate table, not counted
    first = c["l1"][0]
    assert first["evidence"][0]["where"] == "src/app.js:12"
    assert first["evidence"][0]["rule"] == "controls-no-rate-limit"
    assert c["l1"][5]["shown"] == "accepted" and c["l1"][5]["accepted"]["expires"] == "2099-12-31"


def test_39_unknown_reasons_are_grouped_and_the_coverage_numbers_are_there(tmp_path: Path) -> None:
    c = data(doc(block()), tmp_path)["controls"]
    assert c["unknown_groups"][0] == {
        "reason": "no detector for koa",
        "count": 2,
        "ids": ["CTRL-V3.4.2-1", "CTRL-V9.1.1-1"],
    }
    assert c["coverage"]["total"] == 70
    assert c["coverage"]["n"] + c["coverage"]["rest"] == 70
    assert "of 70 requirements" in cv.coverage_line()


def test_40_a_run_without_the_block_says_not_run_and_shows_no_zero_counts(tmp_path: Path) -> None:
    for lang in ("en", "pt-BR"):
        d = data(doc(), tmp_path, lang)
        assert d["controls"] == {"not_run": True, "flag": "--tools controls"}
        assert "{flag}" in d["ui"]["ctl_not_run"]
    assert "--tools controls" in render_html(data(doc(), tmp_path))


def test_the_section_words_exist_in_both_languages_with_the_same_fields() -> None:
    en = {k for k in UI["en"] if k.startswith("ctl_")}
    assert en == {k for k in UI["pt-BR"] if k.startswith("ctl_")} and len(en) > 20
    for k in en:
        assert UI["pt-BR"][k]
        assert set(re.findall(r"\{(\w+)\}", UI["en"][k])) == set(
            re.findall(r"\{(\w+)\}", UI["pt-BR"][k])
        ), k
    assert "CC BY-SA 4.0" in UI["en"]["ctl_attr"] and "CC BY-SA 4.0" in UI["pt-BR"]["ctl_attr"]
    assert "ASVS" in UI["en"]["ctl_attr"]


def test_the_page_script_has_no_innerhtml_and_no_remote_resource() -> None:
    js = (ROOT / "src/assay/report/assets/report.js").read_text(encoding="utf-8")
    assert "innerHTML" not in js and "insertAdjacentHTML" not in js
    html = render_html(data(doc(block()), Path("/nonexistent")))
    assert not re.search(r'(src|href)="https?://', html)


def test_hostile_evidence_text_cannot_leave_the_json_island(tmp_path: Path) -> None:
    hostile = block(
        [
            res(
                "CTRL-V6.3.1-1",
                "V6.3.1",
                "failed",
                reason=HOSTILE,
                evidence=[ev(path=HOSTILE, rule=HOSTILE)],
            )
        ],
        standard=HOSTILE,
    )
    html = render_html(data(doc(hostile), tmp_path))
    body = html.split('<script id="data"', 1)[1].split("</script>", 1)[0]
    assert "<img" not in body and "<script" not in body.lower()
    assert html.count("<script") == 2 and "onerror=alert" not in html.split("<main")[0]
    shown = data(doc(hostile), tmp_path)["controls"]["l1"][0]
    assert "\x00" not in shown["reason"]


def test_control_characters_and_bidi_marks_are_removed_from_every_text(tmp_path: Path) -> None:
    nasty = "a\x1b[31mred‮reverse\x00end"
    r = cv.result_view(res("CTRL-V6.3.1-1", "V6.3.1", "failed", reason=nasty))
    assert r is not None and r["reason"] == "a[31mredreverseend"


def test_a_block_of_an_older_or_newer_shape_is_read_with_extra_keys_ignored(
    tmp_path: Path,
) -> None:
    newer = block(
        [
            res("CTRL-V6.3.1-1", "V6.3.1", "failed", method="both", future={"x": 1}),
            res("CTRL-V3.4.1-1", "V3.4.1", "unknown", method="bogus"),
            res("CTRL-V7.4.1-1", "V7.4.1", "mystery"),  # a status Assay does not know
            {"no": "id"},  # not a result
            "junk",
        ],
        future_key=[1, 2],
    )
    c = data(doc(newer), tmp_path)["controls"]
    assert c["methods"] == ["both"] and c["unreadable"] == 2
    odd = next(r for r in c["l1"] if r["id"] == "CTRL-V7.4.1-1")
    assert odd["shown"] == "unknown" and "unrecognised status mystery" in odd["reason"]
    assert c["counts"]["unknown"] == 2 and c["counts"]["failed"] == 1  # nothing vanished
    for broken in ({"results": "x"}, [], {"counts": {}}, "nope", 7):
        assert data(doc(broken), tmp_path)["controls"] == {"invalid": True}


def test_a_block_with_a_failed_result_is_never_shown_as_passed(tmp_path: Path) -> None:
    c = data(doc(block([res("CTRL-V6.3.1-1", "V6.3.1", "failed")])), tmp_path)["controls"]
    assert c["counts"] == {"passed": 0, "failed": 1, "unknown": 0, "accepted": 0}


# criterion 41: the PR comment line


def comment(document: dict[str, Any]) -> str:
    return pr_comment.render(pr_comment.build("r", document))


def test_41_the_line_names_failed_and_unknown_from_level_one_results() -> None:
    text = comment(doc(block()))
    assert "controls: 1 failed, 3 unknown, 1 accepted, L2: 1 failed (see report)" in text


def test_41_without_accepted_the_line_is_the_plan_literal() -> None:
    b = block([res("CTRL-V6.3.1-1", "V6.3.1", "failed"), res("CTRL-V6.2.1-1", "V6.2.1", "unknown")])
    assert "controls: 1 failed, 1 unknown (see report)" in comment(doc(b))


def test_41_a_stage_that_did_not_run_leaves_the_line_out_and_a_bad_block_says_so() -> None:
    assert "controls:" not in comment(doc())
    assert "controls: the controls block cannot be read (see report)" in comment(doc({"x": 1}))


def test_41_the_line_survives_the_size_cap() -> None:
    many = [
        {
            "id": f"{i:016x}",
            "kind": "sast",
            "severity": "high",
            "state": "needs_validation",
            "title": "x" * 200,
            "rule_id": "r",
            "sources": [{"tool": "semgrep", "rule_id": "r"}],
            "location": {"path": f"src/{i}.py", "line": 1},
            "references": {"cve": None, "cwe": []},
        }
        for i in range(400)
    ]
    document = {**doc(block()), "findings": many}
    text = pr_comment.render(pr_comment.build("r", document, max_chars=2000))
    assert "controls: 1 failed, 3 unknown, 1 accepted, L2: 1 failed (see report)" in text


# criteria 42, 43: the CLI


def make_repo(tmp_path: Path, controls: Any = "absent") -> Path:
    folder = tmp_path / ".assay" / "runs" / RUN
    folder.mkdir(parents=True)
    (folder / "findings.json").write_text(json.dumps(doc(controls)), encoding="utf-8")
    return tmp_path


def run_cli(*args: str) -> Any:
    return CliRunner().invoke(app, ["controls", *args])


def test_42_list_prints_one_row_per_result_and_json_is_the_block(tmp_path: Path) -> None:
    repo = make_repo(tmp_path, block())
    r = run_cli("list", RUN, "--repo", str(repo))
    assert r.exit_code == 0, r.output
    for cid in ("CTRL-V6.3.1-1", "CTRL-V6.2.1-1", "CTRL-V9.1.2-1", "CTRL-V11.4.2-1"):
        assert cid in r.output
    assert "Also checked (ASVS L2" in r.output
    assert "no detector for koa (2)" in r.output
    assert "accepted: gateway (expires 2099-12-31, source global)" in r.output
    j = run_cli("list", RUN, "--repo", str(repo), "--json")
    out = json.loads(j.output)
    assert out["v"] == 1
    # `skipped_unreadable` is the new field of this fix pass (nothing is dropped without a count)
    assert {k: v for k, v in out.items() if k != "v"} == {**block(), "skipped_unreadable": 0}


def test_42_status_and_level_filters(tmp_path: Path) -> None:
    repo = make_repo(tmp_path, block())
    j = run_cli("list", "--repo", str(repo), "--status", "failed", "--json")
    ids = [x["id"] for x in json.loads(j.output)["results"]]
    assert ids == ["CTRL-V6.3.1-1", "CTRL-V11.4.2-1"]  # accepted is shown as accepted, not failed
    j = run_cli("list", "--repo", str(repo), "--level", "2", "--json")
    assert [x["id"] for x in json.loads(j.output)["results"]] == ["CTRL-V11.4.2-1"]
    j = run_cli("list", "--repo", str(repo), "--status", "accepted", "--json")
    assert [x["id"] for x in json.loads(j.output)["results"]] == ["CTRL-V9.1.2-1"]
    assert run_cli("list", "--repo", str(repo), "--status", "bogus").exit_code == 2
    assert run_cli("list", "--repo", str(repo), "--level", "3").exit_code == 2


def test_42_a_run_without_the_block_or_unreadable_exits_2(tmp_path: Path) -> None:
    repo = make_repo(tmp_path)
    r = run_cli("list", "--repo", str(repo))
    assert r.exit_code == 2 and "run assay scan --tools controls first" in r.output
    assert run_cli("list", "nope", "--repo", str(repo)).exit_code == 2
    assert run_cli("show", "V6.3.1", "--repo", str(repo)).exit_code == 2
    bad = make_repo(tmp_path / "b", {"results": "x"})
    assert run_cli("list", "--repo", str(bad)).exit_code == 2


def test_43_show_a_control_by_id_or_bare_asvs_id(tmp_path: Path) -> None:
    repo = make_repo(tmp_path, block())
    r = run_cli("show", "CTRL-V6.3.1-1", RUN, "--repo", str(repo))
    assert r.exit_code == 0, r.output
    assert "failed" in r.output and "src/app.js:12" in r.output
    assert "controls / controls-no-rate-limit" in r.output
    bare = run_cli("show", "V6.3.1", "--repo", str(repo))
    assert bare.exit_code == 0 and "CTRL-V6.3.1-1" in bare.output
    j = json.loads(run_cli("show", "CTRL-V6.3.1-1", "--repo", str(repo), "--json").output)
    assert j["v"] == 1 and [x["id"] for x in j["results"]] == ["CTRL-V6.3.1-1"]
    bare_json = json.loads(run_cli("show", "V6.3.1", "--repo", str(repo), "--json").output)
    assert [x["id"] for x in bare_json["results"]] == ["CTRL-V6.3.1-1"] and "result" not in j


def test_43_unknown_id_exits_2_and_a_catalogue_id_missing_from_the_run_says_so(
    tmp_path: Path,
) -> None:
    repo = make_repo(tmp_path, block())
    r = run_cli("show", "CTRL-V99.9.9-1", "--repo", str(repo))
    assert r.exit_code == 2 and "unknown control: CTRL-V99.9.9-1" in r.output
    r = run_cli("show", "not an id\x1b[31m", "--repo", str(repo))
    assert r.exit_code == 2 and "\x1b" not in r.output and "unknown control" in r.output
    r = run_cli("show", "CTRL-V7.4.1-1", "--repo", str(repo))
    assert r.exit_code == 2 and "in the catalogue but not in this run" in r.output


def test_43_a_probe_result_prints_its_replay_command_or_says_none_is_recorded(
    tmp_path: Path,
) -> None:
    probe = block(
        [
            res(
                "CTRL-V6.3.1-1",
                "V6.3.1",
                "failed",
                method="probe",
                evidence=[
                    ev(path=None, line=None, url_path="/login", replay="assay hunt replay x")
                ],
            ),
            res("CTRL-V7.4.1-1", "V7.4.1", "unknown", method="probe", reason="probe timed out"),
        ]
    )
    repo = make_repo(tmp_path, probe)
    r = run_cli("show", "CTRL-V6.3.1-1", "--repo", str(repo))
    assert "replay: assay hunt replay x" in r.output and "request /login" in r.output
    r = run_cli("show", "CTRL-V7.4.1-1", "--repo", str(repo))
    assert "replay: not recorded in this run" in r.output


def test_text_from_the_run_is_neutralised_before_it_is_printed(tmp_path: Path) -> None:
    hostile = block([res("CTRL-V6.3.1-1", "V6.3.1", "failed", reason="x\x1b]0;pwned\x07‮y")])
    repo = make_repo(tmp_path, hostile)
    for args in (("list",), ("show", "CTRL-V6.3.1-1")):
        r = run_cli(*args, "--repo", str(repo))
        assert "\x1b" not in r.output and "\x07" not in r.output and "‮" not in r.output
    j = run_cli("list", "--repo", str(repo), "--json")
    assert "\x1b" not in j.output and "‮" not in j.output  # escaped by JSON


def docs_rows(name: str) -> list[tuple[str, ...]]:
    """(id, ASVS id, level, kind, severity, title) of each catalogue row of a docs page, read
    from the page text, not from the catalogue module."""
    out = []
    for line in (ROOT / "docs" / name).read_text(encoding="utf-8").splitlines():
        m = re.match(r"^\| `(CTRL-V[\d.]+-\d+)` \| ", line)
        if m:
            cells = [c.strip() for c in line.strip().strip("|").split(" | ")]
            out.append((m.group(1), *cells[1:6]))
    return out


def test_catalogue_command_matches_the_docs_tables_read_as_text() -> None:
    r = run_cli("catalogue", "--json")
    assert r.exit_code == 0
    out = json.loads(r.output)
    first = out["controls"][0]
    assert set(first) == {"id", "asvs", "level", "title", "kind", "severity", "gate"}
    from_cli = [
        (c["id"], c["asvs"], str(c["level"]), c["kind"], c["severity"], c["title"])
        for c in out["controls"]
    ]
    for page in ("controls.md", "reference.md"):
        rows = docs_rows(page)
        assert len(rows) > 10, page
        assert [(r[0], r[1], r[2], r[5]) for r in rows] == [
            (c[0], c[1], c[2], c[5]) for c in from_cli
        ], page
        assert rows == from_cli, page
    text = run_cli("catalogue").output
    assert all(e.id in text for e in CATALOGUE)
    assert docs_table() in (ROOT / "docs/reference.md").read_text(encoding="utf-8")


def test_list_json_counts_the_entries_that_are_not_results(tmp_path: Path) -> None:
    b = block([res("CTRL-V6.3.1-1", "V6.3.1", "failed"), "junk", 7, {"no": "id"}])
    repo = make_repo(tmp_path, b)
    out = json.loads(run_cli("list", RUN, "--repo", str(repo), "--json").output)
    assert out["skipped_unreadable"] == 3 and len(out["results"]) == 1
    text = run_cli("list", RUN, "--repo", str(repo)).output
    assert "3 result(s) in the block could not be read" in text


def test_pt_br_advisory_wording_is_natural() -> None:
    assert "a menos que esteja no gate" in UI["pt-BR"]["ctl_advisory"]
    assert "tenha gate" not in UI["pt-BR"]["ctl_advisory"]


# criterion 44: the schema


def test_44_the_schema_accepts_the_block_and_rejects_an_unknown_status() -> None:
    schema = json.loads((ROOT / "schema/findings.v1.json").read_text(encoding="utf-8"))
    sub = {**schema["properties"]["controls"], "$defs": schema["$defs"]}
    jsonschema.validate(block(), sub)
    jsonschema.validate(block([res("CTRL-V6.3.1-1", "V6.3.1", "failed", method="probe")]), sub)
    with pytest.raises(jsonschema.ValidationError):
        jsonschema.validate(block([res("CTRL-V6.3.1-1", "V6.3.1", "maybe")]), sub)


# criterion 46: the 70 requirements line


def test_46_the_final_counts_say_how_many_of_the_70_have_a_check() -> None:
    # S3b: a probe entry counts too now that its probe exists (HSTS, logout, .git)
    probes = {"CTRL-V3.4.1-1", "CTRL-V7.4.1-1", "CTRL-V13.4.1-1", "CTRL-V8.2.2-1"}
    n = sum(
        1 for e in CATALOGUE if e.level == 1 and (e.detectors or e.kind == "iac" or e.id in probes)
    )
    assert cv.coverage_line() == (
        f"ASVS level 1: {n} of 70 requirements have a check; the other {70 - n} are not "
        "checked and are unknown, not missing"
    )
    assert run_cli("catalogue").output.count("of 70 requirements") == 1


# the overview and web payloads ignore the block


def test_the_overview_and_the_finding_payloads_ignore_the_block(tmp_path: Path) -> None:
    from assay.insight.finding import build_finding_detail
    from assay.insight.overview import build_overview

    finding = {
        "id": "a" * 16,
        "kind": "sast",
        "severity": "medium",
        "state": "needs_validation",
        "title": "Login limits attempts: not met (V6.3.1)",
        "rule_id": "controls-no-rate-limit",
        "sources": [{"tool": "controls", "rule_id": "controls-no-rate-limit"}],
        "location": {"path": "src/app.js", "line": 12},
        "references": {"control": "CTRL-V6.3.1-1", "asvs": "V6.3.1"},
    }
    for shape in (block(), {"results": "junk", "gate_ids": 5}, "text", 7):
        repo = make_repo(tmp_path / str(abs(hash(str(shape)))), shape)
        path = repo / ".assay" / "runs" / RUN / "findings.json"
        document = json.loads(path.read_text(encoding="utf-8"))
        path.write_text(json.dumps({**document, "findings": [finding]}), encoding="utf-8")
        assert build_overview(repo, path)["top"][0]["id"] == "a" * 16
        assert build_finding_detail(repo, path, "a" * 16)["finding"]["id"] == "a" * 16


# criterion 45: docs/controls.md


def test_45_docs_controls_has_the_catalogue_table_and_the_attribution_line() -> None:
    text = (ROOT / "docs/controls.md").read_text(encoding="utf-8")
    assert docs_table() in text
    assert "OWASP Application Security Verification Standard 5.0.0, CC BY-SA 4.0" in text
    assert "https://github.com/OWASP/ASVS" in text
    assert "CC BY-SA 4.0" in (ROOT / "docs/NOTICE").read_text(encoding="utf-8")


# fix pass (review of PR 111): caps bound the output, never the counting


def passed_many(n: int) -> list[dict[str, Any]]:
    return [res(f"CTRL-V1.1.{i}-1", f"V1.1.{i}", "passed") for i in range(n)]


def test_f1_a_failure_past_the_row_cap_is_still_counted_and_shown() -> None:
    rows = [*passed_many(100_000 // 10), res("CTRL-V6.3.1-1", "V6.3.1", "failed", reason="late")]
    v = cv.view(block(rows))
    assert v is not None and v["counts"]["failed"] == 1 and v["counts"]["passed"] == 10_000
    assert v["l1"][0]["id"] == "CTRL-V6.3.1-1"  # failed rows are never the ones cut
    assert len(v["l1"]) == cv.MAX_ROWS and v["not_shown"] == 10_001 - cv.MAX_ROWS
    assert v["unreadable"] == 0  # cut results are not "could not be read"
    assert "controls: 1 failed, 0 unknown (see report)" in comment(doc(block(rows)))


def test_f1_a_failure_in_the_last_of_twenty_thousand_results_reads_failed() -> None:
    rows = [*passed_many(cv.MAX_CONSIDERED - 1), res("CTRL-V6.3.1-1", "V6.3.1", "failed")]
    assert "controls: 1 failed, 0 unknown (see report)" in comment(doc(block(rows)))


def test_f1_a_block_over_the_input_bound_is_a_visible_state_not_zeros(tmp_path: Path) -> None:
    rows = passed_many(cv.MAX_CONSIDERED + 1)
    text = comment(doc(block(rows)))
    assert f"controls: block too large ({cv.MAX_CONSIDERED + 1} results), see report" in text
    assert "0 failed" not in text
    c = data(doc(block(rows)), tmp_path)["controls"]
    assert c["invalid"] and c["too_large"] == cv.MAX_CONSIDERED + 1
    page = render_html(data(doc(block(rows)), tmp_path))
    assert "block too large" in page or "too_large" in page


def test_f1_the_report_says_when_rows_are_cut_in_both_languages(tmp_path: Path) -> None:
    for lang in ("en", "pt-BR"):
        c = data(doc(block(passed_many(600))), tmp_path, lang)["controls"]
        assert c["not_shown"] == 100
        assert (
            "{n}" in UI[lang]["ctl_not_shown"]
            and "assay controls list" in UI[lang]["ctl_not_shown"]
        )


def test_f1_the_cli_refuses_a_block_over_the_bound_with_exit_2(tmp_path: Path) -> None:
    repo = make_repo(tmp_path, block(passed_many(cv.MAX_CONSIDERED + 1)))
    r = run_cli("list", RUN, "--repo", str(repo))
    assert r.exit_code == 2 and "block too large" in r.output


def test_f2_evidence_per_result_is_capped_and_fast(monkeypatch: pytest.MonkeyPatch) -> None:
    # "fast" is counted, not timed: only the kept entries are cleaned, never all 5000.
    long_path = "p" * 1000
    cleaned: list[object] = []
    real_clean = cv.clean

    def counting_clean(value: object, cap: int) -> object:
        if value == long_path:
            cleaned.append(value)
        return real_clean(value, cap)

    monkeypatch.setattr(cv, "clean", counting_clean)
    entries = [ev(path=long_path, line=i) for i in range(5000)]
    v = cv.view(block([res("CTRL-V6.3.1-1", "V6.3.1", "failed", evidence=entries)]))
    assert len(cleaned) == cv.MAX_EVIDENCE
    assert v is not None
    row = v["l1"][0]
    assert len(row["evidence"]) == cv.MAX_EVIDENCE and row["evidence_more"] == 5000 - 20
    assert all(len(e["where"]) <= 320 for e in row["evidence"])


def test_f2_total_evidence_text_is_capped_across_results() -> None:
    entries = [ev(path="p" * 300, line=i) for i in range(20)]
    rows = [res(f"CTRL-V1.1.{i}-1", f"V1.1.{i}", "failed", evidence=entries) for i in range(2000)]
    v = cv.view(block(rows))
    assert v is not None and v["counts"]["failed"] == 2000
    kept = sum(len(e["where"]) for r in v["l1"] for e in r["evidence"])
    assert kept <= cv.EVIDENCE_CHARS + 1000


# fix pass: an accepted failure reads accepted FAILED, and an expired accept does not hold

TODAY = date(2026, 12, 1)


def accepted_failed_block(expires: str) -> dict[str, Any]:
    return block(
        [
            res(
                "CTRL-V9.1.2-1",
                "V9.1.2",
                "failed",
                reason="no limiter found",
                accepted={"reason": "gateway", "expires": expires, "source": "global"},
            )
        ]
    )


def test_f3_an_accepted_failed_control_is_marked_failed_with_both_reasons(tmp_path: Path) -> None:
    v = cv.view(accepted_failed_block("2026-12-31"), today=TODAY)
    assert v is not None
    row = v["l1"][0]
    assert row["shown"] == "accepted" and row["accepted_failed"] and not row["accept_expired"]
    assert row["reason"] == "no limiter found" and row["accepted"]["reason"] == "gateway"
    assert v["accepted_failed"] == 1 and v["counts"]["failed"] == 0
    js = (ROOT / "src/assay/report/assets/report.js").read_text(encoding="utf-8")
    assert "ctl_accepted_failed" in js and "ctl_failed_reason" in js
    assert UI["en"]["ctl_accepted_failed"] == "accepted (failed check)"
    assert UI["en"]["ctl_accepted_failed_n"].format(n=1) == "1 failed check(s) accepted"
    assert data(doc(accepted_failed_block("2999-01-01")), tmp_path)["controls"]["accepted_failed"]


def test_f3_the_accept_holds_through_its_last_day() -> None:
    v = cv.view(accepted_failed_block("2026-12-01"), today=TODAY)
    assert v is not None and v["counts"]["accepted"] == 1 and v["counts"]["failed"] == 0


def test_f3_an_accept_past_its_expiry_is_a_failed_control_not_an_accepted_one() -> None:
    v = cv.view(accepted_failed_block("2026-11-30"), today=TODAY)
    assert v is not None
    row = v["l1"][0]
    assert row["shown"] == "failed" and row["accept_expired"] == "2026-11-30"
    assert v["counts"] == {"passed": 0, "failed": 1, "unknown": 0, "accepted": 0}
    assert v["accepted_failed"] == 0


@pytest.mark.parametrize("expires", ["", "never", "2026-13-45", "20261231", None])
def test_f3_an_accept_with_an_unreadable_date_does_not_hold(expires: Any) -> None:
    v = cv.view(accepted_failed_block(expires), today=TODAY)  # type: ignore[arg-type]
    assert v is not None and v["counts"]["failed"] == 1 and v["counts"]["accepted"] == 0


def test_f3_the_report_and_the_cli_say_accept_expired(tmp_path: Path) -> None:
    c = data(doc(accepted_failed_block("2020-01-01")), tmp_path)["controls"]
    assert c["counts"]["failed"] == 1 and c["l1"][0]["accept_expired"] == "2020-01-01"
    repo = make_repo(tmp_path / "r", accepted_failed_block("2020-01-01"))
    out = run_cli("list", RUN, "--repo", str(repo)).output
    assert "failed (accept expired 2020-01-01)" in out and "1 failed" in out
    repo2 = make_repo(tmp_path / "q", accepted_failed_block("2999-01-01"))
    out2 = run_cli("list", RUN, "--repo", str(repo2)).output
    assert "accepted (failed check)" in out2 and "no limiter found" in out2
    assert "gateway" in out2 and "1 failed check(s) accepted" in out2


def test_f3_the_pr_line_counts_an_expired_accept_as_failed() -> None:
    text = comment(doc(accepted_failed_block("2020-01-01")))
    assert "controls: 1 failed, 0 unknown (see report)" in text


def test_f4_a_failed_level_two_control_is_named_on_the_line_only_when_there_is_one() -> None:
    only_l2 = block([res("CTRL-V11.4.2-1", "V11.4.2", "failed", level=2)])
    assert "controls: 0 failed, 0 unknown, L2: 1 failed (see report)" in comment(doc(only_l2))
    none = block([res("CTRL-V6.2.1-1", "V6.2.1", "passed")])
    assert "controls: 0 failed, 0 unknown (see report)" in comment(doc(none))
    assert "L2" not in comment(doc(none))


def test_f4_the_level_two_part_survives_the_size_cap() -> None:
    only_l2 = block([res("CTRL-V11.4.2-1", "V11.4.2", "failed", level=2)])
    text = pr_comment.render(pr_comment.build("r", doc(only_l2), max_chars=500))
    assert "L2: 1 failed" in text
