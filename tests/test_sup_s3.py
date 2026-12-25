"""suppressions S3 (criteria 35-44): SARIF, pr-comment, overview, report, terminal summary,
`--baseline`, `--hunt`, the triggers and the docs. Values come from the plan."""

from __future__ import annotations

import json
import re
from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest

import assay.suppress as sup
from assay.gate import Baseline
from assay.hunt.run import _suppress_added, gate_verdict
from assay.insight.overview import build_overview, render_overview
from assay.output import summary
from assay.report.data import build_report_data
from assay.sarif import to_sarif
from tests.sup_support import (
    LEAK,
    NOW,
    add_finding,
    day,
    entries,
    latest_document,
    make_finding,
    make_repo,
    scan,
)
from tests.test_pf_s2 import comment, pair, section, write_run
from tests.test_trg_s1 import Hook, commit
from tests.test_trg_s1 import finding as trg_finding
from tests.test_trg_s1 import make_repo as make_git_repo

HIGH = make_finding(1, "high")
OTHER = make_finding(2, "high")
MEDIUM = make_finding(3, "medium")


@pytest.fixture
def hook(tmp_path: Path) -> Hook:
    repo = make_git_repo(tmp_path)
    commit(repo, "first", {"a.py": "x = 1\n", "README.md": "hi\n"})
    return Hook(tmp_path, repo)


@pytest.fixture(autouse=True)
def _clock(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sup, "utc_now", lambda: NOW)


def run_dir(repo: Path) -> Path:
    return sorted((repo / ".assay" / "runs").iterdir())[-1]


def suppressed_repo(tmp_path: Path, until: str | None = None, **scan_opts: Any) -> Path:
    repo = make_repo(tmp_path)
    scan(repo, [HIGH, OTHER, MEDIUM])
    add_finding(repo, HIGH, *(["--until", until] if until else []))
    scan(repo, [HIGH, OTHER, MEDIUM], **scan_opts)
    return repo


# ---------------------------------------------------------------- criterion 35: SARIF


def test_c35_sarif_carries_suppressions_only_on_active_ones(tmp_path: Path):
    repo = suppressed_repo(tmp_path, day(30))
    doc = latest_document(repo)
    results = {r["partialFingerprints"]["assay/v1"]: r for r in to_sarif(doc)["runs"][0]["results"]}
    mark = doc["findings"][0]["suppression"] if doc["findings"][0]["id"] == HIGH.id else None
    assert mark is not None or any(
        f["id"] == HIGH.id and "suppression" in f for f in doc["findings"]
    )
    got = results[HIGH.id]["suppressions"]
    assert got == [
        {
            "kind": "external",
            "status": "accepted",
            "justification": "reviewed by the team",
            "properties": {
                "assay_id": entries(repo)[0]["id"],
                "assay_status": "accepted",
                "owner": entries(repo)[0]["owner"],
                "until": day(30),
            },
        }
    ]
    assert "suppressions" not in results[OTHER.id]
    assert "suppression_expired" not in results[HIGH.id]["properties"]


def test_c35_an_expired_one_has_no_array_and_a_flag(tmp_path: Path):
    repo = suppressed_repo(tmp_path, day(1), now=NOW + timedelta(days=2))
    result = next(
        r
        for r in to_sarif(latest_document(repo))["runs"][0]["results"]
        if r["partialFingerprints"]["assay/v1"] == HIGH.id
    )
    assert "suppressions" not in result and result["properties"]["suppression_expired"] is True


def test_c35_a_document_without_a_mark_gives_todays_sarif(tmp_path: Path):
    repo = make_repo(tmp_path)
    scan(repo, [HIGH])
    text = json.dumps(to_sarif(latest_document(repo)))
    assert "suppression" not in text


def test_c35_the_justification_is_cut_at_200_and_masked(tmp_path: Path):
    repo = make_repo(tmp_path)
    scan(repo, [HIGH])
    reason = f"{LEAK} " + "r" * 400
    add_finding(repo, HIGH)  # the first entry, replaced below with a long reason
    from tests.sup_support import suppress

    suppress(repo, "add", "--finding", HIGH.id, "--status", "accepted", "--reason", reason[:500])
    scan(repo, [HIGH])
    result = to_sarif(latest_document(repo))["runs"][0]["results"][0]
    text = result["suppressions"][0]["justification"]
    assert len(text) <= 200 and LEAK not in json.dumps(result)


# ---------------------------------------------------------------- criterion 36: --baseline


def base_of(*findings: Any) -> Baseline:
    return Baseline(
        "base-run",
        {
            "findings": [f.to_json() for f in findings],
            "coverage": [{"tool": "trivy", "kind": "sca", "status": "ran", "reason": None}],
        },
    )


def test_c36_a_new_suppressed_finding_is_not_introduced(tmp_path: Path):
    repo = make_repo(tmp_path)
    scan(repo, [HIGH])
    add_finding(repo, HIGH)
    result = scan(repo, [HIGH], fail_on="high", baseline=base_of())
    doc = latest_document(repo)
    assert result.code == 0
    assert doc["run"]["baseline"]["introduced"] == 0
    assert doc["run"]["baseline"]["new_ids"] == []


def test_c36_an_expired_finding_in_the_base_exits_0_with_a_warning(tmp_path: Path):
    repo = make_repo(tmp_path)
    scan(repo, [HIGH])
    add_finding(repo, HIGH, "--until", day(0))
    later = NOW + timedelta(days=1)
    result = scan(repo, [HIGH], now=later, fail_on="high", baseline=base_of(HIGH))
    doc = latest_document(repo)
    assert result.code == 0
    assert "expired suppression" not in doc["run"]["exit_reason"]  # the reason does not change
    assert f"suppression expired: {entries(repo)[0]['id']}" in result.err
    assert doc["run"]["suppressions"]["expired"] == 1
    assert doc["run"]["baseline"]["introduced"] == 0
    # without --baseline the same case fails with the reason (criterion 12)
    plain = scan(repo, [HIGH], now=later, fail_on="high")
    assert plain.code == 1
    assert "1 expired suppression(s)" in latest_document(repo)["run"]["exit_reason"]


# ---------------------------------------------------------------- criterion 37: --hunt


def hunted_document(state: str, **extra: Any) -> dict[str, Any]:
    f = HIGH.to_json()
    f["suppression"] = {
        "id": "sup-1234567890",
        "status": "accepted",
        "reason": "reviewed by the team",
        "owner": "ana",
        "until": day(30),
        "state": state,
    }
    return {
        "findings": [f],
        "coverage": [{"tool": "trivy", "kind": "sca", "status": "ran", "reason": None}],
        "run": {**extra},
    }


def test_c37_the_final_gate_uses_the_recorded_mark(tmp_path: Path):
    verdict = gate_verdict(hunted_document("active"), "high")
    assert verdict.code == 0
    assert verdict.reason == "gate passed: no finding at or above high (1 suppressed)"
    expiring = gate_verdict(hunted_document("expiring"), "high")
    assert expiring.code == 0
    expired = gate_verdict(hunted_document("expired"), "high")
    assert expired.code == 1
    assert "1 expired suppression(s): sup-1234567890 (until" in expired.reason


def test_c37_the_recorded_new_only_gate_also_skips_suppressed(tmp_path: Path):
    doc = hunted_document(
        "active", baseline={"id": "b", "introduced": 1, "new_ids": [HIGH.id], "commit": None}
    )
    verdict = gate_verdict(doc, "high")
    assert verdict.code == 0 and doc["run"]["baseline"]["introduced"] == 0


def entry_for(finding_id: str, until: str) -> dict[str, Any]:
    scope = {"finding": finding_id}
    return {
        "id": sup.scope_id(scope),
        "scope": scope,
        "status": "accepted",
        "reason": "reviewed by the team",
        "owner": "ana",
        "created": day(0),
        "until": until,
        "via": "cli",
    }


def test_c37_what_the_hunt_adds_gets_the_scan_snapshot(tmp_path: Path):
    added = HIGH.to_json()
    document = {"findings": [OTHER.to_json(), added], "run": {}, "coverage": []}
    snapshot = sup.Snapshot([entry_for(HIGH.id, day(30))], [], True, "home", NOW.date())
    _suppress_added(document, {OTHER.id}, snapshot)
    by = {f["id"]: f for f in document["findings"]}
    assert by[HIGH.id]["suppression"]["state"] == "active" and "suppression" not in by[OTHER.id]
    assert document["run"]["suppressions"]["active"] == 1
    assert gate_verdict(document, "high").code == 1  # OTHER still counts


def test_c37_the_hunt_does_not_reread_the_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    def boom(*_a: Any, **_k: Any) -> None:
        raise AssertionError("the suppression file was read again")

    monkeypatch.setattr(sup, "load_file", boom)
    monkeypatch.setattr(sup, "load_for_scan", boom)
    document = {"findings": [HIGH.to_json()], "run": {}, "coverage": []}
    snapshot = sup.Snapshot([entry_for(HIGH.id, day(30))], [], True, "home", NOW.date())
    _suppress_added(document, set(), snapshot)
    assert gate_verdict(document, "high").code == 0


# ---------------------------------------------------------------- criterion 38


def test_c38_an_entry_added_during_a_scan_applies_to_the_next_one(tmp_path: Path):
    from assay.config import ScanOptions
    from assay.tools.base import ToolRun
    from tests.conftest import FakeRunner, run_cli

    repo = make_repo(tmp_path)
    scan(repo, [HIGH])

    def run(_ctx: Any) -> ToolRun:
        add_finding(repo, HIGH)  # the user suppresses while the tool is running
        return ToolRun("trivy", ["sca", "secret"], findings=[HIGH])

    result = run_cli(
        ScanOptions(target=str(repo), tools=["trivy"], fail_on="high"),
        FakeRunner({}),
        static_tools=[("trivy", ["sca", "secret"], run)],
        now=lambda: NOW,
    )
    assert result.code == 1 and "suppressions" not in latest_document(repo)["run"]
    assert scan(repo, [HIGH], fail_on="high").code == 0


# ---------------------------------------------------------------- criteria 39, 40: pr-comment


def jf(n: str, severity: str = "high", **extra: Any) -> dict[str, Any]:
    from tests.test_pf_s1 import jf as base

    return {**base(n, severity), **extra}


def mark(sup_id: str, until: str, state: str) -> dict[str, Any]:
    return {
        "suppression": {
            "id": sup_id,
            "status": "accepted",
            "reason": "r",
            "owner": "o",
            "until": until,
            "state": state,
        }
    }


SUMMARY = {
    "active": 1,
    "expiring": 1,
    "expired": 1,
    "untouched": 0,
    "within_days": 14,
    "source": "home",
}


def commented(tmp_path: Path, *extra: str) -> tuple[str, dict[str, Any]]:
    now = [
        jf("a", **mark("sup-aaaaaaaaaa", day(90), "active")),
        jf("b", **mark("sup-bbbbbbbbbb", day(5), "expiring")),
        jf("c", **mark("sup-cccccccccc", day(-3), "expired")),
        jf("d", "medium", **mark("sup-dddddddddd", day(60), "active")),
        jf("e", "low"),
    ]
    from tests.test_pf_s1 import doc

    write_run(tmp_path, "2026-01-01T00-00-00Z", doc([jf("e", "low")]))
    write_run(tmp_path, "2026-01-02T00-00-00Z", doc(now), suppressions=SUMMARY)
    text = comment(tmp_path, *extra).output
    return text, json.loads(comment(tmp_path, "--json").output)


def test_c39_the_comment_shows_suppressed_and_takes_them_out(tmp_path: Path):
    text, model = commented(tmp_path)
    assert "Suppressed: 3" in text
    assert model["suppressed"]["count"] == 3
    assert [i["id"] for i in model["suppressed"]["expiring"]] == ["sup-bbbbbbbbbb"]
    assert [i["id"] for i in model["suppressed"]["expired"]] == ["sup-cccccccccc"]
    assert model["counts"]["high"] == 1 and model["counts"]["medium"] == 0  # only the expired c
    assert [f["id"] for f in model["new"]] == [jf("c")["id"]]
    assert [f["id"] for f in model["top"]] == [jf("c")["id"], jf("e", "low")["id"]]
    assert "### Suppressed (expiring soon)" in text and "### Expired suppressions" in text
    assert "`sup-bbbbbbbbbb`" in section(text, "Suppressed (expiring soon)")
    assert "`sup-cccccccccc`" in section(text, "Expired suppressions")


def test_c39_no_run_suppressions_means_no_new_field_or_line(tmp_path: Path):
    pair(tmp_path, [jf("a")], [jf("a")])
    out = comment(tmp_path).output
    assert "Suppressed" not in out and "suppressed" not in json.loads(
        comment(tmp_path, "--json").output
    )


def test_c39_limits_are_5_expiring_and_10_expired(tmp_path: Path):
    from tests.test_pf_s1 import doc

    many = [jf(chr(97 + i), **mark(f"sup-{i:010d}", day(3), "expiring")) for i in range(7)]
    many += [jf(chr(65 + i), **mark(f"sup-9{i:09d}", day(-1), "expired")) for i in range(12)]
    write_run(tmp_path, "2026-01-01T00-00-00Z", doc([]))
    write_run(tmp_path, "2026-01-02T00-00-00Z", doc(many), suppressions=SUMMARY)
    model = json.loads(comment(tmp_path, "--json").output)
    assert len(model["suppressed"]["expiring"]) == 5 and len(model["suppressed"]["expired"]) == 10
    assert model["more"] == {"expiring": 2, "expired": 2, "new": model["more"].get("new", 0)} or (
        model["more"]["expiring"] == 2 and model["more"]["expired"] == 2
    )


def test_c40_trimming_drops_expiring_before_fixed_and_expired_after_top(tmp_path: Path):
    from assay.pr_comment import DROP_ORDER

    assert DROP_ORDER.index("expiring") < DROP_ORDER.index("fixed")
    assert DROP_ORDER.index("expired") > DROP_ORDER.index("top")
    from tests.test_pf_s1 import doc

    now = [jf(chr(97 + i), **mark(f"sup-a{i:09d}", day(5), "expiring")) for i in range(5)]
    now += [jf(chr(98 + i), **mark(f"sup-b{i:09d}", day(-1), "expired")) for i in range(10)]
    # the expired ones were in the base: they are in Top risks and not in New
    old = [jf(chr(80 + i)) for i in range(8)] + [jf(chr(98 + i)) for i in range(10)]
    write_run(tmp_path, "2026-01-01T00-00-00Z", doc(old))
    write_run(tmp_path, "2026-01-02T00-00-00Z", doc(now), suppressions=SUMMARY)
    from assay.pr_comment import build, fit, render
    from assay.runs import load_baseline, read_document

    base = load_baseline("2026-01-01T00-00-00Z", tmp_path)
    model = build(
        "r", read_document(tmp_path / ".assay/runs/2026-01-02T00-00-00Z/findings.json"), base
    )
    assert model["suppressed"]["expiring"] and model["fixed"] and model["top"]
    no_expiring = {**model, "suppressed": {**model["suppressed"], "expiring": []}}
    fitted = fit(model, len(render(no_expiring)) + 120)
    assert (
        fitted["suppressed"]["expiring"] == []
        and fitted["fixed"]
        and fitted["suppressed"]["expired"]
    )
    no_fixed = {**no_expiring, "fixed": []}
    fitted = fit(model, len(render(no_fixed)) + 120)
    assert fitted["fixed"] == [] and fitted["top"] and fitted["suppressed"]["expired"]
    bare = {
        **no_fixed,
        "changed": [],
        "top": [],
        "suppressed": {**model["suppressed"], "expiring": []},
    }
    fitted = fit(model, len(render(bare)) + 120)
    assert fitted["top"] == [] and fitted["suppressed"]["expired"]  # expired outlives top risks


def test_c40_target_text_is_masked_in_a_code_span_and_cut(tmp_path: Path):
    from tests.test_pf_s1 import doc

    title = f"leak {LEAK} " + "t" * 300
    f = jf("a", **mark("sup-aaaaaaaaaa", day(5), "expiring"))
    f["title"] = title
    write_run(tmp_path, "2026-01-01T00-00-00Z", doc([]))
    write_run(tmp_path, "2026-01-02T00-00-00Z", doc([f]), suppressions=SUMMARY)
    text = comment(tmp_path).output
    line = next(x for x in text.splitlines() if x.startswith("- `sup-aaaaaaaaaa`"))
    assert LEAK not in text and "[REDACTED]" in line and line.endswith("...`")


# ---------------------------------------------------------------- criterion 41: summaries


def test_c41_terminal_summary_line_and_counts(tmp_path: Path):
    repo = make_repo(tmp_path)
    scan(repo, [HIGH, OTHER, MEDIUM])
    add_finding(repo, HIGH, "--until", day(5))
    result = scan(repo, [HIGH, OTHER, MEDIUM], fail_on="high")
    assert "findings: 2" in result.out  # the suppressed one is not counted
    assert "suppressed 1 (1 expiring within 14 days, 0 expired)" in result.out
    assert (
        f"  accepted       high     {HIGH.id}  finding 1 - reviewed by the team (until {day(5)})"
        in result.out
    )
    lines = result.out.splitlines()
    assert lines.index(next(x for x in lines if x.startswith("suppressed 1"))) < next(
        i for i, x in enumerate(lines) if x.startswith("exit ")
    )


def test_c41_no_suppression_no_new_line(tmp_path: Path):
    repo = make_repo(tmp_path)
    result = scan(repo, [HIGH])
    assert "suppressed" not in result.out and "findings: 1" in result.out


def test_c41_terminal_summary_is_capped_at_20_lines():
    findings = [
        {
            **make_finding(n, "low").to_json(),
            "suppression": {
                "id": f"sup-{n:010d}",
                "status": "accepted",
                "reason": "why not",
                "owner": "o",
                "until": day(30),
                "state": "active",
            },
        }
        for n in range(1, 26)
    ]
    lines = sup.summary_lines(findings)
    assert lines[0] == "suppressed 25 (0 expiring within 14 days, 0 expired)"
    assert len(lines) == 1 + 20 + 1 and lines[-1].startswith("  ... 5 more")


def test_c41_overview_counts_and_lines(tmp_path: Path):
    repo = suppressed_repo(tmp_path, day(5))
    overview = build_overview(repo, run_dir(repo) / "findings.json")
    assert overview["counts"]["high"] == 1 and overview["counts"]["medium"] == 1
    assert overview["suppressed"]["count"] == 1 and overview["suppressed"]["expiring"] == 1
    assert [t["id"] for t in overview["top"]] == [OTHER.id, MEDIUM.id]
    text = render_overview(overview)
    assert "suppressed 1 (1 expiring within 14 days, 0 expired)" in text
    assert "reviewed by the team" in text


def test_c41_overview_without_suppressions_is_unchanged(tmp_path: Path):
    repo = make_repo(tmp_path)
    scan(repo, [HIGH])
    overview = build_overview(repo, run_dir(repo) / "findings.json")
    assert "suppressed" not in overview and "suppressed" not in render_overview(overview)


def test_c41_report_data_counts_and_marks(tmp_path: Path):
    repo = suppressed_repo(tmp_path, day(5))
    path = run_dir(repo) / "findings.json"
    data = build_report_data(json.loads(path.read_text()), path)
    assert data["counts"]["severity"]["high"] == 1 and data["counts"]["total"] == 2
    assert data["suppressed"]["count"] == 1 and data["suppressed"]["items"][0]["id"] == HIGH.id
    occ = next(o for g in data["groups"] for o in g["occurrences"] if o["id"] == HIGH.id)
    assert occ["suppressed"] is True and occ["suppression"]["state"] == "expiring"
    assert (
        "suppressed" in data["ui"]
        and "suppressed" in build_report_data(json.loads(path.read_text()), path, "pt-BR")["ui"]
    )


def test_c41_report_without_marks_has_no_block(tmp_path: Path):
    repo = make_repo(tmp_path)
    scan(repo, [HIGH])
    path = run_dir(repo) / "findings.json"
    assert "suppressed" not in build_report_data(json.loads(path.read_text()), path)


def test_c41_summary_function_leaves_the_document_alone():
    doc = json.loads(json.dumps(hunted_document("active")))
    doc["run"] = {"exit_code": 0, "exit_reason": "x"}
    text = summary(doc, Path("out.json"))
    assert "findings: 0" in text and text.count("suppressed 1") == 1


# ---------------------------------------------------------------- criterion 42: triggers


def hook_finding(fid: str, state: str | None) -> dict[str, Any]:
    f = trg_finding(fid)
    if state:
        f.update(mark("sup-1234567890", day(5), state))
    return f


def test_c42_hook_report_and_json_carry_suppressed_and_expired(hook: Hook):
    hook.fake.config(
        findings=[
            hook_finding("n1", None),
            hook_finding("s1", "active"),
            hook_finding("s2", "expiring"),
            hook_finding("x1", "expired"),
        ]
    )
    code, out, err = hook.run(as_json=True)
    data = json.loads(out)
    assert code == 0
    assert data["suppressed"] == 2 and data["expired"] == 1
    assert data["new"] == 2  # the plain one and the expired one count; suppressed do not
    assert "assay: suppressed 2, expired suppressions 1" in err


def test_c42_no_marks_keeps_the_report_lines_and_zero_fields(hook: Hook):
    hook.fake.config(findings=[hook_finding("n1", None)])
    _, out, err = hook.run(as_json=True)
    data = json.loads(out)
    assert data["suppressed"] == 0 and data["expired"] == 0 and "suppressed" not in err


def test_c42_a_suppressed_finding_does_not_block_a_push(hook: Hook):
    hook.fake.config(findings=[hook_finding("s1", "active")])
    code, _, _ = hook.run("pre-push", block_on="high")
    assert code == 0


def test_c42_summarize_is_the_shared_report_for_watch_and_schedule():
    from assay.triggers import report

    doc = {"findings": [hook_finding("s1", "active"), hook_finding("x1", "expired")]}
    summary_ = report.summarize(doc, None, "r", 1)
    assert summary_["suppressed"] == 1 and summary_["expired"] == 1 and summary_["new"] == 1


# ---------------------------------------------------------------- criterion 43: notes


def test_c43_notes_help_points_to_suppress():
    from typer.testing import CliRunner

    from assay.cli import app

    out = CliRunner().invoke(app, ["notes", "set", "--help"]).output
    assert "a note never changes the gate; use assay suppress" in " ".join(out.split())


def test_c43_a_note_still_does_not_change_the_gate(tmp_path: Path):
    from assay.notes import set_note

    repo = make_repo(tmp_path)
    scan(repo, [HIGH])
    set_note(repo, HIGH.id, "accepted", "known and fine for now")
    assert scan(repo, [HIGH], fail_on="high").code == 1
    assert not (sup.assay_home() / "suppressions").exists()


# ---------------------------------------------------------------- criterion 44: docs


def test_c44_the_docs_describe_the_feature():
    root = Path(__file__).parent.parent
    text = (root / "docs" / "suppressions.md").read_text(encoding="utf-8")
    for needle in (
        "assay suppress add",
        "expire-check",
        "~/.assay/suppressions/",
        '"version": 1',
        "The trust rule",
        "--suppressions",
        "an agent with a shell can run",
    ):
        assert needle.lower() in text.lower(), needle
    assert "suppressions.md" in (root / "docs" / "getting-started.md").read_text(encoding="utf-8")
    assert re.search(r"suppressions\.md", (root / "README.md").read_text(encoding="utf-8"))
