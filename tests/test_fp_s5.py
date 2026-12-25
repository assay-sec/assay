"""false-positive-reduction S5 (criteria 43-49): the zero-loss guard on the benchmark, the recorded
before/after numbers, the sample and the precision. Recorded scans are used when they exist
(webgoat, railsgoat, juice-shop, crapi; `ASSAY_BENCH_OUT` names the folder; skipped otherwise,
with the reason); no scan, container or network runs."""

from __future__ import annotations

import copy
import io
import json
import os
from pathlib import Path
from typing import Any

import pytest
import yaml
from typer.testing import CliRunner

from assay import noise_labels
from assay.bench import (
    CaseOutcome,
    Expected,
    exit_code,
    expected_guard,
    matches,
    recorded_guard,
    render,
    run_bench,
    select_cases,
)
from assay.cli import app
from assay.noise import classify_document
from assay.noise import guard as noise_guard
from assay.noise.report import build_report
from tests.test_s6_bench import FakeScan, make_cases
from tests.web_support import RUN_A, document, finding, write_run

CLI = CliRunner()
ROOT = Path(__file__).parent.parent
RECORDED = Path(os.environ.get("ASSAY_BENCH_OUT") or ROOT / ".tools" / "bench-out")
SAMPLE_RUN = json.loads(
    (ROOT / "tests" / "fixtures" / "noise" / "recorded_trimmed.json").read_text()
)
WORKTREE = ".claude/worktrees/w1/src/"


def sast_expected(path: str = "src/a.py") -> Expected:
    return Expected(kind="sast", match={"cwe": "CWE-89", "path": path})


def sast(n: int, path: str, **kw: Any) -> dict[str, Any]:
    kw.setdefault("location", {"path": path, "line": n})
    return finding(n, "high", references={"cve": None, "cwe": ["CWE-89"]}, **kw)


def secret(n: int, path: str) -> dict[str, Any]:
    return finding(
        n,
        "medium",
        kind="secret",
        location={"path": path, "line": n},
        rule_id="generic-api-key",
        sources=[{"tool": "gitleaks", "rule_id": "generic-api-key"}],
    )


def guard_of(items: list[Expected], findings: list[dict[str, Any]], facts=None):
    doc = document(copy.deepcopy(findings))
    classify_document(doc, facts)
    return expected_guard(items, doc)


# ---- criterion 43: assay fp report --bench


@pytest.mark.parametrize(
    ("app_name", "expected"),
    [("webgoat", 11), ("railsgoat", 12), ("juice-shop", 12), ("crapi", 10)],
)
def test_c43_recorded_runs_find_every_expected_item_and_lose_none(app_name: str, expected: int):
    if not (RECORDED / app_name / "findings.json").is_file():
        pytest.skip("benchmark scan not recorded on this machine")
    (case,) = [r for r in recorded_guard(ROOT / "benchmark", RECORDED) if r.name == app_name]
    assert case.guard is not None
    assert (case.guard.found, case.guard.expected) == (expected, expected)
    assert case.guard.lost == []


@pytest.mark.parametrize("app_name", ["juice-shop", "crapi"])
def test_c43_the_new_apps_collapse_no_critical_confirmed_or_malicious_finding(app_name: str):
    path = RECORDED / app_name / "findings.json"
    if not path.is_file():
        pytest.skip("benchmark scan not recorded on this machine")
    data = build_report(json.loads(path.read_text()))
    assert data["critical_collapsed"] == 0 and data["confirmed_collapsed"] == 0
    sc = data["supply_chain"]
    assert sc["malicious_kept"] == sc["malicious_matched"]
    assert 0 < data["collapsed"] < data["total"]


@pytest.mark.parametrize(("app_name", "gate_items"), [("juice-shop", 12), ("crapi", 10)])
def test_c9_the_case_files_hold_the_measured_gate_items(app_name: str, gate_items: int):
    # AD-158: the gate is smaller than the original lists (13 and 11): the invalid DAST items were
    # removed, and their generic-CWE replacements are not gate items (they need a hunter).
    (ref,) = select_cases(ROOT / "benchmark", app_name)
    assert len([e for e in ref.case.expected if e.needs is None]) == gate_items
    # AD-160 (owner decision on the judge's F1): the replacement is a hunter item with no rule_id
    # pin, so a hunter finding can satisfy it; it stays out of the gate.
    generic = [e for e in ref.case.expected if e.kind == "dast" and e.match.get("cwe") == "CWE-497"]
    assert len(generic) == 1 and generic[0].needs == "hunter" and "rule_id" not in generic[0].match


@pytest.mark.parametrize(("app_name", "gate_items"), [("juice-shop", 12), ("crapi", 10)])
def test_c43_the_committed_fixture_exercises_the_guard_in_every_environment(
    app_name: str, gate_items: int
):
    # Always on (no recording needed): a trimmed findings.json holding only the findings the gate
    # items match, so the matching logic and the noise layer run in CI too.
    fixture = ROOT / "tests" / "fixtures" / "bench"
    (ref,) = select_cases(ROOT / "benchmark", app_name)
    (case,) = [r for r in recorded_guard(ROOT / "benchmark", fixture) if r.name == app_name]
    assert case.guard is not None
    assert case.guard.expected == gate_items and case.guard.found == gate_items
    assert case.guard.lost == []
    doc = json.loads((fixture / app_name / "findings.json").read_text())
    items = [e for e in ref.case.expected if e.needs is None]
    doc["findings"] = [f for f in doc["findings"] if not matches(items[0], f)]
    assert expected_guard(items, doc).found == gate_items - 1  # losing a finding is caught


def test_c43_the_command_prints_each_hint_and_exits_0_or_1(tmp_path: Path):
    cases, out = tmp_path / "cases", tmp_path / "out"
    make_cases(cases, ["a"], [{"kind": "sast", "match": {"cwe": "CWE-89", "path": "src/a.py"}}])
    (out / "a").mkdir(parents=True)
    shown = document([sast(1, "src/a.py")])
    (out / "a" / "findings.json").write_text(json.dumps(shown))
    argv = ["fp", "report", "--bench", "--bench-out", str(out), "--cases-dir", str(cases)]
    ok = CLI.invoke(app, argv)
    assert ok.exit_code == 0, ok.output
    assert "a: 1/1 expected found, 0 likely_noise" in ok.stdout
    assert "sast cwe=CWE-89 path=src/a.py: needs_review" in ok.stdout
    # the only hit of the expected finding is collapsed: the case is lost
    lost = document([sast(1, "src/a.py")])
    lost["findings"][0]["noise"] = {
        "v": 1,
        "hint": "likely_noise",
        "score": 20,
        "signals": [],
        "floor": None,
        "duplicate_of": None,
    }
    lost["run"]["noise"] = {"v": 1}
    (out / "a" / "findings.json").write_text(json.dumps(lost))
    bad = CLI.invoke(app, argv)
    assert bad.exit_code == 1 and "LOST: sast cwe=CWE-89 path=src/a.py" in bad.stdout


def test_c43_a_case_without_a_recorded_scan_is_listed_never_passed_silently(tmp_path: Path):
    cases = tmp_path / "cases"
    make_cases(cases, ["juice"])
    argv = [
        "fp",
        "report",
        "--bench",
        "--bench-out",
        str(tmp_path / "none"),
        "--cases-dir",
        str(cases),
    ]
    res = CLI.invoke(app, argv)
    assert res.exit_code == 0
    assert "juice: no recorded scan - NOT checked" in res.stdout
    assert "assay bench --case juice" in res.stdout  # how to record it
    assert "supply-chain canary: MAL- exact match kept likely_real" in res.stdout
    data = json.loads(CLI.invoke(app, [*argv, "--json"]).stdout)
    assert "skipped" in data["bench"]["cases"]["juice"] and data["bench"]["canary_kept"] is True


def test_c43_the_real_cases_of_the_repository_name_what_has_no_scan(tmp_path: Path):
    res = CLI.invoke(
        app,
        [
            "fp",
            "report",
            "--bench",
            "--bench-out",
            str(tmp_path),
            "--cases-dir",
            str(ROOT / "benchmark"),
        ],
    )
    assert res.exit_code == 0
    for name in ("crapi", "juice-shop", "railsgoat", "webgoat"):
        assert f"{name}: no recorded scan - NOT checked" in res.stdout


def test_c43_an_item_with_a_collapsed_repeat_and_a_shown_hit_is_not_lost():
    items = [Expected(kind="secret", match={"path": "docker-compose.yml"})]
    first, repeat = secret(1, "docker-compose.yml"), secret(2, "docker-compose.yml")
    repeat["location"]["line"] = first["location"]["line"]
    g = guard_of(items, [first, repeat])
    assert g.lost == []  # one hit is shown; a later-commit repeat may collapse


# ---- criteria 44 and 45: the case fails, the line carries the numbers


def test_c44_a_placeholder_secret_that_is_the_only_hit_fails_the_case():
    items = [Expected(kind="secret", match={"path": "data/static/users.yml"})]
    plain = secret(1, "data/static/users.yml")
    assert guard_of(items, [plain]).lost == []  # a path alone stays weak
    g = guard_of(items, [plain], {plain["id"]: {"placeholder": True}})
    assert g.lost == ["secret path=data/static/users.yml"] and g.checked
    outcome = CaseOutcome("juice", True, None, 1, {}, [], None, g)
    assert exit_code([outcome]) == 1
    assert "noise 1/1; lost to noise 1" in outcome.line()
    assert "collapsed as likely noise: secret path=data/static/users.yml" in render([outcome])
    assert outcome.to_json()["noise"]["lost"] == g.lost


def test_c44_assay_bench_prints_noise_collapsed_over_total_and_exits_0(tmp_path: Path):
    make_cases(tmp_path / "cases", ["a"])
    buf = io.StringIO()
    assert run_bench(tmp_path / "cases", tmp_path / "out", FakeScan(), stdout=buf) == 0
    assert "noise 0/1; lost to noise 0" in buf.getvalue()
    bench = json.loads((tmp_path / "out" / "bench.json").read_text())
    assert bench["cases"]["a"]["noise"]["total"] == 1


def test_c44_assay_bench_exits_1_when_an_expected_finding_is_collapsed(tmp_path: Path):
    make_cases(
        tmp_path / "cases", ["a"], [{"kind": "sast", "match": {"cwe": "CWE-89", "path": "x.py"}}]
    )
    hit = sast(1, "x.py")
    hit["noise"] = {
        "v": 1,
        "hint": "likely_noise",
        "score": 20,
        "signals": [],
        "floor": None,
        "duplicate_of": None,
    }
    scan = FakeScan(findings=[hit], ran=["sast"])
    out = tmp_path / "out"
    assert run_bench(tmp_path / "cases", out, scan) == 1


def test_c45_an_sca_or_image_expected_finding_collapsed_fails_with_or_without_a_twin():
    def pkg(n: int, kind: str) -> dict[str, Any]:
        return finding(
            n,
            "medium",
            kind=kind,
            location={"package": "lodash", "path": WORKTREE + "package-lock.json"},
            references={"cve": "CVE-1", "cwe": []},
        )

    for kind in ("sca", "image"):
        item = Expected(kind=kind, match={"package": "lodash", "advisory": "CVE-1"})
        alone = guard_of([item], [pkg(1, kind)])
        assert alone.checked[item.name()] == ["likely_noise"] and alone.lost == [item.name()]
    twins = [pkg(1, "sca"), pkg(2, "image")]
    doc = document(twins)
    classify_document(doc)
    assert doc["findings"][1]["noise"]["duplicate_of"] == doc["findings"][0]["id"]
    # a twin is corroboration (S2): both stay needs_review, so nothing expected is collapsed
    image = Expected(kind="image", match={"package": "lodash", "advisory": "CVE-1"})
    twin = expected_guard([image], doc)
    assert twin.checked[image.name()] == ["needs_review"] and twin.lost == []
    # and a collapsed hit stays lost whether or not a twin exists elsewhere in the run
    doc["findings"][1]["noise"]["hint"] = "likely_noise"
    assert expected_guard([image], doc).lost == [image.name()]


# ---- criterion 46: the numbers of the recorded run


def test_c46_default_view_is_at_most_369_of_672_with_nothing_critical_collapsed():
    data = build_report(copy.deepcopy(SAMPLE_RUN))
    assert data["total"] == 672 and data["shown"] == 358 <= 369
    assert data["collapsed"] == 314 and data["collapsed_share"] == pytest.approx(0.4673, abs=1e-4)
    non_dast = [f for f in SAMPLE_RUN["findings"] if f["kind"] != "dast"]
    sub = build_report({**SAMPLE_RUN, "findings": copy.deepcopy(non_dast)})
    assert (sub["total"], sub["collapsed"]) == (438, 99) and sub["collapsed_share"] >= 0.22
    assert data["critical_collapsed"] == 0 and data["confirmed_collapsed"] == 0
    assert data["supply_chain"]["likely_noise"] == 64 and data["supply_chain"]["total"] == 91


# ---- criterion 47: a floor finding collapsed is exit 1


def canary_run(tmp_path: Path, tamper: bool) -> Path:
    doc = document(noise_guard.canary_findings())
    classify_document(doc)
    if tamper:
        doc["findings"][0]["noise"]["hint"] = "likely_noise"
    repo = tmp_path / "repo"
    repo.mkdir(parents=True)
    write_run(repo, RUN_A, doc)
    return repo


def test_c47_the_canary_kept_exits_0_and_a_collapsed_floor_exits_1(tmp_path: Path):
    kept = canary_run(tmp_path / "a", False)
    res = CLI.invoke(app, ["fp", "report", "--repo", str(kept)])
    assert res.exit_code == 0, res.output
    assert "supply-chain: 1/2 likely noise, malicious matches kept: 1/1" in res.stdout
    bad = canary_run(tmp_path / "b", True)
    res = CLI.invoke(app, ["fp", "report", "--repo", str(bad)])
    assert res.exit_code == 1 and "a finding with a floor is likely noise" in res.stdout
    assert "malicious matches kept: 0/1" in res.stdout
    assert (
        json.loads(CLI.invoke(app, ["fp", "report", "--repo", str(bad), "--json"]).stdout)[
            "floor_collapsed"
        ]
        == 1
    )


def test_c47_the_canary_is_the_exact_version_match_of_a_dev_transitive_test_dependency():
    ok, line = noise_guard.canary_ok()
    assert ok and "kept likely_real (floor malicious_match)" in line
    match, other = noise_guard.canary_findings()
    assert match["location"]["scope"] == "development" and match["location"]["direct"] is False
    assert match["location"]["path"].startswith("tests/") and match["state"] == "confirmed"
    assert other["rule_id"] == "malicious-version-exists"


# ---- criterion 48: the sample and the precision


def noisy_repo(tmp_path: Path, n: int = 120) -> tuple[Path, dict[str, Any]]:
    items = [
        finding(i, "medium", location={"path": f"{WORKTREE}f{i}.py", "line": i})
        for i in range(1, n)
    ]
    doc = document(items)
    classify_document(doc)
    repo = tmp_path / "repo"
    repo.mkdir()
    write_run(repo, RUN_A, doc)
    return repo, doc


def sample_ids(repo: Path, *extra: str) -> list[str]:
    res = CLI.invoke(app, ["fp", "report", "--repo", str(repo), "--json", *extra])
    assert res.exit_code == 0, res.output
    return [f["id"] for f in json.loads(res.stdout)["sample"]["findings"]]


def test_c48_a_seeded_sample_is_the_same_list_with_reasons(tmp_path: Path):
    repo, _ = noisy_repo(tmp_path)
    a, b = (
        sample_ids(repo, "--sample", "5", "--seed", "7"),
        sample_ids(repo, "--sample", "5", "--seed", "7"),
    )
    assert a == b and len(a) == 5
    assert a != sample_ids(repo, "--sample", "5", "--seed", "8")
    assert len(sample_ids(repo, "--sample", "0")) == 40  # the default size
    text = CLI.invoke(app, ["fp", "report", "--repo", str(repo), "--sample", "2", "--seed", "1"])
    assert text.stdout.count("sample ") == 2 and "in a coding agent's worktree" in text.stdout


def test_c48_precision_appears_only_from_100_labels_on(tmp_path: Path):
    repo, doc = noisy_repo(tmp_path)
    ids = [f["id"] for f in doc["findings"]]
    for fid in ids[:99]:
        noise_labels.put(repo, fid, "noise")
    res = CLI.invoke(app, ["fp", "report", "--repo", str(repo)])
    assert "precision" not in res.stdout
    noise_labels.put(repo, ids[99], "real")
    res = CLI.invoke(app, ["fp", "report", "--repo", str(repo)])
    assert "precision of likely_noise: 0.99" in res.stdout
    assert "real findings among likely_noise: 1" in res.stdout
    data = json.loads(CLI.invoke(app, ["fp", "report", "--repo", str(repo), "--json"]).stdout)
    assert data["sample"]["precision"] == 0.99 and data["sample"]["real_among_likely_noise"] == 1


# ---- criterion 49: the measured numbers are recorded


def test_c49_review_md_records_the_before_and_after_counts():
    text = (ROOT / ".specs" / "features" / "false-positive-reduction" / "review.md").read_text()
    for needle in ("672", "358", "314", "46.7%", "64 of 91", "763", "17302", "no recorded scan"):
        assert needle in text, needle
    doc = (ROOT / "docs" / "false-positives.md").read_text()
    for needle in ("Before and after", "314 of 672", "railsgoat", "assay fp report --bench"):
        assert needle in doc, needle
    cases = yaml.safe_load((ROOT / "benchmark" / "webgoat" / "case.yaml").read_text())
    assert cases["expected"]


# ---- the gate, severity, state and exit code do not read the guard


def test_the_guard_changes_no_state_severity_gate_or_scan_output():
    from assay.hunt.run import gate_verdict

    doc = copy.deepcopy(SAMPLE_RUN)
    classify_document(doc)
    before = json.dumps(doc, sort_keys=True)
    verdicts = [gate_verdict(doc, f) for f in ("critical", "high", "medium", "low", "never")]
    noise_guard.check([("x", lambda f: True)], doc)
    build_report(doc)
    assert json.dumps(doc, sort_keys=True) == before  # a pure read
    assert [v.code for v in verdicts] == [
        v.code
        for v in (gate_verdict(doc, f) for f in ("critical", "high", "medium", "low", "never"))
    ]
    src = ROOT / "src" / "assay"
    for name in ("gate.py", "runs.py", "moved.py", "sarif.py", "pr_comment.py"):
        assert "guard" not in (src / name).read_text().lower().replace("guardian", ""), name


def test_the_guard_reads_a_run_without_noise_data_in_memory():
    doc = copy.deepcopy(SAMPLE_RUN)
    for f in doc["findings"]:
        f.pop("noise", None)
    doc["run"].pop("noise", None)
    view = noise_guard.noise_view(doc)
    assert len(view) == 672 and all("noise" in f for f in view)
    assert all("noise" not in f for f in doc["findings"])  # the input is untouched
