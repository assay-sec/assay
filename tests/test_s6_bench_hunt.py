"""S6: hunter expectations and `assay bench --hunt` (criteria 44-50), with a fake hunt."""

from __future__ import annotations

import io
import json
from pathlib import Path

import pytest
import yaml

from assay import cli
from assay.bench import HuntJob, load_case, run_bench
from assay.config import HuntConfig, UsageError
from tests.test_s6_bench import APPS, BENCHMARK, FakeScan, make_cases

SCA = {"kind": "sca", "match": {"package": "lodash", "advisory": "CVE-1"}}
H1 = {"kind": "dast", "match": {"cwe": "CWE-943", "url_path": "/rest/x"}, "needs": "hunter"}
H2 = {"kind": "dast", "match": {"cwe": "CWE-639", "url_path": "/api/y"}, "needs": "hunter"}
H3 = {"kind": "sast", "match": {"cwe": "CWE-862", "path": "app/z.rb"}, "needs": "hunter"}
H1_NAME = "dast cwe=CWE-943 url_path=/rest/x"


def hunter_finding(kind: str, title: str = "t", **loc) -> dict:
    cwe = {"dast": "CWE-943", "sast": "CWE-862"}[kind]
    return {
        "id": title,
        "title": title,
        "kind": kind,
        "rule_id": None,
        "sources": [{"tool": "hunter", "rule_id": None}],
        "location": loc,
        "references": {"cve": None, "cwe": [cwe]},
    }


class FakeHunt:
    """Stands in for `run_hunt`: writes the result document the real one would."""

    def __init__(self, per_run: list[dict]):
        self.per_run = per_run
        self.jobs: list[HuntJob] = []

    def __call__(self, job: HuntJob) -> int:
        spec = self.per_run[len(self.jobs) % len(self.per_run)]
        self.jobs.append(job)
        doc = {
            "findings": spec.get("findings", []),
            "coverage": [
                {
                    "tool": "hunter",
                    "kind": "hunt",
                    "status": spec.get("status", "ran"),
                    "reason": spec.get("reason"),
                    "cost_usd": spec.get("cost"),
                    "candidates": 3,
                    "discarded": spec.get("discarded", 0),
                }
            ],
        }
        job.out.parent.mkdir(parents=True, exist_ok=True)
        job.out.write_text(json.dumps(doc))
        return 0


CFG = HuntConfig(driver="anthropic", model="m-1", max_usd=2.0, max_minutes=10, max_steps=50)
FOUND_H1 = {
    "findings": [hunter_finding("dast", "a", url="http://web/rest/x")],
    "cost": 0.5,
    "discarded": 2,
}


def bench(tmp_path: Path, hunt=None, cfg=CFG, **kw):
    out = io.StringIO()
    code = run_bench(
        tmp_path / "cases",
        tmp_path / "out",
        FakeScan(),
        stdout=out,
        hunt=hunt,
        hunt_config=cfg,
        **kw,
    )
    return code, out.getvalue(), json.loads((tmp_path / "out" / "bench.json").read_text())


@pytest.mark.parametrize("name", sorted(APPS))
def test_each_case_has_three_hunter_items_with_a_source(name: str) -> None:  # criterion 44
    case = load_case(BENCHMARK / name)
    items = [e for e in case.expected if e.needs == "hunter"]
    assert len(items) >= 3 and all(e.kind in ("dast", "sast") for e in items)
    text = (BENCHMARK / name / "case.yaml").read_text()
    assert text.count("\n    needs: hunter") == len(items) and "https://" in text


def test_without_hunt_the_hunter_items_are_ignored(tmp_path: Path) -> None:  # criterion 45
    make_cases(tmp_path / "cases", ["a"], [SCA, H1, H2, H3])
    out = io.StringIO()
    code = run_bench(tmp_path / "cases", tmp_path / "out", FakeScan(), stdout=out)
    doc = json.loads((tmp_path / "out" / "bench.json").read_text())
    assert code == 0 and doc["cases"]["a"]["expected"] == 1 and "hunter" not in out.getvalue()
    assert "hunt" not in doc and "hunter" not in doc["cases"]["a"]


def test_hunt_reports_expected_found_missing_outside_discarded_cost(tmp_path: Path) -> None:
    make_cases(tmp_path / "cases", ["a"], [SCA, H1, H2, H3])
    stray = hunter_finding("sast", "stray", path="other.rb")
    hunt = FakeHunt([{**FOUND_H1, "findings": FOUND_H1["findings"] + [stray]}])
    _, text, doc = bench(tmp_path, hunt)
    h = doc["cases"]["a"]["hunter"]
    assert (h["expected"], h["found"], h["outside"], h["discarded"], h["cost_usd"]) == (
        3,
        1,
        1,
        2,
        0.5,
    )
    assert h["missing"] == ["dast cwe=CWE-639 url_path=/api/y", "sast cwe=CWE-862 path=app/z.rb"]
    assert "hunter: expected 3, found 1; outside the list 1; discarded 2; cost $0.5000" in text
    assert "  hunter missing: dast cwe=CWE-639 url_path=/api/y" in text
    assert hunt.jobs[0].findings == tmp_path / "out" / "a" / "findings.json"
    run = yaml.safe_load(hunt.jobs[0].config.read_text())
    assert run["run"]["base_url"] == "http://web:80" and run["hunt"]["model"] == "m-1"
    assert (hunt.jobs[0].config.parent / "compose.yaml").is_file()


def test_runs_three_with_one_found_in_two(tmp_path: Path) -> None:  # criterion 47
    make_cases(tmp_path / "cases", ["a"], [SCA, H1, H2, H3])
    hunt = FakeHunt([FOUND_H1, {"findings": []}, FOUND_H1])
    _, text, doc = bench(tmp_path, hunt, runs=3)
    h = doc["cases"]["a"]["hunter"]
    assert len(hunt.jobs) == 3 and len(h["runs"]) == 3
    assert h["per_expected"][H1_NAME] == "2/3"
    assert [r["found"] for r in h["runs"]] == [[H1_NAME], [], [H1_NAME]]
    assert f"  2/3 {H1_NAME}" in text and "  run 2: ran; found 0/3" in text
    assert h["cost_usd"] == 1.0


def test_a_single_run_without_the_flag(tmp_path: Path) -> None:
    make_cases(tmp_path / "cases", ["a"], [SCA, H1])
    hunt = FakeHunt([FOUND_H1])
    _, _, doc = bench(tmp_path, hunt)
    assert len(hunt.jobs) == 1 and doc["cases"]["a"]["hunter"]["per_expected"] == {H1_NAME: "1/1"}


def test_missing_or_failed_hunter_items_never_change_the_exit_code(tmp_path: Path) -> None:
    make_cases(tmp_path / "cases", ["a"], [SCA, H1, H2, H3])  # criterion 48
    for spec in ({"findings": []}, {"status": "failed", "reason": "docker daemon not reachable"}):
        code, text, _ = bench(tmp_path, FakeHunt([spec]))
        assert code == 0
    assert "failed (docker daemon" in text or "hunter failed: docker daemon" in text

    def boom(job: HuntJob) -> int:
        raise RuntimeError("driver exploded")

    code, _, doc = bench(tmp_path, boom)
    assert code == 0 and doc["cases"]["a"]["hunter"]["runs"][0]["status"] == "failed"


def test_bench_json_records_model_total_cost_and_cost_per_case(tmp_path: Path) -> None:
    make_cases(tmp_path / "cases", ["a", "b"], [SCA, H1])  # criterion 49
    _, _, doc = bench(tmp_path, FakeHunt([FOUND_H1]), runs=2)
    assert doc["hunt"]["model"] == "m-1" and doc["hunt"]["runs"] == 2
    assert doc["hunt"]["cost_usd_per_case"] == {"a": 1.0, "b": 1.0}
    assert doc["hunt"]["total_cost_usd"] == 2.0


def test_a_case_that_did_not_run_is_not_hunted(tmp_path: Path) -> None:
    make_cases(tmp_path / "cases", ["a", "b"], [SCA, H1])
    hunt = FakeHunt([FOUND_H1])
    out = io.StringIO()
    code = run_bench(
        tmp_path / "cases",
        tmp_path / "out",
        FakeScan(skip={"b"}),
        stdout=out,
        hunt=hunt,
        hunt_config=CFG,
    )
    assert code == 3 and len(hunt.jobs) == 1


def test_ceiling_over_twenty_dollars_needs_yes(tmp_path: Path) -> None:  # criterion 50
    make_cases(tmp_path / "cases", ["a", "b", "c", "d"], [SCA, H1])
    big = CFG.model_copy(update={"max_usd": 2.0})
    hunt = FakeHunt([FOUND_H1])
    with pytest.raises(UsageError) as err:  # 4 x 3 x 2.00 = 24.00
        bench(tmp_path, hunt, big, runs=3)
    assert "$24.00" in str(err.value) and "--yes" in str(err.value) and not hunt.jobs
    assert not (tmp_path / "out").exists()
    bench(tmp_path, hunt, big, runs=3, yes=True)
    assert len(hunt.jobs) == 12
    # exactly 20 does not need --yes: 4 x 1 x 5.00
    bench(tmp_path, FakeHunt([FOUND_H1]), CFG.model_copy(update={"max_usd": 5.0}))


def test_cli_hunt_needs_a_config_and_other_flags_need_hunt(tmp_path: Path, capsys) -> None:
    make_cases(tmp_path / "cases", ["a"], [SCA, H1])
    base = ["bench", "--cases-dir", str(tmp_path / "cases"), "--out", str(tmp_path / "o")]
    for extra, text in ((["--hunt"], "--config"), (["--runs", "3"], "only apply with --hunt")):
        with pytest.raises(SystemExit) as stop:
            cli.main([*base, *extra])
        assert stop.value.code == 2 and text in capsys.readouterr().err
    cfg = tmp_path / "assay.yaml"
    cfg.write_text("fail_on: high\n")
    with pytest.raises(SystemExit) as stop:
        cli.main([*base, "--hunt", "--config", str(cfg)])
    assert stop.value.code == 2 and "no `hunt` block" in capsys.readouterr().err
