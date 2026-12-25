"""S6: the benchmark (criteria 41-47) and the run directory it keeps (criterion 52)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
import yaml

from assay import cli
from assay.bench import (
    BenchCase,
    Expected,
    case_names,
    compare,
    load_case,
    matches,
    run_bench,
    total_recall,
)
from assay.config import ScanOptions, UsageError
from assay.output import run_dir_for

BENCHMARK = Path(__file__).resolve().parents[1] / "benchmark"
APPS = {
    "juice-shop": "https://github.com/juice-shop/juice-shop",
    "railsgoat": "https://github.com/OWASP/railsgoat",
    "crapi": "https://github.com/OWASP/crAPI",
    "webgoat": "https://github.com/WebGoat/WebGoat",
}


def finding(kind: str, **kw) -> dict:
    loc = kw.pop("location", {})
    return {
        "kind": kind,
        "rule_id": kw.pop("rule_id", None),
        "location": loc,
        "references": {"cve": kw.pop("cve", None), "cwe": kw.pop("cwe", [])},
    }


def sca(package: str, advisory: str) -> Expected:
    return Expected(kind="sca", match={"package": package, "advisory": advisory})


# ---- criterion 41: the four case files ----------------------------------------------------


def test_the_four_cases_exist_and_are_valid() -> None:
    assert case_names(BENCHMARK) == sorted([*APPS, "clean"])
    for name, repo in APPS.items():
        case = load_case(BENCHMARK / name)
        assert case.repo.startswith(repo), name
        assert len(case.commit) == 40, name
        assert case.run.compose and case.run.base_url, name
        assert len(case.expected) >= 1, name
        assert (BENCHMARK / name / case.run.compose).is_file(), name


def test_case_compose_files_use_published_images_and_no_host_binds() -> None:
    for name in APPS:
        case = load_case(BENCHMARK / name)
        compose = yaml.safe_load((BENCHMARK / name / case.run.compose).read_text())
        for svc in compose["services"].values():
            if "build" in svc:  # built from a Dockerfile that sits in the case directory
                assert svc["build"] == "." and (BENCHMARK / name / "Dockerfile").is_file(), name
            else:
                assert svc.get("image"), name
            for volume in svc.get("volumes") or []:
                source = str(volume).split(":")[0]
                assert not source.startswith((".", "/", "~")), (name, volume)


@pytest.mark.parametrize(
    "mutate, text",
    [
        (lambda d: d.update(commit="abc123"), "commit"),
        (lambda d: d.pop("run"), "run"),
        (lambda d: d.update(expected=[]), "expected"),
        (lambda d: d.update(expected=[{"kind": "sast", "match": {"path": "a.js"}}]), "expected"),
        (lambda d: d.update(expected=[{"kind": "nope", "match": {}}]), "expected"),
    ],
)
def test_invalid_case_is_a_usage_error(tmp_path: Path, mutate, text: str) -> None:
    data = {
        "repo": "https://example.com/a/b",
        "commit": "a" * 40,
        "run": {"compose": "compose.yaml", "base_url": "http://web:80"},
        "expected": [{"kind": "secret", "match": {"path": "x"}}],
    }
    mutate(data)
    (tmp_path / "case.yaml").write_text(yaml.safe_dump(data))
    with pytest.raises(UsageError) as err:
        load_case(tmp_path)
    assert text in str(err.value)


# ---- criteria 43 and 44: comparison and recall (pure) ------------------------------------


def test_nine_of_ten_found_is_recall_point_nine_and_names_the_missing_one() -> None:
    expected = [sca(f"pkg{i}", f"CVE-2024-{i}") for i in range(10)]
    findings = [
        finding("sca", location={"package": f"pkg{i}"}, cve=f"CVE-2024-{i}") for i in range(9)
    ]
    result = compare(expected, findings)["sca"]
    assert result.expected == 10 and result.found == 9
    assert result.recall == 0.9
    assert result.missing == ["sca package=pkg9 advisory=CVE-2024-9"]
    assert total_recall({"sca": result}) == 0.9


def test_findings_outside_the_list_do_not_reduce_recall() -> None:
    expected = [sca("a", "CVE-1")]
    findings = [finding("sca", location={"package": "a"}, cve="CVE-1")] + [
        finding("sca", location={"package": f"x{i}"}, cve=f"CVE-9-{i}") for i in range(50)
    ]
    result = compare(expected, findings)["sca"]
    assert result.recall == 1.0
    assert result.outside == 50
    assert result.missing == []


def test_kind_must_be_the_same() -> None:
    item = Expected(kind="image", match={"package": "a", "advisory": "CVE-1"})
    assert not matches(item, finding("sca", location={"package": "a"}, cve="CVE-1"))
    assert matches(item, finding("image", location={"package": "a"}, cve="CVE-1"))


def test_sast_matches_cwe_contained_in_the_list_and_path_not_rule_or_line() -> None:
    item = Expected(kind="sast", match={"cwe": "CWE-89", "path": "routes/login.ts"})
    hit = finding(
        "sast",
        rule_id="any.rule.at.all",
        cwe=["CWE-20", "CWE-89"],
        location={"path": "routes/login.ts", "line": 12345},
    )
    assert matches(item, hit)
    assert not matches(item, finding("sast", cwe=["CWE-79"], location={"path": "routes/login.ts"}))
    assert not matches(item, finding("sast", cwe=["CWE-89"], location={"path": "routes/other.ts"}))


def test_dast_matches_cwe_and_the_path_of_the_url() -> None:
    item = Expected(kind="dast", match={"cwe": "CWE-693", "url_path": "/rest/products/search"})
    hit = finding(
        "dast", cwe=["CWE-693"], location={"url": "http://juice-shop:3000/rest/products/search?q=1"}
    )
    assert matches(item, hit)
    assert not matches(item, finding("dast", cwe=["CWE-693"], location={"url": "http://j/other"}))


def test_sca_advisory_matches_the_cve_or_the_rule_id() -> None:
    by_cve = finding("sca", location={"package": "p"}, cve="GHSA-1")
    by_rule = finding("sca", location={"package": "p"}, rule_id="GHSA-1")
    assert matches(sca("p", "GHSA-1"), by_cve)
    assert matches(sca("p", "GHSA-1"), by_rule)
    assert not matches(sca("q", "GHSA-1"), by_cve)


def test_iac_is_keyed_by_path_and_optionally_by_rule_id() -> None:
    by_path = Expected(kind="iac", match={"path": "Dockerfile"})
    by_rule = Expected(kind="iac", match={"path": "Dockerfile", "rule_id": "DS-0002"})
    hit = finding("iac", rule_id="DS-0026", location={"path": "Dockerfile"})
    assert matches(by_path, hit)
    assert not matches(by_rule, hit)
    assert matches(by_rule, finding("iac", rule_id="DS-0002", location={"path": "Dockerfile"}))


def test_redacted_is_not_a_wildcard() -> None:
    item = Expected(kind="sast", match={"cwe": "CWE-89", "path": "src/org/owasp/webgoat/A.java"})
    masked = finding("sast", cwe=["CWE-89"], location={"path": "src/org/owasp/[REDACTED]/A.java"})
    whole = finding("sast", cwe=["CWE-89"], location={"path": "[REDACTED]"})
    exact = finding("sast", cwe=["CWE-89"], location={"path": "src/org/owasp/webgoat/A.java"})
    assert not matches(item, masked)
    assert not matches(item, whole)
    assert matches(item, exact)


def test_dast_url_path_is_exact() -> None:
    item = Expected(kind="dast", match={"cwe": "CWE-200", "url_path": "/a"})
    assert matches(item, finding("dast", cwe=["CWE-200"], location={"url": "http://x:1/a?q=1"}))
    assert not matches(
        item, finding("dast", cwe=["CWE-200"], location={"url": "http://x/[REDACTED]"})
    )


def test_secret_matches_the_path() -> None:
    item = Expected(kind="secret", match={"path": "config/key.pem"})
    assert matches(item, finding("secret", location={"path": "config/key.pem", "line": 1}))
    assert not matches(item, finding("secret", location={"path": "config/other"}))


# ---- criteria 42, 45, 46, 47, 52: the run ------------------------------------------------


def make_cases(root: Path, names: list[str], expected: list[dict] | None = None) -> None:
    for i, name in enumerate(names):
        case_dir = root / name
        case_dir.mkdir(parents=True)
        (case_dir / "compose.yaml").write_text("services:\n  web:\n    image: nginx:1\n")
        (case_dir / "case.yaml").write_text(
            yaml.safe_dump(
                {
                    "repo": f"https://example.com/org/{name}",
                    "commit": f"{i + 1}" * 40,
                    "run": {"compose": "compose.yaml", "base_url": "http://web:80"},
                    "expected": expected
                    or [{"kind": "sca", "match": {"package": "lodash", "advisory": "CVE-1"}}],
                }
            )
        )


class FakeScan:
    """Stands in for `run_scan`: writes a findings.json and a run directory like the real one."""

    def __init__(self, findings=None, gate_exit: int = 1, skip: set[str] | None = None, ran=None):
        self.findings = (
            findings
            if findings is not None
            else [finding("sca", location={"package": "lodash"}, cve="CVE-1")]
        )
        self.gate_exit = gate_exit
        self.skip = skip or set()
        self.ran = ran if ran is not None else ["sca"]
        self.opts: list[ScanOptions] = []
        self.cwd_trace: list[bool] = []

    def __call__(self, opts: ScanOptions) -> int:
        self.opts.append(opts)
        if opts.target.rsplit("/", 1)[1] in self.skip:
            return 2
        doc = {
            "run": {"exit_code": self.gate_exit},
            "tools": [{"name": "trivy", "version": "0.74.0"}],
            "findings": self.findings,
            "coverage": [{"tool": "trivy", "kind": k, "status": "ran"} for k in self.ran],
        }
        opts.out.parent.mkdir(parents=True, exist_ok=True)
        opts.out.write_text(json.dumps(doc))
        (run_dir_for(opts.out) / "tools").mkdir(parents=True)
        return self.gate_exit


def test_cases_run_one_by_one_with_the_pinned_commit_and_recipe(tmp_path: Path) -> None:
    make_cases(tmp_path / "cases", ["a", "b"])
    scan = FakeScan()
    code = run_bench(tmp_path / "cases", tmp_path / "out", scan)
    assert code == 0
    assert [o.target for o in scan.opts] == [
        "https://example.com/org/a",
        "https://example.com/org/b",
    ]
    assert scan.opts[0].ref == "1" * 40 and scan.opts[1].ref == "2" * 40
    assert scan.opts[0].recipe is not None and scan.opts[0].recipe.compose == "compose.yaml"
    assert scan.opts[0].recipe_root == (tmp_path / "cases" / "a").resolve()
    assert scan.opts[0].verification is False  # TruffleHog contacts no provider
    for name in ("a", "b"):
        assert (tmp_path / "out" / name / "findings.json").is_file()


def test_the_run_directory_stays_in_the_case_output(tmp_path: Path) -> None:  # criterion 52
    make_cases(tmp_path / "cases", ["a"])
    run_bench(tmp_path / "cases", tmp_path / "out", FakeScan())
    assert (tmp_path / "out" / "a" / "findings.run" / "tools").is_dir()


def test_active_flag_reaches_the_scan(tmp_path: Path) -> None:
    make_cases(tmp_path / "cases", ["a"])
    scan = FakeScan()
    run_bench(tmp_path / "cases", tmp_path / "out", scan, active=True)
    assert scan.opts[0].active is True


def test_bench_json_has_numbers_per_case_and_tool_versions(tmp_path: Path) -> None:
    make_cases(tmp_path / "cases", ["a", "b"])
    run_bench(tmp_path / "cases", tmp_path / "out", FakeScan())
    doc = json.loads((tmp_path / "out" / "bench.json").read_text())
    assert doc["tools"] == [{"name": "trivy", "version": "0.74.0"}]
    case = doc["cases"]["a"]
    assert case["recall"] == 1.0 and case["expected"] == 1 and case["found"] == 1
    assert case["kinds"]["sca"] == {
        "expected": 1,
        "found": 1,
        "missing": [],
        "outside": 0,
        "recall": 1.0,
        "covered": True,
    }
    assert set(doc["cases"]) == {"a", "b"}


def test_one_line_per_case_and_missing_item_named(tmp_path: Path, capsys) -> None:
    make_cases(tmp_path / "cases", ["a", "b"])
    import io

    buf = io.StringIO()
    scan = FakeScan(findings=[])
    code = run_bench(tmp_path / "cases", tmp_path / "out", scan, stdout=buf)
    assert code == 1
    lines = buf.getvalue().splitlines()
    assert sum(1 for line in lines if line.startswith(("a:", "b:"))) == 2
    assert "recall 0.00" in lines[0]
    assert "  missing: sca package=lodash advisory=CVE-1" in lines


def test_exit_one_when_an_expected_item_is_missing_and_zero_when_none(tmp_path: Path) -> None:
    make_cases(tmp_path / "cases", ["a"])
    assert run_bench(tmp_path / "cases", tmp_path / "o1", FakeScan(findings=[])) == 1
    assert run_bench(tmp_path / "cases", tmp_path / "o2", FakeScan()) == 0


def test_exit_three_when_a_case_did_not_run(tmp_path: Path) -> None:
    make_cases(tmp_path / "cases", ["a", "b"])
    scan = FakeScan(skip={"b"})
    assert run_bench(tmp_path / "cases", tmp_path / "out", scan) == 3
    doc = json.loads((tmp_path / "out" / "bench.json").read_text())
    assert doc["cases"]["a"]["ran"] is True and doc["cases"]["b"]["ran"] is False


def test_exit_three_when_no_tool_ran_for_an_expected_kind(tmp_path: Path) -> None:
    make_cases(tmp_path / "cases", ["a"])
    scan = FakeScan(findings=[], ran=["secret"])
    assert run_bench(tmp_path / "cases", tmp_path / "out", scan) == 3


def test_a_crashing_scan_is_a_case_that_did_not_run(tmp_path: Path) -> None:
    make_cases(tmp_path / "cases", ["a"])

    def boom(opts: ScanOptions) -> int:
        raise RuntimeError("docker is gone")

    assert run_bench(tmp_path / "cases", tmp_path / "out", boom) == 3


def test_a_stale_findings_file_is_never_read(tmp_path: Path) -> None:
    make_cases(tmp_path / "cases", ["a"])
    stale = tmp_path / "out" / "a"
    stale.mkdir(parents=True)
    (stale / "findings.json").write_text(
        json.dumps(
            {
                "findings": [finding("sca", location={"package": "lodash"}, cve="CVE-1")],
                "coverage": [{"kind": "sca", "status": "ran"}],
            }
        )
    )
    (stale / "findings.run").mkdir()
    assert run_bench(tmp_path / "cases", tmp_path / "out", FakeScan(skip={"a"})) == 3
    doc = json.loads((tmp_path / "out" / "bench.json").read_text())
    assert doc["cases"]["a"]["ran"] is False and doc["cases"]["a"]["recall"] is None
    assert not (stale / "findings.json").exists() and not (stale / "findings.run").exists()


def test_gate_exit_code_does_not_change_the_bench_result(tmp_path: Path) -> None:  # criterion 47
    make_cases(tmp_path / "cases", ["a"])
    for gate in (0, 1, 3):
        scan = FakeScan(gate_exit=gate)
        assert run_bench(tmp_path / "cases", tmp_path / f"out{gate}", scan) == 0


def test_case_flag_runs_only_that_case(tmp_path: Path) -> None:
    make_cases(tmp_path / "cases", ["a", "b"])
    scan = FakeScan()
    assert run_bench(tmp_path / "cases", tmp_path / "out", scan, only="b") == 0
    assert [o.target.rsplit("/", 1)[1] for o in scan.opts] == ["b"]
    assert set(json.loads((tmp_path / "out" / "bench.json").read_text())["cases"]) == {"b"}


def test_unknown_case_is_exit_two_listing_the_valid_names(tmp_path: Path, capsys) -> None:
    make_cases(tmp_path / "cases", ["a", "b"])
    with pytest.raises(SystemExit) as stop:
        cli.main(["bench", "--case", "zzz", "--cases-dir", str(tmp_path / "cases")])
    assert stop.value.code == 2
    err = capsys.readouterr().err
    assert "zzz" in err and "a, b" in err


def test_invalid_case_file_is_exit_two_before_anything_runs(tmp_path: Path, monkeypatch) -> None:
    make_cases(tmp_path / "cases", ["a"])
    (tmp_path / "cases" / "a" / "case.yaml").write_text("repo: https://x/y\n")
    called = []
    monkeypatch.setattr(cli, "run_scan", lambda *a, **k: called.append(1) or 0)
    with pytest.raises(SystemExit) as stop:
        cli.main(["bench", "--cases-dir", str(tmp_path / "cases"), "--out", str(tmp_path / "o")])
    assert stop.value.code == 2 and not called


def test_cli_bench_end_to_end_with_a_fake_scan(tmp_path: Path, monkeypatch, capsys) -> None:
    make_cases(tmp_path / "cases", ["a"])
    fake = FakeScan()
    monkeypatch.setattr(cli, "run_scan", lambda opts, given, **kw: fake(opts))
    with pytest.raises(SystemExit) as stop:
        cli.main(["bench", "--cases-dir", str(tmp_path / "cases"), "--out", str(tmp_path / "o")])
    assert stop.value.code == 0
    assert capsys.readouterr().out.startswith("a: recall 1.00")


def test_independent_check_from_the_plan(tmp_path: Path) -> None:
    """Dropping a found item keeps recall; swapping it for a missing advisory fails the run."""
    two = [
        {"kind": "sca", "match": {"package": "lodash", "advisory": "CVE-1"}},
        {"kind": "sca", "match": {"package": "lodash", "advisory": "CVE-2"}},
    ]
    scan_findings = [
        finding("sca", location={"package": "lodash"}, cve="CVE-1"),
        finding("sca", location={"package": "lodash"}, cve="CVE-2"),
    ]
    make_cases(tmp_path / "c1", ["a"], two)
    run_bench(tmp_path / "c1", tmp_path / "o1", FakeScan(findings=scan_findings))
    make_cases(tmp_path / "c2", ["a"], two[:1])
    run_bench(tmp_path / "c2", tmp_path / "o2", FakeScan(findings=scan_findings))
    for out in ("o1", "o2"):
        doc = json.loads((tmp_path / out / "bench.json").read_text())
        assert doc["cases"]["a"]["recall"] == 1.0
    bogus = [two[0], {"kind": "sca", "match": {"package": "lodash", "advisory": "CVE-0-NONE"}}]
    make_cases(tmp_path / "c3", ["a"], bogus)
    assert run_bench(tmp_path / "c3", tmp_path / "o3", FakeScan(findings=scan_findings)) == 1


def test_case_model_accepts_the_door_six_shape() -> None:
    case = BenchCase.model_validate(
        {
            "repo": "https://github.com/a/b",
            "commit": "f" * 40,
            "run": {"compose": "compose.yaml", "base_url": "http://web:80"},
            "expected": [
                {"kind": "dast", "match": {"cwe": "CWE-79", "url_path": "/x"}},
                {"kind": "iac", "match": {"path": "Dockerfile", "rule_id": "DS-0002"}},
                {"kind": "image", "match": {"package": "p", "advisory": "CVE-1"}},
            ],
        }
    )
    assert len(case.expected) == 3


@pytest.mark.real
def test_real_bench_juice_shop(tmp_path: Path) -> None:
    """Opt-in (`-m real`): clones, runs every tool and Docker. Needs network and a daemon."""
    with pytest.raises(SystemExit) as stop:
        cli.main(
            ["bench", "--case", "juice-shop", "--out", str(tmp_path), "--cases-dir", str(BENCHMARK)]
        )
    assert stop.value.code in (0, 1)
    doc = json.loads((tmp_path / "bench.json").read_text())
    assert doc["cases"]["juice-shop"]["ran"] is True
    assert (tmp_path / "juice-shop" / "findings.run").is_dir()
