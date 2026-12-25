"""osv-native S2: remediation advice (criteria 13-20)."""

from __future__ import annotations

import copy
import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from assay.cli import app
from assay.config import ScanOptions
from assay.osvscan import remedy
from assay.output import summary, validate
from tests.conftest import FakeRunner, run_cli
from tests.osv_support import FakeOsv, load_fixture

GHSA = "GHSA-c7j3-jq7p-v3pr"


def sca(
    i: int, package="addressable", installed="2.9.2", fixed="2.10.0", sev="low", path="Gemfile.lock"
):
    return {
        "id": f"{i:016x}",
        "kind": "sca",
        "severity": sev,
        "state": "confirmed",
        "title": "t",
        "rule_id": f"CVE-2026-{1000 + i}",
        "sources": [{"tool": "trivy", "rule_id": f"CVE-2026-{1000 + i}"}],
        "location": {
            "path": path,
            "package": package,
            "installed_version": installed,
            "fixed_version": fixed,
        },
        "references": {"cve": f"CVE-2026-{1000 + i}", "cwe": []},
    }


# ---- criterion 14: the fix version


def test_c14_fourteen_advisories_fixed_in_2_10_0():
    (item,) = remedy.build([sca(i) for i in range(14)])
    assert item["fix_version"] == "2.10.0"
    assert len(item["fixes"]) == 14 and item["unfixed"] == []
    assert item["package"] == "addressable" and item["installed_version"] == "2.9.2"
    assert len(item["finding_ids"]) == 14


def test_c14_highest_of_the_per_advisory_fixes():
    (item,) = remedy.build(
        [sca(1, installed="1.0.0", fixed="1.2.4"), sca(2, installed="1.0.0", fixed="1.3.0")]
    )
    assert item["fix_version"] == "1.3.0"


def test_c14_a_trivy_comma_list_picks_the_smallest_above_the_installed_one():
    (item,) = remedy.build([sca(1, fixed="2.10.1, 3.0.2")])
    assert item["fix_version"] == "2.10.1"
    assert remedy.advisory_fix("2.9.2", "2.9.0, 2.10.1") == "2.10.1"  # 2.9.0 is not above
    # Trivy writes bundler fixes as ranges (seen on the real run of 2026-12-10)
    assert remedy.advisory_fix("2.9.2", ">= 2.10.0") == "2.10.0"
    assert remedy.advisory_fix("2.9.2", "~> 2.9.3, >= 2.10.0") == "2.9.3"


def test_c14_unfixed_advisories_do_not_lower_the_fix_and_all_unfixed_is_null():
    (mixed,) = remedy.build([sca(1, fixed="2.10.0"), sca(2, fixed=None)])
    assert (
        mixed["fix_version"] == "2.10.0" and len(mixed["fixes"]) == 1 and len(mixed["unfixed"]) == 1
    )
    (none,) = remedy.build([sca(1, fixed=None), sca(2, fixed="")])
    assert none["fix_version"] is None and none["fixes"] == [] and len(none["unfixed"]) == 2
    assert none["major_bump"] is False


# ---- criterion 15: major bump


def test_c15_major_bump():
    assert remedy.is_major_bump("2.9.2", "2.10.0") is False
    assert remedy.is_major_bump("2.9.2", "3.0.0") is True
    assert remedy.is_major_bump("0.4.1", "0.5.0") is True
    assert remedy.is_major_bump("1.4.1", "1.5.0") is False
    assert remedy.is_major_bump("2.9.2", None) is False


# ---- criterion 16: direct and carried_by


FACTS = {
    ("Gemfile.lock", "rack", "3.0.8"): {
        "ecosystem": "RubyGems",
        "direct": False,
        "chain": ["rails", "rack"],
    },
    ("Gemfile.lock", "rails", "7.1.0"): {
        "ecosystem": "RubyGems",
        "direct": True,
        "chain": ["rails"],
    },
    ("Gemfile.lock", "odd", "1.0.0"): {"ecosystem": "RubyGems", "direct": None, "chain": ["odd"]},
}


def test_c16_direct_and_carried_by():
    items = {
        i["package"]: i
        for i in remedy.build(
            [
                sca(1, "rack", "3.0.8", "3.0.9"),
                sca(2, "rails", "7.1.0", "7.1.1"),
                sca(3, "odd", "1.0.0", "1.0.1"),
                sca(4, "nofacts", "1.0.0", "1.0.1"),
            ],
            FACTS,
        )
    }
    assert (items["rack"]["direct"], items["rack"]["carried_by"]) == (False, "rails")
    assert (items["rails"]["direct"], items["rails"]["carried_by"]) == (True, None)
    assert (items["odd"]["direct"], items["odd"]["carried_by"]) == (None, None)
    assert (items["nofacts"]["direct"], items["nofacts"]["carried_by"]) == (None, None)
    assert items["rack"]["ecosystem"] == "RubyGems"


# ---- criterion 17: order


def test_c17_order_by_advisories_then_severity_then_name_then_path():
    findings = [
        sca(1, "zeta", "1.0.0", "1.1.0", "low"),
        sca(2, "zeta", "1.0.0", "1.1.0", "low"),
        sca(3, "beta", "1.0.0", "1.1.0", "high"),
        sca(4, "alpha", "1.0.0", "1.1.0", "low"),
        sca(5, "gamma", "1.0.0", "1.1.0", "low"),
        sca(6, "gamma", "1.0.0", "1.1.0", "low", path="a/Gemfile.lock"),
        sca(7, "noop", "1.0.0", None, "critical"),
    ]
    got = [(i["package"], i["path"]) for i in remedy.build(findings)]
    assert got == [
        ("zeta", "Gemfile.lock"),  # 2 advisories
        ("beta", "Gemfile.lock"),  # 1, high
        ("alpha", "Gemfile.lock"),  # 1, low, name
        ("gamma", "Gemfile.lock"),
        ("gamma", "a/Gemfile.lock"),  # tie: path order
        ("noop", "Gemfile.lock"),  # nothing fixed
    ]


def test_non_sca_findings_and_the_input_are_left_alone():
    other = {**sca(1), "kind": "secret"}
    findings = [other, sca(2)]
    before = copy.deepcopy(findings)
    assert len(remedy.build(findings)) == 1
    assert findings == before  # criterion 20: advice never touches a finding


# ---- criterion 18: the terminal block


def doc(items, findings=None):
    return {
        "findings": findings or [],
        "coverage": [],
        "remediation": items,
        "run": {"exit_code": 0, "exit_reason": "ok"},
    }


def test_c18_summary_block_after_the_counts():
    findings = [sca(i) for i in range(14)] + [sca(20, "rack", "3.0.8", None)]
    items = remedy.build(findings, FACTS)
    text = summary(doc(items, findings), Path("f.json"))
    lines = text.splitlines()
    at = lines.index("fix first (1 upgrades close 14 of 15 advisories):")
    assert lines[at - 1].startswith("  sca")  # right after the counts
    assert lines[at + 1] == "  addressable 2.9.2 -> 2.10.0 (fixes 14)"
    assert lines[at + 2] == "  rack 3.0.8: no fix for 1"


def test_c18_major_and_via_and_the_limit_of_ten():
    findings = [sca(1, "rack", "3.0.8", "4.0.0")] + [
        sca(10 + i, f"pkg{i:02d}", "1.0.0", "1.0.1") for i in range(14)
    ]
    items = remedy.build(findings, FACTS)
    out = remedy.summary_lines(items)
    assert len(out) == 11  # the header and ten lines
    everything = remedy.summary_lines(items, None)
    assert len(everything) == 16  # no limit for `assay fixes`
    assert "  rack 3.0.8 -> 4.0.0 (fixes 1, major, via rails)" in everything


def test_c18_nothing_without_sca_findings():
    assert remedy.summary_lines([]) == []
    assert "fix first" not in summary(doc([]), Path("f.json"))


# ---- criterion 13: the document carries it and validates


def project(tmp_path: Path) -> Path:
    target = tmp_path / "proj"
    target.mkdir()
    (target / "Gemfile.lock").write_text(
        "GEM\n  remote: https://rubygems.org/\n  specs:\n    addressable (2.9.2)\n\n"
        "DEPENDENCIES\n  addressable\n"
    )
    return target


def scan_it_quiet(tmp_path: Path, tools=("supply-chain", "osv")) -> Path:
    tmp_path.mkdir(parents=True, exist_ok=True)
    net = FakeOsv(ids={"addressable@2.9.2": [GHSA]}, records={GHSA: load_fixture(GHSA)})
    target = project(tmp_path)
    out = target / ".assay" / "runs" / "2026-12-10T00-00-00Z" / "findings.json"
    out.parent.mkdir(parents=True)
    res = run_cli(
        ScanOptions(target=str(target), out=out, tools=list(tools)), FakeRunner(), http=net
    )
    assert res.code == 0
    return out


def scan_it(tmp_path: Path, tools=("supply-chain", "osv")) -> Path:
    tmp_path.mkdir(parents=True, exist_ok=True)
    net = FakeOsv(ids={"addressable@2.9.2": [GHSA]}, records={GHSA: load_fixture(GHSA)})
    target = project(tmp_path)
    out = target / ".assay" / "runs" / "2026-12-10T00-00-00Z" / "findings.json"
    out.parent.mkdir(parents=True)
    res = run_cli(
        ScanOptions(target=str(target), out=out, tools=list(tools)),
        FakeRunner(),
        http=net,
    )
    assert res.code == 0
    assert "fix first (1 upgrades close 1 of 1 advisories):" in res.out
    return out


def test_c13_findings_json_carries_remediation_and_validates(tmp_path: Path):
    out = scan_it(tmp_path)
    document = json.loads(out.read_text())
    validate(document)
    (item,) = document["remediation"]
    assert item == {
        "ecosystem": "RubyGems",
        "package": "addressable",
        "path": "Gemfile.lock",
        "installed_version": "2.9.2",
        "fix_version": "2.10.0",
        "major_bump": False,
        "fixes": ["CVE-2026-141535"],
        "unfixed": [],
        "finding_ids": [document["findings"][0]["id"]],
        "max_severity": "low",
        "direct": True,
        "carried_by": None,
    }


def test_c13_no_sca_finding_no_key(tmp_path: Path):
    target = tmp_path / "plain"
    target.mkdir()
    (target / "a.txt").write_text("x\n")
    out = tmp_path / "f.json"
    run_cli(ScanOptions(target=str(target), out=out, tools=["osv"]), FakeRunner(), http=FakeOsv())
    assert "remediation" not in json.loads(out.read_text())


# ---- criterion 19: assay fixes


def fixes(*args: str):
    return CliRunner().invoke(app, ["fixes", *args])


def test_c19_text_and_json_for_every_way_to_name_the_run(tmp_path: Path):
    out = scan_it(tmp_path)
    repo = out.parents[3]
    want = (
        "fix first (1 upgrades close 1 of 1 advisories):\n  addressable 2.9.2 -> 2.10.0 (fixes 1)"
    )
    for arg in (out.parent.name, str(out.parent), str(out), str(repo)):
        res = fixes(arg, "--repo", str(repo))
        assert res.exit_code == 0 and res.output.strip() == want, arg
    res = fixes("--repo", str(repo))  # the newest run
    assert res.output.strip() == want
    payload = json.loads(fixes(str(out), "--json").output)
    assert payload["run"] == out.parent.name and payload["computed"] == "scan"
    assert payload["items"][0]["fix_version"] == "2.10.0"


def test_c19_a_run_without_remediation_is_computed_on_read(tmp_path: Path):
    out = scan_it(tmp_path)
    document = json.loads(out.read_text())
    del document["remediation"]
    out.write_text(json.dumps(document))
    payload = json.loads(fixes(str(out), "--json").output)
    assert payload["computed"] == "read"
    item = payload["items"][0]
    # the findings carry Trivy-or-OSV `fixed_version`; the run folder's inventory gives the rest
    assert (item["fix_version"], item["ecosystem"], item["direct"]) == ("2.10.0", "RubyGems", True)


def test_c19_unknown_run_is_exit_2(tmp_path: Path):
    res = fixes("nope", "--repo", str(tmp_path))
    assert res.exit_code == 2


def test_c19_a_run_with_nothing_to_upgrade_says_so(tmp_path: Path):
    target = tmp_path / "plain"
    target.mkdir()
    out = tmp_path / "f.json"
    run_cli(ScanOptions(target=str(target), out=out, tools=["osv"]), FakeRunner(), http=FakeOsv())
    res = fixes(str(out))
    assert res.exit_code == 0 and "no dependency upgrades needed" in res.output


# ---- criterion 20: nothing else changes


def test_c20_the_gate_and_the_findings_do_not_depend_on_remediation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    from assay.sarif import to_sarif

    with_it = json.loads(scan_it(tmp_path / "with").read_text())
    assert with_it["remediation"]
    monkeypatch.setattr(remedy, "for_scan", lambda findings, runs: [])
    without = json.loads(scan_it_quiet(tmp_path / "without").read_text())
    assert "remediation" not in without
    assert with_it["run"]["exit_code"] == without["run"]["exit_code"] == 0
    assert [(f["id"], f["severity"], f["state"]) for f in with_it["findings"]] == [
        (f["id"], f["severity"], f["state"]) for f in without["findings"]
    ]
    assert with_it["findings"][0]["severity"] == "low"
    assert with_it["findings"][0]["state"] == "confirmed"
    assert to_sarif(with_it) == to_sarif(without)
    assert [f.get("noise") for f in with_it["findings"]] == [
        f.get("noise") for f in without["findings"]
    ]
    assert with_it["run"].get("noise") == without["run"].get("noise")
