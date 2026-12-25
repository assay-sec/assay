"""osv-native S1: OSV as a second SCA source (criteria 1-12)."""

from __future__ import annotations

import json
from pathlib import Path

from assay.config import ScanOptions, default_tools
from assay.merge import link_osv, merge_by_id
from assay.model import Finding, Source, finding_id
from assay.osvscan import match
from assay.supply_chain.model import (
    COCOAPODS,
    DOCKER,
    GH_ACTIONS,
    NPM,
)
from assay.tools import osv as osv_tool
from tests.conftest import FakeRunner, run_cli
from tests.osv_support import FakeOsv, ctx_with, dep, load_fixture, rec

GHSA = "GHSA-c7j3-jq7p-v3pr"


# ---- criterion 1: default on, coverage row


def test_c1_osv_is_a_default_tool():
    assert "osv" in default_tools()


def test_c1_default_scan_ran_and_a_named_list_without_osv_is_skipped(tmp_path: Path):
    target = tmp_path / "proj"
    target.mkdir()
    (target / "Gemfile.lock").write_text(
        "GEM\n  remote: https://rubygems.org/\n  specs:\n    addressable (2.9.2)\n\n"
        "DEPENDENCIES\n  addressable\n"
    )
    net = FakeOsv(ids={"addressable@2.9.2": [GHSA]}, records={GHSA: load_fixture(GHSA)})
    out = tmp_path / "f.json"
    run_cli(
        ScanOptions(target=str(target), out=out, tools=["supply-chain", "osv"]),
        FakeRunner(),
        http=net,
    )
    cov = {(c["tool"], c["kind"]): c for c in json.loads(out.read_text())["coverage"]}
    assert cov[("osv", "sca")]["status"] == "ran"
    out2 = tmp_path / "g.json"
    run_cli(
        ScanOptions(target=str(target), out=out2, tools=["trivy", "supply-chain"]),
        FakeRunner(),
        http=net,
    )
    cov = {(c["tool"], c["kind"]): c for c in json.loads(out2.read_text())["coverage"]}
    assert cov[("osv", "sca")]["status"] == "skipped"
    assert cov[("osv", "sca")]["reason"] == "disabled"


# ---- criterion 2: querybatch by exact version, 1000 per request, pages


def test_c2_2500_deps_are_three_requests_with_versions_and_no_credential(tmp_path: Path):
    deps = [dep(f"gem-{i}", "1.0.0") for i in range(2500)]
    net = FakeOsv()
    run = osv_tool.run(ctx_with(deps, net, tmp_path))
    assert run.status == "ran"
    assert [len(b["queries"]) for b in net.bodies] == [1000, 1000, 500]
    assert net.bodies[0]["queries"][0]["version"] == "1.0.0"
    assert net.bodies[0]["queries"][0]["package"]["ecosystem"] == "RubyGems"
    for _, _, headers in net.calls:
        assert not {k.lower() for k in headers} & {"authorization", "x-api-key", "cookie"}


def test_c2_same_gem_in_two_lockfiles_is_one_query(tmp_path: Path):
    deps = [
        dep("addressable", "2.9.2", "a/Gemfile.lock"),
        dep("addressable", "2.9.2", "b/Gemfile.lock"),
    ]
    net = FakeOsv()
    osv_tool.run(ctx_with(deps, net, tmp_path))
    assert sum(len(b["queries"]) for b in net.bodies) == 1


def test_c2_next_page_token_is_followed(tmp_path: Path):
    net = FakeOsv(
        ids={"addressable@2.9.2": ["PYSEC-77"]},
        pages={"addressable@2.9.2": [[GHSA]]},
        records={GHSA: load_fixture(GHSA), "PYSEC-77": rec("PYSEC-77")},
    )
    run = osv_tool.run(ctx_with([dep("addressable", "2.9.2")], net, tmp_path))
    assert len(net.bodies) == 2 and net.bodies[1]["queries"][0]["page_token"] == "1"
    assert sorted(f.sources[0].rule_id for f in run.findings) == [GHSA, "PYSEC-77"]


# ---- criterion 3: what is skipped


def test_c3_skips_actions_docker_local_private_and_no_ecosystem(tmp_path: Path):
    deps = [
        dep("actions/checkout", "v4", ".github/workflows/ci.yml", eco=GH_ACTIONS),
        dep("ubuntu", "22.04", "Dockerfile", eco=DOCKER),
        dep("localgem", "1.0.0", local=True),
        dep("privgem", "1.0.0", source="https://gems.example.com"),
        dep("idxgem", "1.0.0", eco=NPM, private_index=True),
        dep("AFNetworking", "4.0.0", "Podfile.lock", eco=COCOAPODS),
        dep("addressable", "2.9.2"),
    ]
    net = FakeOsv()
    run = osv_tool.run(ctx_with(deps, net, tmp_path))
    assert sum(len(b["queries"]) for b in net.bodies) == 1
    notes = " | ".join(run.notes)
    for expected in (
        "skipped 1 GitHub Actions",
        "skipped 1 Docker images",
        "skipped 1 local path",
        "skipped 2 private source",
        "skipped 1 no OSV ecosystem",
    ):
        assert expected in notes


# ---- criterion 4: exact re-check


def test_c4_range_withdrawn_and_mal():
    live = rec("PYSEC-1")  # [introduced 0, fixed 2.10.0)
    assert match.is_candidate(live, "RubyGems", "addressable", "2.9.2")
    assert not match.is_candidate(live, "RubyGems", "addressable", "2.10.0")
    assert not match.is_candidate(
        rec("PYSEC-2", withdrawn="2026-01-02T00:00:00Z"), "RubyGems", "addressable", "2.9.2"
    )
    assert not match.is_candidate(rec("MAL-2026-1"), "RubyGems", "addressable", "2.9.2")


def test_c4_a_listed_id_that_does_not_cover_the_version_makes_no_finding(tmp_path: Path):
    net = FakeOsv(
        ids={"addressable@2.10.0": [GHSA]}, records={GHSA: load_fixture(GHSA)}
    )  # OSV listed it; the range says fixed in 2.10.0
    run = osv_tool.run(ctx_with([dep("addressable", "2.10.0")], net, tmp_path))
    assert run.status == "ran" and run.findings == []


# ---- criteria 5, 6, 7: finding shape, canonical, severity


def test_c5_real_record_makes_the_finding_shape(tmp_path: Path):
    net = FakeOsv(ids={"addressable@2.9.2": [GHSA]}, records={GHSA: load_fixture(GHSA)})
    run = osv_tool.run(ctx_with([dep("addressable", "2.9.2")], net, tmp_path))
    (f,) = run.findings
    assert f.kind == "sca" and f.state == "confirmed"
    assert f.sources == [Source("osv", GHSA)]
    assert f.cve == "CVE-2026-141535" == f.references["aliases"][1]
    assert f.location == {
        "path": "Gemfile.lock",
        "package": "addressable",
        "installed_version": "2.9.2",
        "fixed_version": "2.10.0",
    }
    assert f.id == finding_id("sca", ["Gemfile.lock", "addressable", "CVE-2026-141535"])
    assert f.severity == "low"  # CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N = 3.7
    assert f.cwe == ["CWE-20", "CWE-436", "CWE-918"]


def test_c5_fixed_version_is_the_smallest_fix_above_the_installed_one():
    events = [{"introduced": "0"}, {"fixed": "1.2.4"}, {"introduced": "1.3.0"}, {"fixed": "1.3.5"}]
    r = rec("PYSEC-9", events=events)
    assert match.fix_version(r, "RubyGems", "addressable", "1.1.0") == "1.2.4"
    assert match.fix_version(r, "RubyGems", "addressable", "1.3.1") == "1.3.5"
    open_ended = rec("PYSEC-8", events=[{"introduced": "0"}])
    assert match.fix_version(open_ended, "RubyGems", "addressable", "1.0.0") is None


def test_c6_canonical_advisory():
    ghsa = rec(GHSA, aliases=["CVE-2026-2", "CVE-2026-1"])
    assert match.canonical(ghsa) == "CVE-2026-1"
    assert match.canonical(rec("PYSEC-1", aliases=["GHSA-c7j3-jq7p-v3pr"])) == GHSA
    assert match.canonical(rec("CVE-2026-7")) == "CVE-2026-7"
    assert match.canonical(rec("PYSEC-2")) == "PYSEC-2"


def test_c7_severity():
    crit = [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}]
    assert match.severity_of(rec("X-1", severity=crit)) == "critical"  # 9.8
    assert match.severity_of(rec("X-2", db_severity="MODERATE")) == "medium"
    assert match.severity_of(rec("X-3", db_severity="HIGH")) == "high"
    assert match.severity_of(rec("X-4")) == "medium"
    v4 = [
        {
            "type": "CVSS_V4",
            "score": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
        }
    ]
    assert match.severity_of(rec("X-5", severity=v4, db_severity="LOW")) == "low"


def test_c7_severity_is_the_highest_v3_score_of_several_entries():
    base = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/"
    medium = {"type": "CVSS_V3", "score": base + "C:N/I:L/A:N"}  # 5.3
    low = {"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:H/PR:H/UI:R/S:U/C:N/I:L/A:N"}  # low
    crit = {"type": "CVSS_V3", "score": base + "C:H/I:H/A:H"}  # 9.8
    v2 = {"type": "CVSS_V2", "score": "AV:N/AC:L/Au:N/C:C/I:C/A:C"}  # 10.0, never used
    assert match.severity_of(rec("M-1", severity=[medium, crit])) == "critical"  # not the first
    assert match.severity_of(rec("M-2", severity=[crit, medium])) == "critical"
    assert match.severity_of(rec("M-3", severity=[low, crit, medium])) == "critical"  # not lowest
    assert match.severity_of(rec("M-4", severity=[v2, medium])) == "medium"  # v2 ignored
    assert match.severity_of(rec("M-5", severity=[medium, v2, low])) == "medium"


# ---- criteria 8 and 9: fold into Trivy by aliases


def trivy(
    advisory: str, version: str = "2.9.2", fixed: str | None = None, path: str = "Gemfile.lock"
):
    return Finding(
        id=finding_id("sca", [path, "addressable", advisory]),
        kind="sca",
        severity="low",
        state="confirmed",
        title="trivy title",
        rule_id=advisory,
        sources=[Source("trivy", advisory)],
        location={
            "path": path,
            "package": "addressable",
            "installed_version": version,
            "fixed_version": fixed,
        },
        cve=advisory,
    )


def osv_finding(record: dict, version: str = "2.9.2"):
    return match.finding_for(record, dep("addressable", version))


def test_c8_trivy_ghsa_and_osv_cve_fold_into_one_finding_with_two_sources():
    t = trivy(GHSA)  # Trivy reports the GHSA, OSV's canonical is the CVE
    o = osv_finding(rec(GHSA, aliases=["CVE-2026-141535"], db_severity="HIGH"))
    assert o.id != t.id
    merged = merge_by_id(link_osv([t, o]))
    assert len(merged) == 1
    (f,) = merged
    assert f.id == t.id and f.cve == GHSA
    assert [s.tool for s in f.sources] == ["trivy", "osv"]
    assert f.location["fixed_version"] == "2.10.0"  # filled: Trivy had none
    assert f.severity == "high"  # the higher one wins


def test_c8_same_cve_has_the_same_id_and_merges_without_linking():
    t = trivy("CVE-2026-141535", fixed="2.10.0")
    o = osv_finding(rec(GHSA, aliases=["CVE-2026-141535"]))
    assert o.id == t.id
    (f,) = merge_by_id(link_osv([t, o]))
    assert [s.tool for s in f.sources] == ["trivy", "osv"]


def test_c8_other_version_or_package_does_not_fold():
    t = trivy(GHSA, version="2.9.1")
    o = osv_finding(rec(GHSA, aliases=["CVE-2026-141535"]))
    assert len(merge_by_id(link_osv([t, o]))) == 2


def test_c9_advisory_only_one_source_knows_keeps_one_source():
    t = trivy("CVE-2026-1")
    o = osv_finding(rec("GHSA-aaaa-bbbb-cccc", aliases=["CVE-2026-2"]))
    got = merge_by_id(link_osv([t, o]))
    assert sorted(tuple(s.tool for s in f.sources) for f in got) == [("osv",), ("trivy",)]


# ---- criterion 10: failure is failed, never ran


def test_c10_unreachable_error_and_garbage_fail(tmp_path: Path):
    for mode in ("refuse", "500", "garbage"):
        run = osv_tool.run(ctx_with([dep("addressable", "2.9.2")], FakeOsv(down=mode), tmp_path))
        assert run.status == "failed" and "OSV" in (run.reason or ""), mode


# ---- criterion 11: cache


def test_c11_a_cached_record_is_not_fetched_again(tmp_path: Path):
    net = FakeOsv(ids={"addressable@2.9.2": [GHSA]}, records={GHSA: load_fixture(GHSA)})
    ctx = ctx_with([dep("addressable", "2.9.2")], net, tmp_path)
    first = osv_tool.run(ctx)
    second = osv_tool.run(ctx)
    assert net.vuln_gets() == [GHSA]
    assert [f.id for f in first.findings] == [f.id for f in second.findings]


# ---- criterion 12: the terminal line


def test_c12_terminal_line(tmp_path: Path):
    target = tmp_path / "proj"
    target.mkdir()
    (target / "Gemfile.lock").write_text(
        "GEM\n  remote: https://rubygems.org/\n  specs:\n    addressable (2.9.2)\n\n"
        "DEPENDENCIES\n  addressable\n"
    )
    net = FakeOsv(ids={"addressable@2.9.2": [GHSA]}, records={GHSA: load_fixture(GHSA)})
    res = run_cli(
        ScanOptions(target=str(target), out=tmp_path / "f.json", tools=["supply-chain", "osv"]),
        FakeRunner(),
        http=net,
    )
    assert "ran (online, 1 packages, 1 advisories)" in res.out
