"""PR 99 F5: the strict per-ecosystem order for the alert matcher and the unmatched count. A
comparison that cannot be decided is counted and named, never read as "not affected"."""

from __future__ import annotations

import itertools
import json
from typing import Any

import pytest
from typer.testing import CliRunner

from assay.alerts import order
from assay.cli import app
from tests.alerts_support import KEY_A, Bucket, register, snapshot
from tests.test_alerts_cli import serve
from tests.test_alerts_match import run

CLI = CliRunner()


def lt(eco: str, chain: list[str]) -> None:
    for lower, higher in itertools.pairwise(chain):
        assert order.compare(eco, lower, higher) < 0, (lower, higher)
        assert order.compare(eco, higher, lower) > 0, (higher, lower)


def test_semver_section_11_orders_the_spec_example() -> None:
    lt(
        "npm",
        [
            "1.0.0-alpha",
            "1.0.0-alpha.1",
            "1.0.0-alpha.beta",
            "1.0.0-beta",
            "1.0.0-beta.2",
            "1.0.0-beta.11",
            "1.0.0-rc.1",
            "1.0.0",
        ],
    )
    assert order.compare("npm", "1.0.0-1", "1.0.0") < 0  # a numeric pre-release is lower
    assert order.compare("npm", "1.0.0+build.5", "1.0.0") == 0
    assert order.compare("Go", "v1.2.3", "1.2.3") == 0


def test_pep440_orders_pre_post_dev_and_epoch() -> None:
    lt("PyPI", ["1.0.dev1", "1.0a1", "1.0b2", "1.0rc1", "1.0", "1.0.post1", "1.1.dev1", "1.1"])
    assert order.compare("PyPI", "1!1.0", "2.0") > 0
    assert order.compare("PyPI", "1.0", "1.0.0") == 0
    assert order.compare("PyPI", "1.0-1", "1.0.post1") == 0


def test_a_qualifier_with_the_same_release_is_undecided_for_maven() -> None:
    assert order.compare("Maven", "3.0.0.Final", "2.0") > 0
    assert order.compare("Maven", "1.0", "1.0.0") == 0
    with pytest.raises(order.Undecided):
        order.compare("Maven", "2.0.Final", "2.0")
    with pytest.raises(order.Undecided):
        order.compare("npm", "not-a-version", "1.0.0")


def rec(eco: str, name: str, entry_extra: dict[str, Any], rid: str = "GHSA-2222-3333-4444"):
    entry = {"package": {"ecosystem": eco, "name": name}, **entry_extra}
    return {"id": rid, "modified": "2026-11-20T00:00:00Z", "affected": [entry]}


def events(*evs: dict[str, str]) -> dict[str, Any]:
    return {"ranges": [{"type": "SEMVER", "events": list(evs)}]}


def test_npm_numeric_prerelease_below_the_fix_is_an_alert_not_a_silent_miss() -> None:
    record = rec("npm", "x", events({"introduced": "0"}, {"fixed": "1.0.0"}))
    result = run([snapshot(KEY_A, [["npm", "x", "1.0.0-1", "p", "d"]])], [record])
    assert len(result.created) == 1 and result.unmatched == 0
    ok = run([snapshot(KEY_A, [["npm", "x", "1.0.0", "p", "d"]])], [record])
    assert ok.created == [] and ok.unmatched == 0


def test_pypi_epoch_above_the_fix_is_not_affected_and_not_unmatched() -> None:
    record = rec("PyPI", "p", events({"introduced": "0"}, {"fixed": "2.0"}))
    result = run([snapshot(KEY_A, [["PyPI", "p", "1!1.0", "p", "d"]])], [record])
    assert result.created == [] and result.unmatched == 0


@pytest.mark.parametrize(
    "eco,version,extra",
    [
        ("PyPI", "1.0", {}),  # neither ranges nor versions
        ("PyPI", "1.0", {"versions": []}),
        ("PyPI", "1.0", {"ranges": [{"type": "GIT", "events": [{"introduced": "0"}]}]}),
        ("Maven", "2.0.Final", events({"introduced": "0"}, {"fixed": "2.0"})),
        ("Maven", "2.0", events({"introduced": "0"}, {"fixed": "2.0-beta"})),
        ("npm", "1.0.0", events({"introduced": "0"}, {"fixed": "banana"})),
    ],
)
def test_every_undecidable_case_is_counted(eco: str, version: str, extra: dict[str, Any]) -> None:
    record = rec(eco, "a:b" if eco == "Maven" else "x", extra)
    name = "a:b" if eco == "Maven" else "x"
    result = run([snapshot(KEY_A, [[eco, name, version, "p", "d"]])], [record])
    assert result.unmatched == 1 and result.created == []
    assert result.unmatched_examples == [(eco, name, version)]


def test_examples_are_capped_at_five() -> None:
    deps = [["PyPI", f"p{i}", "1.0", "p", "d"] for i in range(8)]
    records = [rec("PyPI", f"p{i}", {}, f"GHSA-2222-3333-44{i:02d}") for i in range(8)]
    result = run([snapshot(KEY_A, deps)], records)
    assert result.unmatched == 8 and len(result.unmatched_examples) == 5


def test_update_prints_and_returns_the_unmatched_examples(monkeypatch: pytest.MonkeyPatch) -> None:
    register(snapshot(KEY_A, [["PyPI", "requests", "2.19.1", "p", "d"]]))
    bucket = Bucket()
    bucket.records["GHSA-x84v-xcm2-53pg"]["affected"][0]["ranges"] = []
    bucket.records["GHSA-x84v-xcm2-53pg"]["affected"][0].pop("versions", None)
    serve(monkeypatch, bucket)
    plain = CLI.invoke(app, ["alerts", "update", "--source", "osv"])
    assert "unmatched ranges: 1" in plain.stdout and "PyPI requests 2.19.1" in plain.stdout
    as_json = CLI.invoke(app, ["alerts", "update", "--source", "osv", "--json"])
    body = json.loads(as_json.stdout)
    assert body["unmatched_ranges"] == 1
    assert body["unmatched_examples"] == [
        {"ecosystem": "PyPI", "name": "requests", "version": "2.19.1"}
    ]


def test_strict_order_agrees_with_the_scan_matcher_on_recorded_records() -> None:
    """Where both decide, the strict order and `osv.match_kind` give the same answer on the real
    records of tests/fixtures (so only the cases the scan comparator gets wrong change)."""
    from assay.supply_chain import osv
    from tests.test_alerts_trim_equivalence import PROBES, corpus

    for name, raw in corpus():
        for entry in raw["affected"]:
            pkg = entry.get("package") or {}
            eco, pkg_name = pkg.get("ecosystem"), pkg.get("name")
            if not eco or not pkg_name or eco == "GitHub Actions":
                continue
            for version in PROBES:
                strict = order.affects(raw, eco, pkg_name, version, osv.norm_name)
                scan = osv.match_kind(raw, eco, pkg_name, version) == "exact"
                if strict is not None:
                    assert strict == scan, (name, eco, pkg_name, version)


# ---- PR 99 round 2: the strict comparator no longer overrides explicit or ill-formed data -------


def one(eco: str, name: str, version: str, record: dict[str, Any]):
    return run([snapshot(KEY_A, [[eco, name, version, "p", "d"]])], [record])


def test_listed_version_is_never_overridden_by_a_range() -> None:
    # the range says fixed 0.5 (strict False for 1.0.0) but the advisory lists 1.0.0 itself
    extra = {**events({"introduced": "0"}, {"fixed": "0.5"}), "versions": ["1.0.0"]}
    result = one("npm", "x", "1.0.0", rec("npm", "x", extra))
    assert len(result.created) == 1 and result.unmatched == 0


def test_nuget_prerelease_labels_are_case_insensitive() -> None:
    assert order.compare("NuGet", "1.0.0-Beta", "1.0.0-beta") == 0
    record = rec("NuGet", "N.Pkg", {"versions": ["1.0.0-Beta"]})
    assert len(one("NuGet", "N.Pkg", "1.0.0-beta", record).created) == 1
    ranged = rec("NuGet", "N.Pkg", events({"introduced": "0"}, {"fixed": "1.0.0-Beta"}))
    assert one("NuGet", "N.Pkg", "1.0.0-beta", ranged).created == []


def test_github_actions_listed_ref_is_case_insensitive() -> None:
    record = rec("GitHub Actions", "o/r", {"versions": ["V1.2.3"]})
    assert len(one("GitHub Actions", "o/r", "v1.2.3", record).created) == 1


def test_pypi_listed_version_matches_normalised() -> None:
    record = rec(
        "PyPI", "p", {"versions": ["1.0.0rc1"], **events({"introduced": "0"}, {"fixed": "0.1"})}
    )
    assert len(one("PyPI", "p", "1.0.0-rc.1", record).created) == 1


def test_malformed_event_is_undecided_and_counted_not_overridden() -> None:
    both = {"introduced": "1.0.0", "fixed": "2.0.0"}
    record = rec("npm", "x", events(both))
    result = one("npm", "x", "5.0.0", record)  # scan reads it as open ended: affected
    assert len(result.created) == 1  # the scan answer is kept
    assert result.unmatched == 1 and result.unmatched_examples == [("npm", "x", "5.0.0")]


def test_well_formed_decided_false_still_overrides_a_range_scan_true() -> None:
    record = rec("PyPI", "p", events({"introduced": "0"}, {"fixed": "2.0"}))
    result = one("PyPI", "p", "1!1.0", record)
    assert result.created == [] and result.unmatched == 0


def test_maven_numeric_build_suffix_is_undecided_not_false() -> None:
    with pytest.raises(order.Undecided):
        order.compare("Maven", "1.0.0-1", "1.0.0.1")
    record = rec("Maven", "a:b", events({"introduced": "1.0.0-1"}, {"fixed": "1.0.0.1"}))
    result = one("Maven", "a:b", "1.0.0-1", record)  # scan says exact; strict must not say False
    assert len(result.created) == 1
    assert result.unmatched == 1


def test_maven_differing_release_with_qualifier_still_decides() -> None:
    assert order.compare("Maven", "1.2-beta", "1.3") < 0
