"""dependency-policy S2 (criteria 13-20): deprecated, yanked and stale, plus RubyGems and Go;
what is not checked is said once per ecosystem."""

from __future__ import annotations

import json
from datetime import timedelta
from pathlib import Path

import pytest

from assay.model import finding_id
from tests.dp_support import (
    Registry,
    lock,
    npm_doc,
    policy_findings,
    pypi_doc,
    recorded,
    sc_entry,
    scan,
    stamp,
)

D = timedelta
OLD = stamp(D(days=900))


def rules_of(doc: dict) -> list[str]:
    return sorted(f["rule_id"] for f in policy_findings(doc))


# -- criterion 13: npm deprecated --------------------------------------------------------------


def test_c13_the_recorded_left_pad_is_deprecated() -> None:
    doc = recorded("npm_left-pad.json")
    assert doc["versions"]["1.3.0"]["deprecated"] == "use String.prototype.padStart()"


def test_c13_deprecated_string_is_a_finding(tmp_path: Path) -> None:
    net = Registry()
    net.npm("left-pad", npm_doc({"1.3.0": OLD}, {"1.3.0": "use v2"}))
    _res, doc = scan(tmp_path, net)
    (f,) = [f for f in policy_findings(doc) if f["rule_id"] == "dependency-deprecated"]
    assert f["severity"] == "low"
    assert "use v2" in f["evidence"]


@pytest.mark.parametrize("deprecated", ["", "   "])
def test_c13_an_empty_deprecation_is_none(tmp_path: Path, deprecated: str) -> None:
    net = Registry()
    net.npm("left-pad", npm_doc({"1.3.0": OLD}, {"1.3.0": deprecated}))
    _res, doc = scan(tmp_path, net)
    assert "dependency-deprecated" not in rules_of(doc)


def test_c13_absent_deprecated_is_none_and_the_message_is_capped_and_escaped(
    tmp_path: Path,
) -> None:
    net = Registry()
    net.npm("left-pad", npm_doc({"1.3.0": OLD}))
    _res, doc = scan(tmp_path, net)
    assert "dependency-deprecated" not in rules_of(doc)
    hostile = "\x1b[31mred\nline " + "x" * 400
    net2 = Registry()
    net2.npm("left-pad", npm_doc({"1.3.0": OLD}, {"1.3.0": hostile}))
    _res, doc2 = scan(tmp_path / "two", net2)
    (f,) = [f for f in policy_findings(doc2) if f["rule_id"] == "dependency-deprecated"]
    assert "\x1b" not in f["evidence"] and "\n" not in f["evidence"]
    assert "\\x1b[31mred\\x0aline " in f["evidence"]
    assert len(f["evidence"]) < 300


def test_c13_a_secret_in_the_message_is_masked(tmp_path: Path) -> None:
    leak = "ghp_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8"[:36]
    net = Registry()
    net.npm("left-pad", npm_doc({"1.3.0": OLD}, {"1.3.0": f"token: {leak}"}))
    _res, doc = scan(tmp_path, net)
    assert leak not in json.dumps(doc)


# -- criterion 14: PyPI yanked ------------------------------------------------------------------


def test_c14_yanked_with_and_without_a_reason(tmp_path: Path) -> None:
    net = Registry()
    net.pypi("requests", "2.31.0", pypi_doc(OLD, yanked=True, reason=None))
    _res, doc = scan(tmp_path, net, "requests==2.31.0\n", lock_name="requirements.txt")
    (f,) = policy_findings(doc)
    assert f["rule_id"] == "dependency-yanked"
    assert "yanked" in f["evidence"] and ":" not in f["evidence"].split("yanked", 1)[1]
    net2 = Registry()
    net2.pypi("requests", "2.31.0", pypi_doc(OLD, yanked=True, reason="broken " + "r" * 400))
    _res, doc2 = scan(tmp_path / "b", net2, "requests==2.31.0\n", lock_name="requirements.txt")
    (f2,) = policy_findings(doc2)
    assert "broken" in f2["evidence"] and len(f2["evidence"]) < 300


def test_c14_not_yanked_is_none(tmp_path: Path) -> None:
    net = Registry()
    net.pypi("requests", "2.31.0", pypi_doc(OLD, yanked=False))
    _res, doc = scan(tmp_path, net, "requests==2.31.0\n", lock_name="requirements.txt")
    assert policy_findings(doc) == []


# -- criterion 15: RubyGems ---------------------------------------------------------------------

GEMS = "GEM\n  remote: https://rubygems.org/\n  specs:\n    rake (13.0.6)\n\nDEPENDENCIES\n  rake\n"
GEM_V1 = "https://rubygems.org/api/v1/versions/rake.json"
GEM_V2 = "https://rubygems.org/api/v2/rubygems/rake/versions/13.0.6.json"


def test_c15_a_listed_release_is_not_yanked_and_its_age_is_read(tmp_path: Path) -> None:
    versions = recorded("rubygems_rake_versions.json")
    row = next(r for r in versions if r["number"] == "13.0.6")
    row["created_at"] = stamp(D(days=2))
    net = Registry()
    net.routes[GEM_V1] = versions
    _res, doc = scan(tmp_path, net, GEMS, lock_name="Gemfile.lock")
    assert rules_of(doc) == ["dependency-recent-release"]
    assert net.registry_calls == [GEM_V1]


def test_c15_an_unlisted_release_the_registry_calls_yanked(tmp_path: Path) -> None:
    versions = [r for r in recorded("rubygems_rake_versions.json") if r["number"] != "13.0.6"]
    one = recorded("rubygems_rake_13.0.6.json")
    one["yanked"] = True
    one["created_at"] = OLD
    net = Registry()
    net.routes[GEM_V1] = versions
    net.routes[GEM_V2] = one
    _res, doc = scan(tmp_path, net, GEMS, lock_name="Gemfile.lock")
    assert rules_of(doc) == ["dependency-yanked"]


def test_c15_http_404_is_the_removed_path_not_a_policy_finding(tmp_path: Path) -> None:
    versions = [r for r in recorded("rubygems_rake_versions.json") if r["number"] != "13.0.6"]
    net = Registry()
    net.routes[GEM_V1] = versions
    net.routes[GEM_V2] = (404, "This version could not be found.")
    _res, doc = scan(tmp_path, net, GEMS, lock_name="Gemfile.lock")
    assert policy_findings(doc) == []
    assert not any("dependency policy not checked: RubyGems" in n for n in sc_entry(doc)["notes"])


# -- criterion 16: stale ------------------------------------------------------------------------


@pytest.mark.parametrize(("days", "flagged"), [(1096, True), (1095, False), (10, False)])
def test_c16_stale_boundary(tmp_path: Path, days: int, flagged: bool) -> None:
    net = Registry()
    net.npm("left-pad", npm_doc({"1.3.0": stamp(D(days=days))}))
    _res, doc = scan(tmp_path, net)
    assert ("dependency-stale" in rules_of(doc)) is flagged
    if flagged:
        (f,) = [f for f in policy_findings(doc) if f["rule_id"] == "dependency-stale"]
        assert stamp(D(days=1096))[:10] in f["evidence"]


def test_c16_stale_days_zero_is_off(tmp_path: Path) -> None:
    from tests.test_dp_s1 import home_config

    home_config("dependency_policy:\n  stale_days: 0\n")
    net = Registry()
    net.npm("left-pad", npm_doc({"1.3.0": stamp(D(days=5000))}))
    _res, doc = scan(tmp_path, net)
    assert "dependency-stale" not in rules_of(doc)


def test_c16_stale_once_per_package_even_with_two_locked_versions(tmp_path: Path) -> None:
    target = tmp_path / "proj"
    (target / "a").mkdir(parents=True)
    (target / "b").mkdir()
    (target / "a" / "package-lock.json").write_text(lock({"left-pad": "1.3.0"}))
    (target / "b" / "package-lock.json").write_text(lock({"left-pad": "1.2.0"}))
    net = Registry()
    net.npm("left-pad", npm_doc({"1.2.0": stamp(D(days=1300)), "1.3.0": stamp(D(days=1200))}))
    _res, doc = scan(tmp_path, net)
    stale = [f for f in policy_findings(doc) if f["rule_id"] == "dependency-stale"]
    assert len(stale) == 1
    assert len(net.registry_calls) == 1  # one request per package (criterion 30)


def test_c16_rubygems_stale_uses_the_newest_non_prerelease(tmp_path: Path) -> None:
    versions = recorded("rubygems_rake_versions.json")
    for row in versions:
        row["created_at"] = stamp(D(days=1200))
    net = Registry()
    net.routes[GEM_V1] = versions
    _res, doc = scan(tmp_path, net, GEMS, lock_name="Gemfile.lock")
    assert rules_of(doc) == ["dependency-stale"]


# -- criteria 17, 18: PyPI and Go ---------------------------------------------------------------


def test_c17_pypi_has_no_stale_and_says_so_once(tmp_path: Path) -> None:
    net = Registry()
    net.pypi("requests", "2.31.0", pypi_doc(stamp(D(days=5000))))
    net.pypi("urllib3", "2.0.7", pypi_doc(stamp(D(days=5000))))
    _res, doc = scan(
        tmp_path, net, "requests==2.31.0\nurllib3==2.0.7\n", lock_name="requirements.txt"
    )
    assert policy_findings(doc) == []
    notes = sc_entry(doc)["notes"]
    assert notes.count("dependency policy: stale check not available for PyPI") == 1


GO_SUM = "golang.org/x/text v0.14.0 h1:abc=\ngolang.org/x/text v0.14.0/go.mod h1:def=\n"
GO_URL = "https://proxy.golang.org/golang.org/x/text/@v/v0.14.0.info"


def test_c18_go_checks_only_the_cooldown_and_says_so_once(tmp_path: Path) -> None:
    info = recorded("go_text_0.14.0.info.json")
    info["Time"] = stamp(D(days=3))
    net = Registry()
    net.routes[GO_URL] = info
    _res, doc = scan(tmp_path, net, GO_SUM, lock_name="go.sum")
    assert rules_of(doc) == ["dependency-recent-release"]
    notes = sc_entry(doc)["notes"]
    withdrawn = "dependency policy: withdrawn state not checked for Go"
    assert sum(n.startswith(withdrawn) for n in notes) == 1


def test_c18_the_recorded_go_answer_is_old_enough(tmp_path: Path) -> None:
    net = Registry()
    net.routes[GO_URL] = recorded("go_text_0.14.0.info.json")
    _res, doc = scan(tmp_path, net, GO_SUM, lock_name="go.sum")
    assert policy_findings(doc) == []


# -- criterion 19: ecosystems with no checker ---------------------------------------------------

CARGO = (
    'version = 3\n[[package]]\nname = "app"\nversion = "0.1.0"\ndependencies = [\n "serde",\n]\n'
    '[[package]]\nname = "serde"\nversion = "1.0.190"\n'
    'source = "registry+https://github.com/rust-lang/crates.io-index"\n'
)


def test_c19_an_unsupported_ecosystem_is_named_with_its_count(tmp_path: Path) -> None:
    net = Registry()
    _res, doc = scan(tmp_path, net, CARGO, lock_name="Cargo.lock")
    assert net.registry_calls == []
    assert (
        "dependency policy not checked: crates.io (no documented registry API verified), 1 packages"
    ) in sc_entry(doc)["notes"]


# -- criterion 20: several signals --------------------------------------------------------------


def test_c20_one_finding_per_rule_with_its_own_id(tmp_path: Path) -> None:
    net = Registry()
    net.npm("left-pad", npm_doc({"1.3.0": stamp(D(days=1))}, {"1.3.0": "use v2"}))
    _res, doc = scan(tmp_path, net)
    found = {f["rule_id"]: f for f in policy_findings(doc)}
    assert sorted(found) == ["dependency-deprecated", "dependency-recent-release"]
    for rule, f in found.items():
        assert f["id"] == finding_id("supply-chain", ["npm", "left-pad", "1.3.0", rule])
    assert len({f["id"] for f in found.values()}) == 2
