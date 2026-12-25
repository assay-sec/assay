"""dependency-policy S1 (criteria 1-12): a locked npm or PyPI version younger than the cooldown
is a `low` advisory finding; the operator sets the threshold, a repository may only raise it; a
lookup that failed is a note, never a pass."""

from __future__ import annotations

import json
from datetime import timedelta
from pathlib import Path

import pytest

from assay.config import UsageError
from assay.output import validate
from assay.supply_chain.http import HttpError
from assay.supply_chain.policy import rules
from assay.supply_chain.policy.registry import Facts
from assay.supply_chain.policy.settings import PolicySettings
from tests.dp_support import (
    NOW,
    Registry,
    lock,
    npm_doc,
    policy_findings,
    pypi_doc,
    sc_entry,
    scan,
    stamp,
)
from tests.test_sc_s1 import REAL_RECORD

D = timedelta


def home_config(text: str) -> None:
    from assay.globalconfig import global_config_path

    path = global_config_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)


def net_with_npm(ago: timedelta, name: str = "left-pad", version: str = "1.3.0") -> Registry:
    net = Registry()
    net.npm(name, npm_doc({version: stamp(ago)}))
    return net


# -- criterion 1: the boundary -------------------------------------------------------------------


@pytest.mark.parametrize(
    ("ago", "flagged"),
    [(D(days=6, hours=23), True), (D(days=7), False), (D(days=8), False)],
)
def test_c1_boundary_on_the_run_clock(tmp_path: Path, ago: timedelta, flagged: bool) -> None:
    _res, doc = scan(tmp_path, net_with_npm(ago))
    found = policy_findings(doc)
    assert [f["rule_id"] for f in found] == (["dependency-recent-release"] if flagged else [])


def test_c1_the_finding_shape(tmp_path: Path) -> None:
    _res, doc = scan(tmp_path, net_with_npm(D(days=2, hours=3)))
    (f,) = policy_findings(doc)
    assert (f["kind"], f["severity"], f["state"]) == ("supply-chain", "low", "needs_validation")
    loc = f["location"]
    assert (loc["ecosystem"], loc["package"], loc["version"]) == ("npm", "left-pad", "1.3.0")
    assert (loc["scope"], loc["direct"], loc["chain"], loc["path"]) == (
        "production",
        True,
        ["left-pad"],
        "package-lock.json",
    )
    assert "2 day(s)" in f["evidence"]
    assert stamp(D(days=2, hours=3)) in f["evidence"]
    validate(doc)  # findings.json v1 unchanged


def test_c1_pypi_release_younger_than_the_cooldown(tmp_path: Path) -> None:
    net = Registry()
    net.pypi("requests", "2.31.0", pypi_doc(stamp(D(days=1))))
    net.pypi("urllib3", "2.0.7", pypi_doc(stamp(D(days=400))))
    text = "requests==2.31.0\nurllib3==2.0.7\n"
    _res, doc = scan(tmp_path, net, text, lock_name="requirements.txt")
    (f,) = policy_findings(doc)
    assert f["location"]["package"] == "requests"
    assert f["rule_id"] == "dependency-recent-release"


# -- criteria 2, 3: several lockfiles, development ----------------------------------------------


def test_c2_one_finding_for_the_same_version_in_two_lockfiles(tmp_path: Path) -> None:
    target = tmp_path / "proj"
    (target / "a").mkdir(parents=True)
    (target / "b").mkdir()
    (target / "a" / "package-lock.json").write_text(lock({"left-pad": "1.3.0"}))
    (target / "b" / "package-lock.json").write_text(lock({"left-pad": "1.3.0"}))
    _res, doc = scan(tmp_path, net_with_npm(D(days=1)))
    (f,) = policy_findings(doc)
    assert f["location"]["path"] == "a/package-lock.json"
    assert f["location"]["also_in"] == ["b/package-lock.json"]


def test_c3_development_dependency_is_reported_and_marked(tmp_path: Path) -> None:
    text = lock({}, {"left-pad": "1.3.0"})
    _res, doc = scan(tmp_path, net_with_npm(D(days=1)), text)
    (f,) = policy_findings(doc)
    assert f["location"]["scope"] == "development"
    assert f["title"].endswith("(development dependency)")
    assert f["severity"] == "low"


# -- criterion 4: not public means no registry call ---------------------------------------------


def test_c4_a_private_registry_package_is_never_looked_up(tmp_path: Path) -> None:
    pkgs = {
        "": {"name": "app", "dependencies": {"left-pad": "1.3.0"}},
        "node_modules/left-pad": {
            "version": "1.3.0",
            "resolved": "https://npm.corp.example/left-pad/-/left-pad-1.3.0.tgz",
        },
    }
    text = json.dumps({"name": "app", "lockfileVersion": 3, "packages": pkgs})
    net = net_with_npm(D(days=1))
    _res, doc = scan(tmp_path, net, text)
    assert net.registry_calls == []
    notes = sc_entry(doc)["notes"]
    assert sum("not public registry: skipped" in n for n in notes) == 1
    assert policy_findings(doc) == []


# -- criterion 5: a MAL- match stays alone ------------------------------------------------------


def test_c5_a_malicious_match_is_not_doubled_by_a_recent_release(tmp_path: Path) -> None:
    net = Registry({"os-ulid-void": ["MAL-2026-5348"]}, {"MAL-2026-5348": REAL_RECORD})
    net.npm("os-ulid-void", npm_doc({"3.0.2": stamp(D(hours=5))}))
    _res, doc = scan(tmp_path, net, lock({"os-ulid-void": "3.0.2"}))
    rules_seen = [f["rule_id"] for f in doc["findings"]]
    assert "MAL-2026-5348" in rules_seen
    assert "dependency-recent-release" not in rules_seen


# -- criteria 6, 7, 8: who sets the threshold ---------------------------------------------------


def test_c6_operator_cooldown_applies(tmp_path: Path) -> None:
    home_config("dependency_policy:\n  cooldown_days: 14\n")
    _res, doc = scan(tmp_path, net_with_npm(D(days=10)))
    assert len(policy_findings(doc)) == 1


def test_c6_zero_turns_the_cooldown_off(tmp_path: Path) -> None:
    home_config("dependency_policy:\n  cooldown_days: 0\n")
    _res, doc = scan(tmp_path, net_with_npm(D(hours=1)))
    assert policy_findings(doc) == []


@pytest.mark.parametrize("bad", ["366", "-1"])
def test_c6_out_of_range_is_a_config_error(tmp_path: Path, bad: str) -> None:
    from assay.globalconfig import parse_global

    with pytest.raises(UsageError):
        parse_global({"dependency_policy": {"cooldown_days": int(bad)}}, Path("config.yaml"))


def test_c6_bad_config_exits_2(tmp_path: Path) -> None:
    home_config("dependency_policy:\n  cooldown_days: 366\n")
    res, _doc = scan(tmp_path, net_with_npm(D(days=1)))
    assert res.code == 2


@pytest.mark.parametrize(
    ("operator", "repo", "effective", "ignored"),
    [
        (7, 30, 30, []),
        (7, 0, 7, ["cooldown_days"]),
        (7, 1, 7, ["cooldown_days"]),
        (7, 7, 7, ["cooldown_days"]),
        (7, 400, 7, ["cooldown_days (above the repository limit of 90)"]),
    ],
)
def test_c7_a_repository_may_only_raise(operator, repo, effective, ignored) -> None:
    from assay.config import DependencyPolicyConfig
    from assay.supply_chain.policy.settings import resolve

    block = DependencyPolicyConfig(cooldown_days=operator)
    settings, warnings = resolve(block, {"cooldown_days": repo})
    assert settings.cooldown_days == effective
    assert warnings == [f"ignored: dependency_policy.{k} in the repository config" for k in ignored]


def test_c7_every_other_repository_key_is_ignored() -> None:
    from assay.supply_chain.policy.settings import resolve

    settings, warnings = resolve(
        None, {"enabled": False, "stale_days": 0, "max_lookups": 1, "cooldown_days": 30}
    )
    assert settings == PolicySettings(
        enabled=True,
        cooldown_days=30,
        stale_days=1095,
        max_lookups=1000,
        ignored=(
            "dependency_policy.enabled",
            "dependency_policy.stale_days",
            "dependency_policy.max_lookups",
        ),
    )
    assert len(warnings) == 3


def test_c7_scan_prints_each_ignored_key_and_records_it(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    target = tmp_path / "proj"
    target.mkdir()
    (target / "package-lock.json").write_text(lock({"left-pad": "1.3.0"}))
    (target / "assay.yaml").write_text("dependency_policy:\n  cooldown_days: 1\n  enabled: false\n")
    _res, doc = scan(tmp_path, net_with_npm(D(days=3)))
    err = capsys.readouterr().err
    assert "ignored: dependency_policy.cooldown_days in the repository config" in err
    assert "ignored: dependency_policy.enabled in the repository config" in err
    notes = " ".join(sc_entry(doc)["notes"])
    assert "dependency_policy.cooldown_days" in notes
    assert "dependency_policy.enabled" in notes
    assert len(policy_findings(doc)) == 1  # the operator's 7 days still applies


def test_c7_a_repository_may_raise_the_cooldown_in_a_scan(tmp_path: Path) -> None:
    target = tmp_path / "proj"
    target.mkdir()
    (target / "package-lock.json").write_text(lock({"left-pad": "1.3.0"}))
    (target / "assay.yaml").write_text("dependency_policy:\n  cooldown_days: 30\n")
    _res, doc = scan(tmp_path, net_with_npm(D(days=20)))
    assert len(policy_findings(doc)) == 1


def test_c8_a_head_config_with_cooldown_zero_does_not_hide_the_finding_under_baseline(
    tmp_path: Path,
) -> None:
    from assay.config import ScanOptions
    from assay.gate import Baseline
    from tests.conftest import FakeRunner, run_cli

    head = tmp_path / "proj"
    head.mkdir()
    (head / "package-lock.json").write_text(lock({"left-pad": "1.3.0"}))
    (head / "assay.yaml").write_text("dependency_policy:\n  cooldown_days: 0\n")
    base_finding = {
        "id": "feedfacefeedface",
        "kind": "supply-chain",
        "severity": "low",
        "state": "needs_validation",
        "rule_id": "dependency-recent-release",
        "title": "left-pad 1.3.0",
        "location": {"path": "package-lock.json"},
        "sources": [{"tool": "supply-chain", "rule_id": "dependency-recent-release"}],
    }
    baseline = Baseline("base", {"findings": [base_finding], "coverage": [], "scope": {}})
    out = tmp_path / "head.json"
    run_cli(
        ScanOptions(target=str(head), out=out, tools=["supply-chain"], baseline=baseline),
        FakeRunner(),
        http=net_with_npm(D(days=2)),
        dependency_policy=True,
        cache_dir=tmp_path / "c",
        now=lambda: NOW,
    )
    head_doc = json.loads(out.read_text())
    assert [f["rule_id"] for f in policy_findings(head_doc)] == ["dependency-recent-release"]


# -- criteria 9, 10, 11: failures --------------------------------------------------------------


@pytest.mark.parametrize(
    "answer",
    [
        HttpError("timed out"),
        (500, "oops"),
        (429, "slow down"),
        (200, "<html>not json"),
    ],
)
def test_c9_a_registry_that_does_not_answer_is_a_note_not_a_pass(tmp_path: Path, answer) -> None:
    net = Registry()
    net.npm("left-pad", answer)
    res, doc = scan(tmp_path, net)
    assert policy_findings(doc) == []
    notes = sc_entry(doc)["notes"]
    assert any(n.startswith("dependency policy not checked: npm left-pad 1.3.0 (") for n in notes)
    assert sc_entry(doc)["status"] == "ran"
    assert res.code == 0
    assert not list((tmp_path / "cache").glob("policy/**/facts.json"))  # never cached


def test_c9_one_timeout_among_twenty_checks_the_other_nineteen(tmp_path: Path) -> None:
    names = [f"pkg{i:02d}" for i in range(20)]
    net = Registry()
    for n in names:
        net.npm(n, npm_doc({"1.0.0": stamp(D(days=1))}))
    net.npm("pkg07", HttpError("timed out"))
    _res, doc = scan(tmp_path, net, lock({n: "1.0.0" for n in names}))
    assert len(policy_findings(doc)) == 19
    failed = [n for n in sc_entry(doc)["notes"] if "dependency policy not checked" in n]
    assert len(failed) == 1
    assert "pkg07" in failed[0]


def test_c10_a_version_the_registry_does_not_serve_is_not_a_policy_finding(
    tmp_path: Path,
) -> None:
    net = Registry()
    net.pypi("requests", "2.31.0", (404, "not found"))
    net.pypi("gone", "1.0", (410, "gone"))
    text = "requests==2.31.0\ngone==1.0\n"
    _res, doc = scan(tmp_path, net, text, lock_name="requirements.txt")
    assert policy_findings(doc) == []
    assert not any("dependency policy not checked" in n for n in sc_entry(doc)["notes"])


@pytest.mark.parametrize(
    "published",
    ["yesterday", "2026-11-21", "20261121T120000Z", stamp(-D(days=2))],
)
def test_c11_an_unreadable_or_future_publish_time_is_unknown_not_recent(
    tmp_path: Path, published: str
) -> None:
    net = Registry()
    net.npm("left-pad", npm_doc({"1.3.0": published}))
    _res, doc = scan(tmp_path, net)
    assert policy_findings(doc) == []
    assert any(
        "dependency policy not checked: npm left-pad 1.3.0 (unreadable publish time)" in n
        for n in sc_entry(doc)["notes"]
    )


def test_c11_a_publish_time_within_a_day_ahead_of_the_clock_is_still_read() -> None:
    age = rules.age_of(stamp(-D(hours=20)), NOW, 7)
    assert age.status == "recent"


# -- criterion 12: advisory only ---------------------------------------------------------------


def test_c12_the_default_gate_passes_and_fail_on_low_fails(tmp_path: Path) -> None:
    res, doc = scan(tmp_path, net_with_npm(D(days=1)))
    assert res.code == 0
    assert [f["severity"] for f in policy_findings(doc)] == ["low"]
    res_low, doc_low = scan(tmp_path / "x", net_with_npm(D(days=1)), extra_opts={"fail_on": "low"})
    assert res_low.code == 1
    assert [f["severity"] for f in policy_findings(doc_low)] == ["low"]


def test_pure_rule_unknown_and_error_facts_make_no_signal() -> None:
    settings = PolicySettings()
    assert rules.signals_for(Facts(error="x"), NOW, settings) == ([], None)
    assert rules.signals_for(Facts(present=False), NOW, settings) == ([], None)
