"""dependency-policy S3 (criteria 21-28): `dependency_check` over MCP and `assay dependency-check`.
A lookup that failed is `unknown`, never `no_signal` (the ledger rule, for a coding agent)."""

from __future__ import annotations

import json
import time
from datetime import timedelta
from pathlib import Path

import pytest
from typer.testing import CliRunner

from assay.cli import app
from assay.mcp_server import build_server
from assay.supply_chain.http import HttpError
from assay.supply_chain.policy import check
from assay.supply_chain.policy.settings import PolicySettings
from tests.dp_support import NOW, Registry, npm_doc, pypi_doc, stamp
from tests.test_dp_s1 import home_config
from tests.test_s9_mcp import call
from tests.test_sc_s1 import REAL_RECORD

D = timedelta
OLD = stamp(D(days=1200))
S = PolicySettings()
SIXTY = D(days=60)


def run(net: Registry, eco="npm", name="left-pad", version="1.3.0", tmp: Path | None = None, **kw):
    return check.check(
        eco, name, version, net, kw.pop("settings", S), tmp or Path("/nonexistent"), NOW
    )


def fine_net(version: str = "1.3.0", ago: timedelta = SIXTY) -> Registry:
    net = Registry()
    net.npm("left-pad", npm_doc({version: stamp(ago)}))
    return net


# -- criterion 21: version_from ----------------------------------------------------------------


def test_c21_a_given_version(tmp_path: Path) -> None:
    ans = run(fine_net(ago=D(days=5)), tmp=tmp_path)
    assert (ans["version"], ans["version_from"]) == ("1.3.0", "given")
    assert ans["v"] == 1 and ans["age"]["status"] == "recent" and ans["age"]["days"] == 5


def test_c21_without_a_version_it_resolves_the_newest(tmp_path: Path) -> None:
    ans = check.check("npm", "left-pad", None, fine_net(), S, tmp_path, NOW)
    assert (ans["version"], ans["version_from"]) == ("1.3.0", "latest")
    assert ans["age"]["status"] == "ok"


def test_c21_pypi_latest_uses_info_version(tmp_path: Path) -> None:
    net = Registry()
    net.routes["https://pypi.org/pypi/idna/json"] = pypi_doc(OLD)
    ans = check.check("PyPI", "idna", None, net, S, tmp_path, NOW)
    assert (ans["version"], ans["version_from"]) == ("3.7", "latest")


def test_c21_unresolved_has_every_age_and_withdrawn_status_unknown(tmp_path: Path) -> None:
    net = Registry()
    net.npm("left-pad", HttpError("timed out"))
    ans = check.check("npm", "left-pad", None, net, S, tmp_path, NOW)
    assert ans["version_from"] == "unresolved" and ans["version"] is None
    assert ans["age"]["status"] == "unknown"
    assert ans["withdrawn"]["status"] == "unknown"
    assert ans["answer"] == "unknown"


# -- criteria 22, 23: OSV and the never-clean rule ----------------------------------------------


def mal_net() -> Registry:
    """The recorded record, narrowed to the one version it lists by name (no open range)."""
    record = json.loads(json.dumps(REAL_RECORD))
    for entry in record["affected"]:
        entry.pop("ranges", None)
    net = Registry({"os-ulid-void": ["MAL-2026-5348"]}, {"MAL-2026-5348": record})
    net.npm("os-ulid-void", npm_doc({"3.0.2": OLD, "3.0.1": OLD}))
    return net


def test_c22_an_exact_mal_match_blocks(tmp_path: Path) -> None:
    ans = check.check("npm", "os-ulid-void", "3.0.2", mal_net(), S, tmp_path, NOW)
    assert ans["malicious"] == {"status": "found", "ids": ["MAL-2026-5348"]}
    assert ans["answer"] == "block"


def test_c22_a_version_the_record_does_not_list_is_none(tmp_path: Path) -> None:
    ans = check.check("npm", "os-ulid-void", "3.0.1", mal_net(), S, tmp_path, NOW)
    assert ans["malicious"]["status"] == "none"


def test_c22_without_a_version_any_live_record_is_found(tmp_path: Path) -> None:
    ans = check.check("npm", "os-ulid-void", None, mal_net(), S, tmp_path, NOW)
    assert ans["malicious"]["status"] == "found" and ans["answer"] == "block"
    assert any("applies to some version" in n for n in ans["notes"])


def test_c23_osv_down_is_unknown_never_no_signal(tmp_path: Path) -> None:
    net = fine_net()
    net.down = "refuse"
    ans = check.check("npm", "left-pad", "1.3.0", net, S, tmp_path, NOW)
    assert ans["malicious"]["status"] == "unknown"
    assert ans["answer"] == "unknown"


def test_c23_everything_answered_and_nothing_found_is_no_signal(tmp_path: Path) -> None:
    ans = check.check("npm", "left-pad", "1.3.0", fine_net(), S, tmp_path, NOW)
    assert ans["malicious"]["status"] == "none"
    assert (ans["age"]["status"], ans["withdrawn"]["status"], ans["stale"]["status"]) == (
        "ok",
        "none",
        "ok",
    )
    assert ans["answer"] == "no_signal"


def test_c23_a_registry_failure_alone_is_unknown(tmp_path: Path) -> None:
    net = Registry()
    net.npm("left-pad", (503, "unavailable"))
    ans = check.check("npm", "left-pad", "1.3.0", net, S, tmp_path, NOW)
    assert ans["malicious"]["status"] == "none"
    assert ans["answer"] == "unknown"
    assert ans["age"]["status"] == ans["withdrawn"]["status"] == "unknown"


def test_the_words_clean_and_safe_are_never_in_an_answer(tmp_path: Path) -> None:
    text = json.dumps(check.check("npm", "left-pad", "1.3.0", fine_net(), S, tmp_path, NOW))
    assert "clean" not in text.lower() and "safe" not in text.lower()


def test_signals_make_it_caution(tmp_path: Path) -> None:
    net = Registry()
    net.npm("left-pad", npm_doc({"1.3.0": OLD}, {"1.3.0": "use v2"}))
    ans = check.check("npm", "left-pad", "1.3.0", net, S, tmp_path, NOW)
    assert ans["withdrawn"] == {"status": "deprecated", "reason": "use v2"}
    assert ans["stale"]["status"] == "stale"
    assert ans["answer"] == "caution"


# -- criterion 24: validation, no network ------------------------------------------------------


@pytest.mark.parametrize(
    ("eco", "name", "version", "code"),
    [
        ("rpm", "x", None, "invalid_ecosystem"),
        ("CocoaPods", "x", None, "invalid_ecosystem"),
        ("npm", "", None, "invalid_name"),
        ("npm", "a" * 215, None, "invalid_name"),
        ("npm", "bad\x00name", None, "invalid_name"),
        ("npm", "has space", None, "invalid_name"),
        ("PyPI", "a/b", None, "invalid_name"),
        ("npm", "@scope/pkg/extra", None, "invalid_name"),
        ("npm", "left-pad", "", "invalid_version"),
        ("npm", "left-pad", "1.0 0", "invalid_version"),
        ("npm", "left-pad", "../x", "invalid_version"),
        ("npm", "left-pad", "1" * 215, "invalid_version"),
        ("Maven", "a/b", None, "invalid_name"),
    ],
)
def test_c24_invalid_input_makes_no_network_call(tmp_path: Path, eco, name, version, code) -> None:
    net = Registry()
    with pytest.raises(check.InvalidInput) as exc:
        check.check(eco, name, version, net, S, tmp_path, NOW)
    assert exc.value.code == code
    assert net.calls == []


def test_c24_a_scoped_npm_name_and_a_go_path_are_accepted(tmp_path: Path) -> None:
    net = Registry()
    net.npm("@scope/pkg", npm_doc({"1.0.0": OLD}))
    ans = check.check("npm", "@scope/pkg", "1.0.0", net, S, tmp_path, NOW)
    assert ans["age"]["status"] == "ok"
    assert check.validate("Go", "golang.org/x/text", "v0.14.0")[1] == "golang.org/x/text"


# -- criterion 25: no policy checker -----------------------------------------------------------


def test_c25_maven_has_no_checker_and_is_unknown(tmp_path: Path) -> None:
    ans = check.check("Maven", "org.example:lib", "1.0", Registry(), S, tmp_path, NOW)
    assert ans["age"]["status"] == "unknown"
    assert ans["withdrawn"]["status"] == ans["stale"]["status"] == "not_checked"
    assert ans["malicious"]["status"] == "none"
    assert ans["answer"] == "unknown"
    assert any("not checked: Maven" in n for n in ans["notes"])


def test_c25_a_signal_still_wins_over_unknown(tmp_path: Path) -> None:
    net = Registry({"lib": ["MAL-2026-5348"]}, {"MAL-2026-5348": {**REAL_RECORD}})
    rec = json.loads(json.dumps(REAL_RECORD))
    rec["affected"] = [{"package": {"name": "lib", "ecosystem": "Maven"}, "versions": ["1.0"]}]
    net.records["MAL-2026-5348"] = rec
    ans = check.check("Maven", "lib", "1.0", net, S, tmp_path, NOW)
    assert ans["answer"] == "block"


# -- criterion 26: bounds -----------------------------------------------------------------------


def test_c26_at_most_one_batch_ten_records_two_registry_calls(tmp_path: Path) -> None:
    ids = [f"MAL-2026-{n:04d}" for n in range(15)]
    net = Registry({"left-pad": ids}, {i: REAL_RECORD for i in ids})
    net.npm("left-pad", npm_doc({"1.3.0": OLD}))
    ans = check.check("npm", "left-pad", "1.3.0", net, S, tmp_path, NOW)
    osv = net.osv_requests()
    assert sum(u.endswith("/querybatch") for u in osv) == 1
    assert sum("/v1/vulns/" in u for u in osv) <= 10
    assert len(net.registry_calls) <= 2
    assert ans["malicious"]["status"] in ("none", "unknown")  # never a silent pass
    assert ans["answer"] != "no_signal"


def test_c26_rubygems_without_a_version_stays_within_two_registry_calls(tmp_path: Path) -> None:
    from tests.dp_support import recorded

    net = Registry()
    net.routes["https://rubygems.org/api/v1/versions/rake.json"] = recorded(
        "rubygems_rake_versions.json"
    )
    ans = check.check("RubyGems", "rake", None, net, S, tmp_path, NOW)
    assert ans["version_from"] == "latest" and len(net.registry_calls) <= 2


def test_c26_the_total_is_bounded_and_what_did_not_finish_is_unknown(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(check, "TOTAL_S", 0.3)

    class Slow(Registry):
        def __call__(self, method, url, body, headers):
            if "registry.npmjs.org" in url:
                time.sleep(1.5)
            return super().__call__(method, url, body, headers)

    net = Slow()
    net.npm("left-pad", npm_doc({"1.3.0": OLD}))
    start = time.monotonic()
    ans = check.check("npm", "left-pad", "1.3.0", net, S, tmp_path, NOW)
    assert time.monotonic() - start < 1.4
    assert ans["age"]["status"] == "unknown" and ans["answer"] == "unknown"
    assert any("did not finish" in n for n in ans["notes"])


# -- criterion 27: the CLI ----------------------------------------------------------------------


def cli(monkeypatch: pytest.MonkeyPatch, net: Registry, *args: str):
    monkeypatch.setattr("assay.supply_chain.http.urllib_http", net)
    return CliRunner().invoke(app, ["dependency-check", *args])


def test_c27_exit_codes_and_json(monkeypatch: pytest.MonkeyPatch) -> None:
    ok = cli(monkeypatch, fine_net(), "npm", "left-pad", "1.3.0", "--json")
    assert ok.exit_code == 0 and json.loads(ok.output)["answer"] == "no_signal"
    from datetime import UTC, datetime

    wall = Registry()  # the CLI reads the wall clock: the publish time is relative to it
    wall.npm("left-pad", npm_doc({"2.0.0": stamp(D(hours=1), datetime.now(UTC))}))
    recent = cli(monkeypatch, wall, "npm", "left-pad", "2.0.0", "--json")
    assert recent.exit_code == 1 and json.loads(recent.output)["answer"] == "caution"
    block = cli(monkeypatch, mal_net(), "npm", "os-ulid-void", "3.0.2", "--json")
    assert block.exit_code == 1 and json.loads(block.output)["answer"] == "block"
    down = Registry()
    down.down = "refuse"
    unk = cli(monkeypatch, down, "npm", "left-pad", "1.3.0", "--json")
    assert unk.exit_code == 3 and json.loads(unk.output)["answer"] == "unknown"


def test_c27_usage_error_is_exit_2_and_text_output(monkeypatch: pytest.MonkeyPatch) -> None:
    bad = cli(monkeypatch, Registry(), "rpm", "x")
    assert bad.exit_code == 2
    text = cli(monkeypatch, fine_net(), "npm", "left-pad", "1.3.0")
    assert text.exit_code == 0 and "no_signal" in text.output


def test_c27_the_mcp_tool_returns_the_same_object(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("assay.supply_chain.http.urllib_http", fine_net())
    err, data = call(build_server(), "dependency_check", {"ecosystem": "npm", "name": "left-pad"})
    assert not err, data
    assert data["v"] == 1 and data["version_from"] == "latest"


def test_c27_the_mcp_tool_raises_a_tool_error_on_bad_input(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    net = Registry()
    monkeypatch.setattr("assay.supply_chain.http.urllib_http", net)
    err, text = call(build_server(), "dependency_check", {"ecosystem": "npm", "name": "a b"})
    assert err and "invalid_name" in text and net.calls == []


# -- criterion 28: disabled --------------------------------------------------------------------


def test_c28_disabled_answers_unknown_with_no_network(tmp_path: Path) -> None:
    net = fine_net()
    off = PolicySettings(enabled=False)
    ans = check.check("npm", "left-pad", "1.3.0", net, off, tmp_path, NOW)
    assert ans["answer"] == "unknown" and net.calls == []
    assert {ans["malicious"]["status"], ans["withdrawn"]["status"], ans["stale"]["status"]} == {
        "not_checked"
    }
    assert "dependency policy is disabled by the operator config" in ans["notes"]


def test_c28_disabled_in_the_config_for_the_cli(monkeypatch: pytest.MonkeyPatch) -> None:
    home_config("dependency_policy:\n  enabled: false\n")
    net = fine_net()
    res = cli(monkeypatch, net, "npm", "left-pad", "1.3.0", "--json")
    assert res.exit_code == 3 and net.calls == []


def test_c28_the_scan_stage_adds_one_note_and_no_finding(tmp_path: Path) -> None:
    from tests.dp_support import policy_findings, sc_entry, scan

    home_config("dependency_policy:\n  enabled: false\n")
    net = fine_net(ago=D(hours=1))
    _res, doc = scan(tmp_path, net)
    assert policy_findings(doc) == [] and net.registry_calls == []
    notes = sc_entry(doc)["notes"]
    assert notes.count("dependency policy is disabled by the operator config") == 1
