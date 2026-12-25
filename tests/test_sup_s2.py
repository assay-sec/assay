"""suppressions S2 (criteria 24-34): rule and path scopes, the critical rule, `--suppressions
FILE`, precedence, `expire-check`. Values come from the plan."""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

import assay.suppress as sup
from assay.output import assay_base
from tests.sup_support import (
    NOW,
    TODAY,
    add_finding,
    day,
    entries,
    latest_document,
    make_finding,
    make_repo,
    scan,
    suppress,
)


@pytest.fixture(autouse=True)
def _clock(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sup, "utc_now", lambda: NOW)


def add_scope(repo: Path, kind: str, value: str, *extra: str, status: str = "accepted"):
    return suppress(
        repo,
        "add",
        f"--{kind}",
        value,
        "--status",
        status,
        "--reason",
        "reviewed by the team",
        *extra,
    )


def set_until(repo: Path, sup_id: str, until: str | None) -> None:
    path = sup.default_file(repo)
    data = json.loads(path.read_text())
    for e in data["entries"]:
        if e["id"] == sup_id:
            e["until"] = until
    path.write_text(json.dumps(data))


def seeded(tmp_path: Path, findings: list) -> Path:
    repo = make_repo(tmp_path)
    scan(repo, findings)
    return repo


def test_c24_rule_scope_suppresses_every_finding_with_the_rule(tmp_path: Path):
    a = make_finding(1, "high", rule="R-1", path="a.js")
    b = make_finding(2, "high", rule="R-1", path="b.js")
    c = make_finding(3, "high", rule="R-2")
    repo = seeded(tmp_path, [a, b, c])
    result = add_scope(repo, "rule", "R-1")
    assert result.exit_code == 0 and entries(repo)[0]["scope"] == {"rule": "R-1"}
    scan(repo, [a, b, c], fail_on="high")
    doc = latest_document(repo)
    marked = {f["id"] for f in doc["findings"] if "suppression" in f}
    assert marked == {a.id, b.id}
    unknown = add_scope(repo, "rule", "NOPE")
    assert unknown.exit_code == 2 and "unknown rule NOPE" in unknown.stderr


def test_c25_broad_false_positive_needs_an_expiry(tmp_path: Path):
    f = make_finding(1, "medium", rule="R-1", path="vendor/a.js")
    repo = seeded(tmp_path, [f])
    for kind, value in (("rule", "R-1"), ("path", "vendor/**")):
        refused = add_scope(repo, kind, value, status="false_positive")
        assert refused.exit_code == 2
        assert "a rule or path suppression needs an expiry date" in refused.stderr
        never = add_scope(repo, kind, value, "--until", "never", status="false_positive")
        assert never.exit_code == 2
        ok = add_scope(repo, kind, value, "--until", "2027-02-18", status="false_positive")
        assert ok.exit_code == 0
    accepted = add_scope(repo, "rule", "R-1")  # accepted keeps the 90-day default
    assert accepted.exit_code == 0
    assert next(e for e in entries(repo) if e["scope"] == {"rule": "R-1"})["until"] == day(90)


def test_c26_path_glob_matching_and_refusals(tmp_path: Path):
    inside = make_finding(1, "medium", path="vendor/a/b.js")
    outside = make_finding(2, "medium", path="src/vendor.js")
    repo = seeded(tmp_path, [inside, outside])
    assert add_scope(repo, "path", "vendor/**").exit_code == 0
    scan(repo, [inside, outside])
    marked = {f["id"] for f in latest_document(repo)["findings"] if "suppression" in f}
    assert marked == {inside.id}
    for glob in ("**", "*", "**/*", ".", "!vendor", "../x", ""):
        result = add_scope(repo, "path", glob)
        assert result.exit_code == 2, glob
    assert "the path glob is too broad or invalid" in add_scope(repo, "path", "**").stderr


def test_c27_critical_only_by_finding_and_never_by_a_broad_scope(tmp_path: Path):
    crit = make_finding(1, "critical", rule="R-9", path="x/a.js")
    med = make_finding(2, "medium", rule="R-9", path="x/b.js")
    repo = seeded(tmp_path, [crit, med])
    assert add_scope(repo, "rule", "R-9").exit_code == 0
    assert add_scope(repo, "path", "x/**").exit_code == 0
    result = scan(repo, [crit, med], fail_on="critical")
    assert result.code == 1
    doc = latest_document(repo)
    by = {f["id"]: f for f in doc["findings"]}
    assert "suppression" not in by[crit.id] and "suppression" in by[med.id]
    assert doc["run"]["suppressions"]["untouched"] == 1


def test_c27_critical_by_finding_has_a_90_day_cap_and_default(tmp_path: Path):
    crit = make_finding(1, "critical")
    repo = seeded(tmp_path, [crit])
    add_finding(repo, crit, status="false_positive")
    assert entries(repo)[0]["until"] == day(90)
    ok = add_finding(repo, crit, "--until", day(90))
    too_long = add_finding(repo, crit, "--until", day(91))
    assert ok.exit_code == 0 and too_long.exit_code == 2
    assert "--until must be a date from today to 90 days ahead" in too_long.stderr
    never = add_finding(repo, crit, "--until", "never", status="false_positive")
    assert never.exit_code == 2
    scan(repo, [crit])
    assert scan(repo, [crit], fail_on="critical").code == 0
    set_until(repo, entries(repo)[0]["id"], None)  # a hand edit past the cap does not pass
    assert scan(repo, [crit], fail_on="critical").code == 1


def test_c28_broad_scope_reports_matches(tmp_path: Path):
    f1 = make_finding(1, "medium", rule="R-1", path="vendor/a.js")
    f2 = make_finding(2, "medium", rule="R-1", path="vendor/b.js")
    repo = seeded(tmp_path, [f1, f2])
    result = add_scope(repo, "rule", "R-1")
    assert "matches 2 finding(s) in the latest run" in result.stdout
    nothing = add_scope(repo, "path", "docs/**")
    assert nothing.exit_code == 0
    assert "matches no finding in any run" in nothing.stderr
    assert "matches 0 finding(s) in the latest run" in nothing.stdout
    asked = json.loads(add_scope(repo, "path", "vendor/**", "--json").stdout)
    assert asked["matches"] == 2


def test_c29_explicit_file_must_be_outside_the_target(tmp_path: Path):
    f = make_finding(1, "high")
    repo = seeded(tmp_path, [f])
    outside = tmp_path / "elsewhere" / "s.json"
    outside.parent.mkdir()
    assert add_finding(repo, f, "--suppressions", str(outside)).exit_code == 0
    assert not sup.default_file(repo).exists()
    ok = scan(repo, [f], fail_on="high", suppressions=outside)
    assert ok.code == 0
    doc = latest_document(repo)
    assert doc["run"]["suppressions"]["source"] == "file"
    assert "/" not in doc["run"]["suppressions"]["source"]
    inside = repo / "ci" / "s.json"
    inside.parent.mkdir()
    inside.write_text(outside.read_text())
    refused = scan(repo, [f], fail_on="high", suppressions=inside)
    assert refused.code == 2 and "the suppression file is inside the scanned target: ci/s.json" in (
        refused.err
    )
    link = tmp_path / "link.json"
    os.symlink(inside, link)
    again = scan(repo, [f], fail_on="high", suppressions=link)
    assert again.code == 2 and "inside the scanned target" in again.err
    cli = add_finding(repo, f, "--suppressions", str(inside))
    assert cli.exit_code == 2


def test_c29_a_file_of_another_repository_still_applies_through_the_flag(tmp_path: Path):
    f = make_finding(1, "high")
    repo = seeded(tmp_path, [f])
    shared = tmp_path / "shared.json"
    add_finding(repo, f, "--suppressions", str(shared))
    data = json.loads(shared.read_text())
    data["repo"] = "/some/other/repo"
    shared.write_text(json.dumps(data))
    assert scan(repo, [f], fail_on="high", suppressions=shared).code == 0


def test_c30_assay_home_decides_the_directory(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    f = make_finding(1, "high")
    repo = seeded(tmp_path, [f])
    elsewhere = tmp_path / "other-home"
    monkeypatch.setenv("ASSAY_HOME", str(elsewhere))
    assert add_finding(repo, f).exit_code == 0
    assert sup.default_file(repo).parent == elsewhere / "suppressions"
    assert sup.default_file(repo).exists()


def test_c31_a_git_url_is_keyed_by_the_current_folder(tmp_path: Path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    base = assay_base("https://example.com/org/project.git")
    assert base.parent == Path.cwd().resolve()
    here = sup.default_file(Path.cwd())
    entry = {
        "id": sup.scope_id({"rule": "R"}),
        "scope": {"rule": "R"},
        "status": "accepted",
        "reason": "kept for the url target",
        "owner": "",
        "created": day(0),
        "until": day(10),
        "via": "cli",
    }
    sup._write(Path.cwd(), here, [entry])
    snap = sup.load_for_scan(base.parent, tmp_path / "clone", None)
    assert [e["id"] for e in snap.entries] == [entry["id"]]


def entry(kind: str, value: str, until: str | None, created: str | None = None) -> dict:
    scope = {kind: value}
    return {
        "id": sup.scope_id(scope),
        "scope": scope,
        "status": "accepted",
        "reason": "kept for the test",
        "owner": "",
        "created": created or day(-100),
        "until": until,
        "via": "cli",
    }


def test_c32_precedence_narrowest_active_then_most_recently_expired():
    f = make_finding(1, "high", rule="R-1", path="vendor/a.js")
    narrow = entry("finding", f.id, day(30))
    rule = entry("rule", "R-1", day(30))
    path = entry("path", "vendor/**", day(30))
    pick = lambda es: sup.partition([f], es, TODAY).findings[0].suppression  # noqa: E731
    assert pick([path, rule, narrow])["id"] == narrow["id"]
    assert pick([path, rule])["id"] == rule["id"]
    # an expired finding entry loses to an active rule entry
    old_finding = entry("finding", f.id, day(-1))
    assert pick([old_finding, rule])["id"] == rule["id"]
    assert pick([old_finding, rule])["state"] in ("active", "expiring")
    # only expired ones: the one that expired most recently
    older = entry("rule", "R-1", day(-20))
    newer = entry("path", "vendor/**", day(-3))
    marked = pick([older, newer])
    assert marked["id"] == newer["id"] and marked["state"] == "expired"
    assert sup.partition([f], [older, newer], TODAY).suppressed == frozenset()


def test_c32_precedence_end_to_end(tmp_path: Path):
    f = make_finding(1, "high", rule="R-1")
    repo = seeded(tmp_path, [f])
    add_finding(repo, f, "--until", day(0))
    finding_id = entries(repo)[0]["id"]
    add_scope(repo, "rule", "R-1", "--until", day(60))
    set_until(repo, finding_id, day(-1))
    assert scan(repo, [f], fail_on="high").code == 0
    mark = latest_document(repo)["findings"][0]["suppression"]
    assert mark["id"] == sup.scope_id({"rule": "R-1"}) and mark["state"] == "active"


def test_c33_expire_check(tmp_path: Path):
    f = [make_finding(i, "medium") for i in (1, 2, 3)]
    repo = seeded(tmp_path, f)
    for x in f:
        add_finding(repo, x, "--until", day(30))
    ids = [sup.scope_id({"finding": x.id}) for x in f]
    clean = suppress(repo, "expire-check")
    assert clean.exit_code == 0
    set_until(repo, ids[0], day(-1))
    set_until(repo, ids[1], day(10))
    set_until(repo, ids[2], day(15))
    result = suppress(repo, "expire-check")
    assert result.exit_code == 1
    assert ids[0] in result.stdout and ids[1] in result.stdout and ids[2] not in result.stdout
    data = json.loads(suppress(repo, "expire-check", "--json").stdout)
    assert [e["id"] for e in data["expired"]] == [ids[0]]
    assert [e["id"] for e in data["expiring"]] == [ids[1]]
    assert data["within_days"] == 14
    set_until(repo, ids[0], day(30))
    soon = suppress(repo, "expire-check")
    assert soon.exit_code == 0 and ids[1] in soon.stdout and ids[2] not in soon.stdout
    wide = json.loads(suppress(repo, "expire-check", "--within", "20", "--json").stdout)
    assert {e["id"] for e in wide["expiring"]} == {ids[1], ids[2]}


@pytest.mark.parametrize(("within", "ok"), [(0, False), (1, True), (365, True), (366, False)])
def test_c34_within_range(tmp_path: Path, within: int, ok: bool):
    repo = seeded(tmp_path, [make_finding(1)])
    result = suppress(repo, "expire-check", "--within", str(within))
    assert (result.exit_code != 2) is ok
    if not ok:
        assert "--within must be between 1 and 365" in result.stderr
