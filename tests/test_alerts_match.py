"""alert-panel S2, criteria 17-25 and 27: the pure matcher over recorded advisory records. No
network, no clock (`now` is passed)."""

from __future__ import annotations

import copy
import hashlib
from datetime import timedelta
from typing import Any

from assay.alerts import match
from tests.alerts_support import (
    KEY_A,
    MAL,
    NOW,
    REQ,
    REQ_NEW,
    REQ_OLD,
    record,
    snapshot,
)

CVE_NEW = "CVE-2024-47081"
CVE_OLD = "CVE-2018-18074"


def run(
    snaps: list[dict[str, Any]],
    records: list[dict[str, Any]],
    *,
    kev: dict[str, str] | None = None,
    prev: dict[str, float] | None = None,
    now_scores: dict[str, float] | None = None,
    existing: dict[str, list[dict[str, Any]]] | None = None,
) -> match.Evaluation:
    return match.evaluate(
        snaps, records, kev or {}, prev or {}, now_scores or {}, existing or {}, NOW
    )


def by_type(result: match.Evaluation, kind: str) -> list[dict[str, Any]]:
    return [a for a in result.created if a["type"] == kind]


def test_new_advisory_on_a_snapshot_dependency_makes_one_alert_with_the_fix() -> None:
    """Criterion 17: requests 2.19.1, scanned 2026-11-01, advisory modified 2026-11-20."""
    result = run([snapshot(KEY_A, [REQ])], [record(REQ_NEW)])
    [alert] = result.created
    assert alert["type"] == "advisory" and alert["state"] == "new"
    assert alert["fixed"] == "2.32.4"
    assert (alert["name"], alert["version"], alert["advisory"]) == ("requests", "2.19.1", CVE_NEW)
    assert alert["ids"] == [CVE_NEW, REQ_NEW]


def test_an_advisory_modified_before_the_last_scan_makes_no_alert() -> None:
    old = record(REQ_NEW)
    old["modified"] = "2026-10-01T00:00:00Z"
    assert run([snapshot(KEY_A, [REQ])], [old]).created == []


def test_an_id_or_alias_already_reported_by_the_scan_makes_no_alert() -> None:
    for known in (REQ_NEW, CVE_NEW):
        snap = snapshot(KEY_A, [REQ], known_ids=[known])
        assert run([snap], [record(REQ_NEW)]).created == []


def test_a_version_outside_the_range_makes_no_alert() -> None:
    fixed = ["PyPI", "requests", "2.32.4", "p", "d"]
    assert run([snapshot(KEY_A, [fixed])], [record(REQ_NEW)]).created == []


def test_aliases_of_one_advisory_are_one_alert() -> None:
    twin = copy.deepcopy(record(REQ_NEW))
    twin["id"] = "PYSEC-2025-1"
    twin["aliases"] = [CVE_NEW]
    result = run([snapshot(KEY_A, [REQ])], [record(REQ_NEW), twin])
    assert len(result.created) == 1


def test_malware_is_created_even_when_modified_before_the_last_scan() -> None:
    """Criterion 18."""
    rec = record(MAL)
    rec["modified"] = "2026-10-01T00:00:00Z"
    snap = snapshot(KEY_A, [["PyPI", "requests-toolbelt-x", "1.0.0", "p", "t"]])
    [alert] = run([snap], [rec]).created
    assert alert["type"] == "malware" and alert["advisory"] == MAL
    reported = snapshot(KEY_A, snap["deps"], known_ids=[MAL])
    assert run([reported], [rec]).created == []


def test_kev_after_the_last_scan_makes_a_kev_alert() -> None:
    """Criterion 19: the CVE is in the alias closure of a matched advisory."""
    snap = snapshot(KEY_A, [REQ], known_ids=[REQ_NEW])
    result = run([snap], [record(REQ_NEW)], kev={CVE_NEW: "2026-11-15"})
    [alert] = result.created
    assert alert["type"] == "kev" and alert["advisory"] == CVE_NEW
    assert alert["kev_added"] == "2026-11-15"
    assert run([snap], [record(REQ_NEW)], kev={CVE_NEW: "2026-10-30"}).created == []
    assert run([snap], [record(REQ_NEW)], kev={"CVE-2020-0001": "2026-11-15"}).created == []


def test_epss_rise_of_020_or_crossing_050_makes_an_epss_alert() -> None:
    """Criterion 20: two updates, both values kept in the alert."""
    snap = snapshot(KEY_A, [REQ], known_ids=[REQ_NEW])
    records = [record(REQ_NEW)]
    for before, after, fires in [
        (0.10, 0.35, True),
        (0.30, 0.50, True),
        (0.45, 0.51, True),
        (0.10, 0.29, False),
        (0.60, 0.65, False),
        (None, 0.90, False),
    ]:
        prev = {} if before is None else {CVE_NEW: before}
        result = run([snap], records, prev=prev, now_scores={CVE_NEW: after})
        assert bool(result.created) is fires, (before, after)
        if fires:
            assert result.created[0]["epss"] == {"prev": before, "now": after}
            assert result.created[0]["type"] == "epss"


def action_record(fixed: str = "46.0.1") -> dict[str, Any]:
    return {
        "id": "GHSA-mrrh-fwg8-r2c3",
        "aliases": ["CVE-2025-30066"],
        "modified": "2026-11-20T00:00:00Z",
        "summary": "an Action was compromised",
        "affected": [
            {
                "package": {"ecosystem": "GitHub Actions", "name": "tj-actions/changed-files"},
                "ranges": [
                    {"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": fixed}]}
                ],
            }
        ],
    }


def test_a_github_action_gets_the_action_type_and_the_floating_tag_rule() -> None:
    """Criterion 21: a series tag whose every release is affected is exact; one that could
    resolve to a fixed release is flagged floating."""
    whole = snapshot(KEY_A, [], actions=[["tj-actions/changed-files", "v35", 0]])
    [alert] = run([whole], [action_record()]).created
    assert alert["type"] == "action" and alert["floating"] is False
    partial = snapshot(KEY_A, [], actions=[["tj-actions/changed-files", "v46", 0]])
    [alert] = run([partial], [action_record()]).created
    assert alert["type"] == "action" and alert["floating"] is True
    exact = snapshot(KEY_A, [], actions=[["tj-actions/changed-files", "v46.0.1", 0]])
    assert run([exact], [action_record()]).created == []
    branch = snapshot(KEY_A, [], actions=[["tj-actions/changed-files", "main", 0]])
    assert run([branch], [action_record()]).created == []


def test_withdrawn_makes_no_alert_and_resolves_an_existing_one() -> None:
    """Criterion 22."""
    snap = snapshot(KEY_A, [REQ])
    first = run([snap], [record(REQ_NEW)])
    withdrawn = {**record(REQ_NEW), "withdrawn": "2026-11-22T00:00:00Z"}
    assert run([snap], [withdrawn]).created == []
    again = run([snap], [withdrawn], existing=first.alerts)
    [done] = again.resolved
    assert done["state"] == "resolved" and done["resolved_reason"] == "withdrawn"


def test_rescan_resolves_with_the_reason() -> None:
    """Criterion 23: upgraded, removed, reported_by_scan."""
    first = run([snapshot(KEY_A, [REQ])], [record(REQ_NEW)])
    [open_alert] = first.created

    def reason(snap: dict[str, Any]) -> str:
        [done] = run([snap], [record(REQ_NEW)], existing=first.alerts).resolved
        assert done["id"] == open_alert["id"]
        return done["resolved_reason"]

    assert reason(snapshot(KEY_A, [["PyPI", "requests", "2.32.4", "p", "d"]])) == "upgraded"
    assert reason(snapshot(KEY_A, [["PyPI", "flask", "3.0.0", "p", "d"]])) == "removed"
    assert reason(snapshot(KEY_A, [REQ], known_ids=[CVE_NEW])) == "reported_by_scan"
    still = run(
        [snapshot(KEY_A, [REQ], last_scan="2026-11-22T00:00:00Z")],
        [record(REQ_NEW)],
        existing=first.alerts,
    )
    assert still.resolved == [] and still.created == []


def test_ids_are_stable_and_a_second_update_creates_nothing() -> None:
    """Criterion 24."""
    snap = snapshot(KEY_A, [REQ])
    first = run([snap], [record(REQ_NEW), record(REQ_OLD)])
    [a] = [x for x in first.created if x["advisory"] == CVE_NEW]
    want = hashlib.sha256(f"{KEY_A}|PyPI|requests|2.19.1|{CVE_NEW}|advisory".encode()).hexdigest()
    assert a["id"] == want[:12]
    assert [x["id"] for x in run([snap], [record(REQ_NEW), record(REQ_OLD)]).created] == [
        x["id"] for x in first.created
    ]
    second = run([snap], [record(REQ_NEW), record(REQ_OLD)], existing=first.alerts)
    assert second.created == [] and second.resolved == []
    assert second.alerts == first.alerts


def test_dismissed_and_seen_survive_an_update() -> None:
    snap = snapshot(KEY_A, [REQ])
    first = run([snap], [record(REQ_NEW)])
    first.alerts[KEY_A][0]["state"] = "dismissed"
    second = run([snap], [record(REQ_NEW)], existing=first.alerts)
    assert second.alerts[KEY_A][0]["state"] == "dismissed" and second.created == []


def test_ranking_order() -> None:
    """Criterion 25: type, production before development, direct before transitive, severity,
    EPSS, date; development-only alerts are listed and counted apart."""

    def a(ident: str, kind: str, **kw: Any) -> dict[str, Any]:
        base = {
            "id": ident,
            "type": kind,
            "scope": "p",
            "direct": "d",
            "severity": "high",
            "modified": "2026-11-10T00:00:00Z",
            "state": "new",
        }
        return {**base, **kw}

    alerts = [
        a("a" * 12, "epss"),
        a("b" * 12, "advisory", scope="d"),
        a("c" * 12, "advisory", direct="t"),
        a("d" * 12, "advisory", severity="critical"),
        a("e" * 12, "advisory", severity="high", modified="2026-11-12T00:00:00Z"),
        a("f" * 12, "malware", scope="d", direct="t"),
        a("0" * 12, "kev"),
        a("1" * 12, "action"),
        a("2" * 12, "advisory", direct="d", severity="high", epss={"now": 0.9}),
    ]
    order = [x["id"][0] for x in match.ranked(alerts)]
    assert order[0] == "f" and order[1] == "0"
    assert order.index("d") < order.index("2") < order.index("e") < order.index("c")
    assert order.index("c") < order.index("b") < order.index("a") < order.index("1")
    counts = match.counters(alerts, NOW)
    assert counts["development_only"] == 2 and counts["open"] == 9
    assert [x["id"][0] for x in match.ranked(alerts) if x["scope"] == "d"] == ["f", "b"]


def test_stale_projects_are_named_with_the_rescan_command() -> None:
    """Criterion 27."""
    old = (NOW - timedelta(days=41)).isoformat()
    snaps = [
        snapshot(KEY_A, [REQ], last_scan=old, path="/work/my shop"),
        snapshot("blog-ba9876543210", [REQ], last_scan=NOW.isoformat()),
    ]
    [item] = match.stale(snaps, NOW)
    assert item["key"] == KEY_A and item["days"] == 41
    assert item["command"] == "assay scan '/work/my shop'"


def test_ranges_the_comparator_cannot_judge_are_counted_not_silent() -> None:
    git_only = {
        "id": "GHSA-2222-2222-2222",
        "modified": "2026-11-20T00:00:00Z",
        "affected": [
            {
                "package": {"ecosystem": "PyPI", "name": "requests"},
                "ranges": [{"type": "GIT", "events": [{"introduced": "0"}]}],
            }
        ],
    }
    result = run([snapshot(KEY_A, [REQ])], [git_only])
    assert result.unmatched == 1 and result.created == []
    maven = {
        "id": "GHSA-2222-3333-4444",
        "modified": "2026-11-20T00:00:00Z",
        "affected": [
            {
                "package": {"ecosystem": "Maven", "name": "a:b"},
                "ranges": [
                    {"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "2.0"}]}
                ],
            }
        ],
    }
    # PR 99 F5: 3.0.0.Final against `fixed 2.0` orders fine (3 > 2), so it is not unmatched; the
    # old assertion (== 1) was the over-count the reviewer named. Undecided cases are in
    # tests/test_alerts_order.py.
    qualified = snapshot(KEY_A, [["Maven", "a:b", "3.0.0.Final", "p", "d"]])
    assert run([qualified], [maven]).unmatched == 0
    plain = snapshot(KEY_A, [["Maven", "a:b", "3.0.0", "p", "d"]])
    assert run([plain], [maven]).unmatched == 0


def test_listed_versions_match_before_ranges_for_an_inexact_ecosystem() -> None:
    maven = {
        "id": "GHSA-2222-3333-4444",
        "modified": "2026-11-20T00:00:00Z",
        "affected": [
            {
                "package": {"ecosystem": "Maven", "name": "a:b"},
                "ranges": [
                    {"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "2.0"}]}
                ],
                "versions": ["1.0.0.RELEASE"],
            }
        ],
    }
    snap = snapshot(KEY_A, [["Maven", "a:b", "1.0.0.RELEASE", "p", "d"]])
    result = run([snap], [maven])
    assert len(result.created) == 1 and result.unmatched == 0
