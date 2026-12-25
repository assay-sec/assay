"""alert-panel S7 fix pass: the world feed carries the stored KEV and OSV records, the caps are the
server's and the "more" counts are per group; nothing reaches the network."""

from __future__ import annotations

import json
from datetime import UTC, date, datetime, timedelta
from pathlib import Path

import pytest

from assay.alerts import feeds, news, status, wall, wall_world
from assay.alerts import sources as catalogue
from assay.intel.store import Store
from tests.alerts_support import KEY_A, REQ, register, snapshot
from tests.web_support import make_client, make_repo

TODAY = date(2026, 11, 23)


@pytest.fixture
def client(tmp_path: Path):
    return make_client(make_repo(tmp_path))[0]


def _kev(rows: list[tuple[str, str, str, str, str]]) -> None:
    vulns = [
        {
            "cveID": cve,
            "vendorProject": vendor,
            "product": product,
            "vulnerabilityName": name,
            "dateAdded": added,
        }
        for cve, vendor, product, name, added in rows
    ]
    body = json.dumps({"vulnerabilities": vulns}).encode()
    Store().put_source("kev", body, "https://x.test/kev.json", TODAY)


def _osv(records: dict[str, dict]) -> None:
    Store().put_aux(feeds.API_FILE, json.dumps({"records": records}).encode(), TODAY)


def _rec(ident: str, name: str, modified: str, summary: str = "Bad thing") -> dict:
    return {
        "id": ident,
        "modified": modified,
        "summary": summary,
        "affected": [{"package": {"ecosystem": "PyPI", "name": name}}],
    }


def _headlines(count: int) -> list[catalogue.Source]:
    rows = [r for r in catalogue.enabled() if r.fetcher == "news"]
    for r in rows:
        items = [
            {
                "title": f"News {r.id} {i}",
                "link": "https://x.test/",
                "date": f"2026-11-{22 - i:02d}",
            }
            for i in range(count)
        ]
        body = json.dumps({"id": r.id, "items": items}).encode()
        Store().put_aux(news.file_name(r.id), body, TODAY)
    return rows


def _updated() -> None:
    status.record_update(Store(), {"kev": {"result": "fetched"}}, datetime.now(UTC), True)


def test_world_feed_carries_kev_and_osv_records(client) -> None:
    register(snapshot(KEY_A, [REQ], last_scan="2026-11-20T10:00:00Z"))
    _kev(
        [
            ("CVE-2026-0001", "Apache", "Log4j2", "Log4j2 remote code execution", "2026-11-21"),
            ("CVE-2026-0002", "Other", "Thing", "Thing flaw", "2026-11-22"),
        ]
    )
    _osv(
        {
            "GHSA-x84v-xcm2-53pg": _rec("GHSA-x84v-xcm2-53pg", "requests", "2026-11-20T08:00:00Z"),
            "GHSA-aaaa-bbbb-cccc": _rec(
                "GHSA-aaaa-bbbb-cccc", "unused-pkg", "2026-11-22T08:00:00Z"
            ),
        }
    )
    _updated()
    data = client.get("/api/alerts/wall").json()
    by = {}
    for i in data["feed"]:
        by.setdefault(i["group"], []).append(i)
    assert [i["title"][:13] for i in by["exploited"]] == ["CVE-2026-0002", "CVE-2026-0001"]
    assert by["exploited"][0]["source"] == "CISA KEV" and by["exploited"][0]["date"] == "2026-11-22"
    pkgs = by["packages"]
    assert len(pkgs) == 1 and pkgs[0]["source"] == "OSV"
    assert pkgs[0]["title"].startswith("GHSA-X84V-XCM2-53PG".lower()) or "x84v" in pkgs[0]["title"]
    assert pkgs[0]["products"] == ["requests"] and pkgs[0]["matches"] == ["p1"]
    assert {"CISA KEV", "OSV"} <= {t["source"] for t in data["ticker"]}
    assert set(data["feed"][0]) == {"group", "source", "title", "date", "products", "matches"}


def test_kev_item_matches_a_project_through_its_products(client) -> None:
    register(snapshot(KEY_A, [REQ], last_scan="2026-11-20T10:00:00Z", path="/work/shop"))
    snap = {"project": {"key": KEY_A}}
    refs = {KEY_A: "p1"}
    _kev([("CVE-2026-0003", "F5", "NGINX", "nginx overflow", "2026-11-22")])
    rows = wall_world.kev_items(Store(), [snap], refs)
    assert rows and rows[0]["products"] == ["nginx"] and rows[0]["matches"] == []


def test_bad_ids_and_hostile_text_are_dropped_or_cleaned() -> None:
    _kev(
        [
            ("not-an-id", "A", "B", "x", "2026-11-22"),
            (
                "CVE-2026-0004",
                "A",
                "B",
                "evil‮name\x00 sk-ant-api03-SUPERSECRETVALUE1234567890",
                "2026-11-22",
            ),
            ("CVE-2026-0005", "A", "B", "bad date", "yesterday"),
        ]
    )
    rows = wall_world.kev_items(Store(), [], {})
    assert [r["title"][:13] for r in rows] == ["CVE-2026-0004"]
    assert "‮" not in rows[0]["title"] and "\x00" not in rows[0]["title"]
    assert "SUPERSECRETVALUE" not in rows[0]["title"]


def test_caps_are_the_servers_and_more_is_per_group(client) -> None:
    register(snapshot(KEY_A, [REQ], last_scan="2026-11-20T10:00:00Z"))
    _headlines(10)
    _kev([(f"CVE-2026-{1000 + i}", "A", "B", "n", f"2026-11-{10 + i:02d}") for i in range(9)])
    ids = [f"GHSA-2222-3333-{c}{c}{c}{c}" for c in "cfghjm"]
    _osv({i: _rec(i, "requests", f"2026-11-{10 + n:02d}T00:00:00Z") for n, i in enumerate(ids)})
    _updated()
    data = client.get("/api/alerts/wall").json()
    groups = {}
    for i in data["feed"]:
        groups[i["group"]] = groups.get(i["group"], 0) + 1
    assert len(groups) <= wall_world.MAX_GROUPS
    assert all(n <= wall_world.PER_GROUP for n in groups.values())
    assert groups["exploited"] == 4 and groups["packages"] == 4
    assert data["feed_more_by_group"]["exploited"] >= 9 - 4
    assert data["feed_more_by_group"]["packages"] >= 6 - 4
    assert data["feed_more"] == sum(data["feed_more_by_group"].values())
    total = sum(groups.values()) + data["feed_more"]
    news_total = 10 * len([r for r in catalogue.enabled() if r.fetcher == "news"])
    assert total == news_total + 9 + 6


def test_compose_keeps_stored_entries_when_headlines_fill_the_group() -> None:
    heads = [
        {
            "group": "exploited",
            "source": "n",
            "title": f"h{i}",
            "date": "",
            "products": [],
            "matches": [],
        }
        for i in range(9)
    ]
    stored = [
        {
            "group": "exploited",
            "source": "CISA KEV",
            "title": f"k{i}",
            "date": "",
            "products": [],
            "matches": [],
        }
        for i in range(5)
    ]
    feed, more = wall_world.compose(heads, stored)
    assert [i["title"] for i in feed] == ["h0", "h1", "k0", "k1"] and more == {"exploited": 10}
    feed, more = wall_world.compose(heads[:1], stored[:1])
    assert [i["title"] for i in feed] == ["h0", "k0"] and more == {}


def test_unknown_group_goes_to_community_and_groups_are_capped() -> None:
    names = [*wall_world.GROUP_ORDER, "weird"]
    rows = [
        {"group": g, "source": "s", "title": g, "date": "", "products": [], "matches": []}
        for g in names
    ]
    feed, _more = wall_world.compose(rows, [])
    assert [i["group"] for i in feed].count("community") == 2 and len(feed) == 7
    assert len({i["group"] for i in feed}) <= wall_world.MAX_GROUPS


def test_the_wall_reads_the_world_without_the_network(client, monkeypatch) -> None:
    import socket

    def refuse(*_a, **_k):
        raise AssertionError("the wall opened a socket")

    monkeypatch.setattr(socket.socket, "connect", refuse)
    register(snapshot(KEY_A, [REQ], last_scan="2026-11-20T10:00:00Z"))
    _kev([("CVE-2026-0001", "A", "B", "n", "2026-11-22")])
    assert client.get("/api/alerts/wall").status_code == 200


def test_last_update_carries_only_the_time(client) -> None:
    register(snapshot(KEY_A, [REQ], last_scan="2026-11-20T10:00:00Z"))
    status.record_update(
        Store(), {"kev": {"result": "failed", "error": "SECRET-ERR-TEXT"}}, datetime.now(UTC), False
    )
    text = client.get("/api/alerts/wall").text
    data = json.loads(text)
    assert set(data["last_update"]) == {"at"}
    assert "SECRET-ERR-TEXT" not in text


def test_a_future_last_update_is_stale() -> None:
    now = datetime(2026, 11, 23, 12, 0, tzinfo=UTC)
    soon = (now + timedelta(minutes=4)).isoformat()
    later = (now + timedelta(minutes=6)).isoformat()
    assert wall.is_stale({"at": soon}, now) is False
    assert wall.is_stale({"at": later}, now) is True
    assert wall.is_stale({"at": "2027-01-01T00:00:00Z"}, now) is True
