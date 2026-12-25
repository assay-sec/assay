"""alert-panel S7, the wall payload (criteria 58, 60, 62, 65): `GET /api/alerts/wall`, the state
colours, the caps, the privacy switch and the neutralised outside text."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
import yaml
from pydantic import ValidationError

from assay.alerts import news, status, store, views, wall
from assay.alerts import sources as catalogue
from assay.config import AlertsConfig, WallConfig
from assay.globalconfig import global_config_path, parse_global
from assay.intel.store import Store
from tests.alerts_panel_support import make_alert, seed_panel
from tests.alerts_support import KEY_A, KEY_B, REQ, register, snapshot
from tests.web_support import make_client, make_repo

NOW = datetime(2026, 11, 23, 12, 0, tzinfo=UTC)


@pytest.fixture
def client(tmp_path: Path):
    return make_client(make_repo(tmp_path))[0]


def _updated(hours: float, ok: bool = True) -> None:
    result = "fetched" if ok else "failed"
    at = views.now() - timedelta(hours=hours)
    status.record_update(Store(), {"kev": {"result": result}}, at, ok)


def _headlines(count: int, title: str = "Headline") -> list[catalogue.Source]:
    rows = [r for r in catalogue.enabled() if r.fetcher == "news"]
    for r in rows:
        items = [
            {
                "title": f"{title} {r.id} {i}",
                "link": "https://x.test/",
                "date": f"2026-11-{22 - i % 9:02d}",
            }
            for i in range(count)
        ]
        body = json.dumps({"id": r.id, "items": items}).encode()
        Store().put_aux(news.file_name(r.id), body, NOW.date())
    return rows


def _put(text: str) -> None:
    path = global_config_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def test_wall_needs_the_session(tmp_path: Path) -> None:
    anon, _ = make_client(make_repo(tmp_path), authed=False)
    assert anon.get("/api/alerts/wall").status_code == 401


def test_levels_follow_criterion_58() -> None:
    assert wall.alert_level({"type": "malware", "severity": "low"}) == "critical"
    assert wall.alert_level({"type": "kev", "severity": "low"}) == "critical"
    for kind in ("advisory", "action", "eol"):
        assert wall.alert_level({"type": kind, "severity": "high"}) == "attention"
        assert wall.alert_level({"type": kind, "severity": "critical"}) == "attention"
        assert wall.alert_level({"type": kind, "severity": "medium"}) == "notice"
    assert wall.alert_level({"type": "epss", "severity": "critical"}) == "notice"
    assert wall.worst([]) == "ok"
    assert wall.worst(["notice", "critical", "attention"]) == "critical"


def test_overall_state_and_tiles(client, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("assay.alerts.views.now", lambda: NOW)
    seed_panel()
    _updated(2)
    data = client.get("/api/alerts/wall").json()
    assert data["v"] == 1 and data["level"] == "critical" and data["stale"] is False
    tiles = {t["n"]: t for t in data["projects"]}
    assert tiles[1]["label"] == "blog" and tiles[1]["level"] == "notice" and tiles[1]["stale"]
    assert tiles[2]["label"] == "shop" and tiles[2]["level"] == "critical"
    assert data["counters"]["projects"] == 2 and data["counters"]["stale_projects"] == 1
    assert data["counters"]["malware"] == 1 and data["counters"]["kev"] == 1
    assert [a["type"] for a in data["alerts"]][:2] == ["malware", "kev"]
    assert len(data["critical"]) == 2


def test_ok_attention_notice_states(client) -> None:
    register(snapshot(KEY_A, [REQ], last_scan="2026-11-20T10:00:00Z"))
    _updated(1)
    assert client.get("/api/alerts/wall").json()["state"] == "ok"
    for kind, sev, want in (("epss", "low", "notice"), ("advisory", "high", "attention")):
        store.write_all({KEY_A: [make_alert(KEY_A, "CVE-2026-1111", kind, severity=sev)]})
        assert client.get("/api/alerts/wall").json()["state"] == want


def test_stale_when_old_or_never(client) -> None:
    register(snapshot(KEY_A, [REQ], last_scan="2026-11-20T10:00:00Z"))
    assert client.get("/api/alerts/wall").json()["state"] == "stale"  # never updated
    _updated(30)
    assert client.get("/api/alerts/wall").json()["state"] == "stale"  # 30 h old
    assert wall.is_stale({"at": (NOW - timedelta(hours=23)).isoformat()}, NOW) is False
    assert wall.is_stale({"at": (NOW - timedelta(hours=25)).isoformat()}, NOW) is True


def test_alert_rows_are_capped_at_12_with_more(client) -> None:
    register(snapshot(KEY_A, [REQ], last_scan="2026-11-20T10:00:00Z"))
    alerts = [make_alert(KEY_A, f"CVE-2026-{1000 + i}", "advisory") for i in range(500)]
    store.write_all({KEY_A: alerts})
    data = client.get("/api/alerts/wall").json()
    assert len(data["alerts"]) == 12 and data["alerts_more"] == 488


def test_feed_and_ticker_caps_and_fields(client) -> None:
    seed_panel()
    rows = _headlines(30)
    data = client.get("/api/alerts/wall").json()
    # the caps are the server's: 4 items per group, and "more" is what was left out
    assert len(data["feed"]) <= 24 and len(data["feed"]) + data["feed_more"] == 30 * len(rows)
    assert data["feed_more"] == sum(data["feed_more_by_group"].values())
    assert len(data["ticker"]) <= 24 and set(data["ticker"][0]) == {"title", "source"}
    assert {"group", "source", "title", "date", "products", "matches"} == set(data["feed"][0])
    assert len(data["sources"]) <= 100


def test_headline_text_is_neutralised_and_no_path_or_key_leaks(client) -> None:
    seed_panel()
    _headlines(1, "evil‮exe\x00 sk-ant-api03-SUPERSECRETVALUE1234567890")
    text = client.get("/api/alerts/wall").text
    assert "‮" not in text and "\\u202e" not in text and "SUPERSECRETVALUE" not in text
    assert "/work/" not in text and KEY_A not in text and KEY_B not in text


def test_labels_can_be_hidden_by_the_global_config(client) -> None:
    seed_panel()
    _put("alerts:\n  wall:\n    show_labels: false\n    sound: true\n")
    data = client.get("/api/alerts/wall").json()
    assert {t["label"] for t in data["projects"]} == {""}
    assert [t["n"] for t in data["projects"]] == [1, 2]
    assert data["settings"] == {"show_labels": False, "sound": True}
    assert '"shop"' not in client.get("/api/alerts/wall").text


def test_defaults_show_labels_and_no_sound(client) -> None:
    seed_panel()
    got = client.get("/api/alerts/wall").json()["settings"]
    assert got == {"show_labels": True, "sound": False}
    assert WallConfig().show_labels is True and WallConfig().sound is False


def test_wall_config_is_global_only_and_closed() -> None:
    cfg = parse_global(yaml.safe_load("alerts:\n  wall:\n    sound: true\n"), Path("c.yaml"))
    assert cfg.alerts is not None and cfg.alerts.wall.sound is True
    with pytest.raises(ValidationError):
        AlertsConfig.model_validate({"wall": {"volume": 3}})
