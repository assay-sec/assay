"""alert-panel S4, backend: the web routes `GET /api/alerts`, `GET /api/alerts/affected`,
`POST /api/alerts/<id>/state` (criteria 32-34, 36, 37) and the read-only MCP tool `alerts_list`
(criterion 38)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import anyio
import pytest
from mcp import Client
from typer.testing import CliRunner

from assay.alerts import feeds, refresh, store, views
from assay.cli import app
from assay.mcp_server import build_server
from tests.alerts_panel_support import make_alert, seed_panel
from tests.alerts_support import KEY_A, NOW, REQ, record, register, snapshot
from tests.web_support import make_client, make_repo, post_headers


@pytest.fixture
def client(tmp_path: Path):
    return make_client(make_repo(tmp_path))[0]


def test_alerts_need_the_session(tmp_path: Path) -> None:
    seed_panel()
    anon, _ = make_client(make_repo(tmp_path), authed=False)
    assert anon.get("/api/alerts").status_code == 401
    assert anon.get("/api/alerts/affected?id=CVE-2018-18074").status_code == 401
    url = "/api/alerts/abcdef012345/state"
    assert anon.post(url, json={"state": "seen"}, headers=post_headers()).status_code == 401


def test_list_is_the_cli_payload_ranked_with_counters(
    client, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("assay.alerts.views.now", lambda: NOW)
    seed_panel()
    data = client.get("/api/alerts").json()
    assert data["v"] == 1
    assert [a["type"] for a in data["alerts"]] == ["malware", "kev", "advisory", "epss"]
    assert data["counters"]["new"] == 3 and data["counters"]["development_only"] == 1
    assert data["projects"] == 2 and data["more"] == 0
    assert [s["label"] for s in data["stale"]] == ["blog"]
    assert data["stale"][0]["command"].startswith("assay scan ")
    assert data["alerts"][0]["links"]


def test_list_filters_and_dismissed_view(client) -> None:
    seed_panel()
    got = client.get("/api/alerts?state=dismissed").json()["alerts"]
    assert [a["advisory"] for a in got] == ["GHSA-9hjg-9r4m-mvj7"]
    got = client.get(f"/api/alerts?type=kev&project={KEY_A}").json()["alerts"]
    assert [a["advisory"] for a in got] == ["CVE-2026-1111"]
    assert client.get("/api/alerts?state=bogus").status_code == 400
    assert client.get("/api/alerts?type=bogus").status_code == 400
    assert client.get("/api/alerts?project=../../etc").status_code == 400


def test_list_matches_the_cli_json(client) -> None:
    seed_panel()
    cli = json.loads(CliRunner().invoke(app, ["alerts", "list", "--json"]).output)
    web = client.get("/api/alerts").json()
    for key in ("alerts", "counters", "stale"):
        assert web[key] == cli[key]


def test_list_is_capped_at_500_with_a_more_count(client) -> None:
    register(snapshot(KEY_A, [REQ]))
    many = [make_alert(KEY_A, f"CVE-2026-{1000 + i}", version=f"1.0.{i}") for i in range(503)]
    store.write_all({KEY_A: many})
    data = client.get("/api/alerts").json()
    assert len(data["alerts"]) == views.LIST_CAP == 500 and data["more"] == 3


def test_summary_with_control_characters_is_cleaned(client) -> None:
    register(snapshot(KEY_A, [REQ]))
    evil = make_alert(KEY_A, "CVE-2026-2222", summary="<img src=x onerror=alert(1)>\x1b[31m")
    store.write_all({KEY_A: [evil]})
    text = client.get("/api/alerts").json()["alerts"][0]["summary"]
    assert "\x1b" not in text


def test_state_seen_and_dismissed_need_origin_and_a_valid_body(client) -> None:
    alerts = seed_panel()
    target = alerts[0]["id"]
    url = f"/api/alerts/{target}/state"
    assert client.post(url, json={"state": "seen"}).status_code == 403  # no Origin header
    evil = {"Origin": "http://evil.example"}
    assert client.post(url, json={"state": "seen"}, headers=evil).status_code == 403
    for body in ({"state": "resolved"}, {"state": 3}, {}, []):
        assert client.post(url, json=body, headers=post_headers()).status_code == 400
    assert client.post(url, content=b"{nope", headers=post_headers()).status_code == 400
    bad_id = client.post("/api/alerts/ZZZ/state", json={"state": "seen"}, headers=post_headers())
    assert bad_id.status_code == 400
    unknown = "/api/alerts/abcdef012345/state"
    assert client.post(unknown, json={"state": "seen"}, headers=post_headers()).status_code == 404
    ok = client.post(url, json={"state": "seen"}, headers=post_headers())
    assert ok.status_code == 200 and ok.json()["state"] == "seen"
    gone = client.post(url, json={"state": "dismissed"}, headers=post_headers())
    assert gone.json()["state"] == "dismissed"
    shown = [a["id"] for a in client.get("/api/alerts").json()["alerts"]]
    assert target not in shown
    back = [a["id"] for a in client.get("/api/alerts?state=dismissed").json()["alerts"]]
    assert target in back


def test_affected_says_not_answered_instead_of_zero(client, monkeypatch) -> None:
    seed_panel()
    monkeypatch.setattr(feeds, "load_records", lambda *_a, **_k: [])
    res = client.get("/api/alerts/affected?id=CVE-2018-18074")
    assert res.status_code == 200
    body = res.json()
    assert body["answered"] is False and body["affected"] == []
    assert client.get("/api/alerts/affected?id=not-an-id").status_code == 400
    assert client.get("/api/alerts/affected").status_code == 400


def test_affected_lists_the_projects_when_cached(client, monkeypatch) -> None:
    seed_panel()
    monkeypatch.setattr(feeds, "load_records", lambda *_a, **_k: [record("GHSA-x84v-xcm2-53pg")])
    body = client.get("/api/alerts/affected?id=CVE-2018-18074").json()
    assert body["answered"] is True and body["projects_affected"] == 2
    assert body["affected"][0]["fixed"] == "2.20.0"


def test_the_web_never_runs_update(client, monkeypatch) -> None:
    """Criterion 37: no route reaches the network or `alerts update`."""
    seed_panel()

    def boom(*_a: Any, **_k: Any) -> None:
        raise AssertionError("the web server must not fetch")

    monkeypatch.setattr(refresh, "run", boom)
    monkeypatch.setattr(feeds, "default_http", boom)
    assert client.get("/api/alerts").status_code == 200
    assert client.get("/api/alerts/affected?id=CVE-2018-18074").status_code == 200
    for tail in ("update", "refresh"):
        res = client.post(f"/api/alerts/{tail}", json={}, headers=post_headers())
        assert res.status_code in (404, 405)
    source = (Path(views.__file__).parent.parent / "web" / "routes_alerts.py").read_text()
    assert "refresh" not in source.replace("refresh.snapshots", "") and "default_http" not in source


# ---- MCP (criterion 38) ----------------------------------------------------------------------


def mcp_call(name: str, args: dict[str, Any]) -> Any:
    async def go() -> Any:
        async with Client(build_server()) as c:
            result = await c.call_tool(name, args)
            data = result.structured_content
            return data["result"] if isinstance(data, dict) and set(data) == {"result"} else data

    return anyio.run(go)


def test_mcp_alerts_list_wraps_outside_text_and_cuts_at_300() -> None:
    register(snapshot(KEY_A, [REQ]))
    long = make_alert(KEY_A, "CVE-2026-3333", summary="x" * 500)
    store.write_all({KEY_A: [long]})
    row = mcp_call("alerts_list", {})["alerts"][0]
    assert row["summary"]["untrusted"] is True and len(row["summary"]["text"]) <= 300
    for field in ("name", "version", "label", "fixed", "summary"):
        assert set(row[field]) == {"text", "untrusted"} and row[field]["untrusted"] is True
    assert row["id"] == long["id"] and row["advisory"] == "CVE-2026-3333"


def test_mcp_alerts_list_filters() -> None:
    seed_panel()
    assert len(mcp_call("alerts_list", {})["alerts"]) == 4
    assert len(mcp_call("alerts_list", {"state": "dismissed"})["alerts"]) == 1
    assert len(mcp_call("alerts_list", {"project": KEY_A})["alerts"]) == 3


def test_mcp_tool_list_has_no_alert_writer() -> None:
    async def go() -> list[str]:
        async with Client(build_server()) as c:
            return sorted(t.name for t in (await c.list_tools()).tools)

    assert anyio.run(go) == [
        "alerts_list",
        "coverage_get",
        "dependency_check",
        "finding_get",
        "findings_list",
        "scan_start",
        "scan_status",
    ]
