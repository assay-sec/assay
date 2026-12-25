"""alert-panel S6 through the CLI: sources, news, EOL alerts (criteria 49-53, 55-56)."""

from __future__ import annotations

import json
from collections.abc import Mapping
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
import yaml
from typer.testing import CliRunner

from assay.alerts import eol, feeds, match, sources
from assay.cli import app
from assay.globalconfig import global_config_path
from assay.intel import fetch
from assay.supply_chain.http import Response
from tests.alerts_support import FIX, KEY_A, KEY_B, NOW, REQ, register, snapshot

CLI = CliRunner()
FEEDS = FIX / "feeds"


class Net:
    """A fake `Http`: serves the recorded feeds and the recorded endoflife.date answer."""

    def __init__(self, extra: Mapping[str, Response | Exception] | None = None) -> None:
        self.routes: dict[str, Response | Exception] = {}
        for row in sources.enabled():
            if row.fetcher == "news":
                self.routes[row.url] = Response(
                    200, next(FEEDS.glob(f"{row.id}.*")).read_bytes(), {"etag": f'"{row.id}"'}
                )
        self.routes[eol.URL + "python"] = Response(
            200, (FIX / "endoflife-python.json").read_bytes()
        )
        self.routes.update(extra or {})
        self.calls: list[tuple[str, dict[str, str]]] = []

    def __call__(
        self, method: str, url: str, body: bytes | None, headers: Mapping[str, str]
    ) -> Response:
        assert method == "GET" and body is None
        self.calls.append((url, dict(headers)))
        answer = self.routes.get(url, Response(404, b""))
        if isinstance(answer, Exception):
            raise answer
        return answer

    def urls(self) -> list[str]:
        return [u for u, _ in self.calls]


def serve(monkeypatch: pytest.MonkeyPatch, net: Net) -> Net:
    monkeypatch.setattr(feeds, "default_http", lambda: net)
    return net


def run(*args: str, code: int = 0) -> Any:
    result = CLI.invoke(app, ["alerts", *args])
    assert result.exit_code == code, result.output
    return result


def js(*args: str) -> dict[str, Any]:
    return json.loads(run(*args, "--json").stdout)


def with_products(key: str, products: list[list[str]]) -> dict[str, Any]:
    snap = snapshot(key, [REQ])
    snap["products"] = products
    return register(snap)


# ---- sources (criteria 49-51) ----------------------------------------------------------------


def test_sources_json_lists_every_row_with_state_and_exit_0() -> None:
    data = js("sources")
    assert data["v"] == 1
    rows = {r["id"]: r for r in data["sources"]}
    assert len(rows) == len(sources.CATALOGUE)
    assert rows["kev"]["state"] == "on" and rows["certcc"]["state"] == "off"
    assert rows["bleepingcomputer"]["state"] == "forbidden"
    assert rows["certcc"]["terms_note"]
    for key in ("last_fetch", "last_result", "bytes", "items", "terms", "yields", "default"):
        assert key in rows["kev"]
    assert "forbidden" in run("sources").output


def test_enable_and_disable_live_in_the_global_config_only() -> None:
    run("sources", "enable", "certcc")
    raw = yaml.safe_load(global_config_path().read_text())
    assert raw["alerts"]["source_state"] == {"certcc": "on"}
    assert {r["id"]: r["state"] for r in js("sources")["sources"]}["certcc"] == "on"
    run("sources", "disable", "certcc")
    # back to the default; an empty file now reads as None (it used to be rewritten as `{}`)
    assert "alerts" not in (yaml.safe_load(global_config_path().read_text()) or {})
    run("sources", "disable", "kev")
    assert {r["id"]: r["state"] for r in js("sources")["sources"]}["kev"] == "off"
    assert oct(global_config_path().stat().st_mode & 0o777) == "0o600"


def test_a_forbidden_source_is_refused_with_exit_2_and_the_reason() -> None:
    result = run("sources", "enable", "bleepingcomputer", code=2)
    assert "forbidden" in result.output and "bleepingcomputer.com/terms" in result.output
    assert not global_config_path().exists()
    run("sources", "enable", "chainguard-osv", code=2)
    run("sources", "enable", "no-such-source", code=2)
    run("sources", "enable", "nvd-recent", code=2)  # unverified, but no fetcher in this version


def test_an_unverified_source_is_fetched_only_after_enable(monkeypatch: pytest.MonkeyPatch) -> None:
    net = serve(
        monkeypatch,
        Net({sources.BY_ID["certcc"].url: Response(200, (FEEDS / "certcc.xml").read_bytes())}),
    )
    out = run("update", "--source", "certcc", code=2).output
    assert "is off" in out and net.calls == []
    run("update", "--source", "news")
    assert sources.BY_ID["certcc"].url not in net.urls()
    run("sources", "enable", "certcc")
    run("update", "--source", "certcc")
    assert net.urls() == [*net.urls()[:-1], sources.BY_ID["certcc"].url]
    rows = {r["id"]: r for r in js("sources")["sources"]}
    assert rows["certcc"]["last_result"] == "fetched"


# ---- news (criteria 41-42, 52-53) ------------------------------------------------------------


def test_update_fetches_each_enabled_feed_with_the_constant_agent(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    net = serve(monkeypatch, Net())
    data = js("update", "--source", "news")
    assert data["ok"] is True
    on = [r.url for r in sources.enabled() if r.fetcher == "news"]
    assert sorted(net.urls()) == sorted(on)
    for _, headers in net.calls:
        assert headers == {"Accept": "*/*", "User-Agent": "assay-alerts"}
    by_id = {s["id"]: s for s in data["sources"]}
    assert (
        by_id["nodejs-security"]["items"] == 3 and by_id["nodejs-security"]["result"] == "fetched"
    )
    assert any("news  nodejs-security" in line for line in data["lines"])


def test_one_failing_feed_is_failed_the_others_finish_and_exit_is_3(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    node = sources.BY_ID["nodejs-security"].url
    serve(monkeypatch, Net({node: Response(200, b"<html>not a feed</html>")}))
    result = run("update", "--source", "news", "--json", code=3)
    data = json.loads(result.stdout)
    states = {s["id"]: s["result"] for s in data["sources"]}
    assert states["nodejs-security"] == "failed" and states["go-blog"] == "fetched"
    assert data["ok"] is False and any(
        e.startswith("news nodejs-security:") for e in data["errors"]
    )


def test_the_second_update_within_the_hour_does_not_fetch_unless_forced(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    net = serve(monkeypatch, Net())
    run("update", "--source", "news")
    first = len(net.calls)
    run("update", "--source", "news")
    assert len(net.calls) == first
    run("update", "--source", "news", "--force")
    assert len(net.calls) == 2 * first
    sent = [h for _, h in net.calls[first:]]
    assert any("If-None-Match" in h for h in sent)


def test_list_type_news_shows_headlines_and_the_projects_they_match(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    with_products(KEY_A, [["node", "20.1.0"]])
    with_products(KEY_B, [["python", ""]])
    serve(monkeypatch, Net())
    run("update", "--source", "news")
    data = js("list", "--type", "news")
    items = data["news"]
    assert items and all(i["link"].startswith("https://") for i in items)
    node = [i for i in items if i["source"] == "nodejs-security"]
    assert node and all(i["matches"] == [KEY_A] for i in node)
    plain = run("list", "--type", "news").output
    assert node[0]["title"] in plain and "matches 1 project" in plain


# ---- end of life (criterion 56) ----------------------------------------------------------------


def test_eol_alert_is_created_once_and_resolves_when_the_version_changes(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    with_products(KEY_A, [["python", "3.9.7"], ["node", "20.1.0"]])
    net = serve(monkeypatch, Net())
    run("update", "--source", "eol")
    assert net.urls() == [eol.URL + "python", eol.URL + "nodejs"] or sorted(net.urls()) == sorted(
        [eol.URL + "python", eol.URL + "nodejs"]
    )
    found = [a for a in js("list")["alerts"] if a["type"] == "eol"]
    assert len(found) == 1
    alert = found[0]
    assert (alert["name"], alert["version"], alert["state"]) == ("python", "3.9.7", "new")
    assert alert["summary"] == "python 3.9 reached end of life on 2025-10-31"
    # a second update creates nothing and keeps the same id and state
    out = run("update", "--source", "eol", "--force").output
    assert "alerts  0 created, 0 resolved" in out
    assert [a["id"] for a in js("list")["alerts"] if a["type"] == "eol"] == [alert["id"]]
    run("show", alert["id"])
    with_products(KEY_A, [["python", "3.12.4"]])
    out = run("update", "--source", "eol", "--force").output
    assert "alerts  0 created, 1 resolved" in out
    assert [a for a in js("list")["alerts"] if a["type"] == "eol"] == []
    gone = js("list", "--state", "resolved", "--type", "eol")["alerts"]
    assert gone[0]["resolved_reason"] == "upgraded"


def test_an_osv_update_does_not_resolve_an_eol_alert(monkeypatch: pytest.MonkeyPatch) -> None:
    with_products(KEY_A, [["python", "3.9.7"]])
    net = serve(monkeypatch, Net())
    run("update", "--source", "eol")
    net.routes[fetch.KEV_URL] = Response(200, b'{"vulnerabilities": []}')
    run("update", "--source", "kev")  # the matcher runs; it must leave `eol` alerts alone
    assert len([a for a in js("list")["alerts"] if a["type"] == "eol"]) == 1


def cycles() -> list[dict[str, Any]]:
    raw = json.loads((FIX / "endoflife-python.json").read_text())["result"]["releases"]
    return eol.trim(json.dumps({"result": {"releases": raw}}).encode())


def test_within_sixty_days_and_the_boundaries() -> None:
    snap = snapshot(KEY_A, [REQ])
    snap["products"] = [["python", "3.11.2"]]
    data = {"python": cycles()}  # 3.11 ends 2027-10-31
    day = NOW.replace(year=2027, month=8, day=31)
    assert eol.evaluate([snap], data, {}, day).created == []  # 61 days away
    soon = eol.evaluate([snap], data, {}, day + timedelta(days=1)).created
    assert len(soon) == 1 and soon[0]["summary"] == "python 3.11 reaches end of life on 2027-10-31"
    assert eol.status_of({"eol": "2026-11-23"}, NOW.date()) == ("past", NOW.date())
    assert eol.status_of({"eol": None}, NOW.date()) is None
    assert eol.cycle_of("3.12.4", cycles())["name"] == "3.12"
    assert eol.cycle_of("3", cycles()) is None


def test_eol_ranks_after_advisory_and_before_epss() -> None:
    assert match.TYPES.index("advisory") + 1 == match.TYPES.index("eol") < match.TYPES.index("epss")


def test_only_products_found_in_snapshots_are_looked_up(monkeypatch: pytest.MonkeyPatch) -> None:
    net = serve(monkeypatch, Net())
    with_products(KEY_A, [["nginx", ""], ["acme", "1"]])  # no version: nothing to check
    run("update", "--source", "eol")
    assert net.calls == []
    assert Path(str(global_config_path())).parent.exists()


@pytest.mark.parametrize("text", ['{certcc: "on"}', "{certcc: on}", "{certcc: true}"])
def test_source_state_accepts_quoted_and_bare_yaml_booleans(text: str) -> None:
    path = global_config_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(f"alerts:\n  source_state: {text}\n")
    assert {r["id"]: r["state"] for r in js("sources")["sources"]}["certcc"] == "on"
    run("list")  # every alerts command still reads the file


def test_a_bare_off_is_read_as_off() -> None:
    path = global_config_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("alerts:\n  source_state: {kev: off}\n")
    assert {r["id"]: r["state"] for r in js("sources")["sources"]}["kev"] == "off"


def test_an_eol_alert_shows_its_cycle_date_and_a_closed_list_link(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from assay import cli_alerts

    monkeypatch.setattr(cli_alerts, "_now", lambda: NOW)
    with_products(KEY_A, [["python", "3.9.7"]])
    serve(monkeypatch, Net())
    run("update", "--source", "eol")
    alert = next(a for a in js("list")["alerts"] if a["type"] == "eol")
    assert alert["advisory"] == "" and alert["ids"] == []
    assert alert["eol"]["product"] == "python" and alert["eol"]["cycle"] == "3.9"
    assert alert["eol"]["eol_date"] == "2025-10-31"
    assert (
        alert["eol"]["days_left"] == (datetime.fromisoformat("2025-10-31").date() - NOW.date()).days
    )
    assert alert["links"] == [
        {"kind": "endoflife", "id": "python", "url": "https://endoflife.date/python"}
    ]
    listed = run("list").output
    assert "eol 3.9 2025-10-31" in listed
    shown = run("show", alert["id"]).output
    assert "end of life 2025-10-31" in shown and "cycle 3.9" in shown
    assert "https://endoflife.date/python" in shown


def test_the_eol_link_comes_only_from_the_closed_slug_list() -> None:
    from assay.alerts.views import alert_view

    base = {
        "id": "a1",
        "type": "eol",
        "state": "new",
        "project": "p",
        "ecosystem": "product",
        "name": "evil/../x",
        "version": "1",
        "advisory": "eol:evil:1",
        "eol": {"cycle": "1", "date": "2020-01-01"},
    }
    view = alert_view(base, {}, NOW)
    assert view["links"] == [] and view["eol"]["product"] == "evil/../x"


def test_two_pinned_versions_of_one_cycle_make_one_eol_alert() -> None:
    snap = snapshot(KEY_A, [REQ])
    snap["products"] = [["python", "3.9"], ["python", "3.9.7"]]
    made = eol.evaluate([snap], {"python": cycles()}, {}, NOW).created
    assert len(made) == 1
    again = eol.evaluate([snap], {"python": cycles()}, {KEY_A: made}, NOW)
    assert again.created == [] and again.resolved == []


def test_the_distro_dumps_show_as_off_not_wired() -> None:
    rows = {r["id"]: r for r in js("sources")["sources"]}
    for name in ("debian", "ubuntu", "alpine", "red-hat", "rocky-linux", "almalinux", "suse"):
        assert rows[f"osv-{name}"]["state"] == "off" and rows[f"osv-{name}"]["wired"] is False
    plain = run("sources").output
    assert any(
        line.startswith("off (not wired)") and "osv-ubuntu" in line for line in plain.splitlines()
    )
    assert run("sources", "enable", "osv-ubuntu", code=2)


# ---- the surgical config edit (F5) -------------------------------------------------------------

HAND = """# my assay config
alerts:
  # which feeds
  mode: local
  sources: ['osv', "kev"]
  source_state:
    kev: "off"   # too noisy
    certcc: 'on'
intel:
    enabled: true
"""


def put(text: str) -> Path:
    path = global_config_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    return path


def test_enable_changes_only_its_own_line_byte_for_byte() -> None:
    path = put(HAND)
    run("sources", "enable", "hackernews")
    assert path.read_text() == HAND.replace(
        "    certcc: 'on'\n", "    certcc: 'on'\n    hackernews: \"on\"\n"
    )
    run("sources", "disable", "certcc")  # a value that equals the default is removed
    assert path.read_text() == HAND.replace("    certcc: 'on'\n", '    hackernews: "on"\n')
    run("sources", "enable", "hackernews")  # idempotent
    assert path.read_text().count("hackernews") == 1


def test_a_block_is_appended_when_there_is_none_and_the_rest_is_kept() -> None:
    base = "# top\nintel:\n  enabled: true  # yes\n"
    path = put(base)
    run("sources", "enable", "certcc")
    assert path.read_text() == base + 'alerts:\n  source_state:\n    certcc: "on"\n'
    path2 = put("# top\nalerts:\n  mode: local\nintel:\n  enabled: true\n")
    run("sources", "enable", "certcc")
    assert path2.read_text() == (
        '# top\nalerts:\n  mode: local\n  source_state:\n    certcc: "on"\n'
        "intel:\n  enabled: true\n"
    )
    run("sources", "disable", "certcc")
    assert path2.read_text() == "# top\nalerts:\n  mode: local\nintel:\n  enabled: true\n"


def test_a_flow_style_block_is_edited_on_its_line() -> None:
    path = put("alerts:\n  source_state: {kev: off}  # mine\nintel: {enabled: true}\n")
    run("sources", "enable", "certcc")
    assert path.read_text() == (
        'alerts:\n  source_state: {kev: "off", certcc: "on"}  # mine\nintel: {enabled: true}\n'
    )


def test_an_unparseable_file_is_refused_and_left_alone() -> None:
    path = put("alerts: [unclosed\n  - {")
    before = path.read_bytes()
    out = run("sources", "enable", "certcc", code=2).output
    assert "not valid YAML" in out and path.read_bytes() == before
    path = put("alerts: {mode: local}\n")  # inline: no safe text edit
    out = run("sources", "enable", "certcc", code=2).output
    assert "by hand" in out and path.read_text() == "alerts: {mode: local}\n"


def test_concurrent_enables_both_survive() -> None:
    import threading

    from assay.alerts import source_state

    path = put("# keep me\nintel:\n  enabled: true\n")
    errors: list[BaseException] = []

    def go(name: str) -> None:
        try:
            for _ in range(5):
                source_state.set_state(path, name, "on", "off")
        except BaseException as exc:
            errors.append(exc)

    threads = [
        threading.Thread(target=go, args=(n,)) for n in ("certcc", "hackernews", "cisco-psirt")
    ]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert not errors
    got = yaml.safe_load(path.read_text())["alerts"]["source_state"]
    assert got == {"certcc": "on", "hackernews": "on", "cisco-psirt": "on"}
    assert path.read_text().startswith("# keep me\nintel:")
    assert oct(path.stat().st_mode & 0o777) == "0o600"


def test_a_forbidden_id_set_to_on_by_hand_is_ignored_with_a_note() -> None:
    put('alerts:\n  source_state: {bleepingcomputer: "on", nope: "on", nvd-recent: "on"}\n')
    data = js("sources")
    rows = {r["id"]: r for r in data["sources"]}
    assert rows["bleepingcomputer"]["state"] == "forbidden"
    assert rows["nvd-recent"]["state"] == "off"
    joined = " ".join(data["notes"])
    assert "bleepingcomputer" in joined and "forbidden" in joined and "ignored" in joined
    assert "nope" in joined and "nvd-recent" in joined
    plain = run("sources").output
    assert "note: bleepingcomputer" in plain


# ---- the last-update timestamp (orchestrator decision) -------------------------------------------


def test_the_last_update_is_none_before_the_first_update() -> None:
    from assay.alerts import refresh

    assert refresh.last_update() == {"at": None, "sources": {}}
    data = js("sources")
    assert data["last_update"] == {"at": None, "sources": {}}
    assert "last update: never" in run("sources").output


def test_the_last_update_has_the_time_of_day_and_a_failed_source_does_not_move_it(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from assay import cli_alerts
    from assay.alerts import refresh

    clock = [NOW.replace(hour=9, minute=30, second=5)]
    monkeypatch.setattr(cli_alerts, "_now", lambda: clock[0])
    with_products(KEY_A, [["python", "3.9.7"]])
    net = serve(monkeypatch, Net())
    out = run("update", "--source", "nodejs-security").output
    first = refresh.last_update()
    assert first["at"] == clock[0].isoformat(timespec="seconds")
    assert first["at"].endswith("T09:30:05+00:00")
    row = first["sources"]["nodejs-security"]
    assert (
        row["ok"] is True and row["at"] == first["at"] and row["items"] > 0 and row["error"] == ""
    )
    assert f"last update  {first['at']}" in out
    # one hour later the feed fails: the source keeps its old success time, the overall time stays
    clock[0] = clock[0] + timedelta(hours=2)
    net.routes[sources.BY_ID["nodejs-security"].url] = Response(500, b"")
    out = run("update", "--source", "nodejs-security", "--force", code=3).output
    second = refresh.last_update()
    assert second["at"] == first["at"]
    failed = second["sources"]["nodejs-security"]
    assert failed["ok"] is False and failed["at"] == first["at"] and failed["error"]
    assert f"last complete update: {first['at']}" in out
    shown = js("sources")["last_update"]
    assert shown == second
    # recovery moves both
    net.routes[sources.BY_ID["nodejs-security"].url] = Response(200, body_of("nodejs-security"))
    clock[0] = clock[0] + timedelta(hours=2)
    run("update", "--source", "nodejs-security", "--force")
    third = refresh.last_update()
    assert third["at"] == clock[0].isoformat(timespec="seconds")
    assert third["sources"]["nodejs-security"]["ok"] is True


def body_of(name: str) -> bytes:
    return next(FEEDS.glob(f"{name}.*")).read_bytes()
