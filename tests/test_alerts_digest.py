"""alert-panel S5: `assay alerts digest` (criterion 44) and `list --type news --since`."""

from __future__ import annotations

import json
import re
import stat
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from assay import cli_alerts
from assay.alerts import news, sources, status, store
from assay.cli import app
from assay.intel.store import Store
from tests.alerts_support import KEY_A, KEY_B, NOW, REQ, register, snapshot

CLI = CliRunner()
ROW = next(r for r in sources.enabled() if r.fetcher == "news")


def alert(**kw: Any) -> dict[str, Any]:
    base = {
        "id": "aaaaaaaaaaaa",
        "type": "advisory",
        "state": "new",
        "project": KEY_A,
        "ecosystem": "PyPI",
        "name": "requests",
        "version": "2.19.1",
        "scope": "p",
        "direct": "d",
        "advisory": "GHSA-x84v-xcm2-53pg",
        "ids": ["GHSA-x84v-xcm2-53pg", "CVE-2018-18074"],
        "summary": "Session leak",
        "severity": "high",
        "modified": "2026-11-20T00:00:00Z",
        "fixed": "2.20.0",
        "floating": False,
        "kev_added": None,
        "epss": None,
        "created": "2026-11-21T10:00:00+00:00",
    }
    return {**base, **kw}


def seed(alerts: list[dict[str, Any]], headlines: list[dict[str, str]] | None = None) -> None:
    register(snapshot(KEY_A, [REQ], last_scan="2026-09-01T10:00:00Z"))
    register(snapshot(KEY_B, [REQ]))
    by: dict[str, list[dict[str, Any]]] = {KEY_A: [], KEY_B: []}
    for a in alerts:
        by[a["project"]].append(a)
    store.write_all(by)
    intel = Store()
    rows = {"kev": {"result": "fetched"}, ROW.id: {"result": "failed", "error": "HTTP 500"}}
    status.record_update(intel, rows, NOW, False)
    status.record_update(intel, {"kev": {"result": "fetched"}}, NOW, True)
    state = {"v": 1, "id": ROW.id, "fetched": NOW.isoformat(), "items": headlines or []}
    intel.put_aux(news.file_name(ROW.id), json.dumps(state).encode(), NOW.date())


@pytest.fixture(autouse=True)
def clock(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(cli_alerts, "_now", lambda: NOW)


def digest(*args: str, code: int = 0) -> str:
    result = CLI.invoke(app, ["alerts", "digest", *args])
    assert result.exit_code == code, result.output
    return result.stdout


def head(title: str, day: str = "2026-11-22", path: str = "/post/1") -> dict[str, str]:
    return {"title": title, "link": f"https://{ROW.host}{path}", "date": day}


def test_sections_follow_the_ranking_and_each_entry_says_what_who_and_what_to_do() -> None:
    seed(
        [
            alert(),
            alert(
                id="bbbbbbbbbbbb",
                type="malware",
                name="evilpkg",
                advisory="MAL-2026-1",
                ids=["MAL-2026-1"],
                fixed=None,
                summary="Malware in evilpkg",
            ),
            alert(
                id="cccccccccccc",
                type="kev",
                advisory="CVE-2018-18074",
                project=KEY_B,
                scope="d",
                direct="t",
            ),
        ],
        [head("A headline")],
    )
    text = digest()
    order = [text.index(h) for h in ("## Malware", "## Known exploited", "## Advisories")]
    assert order == sorted(order)
    assert "## Headlines" in text and text.index("## Advisories") < text.index("## Headlines")
    assert "upgrade to 2.20.0" in text
    assert "no fixed version" in text
    assert "development" in text and "transitive" in text and "production" in text
    assert "`assay scan /work/shop`" in text
    assert "https://nvd.nist.gov/vuln/detail/CVE-2018-18074" in text


def test_header_has_the_last_update_source_health_stale_projects_and_counts() -> None:
    seed([alert()])
    text = digest()
    assert "Last update: 2026-11-23T12:00:00+00:00" in text
    assert f"{ROW.id}: failed" in text and "kev: ok" in text
    assert "Stale projects" in text and "shop" in text
    assert "1 alert" in text and "1 project" in text


def test_default_since_floors_headlines_only_and_every_open_alert_is_listed() -> None:
    # Owner rule: a false negative is worse than a false positive. The date floor never hides an
    # open alert (changed from the first draft, which dropped `bbbbbbbbbbbb` as too old).
    seed(
        [
            alert(created="2026-11-16T13:00:00+00:00"),
            alert(id="bbbbbbbbbbbb", type="malware", created="2026-10-01T11:00:00+00:00"),
        ]
    )
    plain = json.loads(digest("--json"))
    assert {a["id"] for a in plain["alerts"]} == {"aaaaaaaaaaaa", "bbbbbbbbbbbb"}
    assert plain["alerts"][0]["id"] == "bbbbbbbbbbbb"  # malware ranks first
    assert "Since: 2026-11-16" in digest()
    both = json.loads(digest("--since", "2026-11-01", "--json"))
    assert {a["id"] for a in both["alerts"]} == {"aaaaaaaaaaaa", "bbbbbbbbbbbb"}
    digest("--since", "yesterday", code=2)


def test_resolved_since_the_floor_is_listed_with_its_reason_and_dismissed_counted() -> None:
    seed(
        [
            alert(),
            alert(
                id="bbbbbbbbbbbb",
                state="resolved",
                resolved_reason="upgraded",
                resolved_at="2026-11-20T10:00:00+00:00",
            ),
            alert(
                id="cccccccccccc",
                state="resolved",
                resolved_reason="removed",
                resolved_at="2026-10-01T10:00:00+00:00",
            ),
            alert(
                id="dddddddddddd", state="dismissed", dismissed={"at": "2026-11-21T10:00:00+00:00"}
            ),
            alert(
                id="eeeeeeeeeeee", state="dismissed", dismissed={"at": "2026-10-01T10:00:00+00:00"}
            ),
        ]
    )
    model = json.loads(digest("--json"))
    assert [r["id"] for r in model["resolved_since"]] == ["bbbbbbbbbbbb"]
    assert model["resolved_since"][0]["resolved_reason"] == "upgraded"
    assert model["dismissed_since"] == 1
    assert {a["id"] for a in model["alerts"]} == {"aaaaaaaaaaaa"}
    text = digest()
    assert "## Resolved since 2026-11-16" in text
    assert "bbbbbbbbbbbb" in text and "upgraded" in text and "cccccccccccc" not in text
    assert "1 alert dismissed since 2026-11-16" in text


def test_the_output_is_deterministic_and_closed_alerts_are_left_out() -> None:
    seed(
        [
            alert(),
            alert(id="bbbbbbbbbbbb", state="dismissed"),
            alert(id="cccccccccccc", state="resolved"),
        ]
    )
    first = digest()
    assert first == digest()
    assert "bbbbbbbbbbbb" not in first.split("## Resolved")[0]
    assert "cccccccccccc" not in first.split("## Resolved")[0]


def test_headlines_carry_title_source_date_link_and_never_a_body() -> None:
    item = {**head("Node release"), "summary": "SECRET BODY", "body": "SECRET BODY"}
    seed([], [item, head("Old one", day="2026-10-01")])
    text = digest()
    assert "Node release" in text and ROW.id in text and "2026-11-22" in text
    assert f"https://{ROW.host}/post/1" in text
    assert "SECRET BODY" not in text and "Old one" not in text


def test_untrusted_text_cannot_forge_markdown_structure() -> None:
    evil = "x](http://evil.example) `code` | # Heading > quote ![i](u) <b>hi</b> ‮\x1b[31m"
    seed([alert(summary=evil, name="a|b`c", version="[1]")], [head(evil)])
    text = digest()
    for line in text.splitlines():
        assert "‮" not in line and "\x1b" not in line
    assert not re.search(r"(?<!\\)\]\(http://evil", text)
    link = next(ln for ln in text.splitlines() if "nodejs.org" in ln)
    assert len(re.findall(r"(?<!\\)\[", link)) == 1 and len(re.findall(r"(?<!\\)\]", link)) == 1
    assert len(re.findall(r"(?<!\\)\(", link)) == 2  # the real target, and the source note
    assert not re.search(r"(?<![\\`])`code`", text)
    assert "<b>" not in text and "![" not in text.replace("\\!", "")
    assert not any(ln.startswith(("# Heading", "> quote", "|")) for ln in text.splitlines())


def test_a_link_outside_the_allow_list_is_dropped() -> None:
    seed([], [{"title": "Bad", "link": "https://evil.example/x", "date": "2026-11-22"}])
    text = digest()
    assert "evil.example" not in text and "Bad" not in text


def test_out_writes_a_0600_file_atomically_and_refuses_a_directory(tmp_path: Path) -> None:
    seed([alert()])
    target = tmp_path / "brief.md"
    digest("--out", str(target))
    assert target.read_text() == digest()
    assert stat.S_IMODE(target.stat().st_mode) == 0o600
    assert not list(tmp_path.glob("*.tmp"))
    digest("--out", str(tmp_path), code=2)
    assert target.read_text().startswith("# ")


def test_json_is_the_same_data_as_the_markdown() -> None:
    seed([alert()], [head("H")])
    data = json.loads(digest("--json"))
    assert data["v"] == 1 and data["counts"]["alerts"] == 1 and data["counts"]["projects"] == 1
    assert data["alerts"][0]["id"] == "aaaaaaaaaaaa" and data["headlines"][0]["title"] == "H"
    assert data["last_update"]["at"] and data["stale"]


def test_no_network_is_used(monkeypatch: pytest.MonkeyPatch) -> None:
    seed([alert()])

    def boom(*_a: object, **_k: object) -> None:
        raise AssertionError("network")

    monkeypatch.setattr("assay.alerts.feeds.default_http", boom)
    digest()


def test_list_news_takes_since() -> None:
    seed([], [head("New", day="2026-11-22"), head("Old", day="2026-10-01", path="/2")])
    out = CLI.invoke(app, ["alerts", "list", "--type", "news", "--since", "2026-11-01", "--json"])
    assert out.exit_code == 0
    assert [i["title"] for i in json.loads(out.stdout)["news"]] == ["New"]
    bad = CLI.invoke(app, ["alerts", "list", "--type", "news", "--since", "soon"])
    assert bad.exit_code == 2


def test_bare_urls_hosts_and_emails_in_untrusted_text_cannot_autolink() -> None:
    """GFM turns `http://x`, `https://x`, `www.x` and a bare email into links on its own."""
    from assay.alerts import digest as dg

    forms = [
        "http://evil.example/p",
        "https://evil.example/p?q=1",
        "www.evil.example",
        "ftp://evil.example/f",
        "mallory@evil.example",
        "HTTP://EVIL.EXAMPLE",
    ]
    for form in forms:
        out = dg.esc(f"see {form} now, id GHSA-x84v-xcm2-53pg on 2026-11-22")
        assert f"`{form}`" in out, out
        bare = out.replace(f"`{form}`", "")
        assert form not in bare
        assert "GHSA-x84v-xcm2-53pg" in out.replace("\\", "") and "2026-11-22" in out
    seed([alert(summary="go to http://evil.example/p or www.x or a@b.example")])
    text = digest()
    stripped = re.sub(r"`[^`]*`", "", text)
    assert not re.search(r"(?i)https?://evil|www\.x|a@b", stripped)
    assert "`http://evil.example/p`" in text
