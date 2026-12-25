"""alert-panel S6: news parsing and fetching (criteria 41-43, 52-54), on recorded feeds."""

from __future__ import annotations

import ast
from collections.abc import Mapping
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from assay.alerts import news, sources
from assay.intel.store import Store
from assay.supply_chain.http import HttpError, Response
from tests.alerts_support import NOW

FEEDS = Path(__file__).parent / "fixtures" / "alerts" / "feeds"
SRC = Path(__file__).parent.parent / "src" / "assay"
NODE = sources.BY_ID["nodejs-security"]


def body(name: str) -> bytes:
    return next(FEEDS.glob(f"{name}.*")).read_bytes()


@pytest.mark.parametrize("sid", sorted(p.stem for p in FEEDS.iterdir()))
def test_every_recorded_feed_parses_to_titles_links_and_dates(sid: str) -> None:
    items = news.parse(
        body(sid), sources.BY_ID[sid].__class__(**{**vars(sources.BY_ID[sid]), "keywords": ()})
    )
    assert 1 <= len(items) <= 3
    for item in items:
        assert set(item) == {"title", "link", "date", "products"}
        assert item["title"] and len(item["title"]) <= 200
        assert item["link"].startswith("https://")
    assert any(i["date"] for i in items)


def test_node_feed_values() -> None:
    items = news.parse(body("nodejs-security"), NODE)
    assert items[0]["link"].startswith("https://nodejs.org/")
    assert items[0]["products"] == ["node"]
    assert items[0]["date"].endswith("T00:00:00Z")


def test_the_keyword_filter_applies_to_general_feeds() -> None:
    go = sources.BY_ID["go-blog"]
    raw = news.parse_xml(body("go-blog"))
    kept = news.keep(raw, go)
    assert len(kept) < len(raw) or all(
        "security" in i["title"].lower()
        or "vulnerab" in i["title"].lower()
        or "cve" in i["title"].lower()
        for i in kept
    )


def test_a_doctype_or_entity_is_refused() -> None:
    evil = (
        b'<?xml version="1.0"?><!DOCTYPE rss [<!ENTITY x "boom">]>'
        b"<rss><channel><item><title>&x;</title></item></channel></rss>"
    )
    with pytest.raises(news.NewsError, match="DTD"):
        news.parse_xml(evil)
    with pytest.raises(news.NewsError, match="DTD"):
        news.parse_xml(b'<!DOCTYPE rss SYSTEM "http://evil/x.dtd"><rss/>')


def test_not_a_feed_and_not_xml_and_empty() -> None:
    with pytest.raises(news.NewsError):
        news.parse_xml(b"<html><body>hi</body></html>")
    with pytest.raises(news.NewsError):
        news.parse_xml(b"<rss><channel><item>")
    with pytest.raises(news.NewsError, match="no items"):
        news.parse(
            b'<?xml version="1.0"?><feed xmlns="http://www.w3.org/2005/Atom"><updated>2026-11-20T00:00:00Z</updated></feed>',
            NODE,
        )


def rss(*items: str) -> bytes:
    return (
        "<rss><channel>" + "".join(f"<item>{i}</item>" for i in items) + "</channel></rss>"
    ).encode()


def test_only_title_link_and_date_are_kept_never_the_body() -> None:
    xml = rss(
        "<title>Node.js 22.1 fixes CVE-2026-1</title><link>https://nodejs.org/en/blog/x</link>"
        "<description>SECRET BODY &lt;script&gt;</description>"
        "<pubDate>Wed, 11 Nov 2026 10:00:00 GMT</pubDate>"
    )
    (item,) = news.parse(xml, NODE)
    assert item == {
        "title": "Node.js 22.1 fixes CVE-2026-1",
        "link": "https://nodejs.org/en/blog/x",
        "date": "2026-11-11T10:00:00Z",
        "products": ["node"],
    }
    assert "SECRET" not in repr(item)


def test_title_is_cut_and_cleaned_of_control_and_bidi() -> None:
    long = "A" * 300
    xml = rss(f"<title>x\u202e\tevil\u200b {long}</title><link>https://nodejs.org/a</link>")
    (item,) = news.parse(xml, NODE)
    assert len(item["title"]) == 200
    assert "‮" not in item["title"] and "\t" not in item["title"] and "​" not in item["title"]


@pytest.mark.parametrize(
    "link",
    [
        "http://nodejs.org/a",
        "javascript:alert(1)",
        "https://evil.example/a",
        "https://nodejs.org.evil.example/a",
        "https://user:pw@nodejs.org/a",
        "https://nodejs.org:8443/a",
        "https://nodejs.org/a b",
        "https://nodejs.org/a\x9bb",
        "https://nodejs.org/a\u202eb",
        "https://nodejs.org/a\u200bb",
        "https://nodejs.org/a\u2066b",
        "https://nodejs.org/\u00e9",
        "https://nodejs.org/a%00b",
        "https://nodejs.org/a%0d%0ab",
        "https://nodejs.org/a%7fb",
        "https://nodejs.org/a%C2%9Bb",
        "https://nodejs.org/a%E2%80%AEb",
        "https://nodejs.org/a%E2%80%8Bb",
        "//nodejs.org/a",
        "",
        "https://nodejs.org/" + "a" * 600,
    ],
)
def test_a_bad_link_drops_the_item(link: str) -> None:
    xml = rss(f"<title>t</title><link>{link}</link>")
    assert news.parse(xml, NODE) == []


def test_date_is_parsed_or_dropped() -> None:
    xml = rss("<title>t</title><link>https://nodejs.org/a</link><pubDate>last tuesday</pubDate>")
    assert news.parse(xml, NODE)[0]["date"] is None
    assert news.parse_date("2026-11-21 17:52:10.0") == "2026-11-21T17:52:10Z"
    assert news.parse_date("2026-04-23T17:38:00.001-04:00") == "2026-04-23T21:38:00Z"
    assert news.parse_date("Fri, 20 Nov 2026 07:00:00 -0600") == "2026-11-20T13:00:00Z"
    assert news.parse_date("1969-01-01") is None


def test_a_date_in_the_future_becomes_now() -> None:
    now = datetime(2026, 11, 23, 10, 0, 0, tzinfo=UTC)
    assert news.parse_date("2026-11-24T09:00:00Z", now) == "2026-11-24T09:00:00Z"  # within a day
    assert news.parse_date("2026-11-30T09:00:00Z", now) == "2026-11-23T10:00:00Z"
    assert news.parse_date("2099-01-01", now) == "2026-11-23T10:00:00Z"
    xml = rss("<title>t</title><link>https://nodejs.org/a</link><pubDate>2090-01-01</pubDate>")
    assert news.parse(xml, NODE, now)[0]["date"] == "2026-11-23T10:00:00Z"


def test_at_most_fifty_items() -> None:
    xml = rss(*[f"<title>t{i}</title><link>https://nodejs.org/{i}</link>" for i in range(80)])
    assert len(news.parse(xml, NODE)) == 50


def test_atom_nested_source_title_and_alternate_link() -> None:
    xml = (
        b'<feed xmlns="http://www.w3.org/2005/Atom"><entry><title>Real</title>'
        b"<source><title>Other</title></source>"
        b'<link rel="self" href="https://nodejs.org/self"/><link rel="alternate" href="https://nodejs.org/alt"/>'
        b"<updated>2026-11-01T00:00:00Z</updated><content>BODY</content></entry></feed>"
    )
    (item,) = news.parse(xml, NODE)
    assert item["title"] == "Real" and item["link"] == "https://nodejs.org/alt"


def test_hacker_news_links_to_the_discussion_not_the_story() -> None:
    hn = sources.BY_ID["hackernews"]
    raw = news.parse_hn(body("hackernews"))
    assert all(r["link"].startswith("https://news.ycombinator.com/item?id=") for r in raw)
    assert news.keep([{"title": "Weekly puzzle", "link": raw[0]["link"], "date": ""}], hn) == []


def test_products_of_items_match_projects() -> None:
    item = {"products": ["nginx", "openssl"]}
    snaps = [
        {"project": {"key": "a-1"}, "products": [["nginx", "1.27"]]},
        {"project": {"key": "b-2"}, "products": [["python", ""]]},
        {"project": {"key": "c-3"}},
    ]
    assert news.matches(item, snaps) == ["a-1"]
    assert news.matches({"products": []}, snaps) == []


# ---- the fetch -------------------------------------------------------------------------------


class Feed:
    def __init__(self, answer: Response | Exception) -> None:
        self.answer = answer
        self.calls: list[tuple[str, str, dict[str, str]]] = []

    def __call__(
        self, method: str, url: str, data: bytes | None, headers: Mapping[str, str]
    ) -> Response:
        self.calls.append((method, url, dict(headers)))
        if isinstance(self.answer, Exception):
            raise self.answer
        return self.answer


def ok(extra: Mapping[str, str] | None = None) -> Response:
    return Response(200, body("nodejs-security"), {"etag": '"abc"', **(extra or {})})


def test_fetch_stores_items_and_sends_the_constant_agent_and_nothing_else() -> None:
    http, store = Feed(ok()), Store()
    result = news.fetch_source(http, store, NODE, NOW)
    assert result.status == "fetched" and result.items == 3 and result.bytes > 0
    (_, url, headers) = http.calls[0]
    assert url == NODE.url
    assert headers == {"Accept": "*/*", "User-Agent": "assay-alerts"}
    state = news.read_state(store, NODE.id)
    assert state and state["etag"] == '"abc"' and len(state["items"]) == 3
    assert [i["source"] for i in news.load(store, [NODE])] == [NODE.id] * 3


def test_once_an_hour_unless_forced_and_conditional_after() -> None:
    store = Store()
    news.fetch_source(
        Feed(ok({"last-modified": "Wed, 11 Nov 2026 00:00:00 GMT"})), store, NODE, NOW
    )
    again = Feed(ok())
    assert news.fetch_source(again, store, NODE, NOW + timedelta(minutes=59)).status == "fresh"
    assert again.calls == []
    later = Feed(Response(304, b""))
    result = news.fetch_source(later, store, NODE, NOW + timedelta(hours=2))
    assert result.status == "not-modified" and result.items == 3
    headers = later.calls[0][2]
    assert headers["If-None-Match"] == '"abc"'
    assert headers["If-Modified-Since"] == "Wed, 11 Nov 2026 00:00:00 GMT"
    forced = Feed(ok())
    assert (
        news.fetch_source(forced, store, NODE, NOW + timedelta(minutes=5), force=True).status
        == "fetched"
    )


@pytest.mark.parametrize(
    "answer",
    [
        Response(500, b"oops"),
        Response(200, b"<html>no</html>"),
        Response(200, b"x" * (1024 * 1024 + 1)),
        Response(200, b"<!DOCTYPE rss [<!ENTITY a 'b'>]><rss/>"),
        HttpError("timed out"),
    ],
)
def test_a_failing_source_keeps_its_previous_items(answer: Response | Exception) -> None:
    store = Store()
    news.fetch_source(Feed(ok()), store, NODE, NOW)
    result = news.fetch_source(Feed(answer), store, NODE, NOW + timedelta(days=1))
    assert result.status == "failed" and result.error.startswith("news nodejs-security:")
    assert len(news.read_state(store, NODE.id)["items"]) == 3  # type: ignore[index]


def test_a_redirect_to_another_host_or_port_is_refused_by_the_real_handler() -> None:
    """The first version of this test fed an `http://` URL to a fake `Feed`, which never reached
    a redirect. This one drives `_HttpsOnlyRedirect`, the handler `Http` installs, with the
    feed's own host list."""
    import urllib.request

    from assay.supply_chain import http as http_mod

    handler = http_mod._HttpsOnlyRedirect()
    req = urllib.request.Request(NODE.url)
    token = http_mod.ALLOWED_HOSTS.set(NODE.link_hosts)
    try:
        for target, why in (
            ("https://evil.example/a", "not an official source"),
            ("https://nodejs.org.evil.example/a", "not an official source"),
            ("https://nodejs.org:8443/a", "not the https port"),
            ("http://nodejs.org/a", "non-https"),
        ):
            with pytest.raises(HttpError, match=why):
                handler.redirect_request(req, None, 302, "Found", {}, target)
        again = handler.redirect_request(req, None, 302, "Found", {}, "https://nodejs.org/b")
        assert again is not None and again.full_url == "https://nodejs.org/b"
    finally:
        http_mod.ALLOWED_HOSTS.reset(token)


def test_a_refused_redirect_fails_the_source_and_keeps_its_items() -> None:
    store = Store()
    news.fetch_source(Feed(ok()), store, NODE, NOW)
    refused = HttpError("refusing redirect to evil.example: not an official source")
    result = news.fetch_source(Feed(refused), store, NODE, NOW + timedelta(days=1))
    assert result.status == "failed" and "not an official source" in result.error
    assert len(news.read_state(store, NODE.id)["items"]) == 3  # type: ignore[index]


# ---- criterion 43: no news item reaches a prompt ---------------------------------------------


def imported_names(source: str, package: str) -> set[str]:
    """Every module name `source` can import, as absolute names. `package` is the package of the
    file (`assay` for `assay/cli.py`, `assay.web` for `assay/web/app.py`). Covers `import x`,
    `from x import y` (as `x` and `x.y`), relative forms (`from ..alerts import news`) and the
    string forms `importlib.import_module("x")`, `import_module("x")` and `__import__("x")`
    (a relative string is resolved against `package`)."""

    def resolve(level: int, name: str) -> str:
        parts = package.split(".")
        parts = parts[: len(parts) - (level - 1)] if level else []
        return ".".join([*parts, name] if name else parts)

    found: set[str] = set()
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Import):
            found |= {a.name for a in node.names}
        elif isinstance(node, ast.ImportFrom):
            base = resolve(node.level, node.module or "") if node.level else node.module or ""
            found.add(base)
            found |= {f"{base}.{a.name}" for a in node.names}
        elif isinstance(node, ast.Call) and node.args:
            func = node.func
            called = func.attr if isinstance(func, ast.Attribute) else getattr(func, "id", "")
            first = node.args[0]
            if called in ("import_module", "__import__") and isinstance(first, ast.Constant):
                name = first.value if isinstance(first.value, str) else ""
                dots = len(name) - len(name.lstrip("."))
                found.add(resolve(dots, name.lstrip(".")) if dots else name)
    return found


def imports_of(path: Path) -> set[str]:
    parts = list(path.relative_to(SRC.parent).with_suffix("").parts)
    package = ".".join(parts if parts[-1] == "__init__" and parts.pop() else parts[:-1])
    return imported_names(path.read_text(), package)


# every module that may import `assay.alerts`; anything else must not (criterion 43)
ALERTS_IMPORTERS = {
    "cli_alerts.py",
    "cli_projects.py",
    "cli.py",
    "outdated.py",  # offline cached EOL summary
    "scan.py",  # the capture hook
    "mcp_server.py",
    "web/routes_alerts.py",
}


def test_the_import_walk_sees_relative_and_string_imports() -> None:
    src = (
        "from ..alerts import news\n"
        "from .alerts.news import parse\n"
        "import importlib\n"
        'importlib.import_module("assay.alerts.news")\n'
        '__import__("assay.alerts.refresh")\n'
        'x = import_module(".alerts.eol")\n'
    )
    got = imported_names(src, "assay.web")
    assert {"assay.alerts", "assay.alerts.news", "assay.alerts.refresh"} <= got
    assert "assay.web.alerts.news" in got and "assay.web.alerts.eol" in got
    assert imported_names("from assay import alerts\n", "assay.x") >= {"assay.alerts"}
    assert imported_names("from . import alerts\n", "assay") >= {"assay.alerts"}
    assert imported_names("from .alerts import news\n", "assay") >= {"assay.alerts.news"}
    assert imported_names("import assay.alerts.news as n\n", "assay") >= {"assay.alerts.news"}


def test_only_the_allow_listed_modules_import_the_alerts_package() -> None:
    offenders = []
    for path in SRC.rglob("*.py"):
        rel = str(path.relative_to(SRC))
        if rel.startswith("alerts/") or rel in ALERTS_IMPORTERS:
            continue
        if any(i == "assay.alerts" or i.startswith("assay.alerts.") for i in imports_of(path)):
            offenders.append(rel)
    assert offenders == []


def test_no_prompt_builder_imports_the_alerts_package() -> None:
    for folder in ("hunt", "memory", "chat", "grounding", "noise"):
        for path in (SRC / folder).rglob("*.py"):
            assert not any(i.startswith("assay.alerts") for i in imports_of(path)), path
    for name in ("preset_prompt.py", "mcp_server.py", "pr_comment.py", "pr_review.py"):
        assert not any(i.startswith("assay.alerts.news") for i in imports_of(SRC / name)), name


def test_only_the_alerts_package_and_its_cli_import_the_news_module() -> None:
    users = {
        str(p.relative_to(SRC))
        for p in SRC.rglob("*.py")
        if any(i in ("assay.alerts.news", "assay.alerts.refresh") for i in imports_of(p))
    }
    assert users <= {
        "alerts/refresh.py",
        "alerts/eol.py",
        "alerts/views.py",
        "alerts/wall.py",  # the wall payload lists the stored headlines (S7)
        "alerts/wall_world.py",  # the wall's world feed reads the stored headlines (S7)
        "cli_alerts.py",
    }
