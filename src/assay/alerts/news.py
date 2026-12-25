"""Headlines of the news sources (S6, criteria 41-42, 52-53, AD-267): RSS 2.0, RSS 1.0 (RDF), Atom
and two JSON shapes, parsed with expat handlers that refuse a doctype and any entity (the AD-122
pattern of `intel.cwe`). From an item only the title (200 characters, control and bidirectional
characters removed), the link (https, on a host of the source) and the date are kept: never the
body or summary. Nothing here reaches a prompt (`tests/test_alerts_news.py` proves the imports).

The parsers are pure; `fetch` does the one conditional GET of a source (no cookie, no token, the
constant `assay-alerts` agent, at most once an hour unless forced) and keeps the previous items
when the source fails."""

from __future__ import annotations

import json
import re
import unicodedata
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import UTC, date, datetime, timedelta
from email.utils import parsedate_to_datetime
from typing import Any
from urllib.parse import urlsplit
from xml.parsers import expat

from assay.alerts import products
from assay.alerts.sources import USER_AGENT, Source
from assay.intel import fetch
from assay.intel.jsonread import loads
from assay.intel.store import Store
from assay.intel.text import clean
from assay.supply_chain.http import Http

MAX_ITEMS = 50
MAX_TITLE = 200
MAX_LINK = 500
MAX_FIELD = 2000
MIN_INTERVAL = timedelta(hours=1)
_TITLE_TAGS = ("title",)
_LINK_TAGS = ("link",)
_DATE_TAGS = ("pubDate", "published", "date", "updated")  # in order of preference
_ITEM_TAGS = ("item", "entry")
_ROOTS = ("rss", "feed", "RDF")
_ID = re.compile(r"CVE-\d{4}-\d{4,10}")


class NewsError(ValueError):
    """The answer is not a usable feed; the message is one line with no URL."""


def file_name(source_id: str) -> str:
    return f"news-{source_id}.json"


def _refuse(*_args: object) -> None:
    raise NewsError("feed has a DTD or an entity declaration")


def _local(tag: str) -> str:
    return tag.rsplit(":", 1)[-1]


def parse_xml(body: bytes) -> list[dict[str, str]]:
    """`[{title, link, date}]` (raw strings, at most 50) of an RSS, RDF or Atom document."""
    items: list[dict[str, str]] = []
    state: dict[str, Any] = {"depth": 0, "item": 0, "root": None, "cur": None, "field": None}
    buffer: list[str] = []

    def start(tag: str, attrs: dict[str, str]) -> None:
        state["depth"] += 1
        name = _local(tag)
        if state["depth"] == 1:
            state["root"] = name
            if name not in _ROOTS:
                raise NewsError("document is not an RSS, RDF or Atom feed")
            return
        if state["cur"] is None:
            if name in _ITEM_TAGS and len(items) < MAX_ITEMS:
                state["cur"] = {}
                state["item"] = state["depth"]
            return
        if state["depth"] != state["item"] + 1:
            return
        if name in _LINK_TAGS and "href" in attrs:
            if attrs.get("rel", "alternate") == "alternate" and "link" not in state["cur"]:
                state["cur"]["link"] = attrs["href"][:MAX_FIELD]
            return
        if name in _TITLE_TAGS + _LINK_TAGS + _DATE_TAGS:
            state["field"] = (name, state["depth"])
            buffer.clear()

    def end(tag: str) -> None:
        name = _local(tag)
        field_ = state["field"]
        if field_ and field_[1] == state["depth"]:
            text = "".join(buffer).strip()
            cur = state["cur"]
            if name in _TITLE_TAGS:
                cur.setdefault("title", text)
            elif name in _LINK_TAGS:
                cur.setdefault("link", text)
            else:
                cur.setdefault(f"date:{name}", text)
            state["field"] = None
        if state["cur"] is not None and state["depth"] == state["item"]:
            cur = state["cur"]
            date_text = next((cur[f"date:{d}"] for d in _DATE_TAGS if f"date:{d}" in cur), "")
            items.append(
                {"title": cur.get("title", ""), "link": cur.get("link", ""), "date": date_text}
            )
            state["cur"] = None
        state["depth"] -= 1

    def chars(data: str) -> None:
        if state["field"] and sum(map(len, buffer)) < MAX_FIELD:
            buffer.append(data)

    parser = expat.ParserCreate()
    parser.StartDoctypeDeclHandler = _refuse
    parser.EntityDeclHandler = _refuse
    parser.StartElementHandler = start
    parser.EndElementHandler = end
    parser.CharacterDataHandler = chars
    try:
        parser.Parse(body, True)
    except expat.ExpatError as exc:
        raise NewsError(f"document is not valid XML: {expat.ErrorString(exc.code)}") from exc
    if state["root"] is None:
        raise NewsError("document is empty")
    return items


def _json(body: bytes) -> Any:
    try:
        return loads(body)
    except ValueError as exc:
        raise NewsError("answer is not JSON") from exc


def _text(value: object) -> str:
    return value[:MAX_FIELD] if isinstance(value, str) else ""


def _cve_title(row: Mapping[str, Any]) -> str:
    """The Kubernetes feed has no `title`: it carries the CVE id and a one-line `summary`."""
    ident = _text(row.get("id"))
    return f"{ident} {_text(row.get('summary'))}".strip() if _ID.fullmatch(ident) else ""


def parse_jsonfeed(body: bytes) -> list[dict[str, str]]:
    data = _json(body)
    rows = data.get("items") if isinstance(data, dict) else None
    if not isinstance(rows, list):
        raise NewsError("JSON feed has no items array")
    return [
        {
            "title": _text(r.get("title")) or _cve_title(r),
            "link": _text(r.get("url") or r.get("external_url")),
            "date": _text(r.get("date_modified") or r.get("date_published")),
        }
        for r in rows[:MAX_ITEMS]
        if isinstance(r, dict)
    ]


def parse_hn(body: bytes) -> list[dict[str, str]]:
    """Algolia's Hacker News search: the link is the discussion page, never the story's URL."""
    data = _json(body)
    rows = data.get("hits") if isinstance(data, dict) else None
    if not isinstance(rows, list):
        raise NewsError("answer has no hits array")
    out = []
    for r in rows[:MAX_ITEMS]:
        ident = str(r.get("objectID", "")) if isinstance(r, dict) else ""
        if ident.isdigit() and len(ident) <= 12:
            out.append(
                {
                    "title": _text(r.get("title")),
                    "link": f"https://news.ycombinator.com/item?id={ident}",
                    "date": _text(r.get("created_at")),
                }
            )
    return out


def parse_date(text: str, now: datetime | None = None) -> str | None:
    """`2026-11-22T10:00:00Z` (UTC) from an RFC 822 or ISO 8601 date, else None. A date more than
    a day ahead of `now` is not believed: it becomes `now`, so a feed cannot pin an item on top."""
    text = text.strip()
    if not text or len(text) > 60:
        return None
    stamp: datetime | None = None
    try:
        stamp = parsedate_to_datetime(text)
    except (TypeError, ValueError, IndexError):
        try:
            stamp = datetime.fromisoformat(text)
        except ValueError:
            return None
    if stamp is None:
        return None
    if stamp.tzinfo is None:
        stamp = stamp.replace(tzinfo=UTC)
    stamp = stamp.astimezone(UTC)
    if not 2000 <= stamp.year <= 2100:
        return None
    now = (now or datetime.now(UTC)).astimezone(UTC)
    if stamp > now + timedelta(days=1):
        stamp = now
    return stamp.strftime("%Y-%m-%dT%H:%M:%SZ")


def _hidden_in_escapes(link: str) -> bool:
    """True when a percent-escape decodes to a control, bidi or zero-width character."""
    for run in re.findall(r"(?:%[0-9A-Fa-f]{2})+", link):
        data = bytes(int(h, 16) for h in re.findall(r"%([0-9A-Fa-f]{2})", run))
        for ch in data.decode("utf-8", errors="replace"):
            if unicodedata.category(ch) in ("Cc", "Cf", "Zl", "Zp"):
                return True
    return False


def safe_link(raw: str, hosts: frozenset[str]) -> str | None:
    """The link when it is printable ASCII (RFC 3986 characters only), https, without credentials
    or escaped control characters, and its host is one of the source's; else None."""
    link = raw.strip()
    if not link or len(link) > MAX_LINK or not all(33 <= ord(c) <= 126 for c in link):
        return None
    if _hidden_in_escapes(link):
        return None
    try:
        parts = urlsplit(link)
        port = parts.port
    except ValueError:
        return None
    if parts.scheme != "https" or parts.username or parts.password or port not in (None, 443):
        return None
    return link if (parts.hostname or "") in hosts else None


def keep(
    raw: list[dict[str, str]], source: Source, now: datetime | None = None
) -> list[dict[str, Any]]:
    """The items of a source after the rules of criterion 41: cleaned title, safe link, parsed
    date (dropped when it does not parse), the source's keyword filter, product tags."""
    out: list[dict[str, Any]] = []
    for row in raw:
        title = clean(row.get("title"), MAX_TITLE)
        link = safe_link(row.get("link", ""), source.link_hosts)
        if not title or link is None:
            continue
        if source.keywords and not any(k in title.lower() for k in source.keywords):
            continue
        tags = sorted({*source.products, *products.tag(title)})
        out.append(
            {
                "title": title,
                "link": link,
                "date": parse_date(row.get("date", ""), now),
                "products": tags,
            }
        )
    return out[:MAX_ITEMS]


def parse(body: bytes, source: Source, now: datetime | None = None) -> list[dict[str, Any]]:
    """The kept items of a feed body; `NewsError` when it is not a feed or has no items."""
    if source.variant == "jsonfeed":
        raw = parse_jsonfeed(body)
    elif source.variant == "hn-algolia":
        raw = parse_hn(body)
    else:
        raw = parse_xml(body)
    if not raw:
        raise NewsError("feed has no items")
    return keep(raw, source, now)


# ---- the fetch -------------------------------------------------------------------------------


@dataclass
class Result:
    source: str
    status: str  # "fetched" | "not-modified" | "fresh" | "failed"
    bytes: int = 0
    items: int = 0
    error: str = ""
    notes: list[str] = field(default_factory=list)


def read_state(store: Store, source_id: str) -> dict[str, Any] | None:
    raw = store.read_aux(file_name(source_id))
    if raw is None:
        return None
    try:
        data = json.loads(raw)
    except ValueError:
        return None
    ok = (
        isinstance(data, dict)
        and data.get("id") == source_id
        and isinstance(data.get("items"), list)
    )
    return data if ok else None


def _validators(old: Mapping[str, Any] | None) -> dict[str, str]:
    out: dict[str, str] = {}
    if old:
        for key, header in (("etag", "If-None-Match"), ("last_modified", "If-Modified-Since")):
            value = old.get(key)
            if isinstance(value, str) and value and len(value) < 200 and value.isprintable():
                out[header] = value
    return out


def fetch_source(
    http: Http, store: Store, source: Source, now: datetime, force: bool = False
) -> Result:
    """One conditional GET of one source. A failure leaves the previous items in place."""
    old = read_state(store, source.id)
    if old and not force:
        try:
            last = datetime.fromisoformat(str(old.get("fetched")))
        except ValueError:
            last = None
        if last is not None and timedelta(0) <= now - last < MIN_INTERVAL:
            return Result(source.id, "fresh", items=len(old["items"]))
    try:
        answer = fetch.get(
            http,
            "news",
            source.url,
            hosts=frozenset({source.host}),
            cap=source.size_cap,
            user_agent=USER_AGENT,
            extra=_validators(old),
        )
        if answer.status == 304 and old:
            new = {**old, "fetched": now.isoformat(timespec="seconds")}
            store.put_aux(
                file_name(source.id), json.dumps(new, separators=(",", ":")).encode(), now.date()
            )
            return Result(source.id, "not-modified", 0, len(old["items"]))
        if answer.status != 200:
            raise NewsError(f"HTTP {answer.status}")
        items = parse(answer.body, source, now)
        state = {
            "v": 1,
            "id": source.id,
            "fetched": now.isoformat(timespec="seconds"),
            "etag": answer.headers.get("etag", ""),
            "last_modified": answer.headers.get("last-modified", ""),
            "items": items,
        }
        store.put_aux(
            file_name(source.id), json.dumps(state, separators=(",", ":")).encode(), now.date()
        )
        return Result(source.id, "fetched", len(answer.body), len(items))
    except (NewsError, fetch.FetchError) as exc:
        return Result(source.id, "failed", error=f"news {source.id}: {exc}")
    except OSError as exc:
        return Result(
            source.id, "failed", error=f"news {source.id}: cannot write the cache: {exc.strerror}"
        )
    except (RecursionError, TypeError, ValueError, MemoryError, KeyError, AttributeError) as exc:
        return Result(
            source.id, "failed", error=f"news {source.id}: unexpected data ({type(exc).__name__})"
        )


def load(store: Store, rows: list[Source]) -> list[dict[str, Any]]:
    """The stored items of the given sources, newest first (an undated item last)."""
    out: list[dict[str, Any]] = []
    for source in rows:
        state = read_state(store, source.id)
        for item in (state or {}).get("items", []):
            if isinstance(item, dict) and isinstance(item.get("title"), str):
                out.append({**item, "source": source.id, "group": source.group})
    out.sort(key=lambda i: (i.get("date") or "", i["source"]), reverse=True)
    return out


def matches(item: Mapping[str, Any], snapshots: list[Mapping[str, Any]]) -> list[str]:
    """Project keys whose products intersect the item's (criterion 55)."""
    wanted = set(item.get("products") or [])
    if not wanted:
        return []
    return sorted(s["project"]["key"] for s in snapshots if wanted & products.names_of(s))


def newest(items: list[dict[str, Any]]) -> date | None:
    stamps = [i["date"][:10] for i in items if i.get("date")]
    return date.fromisoformat(max(stamps)) if stamps else None
