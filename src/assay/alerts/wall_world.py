"""The "world" part of the NOC wall payload (alert-panel S7, AD-294): headlines from the stored news
files plus the stored CISA KEV and OSV records. Read-only, no network, no fetch: the same store
calls `alerts list` and `alerts affected` make. Every id is validated and every text goes through
`intel.text.clean`. The caps are the server's, so a "+N more" is a count of what was left out."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from assay.alerts import feeds, news, products, refresh
from assay.alerts import sources as catalogue
from assay.intel.ids import kind_of, normalize
from assay.intel.jsonread import loads
from assay.intel.store import Store
from assay.intel.text import clean
from assay.supply_chain import osv

PER_GROUP = 4
MAX_GROUPS = 6
STORED_MIN = 2  # stored KEV or OSV entries a group keeps even when headlines could fill it
MAX_STORED = 40
GROUP_ORDER = ("software", "servers", "packages", "exploited", "government", "community")
_ID_KINDS = ("cve", "ghsa", "mal", "osv")


def _item(
    group: str, source: str, title: str, date: str, prods: list[str], hits: list[str]
) -> dict:
    return {
        "group": group,
        "source": source,
        "title": title,
        "date": date,
        "products": prods,
        "matches": hits,
    }


def kev_items(
    store: Store, snaps: list[Mapping[str, Any]], refs: Mapping[str, str]
) -> list[dict[str, Any]]:
    """The stored KEV additions, newest first, as feed items of the `exploited` group."""
    raw = store.read_source("kev")
    if raw is None:
        return []
    try:
        data = loads(raw)
    except ValueError:
        return []
    out = []
    for row in (data.get("vulnerabilities") if isinstance(data, dict) else None) or []:
        if not isinstance(row, dict):
            continue
        cve = normalize(row.get("cveID"))
        added = row.get("dateAdded")
        if not cve or kind_of(cve) != "cve" or not isinstance(added, str) or len(added) != 10:
            continue
        said = clean(row.get("vulnerabilityName"), news.MAX_TITLE - 20) or ""
        title = clean(f"{cve} {said}".strip(), news.MAX_TITLE) or cve
        prods = products.tag(f"{row.get('vendorProject', '')} {row.get('product', '')}")
        probe = {"products": prods}
        hits = [refs[k] for k in news.matches(probe, list(snaps)) if k in refs]
        out.append(_item("exploited", "CISA KEV", title, clean(added, 20) or "", prods[:5], hits))
    out.sort(key=lambda i: i["date"], reverse=True)
    return out[:MAX_STORED]


def osv_items(
    store: Store, snaps: list[Mapping[str, Any]], refs: Mapping[str, str]
) -> list[dict[str, Any]]:
    """The stored OSV advisories that touch a package of a registered project, newest first, as
    feed items of the `packages` group. The package name is the product; `matches` are the projects
    that list that package."""
    wanted = refresh.wanted_packages(list(snaps))
    users: dict[tuple[str, str], set[str]] = {}
    for snap in snaps:
        key = snap["project"]["key"]
        for dep in snap.get("deps") or []:
            users.setdefault((dep[0], osv.norm_name(dep[0], dep[1])), set()).add(key)
    out = []
    for record in feeds.load_records(store, wanted):
        ident = normalize(record.get("id"))
        if not ident or kind_of(ident) not in _ID_KINDS or record.get("withdrawn"):
            continue
        names: dict[str, str] = {}
        keys: set[str] = set()
        for entry in record.get("affected") or []:
            pkg = entry.get("package") or {} if isinstance(entry, dict) else {}
            eco, name = pkg.get("ecosystem", ""), pkg.get("name", "")
            found = users.get((eco, osv.norm_name(eco, name)))
            if found and isinstance(name, str):
                names[name] = eco
                keys |= found
        if not names:
            continue
        said = clean(record.get("summary"), news.MAX_TITLE - 20) or ""
        stamp = record.get("modified") or record.get("published") or ""
        out.append(
            _item(
                "packages",
                "OSV",
                clean(f"{ident} {said}".strip(), news.MAX_TITLE) or ident,
                clean(str(stamp)[:10], 20) or "",
                [clean(n, 40) or "" for n in sorted(names)][:5],
                sorted(refs[k] for k in keys if k in refs),
            )
        )
    out.sort(key=lambda i: i["date"], reverse=True)
    return out[:MAX_STORED]


def headline(
    item: dict[str, Any], row: catalogue.Source, refs: Mapping[str, str], snaps: list[Any]
) -> dict[str, Any]:
    return _item(
        row.group,
        clean(row.name, 60) or row.id,
        clean(item.get("title"), news.MAX_TITLE) or "",
        clean(item.get("date"), 20) or "",
        [clean(p, 40) or "" for p in item.get("products") or [] if isinstance(p, str)][:5],
        [refs[k] for k in news.matches(item, snaps) if k in refs],
    )


def compose(
    headlines: list[dict[str, Any]], stored: list[dict[str, Any]]
) -> tuple[list[dict[str, Any]], dict[str, int]]:
    """At most PER_GROUP items in each of MAX_GROUPS groups: headlines first, then stored KEV and
    OSV entries (a group keeps STORED_MIN of them when it has them). Returns the items and, per
    group, how many were left out, so the count on the screen is the count of what is missing."""
    by: dict[str, dict[str, list[dict[str, Any]]]] = {}
    for kind, rows in (("news", headlines), ("stored", stored)):
        for i in rows:
            group = i["group"] if i["group"] in GROUP_ORDER else "community"
            by.setdefault(group, {"news": [], "stored": []})[kind].append({**i, "group": group})
    feed: list[dict[str, Any]] = []
    more: dict[str, int] = {}
    shown = [g for g in GROUP_ORDER if g in by][:MAX_GROUPS]
    for g in shown:
        news_rows, stored_rows = by[g]["news"], by[g]["stored"]
        take_stored = min(len(stored_rows), max(STORED_MIN, PER_GROUP - len(news_rows)), PER_GROUP)
        chosen = news_rows[: PER_GROUP - take_stored] + stored_rows[:take_stored]
        feed += chosen
        left = len(news_rows) + len(stored_rows) - len(chosen)
        if left:
            more[g] = left
    return feed, more
