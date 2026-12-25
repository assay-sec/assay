"""End-of-life alerts (S6, criterion 56, AD-266): a product version in a project snapshot whose
cycle is past its end-of-life date, or within 60 days of it, in the endoflife.date data.

Only products found in snapshots are looked up, one GET each (`/api/v1/products/<slug>`, the name
of a public product and nothing else), cached for a day. The alert id is a pure function of
project, product, version and cycle, so it is stable; it resolves when the snapshot's version
changes or the product goes."""

from __future__ import annotations

import json
import re
from collections.abc import Iterable, Mapping
from datetime import date, datetime, timedelta
from typing import Any

from assay.alerts import match, news
from assay.alerts.sources import USER_AGENT
from assay.intel import fetch
from assay.intel.jsonread import loads
from assay.intel.store import Store
from assay.supply_chain.http import Http

URL = "https://endoflife.date/api/v1/products/"
HOSTS = frozenset({"endoflife.date"})
CAP = 1024 * 1024
WINDOW_DAYS = 60
MAX_AGE = timedelta(hours=24)
# our product name -> endoflife.date product; a product not listed has no EOL lookup
SLUGS = {
    "node": "nodejs",
    "python": "python",
    "go": "go",
    "ruby": "ruby",
    "rails": "rails",
    "django": "django",
    "php": "php",
    "postgresql": "postgresql",
    "mysql": "mysql",
    "mariadb": "mariadb",
    "mongodb": "mongodb",
    "redis": "redis",
    "rabbitmq": "rabbitmq",
    "elasticsearch": "elasticsearch",
    "nginx": "nginx",
    "kubernetes": "kubernetes",
    "haproxy": "haproxy",
    "traefik": "traefik",
    "terraform": "terraform",
    "linux-kernel": "linux",
    "spring": "spring-boot",
    "react": "react",
    "nextjs": "nextjs",
    "angular": "angular",
    "vue": "vue",
    "laravel": "laravel",
    "wordpress": "wordpress",
    "jenkins": "jenkins",
    "grafana": "grafana",
    "ansible": "ansible",
    "openssl": "openssl",
    "curl": "curl",
    "apache-httpd": "apache-http-server",
    "dotnet": "dotnet",
    "java": "oracle-jdk",
    "rust": "rust",
    "docker": "docker-engine",
    "kafka": "apache-kafka",
}
_CYCLE = re.compile(r"[0-9A-Za-z._-]{1,30}")


def file_name(slug: str) -> str:
    return f"eol-{slug}.json"


def wanted(snapshots: list[Mapping[str, Any]]) -> dict[str, set[str]]:
    """`{product: versions}` of the snapshots, for products with an EOL lookup and a version."""
    out: dict[str, set[str]] = {}
    for snap in snapshots:
        for entry in snap.get("products") or []:
            if (
                isinstance(entry, list)
                and len(entry) == 2
                and entry[0] in SLUGS
                and isinstance(entry[1], str)
                and entry[1]
            ):
                out.setdefault(entry[0], set()).add(entry[1])
    return out


def trim(body: bytes) -> list[dict[str, Any]]:
    """The cycles of an endoflife.date answer: name, end-of-life date, is-EOL flag."""
    data = loads(body)
    releases = (data.get("result") or {}).get("releases") if isinstance(data, dict) else None
    if not isinstance(releases, list):
        raise ValueError("answer has no releases")
    out = []
    for row in releases[:500]:
        if not isinstance(row, dict) or not isinstance(row.get("name"), str):
            continue
        if not _CYCLE.fullmatch(row["name"]):
            continue
        eol = row.get("eolFrom")
        out.append(
            {
                "name": row["name"],
                "eol": eol if isinstance(eol, str) and _date(eol) else None,
                "is_eol": row.get("isEol") is True,
            }
        )
    return out


def _date(text: str) -> date | None:
    try:
        return date.fromisoformat(text)
    except ValueError:
        return None


def read(store: Store, slug: str) -> dict[str, Any] | None:
    raw = store.read_aux(file_name(slug))
    try:
        data = json.loads(raw) if raw else None
    except ValueError:
        return None
    ok = (
        isinstance(data, dict) and data.get("slug") == slug and isinstance(data.get("cycles"), list)
    )
    return data if ok else None


def fetch_all(
    http: Http,
    store: Store,
    products: Mapping[str, Any],
    now: datetime,
    force: bool = False,
) -> tuple[list[news.Result], list[str]]:
    """One result per product looked up, and the products with no data (a 404 is a fact)."""
    results: list[news.Result] = []
    unknown: list[str] = []
    for product in sorted(products):
        slug = SLUGS[product]
        old = read(store, slug)
        if old and not force:
            try:
                last = datetime.fromisoformat(str(old.get("fetched")))
            except ValueError:
                last = None
            if last is not None and timedelta(0) <= now - last < MAX_AGE:
                results.append(news.Result(f"eol-{slug}", "fresh", items=len(old["cycles"])))
                continue
        name = f"eol {product}"
        try:
            answer = fetch.get(http, "eol", URL + slug, hosts=HOSTS, cap=CAP, user_agent=USER_AGENT)
            if answer.status == 404:
                unknown.append(product)
                continue
            if answer.status != 200:
                raise ValueError(f"HTTP {answer.status}")
            cycles = trim(answer.body)
            state = {
                "v": 1,
                "slug": slug,
                "fetched": now.isoformat(timespec="seconds"),
                "cycles": cycles,
            }
            store.put_aux(
                file_name(slug), json.dumps(state, separators=(",", ":")).encode(), now.date()
            )
            results.append(news.Result(f"eol-{slug}", "fetched", len(answer.body), len(cycles)))
        except (fetch.FetchError, ValueError) as exc:
            results.append(news.Result(f"eol-{slug}", "failed", error=f"{name}: {exc}"))
        except OSError as exc:
            results.append(news.Result(f"eol-{slug}", "failed", error=f"{name}: {exc.strerror}"))
    return results, unknown


def cycle_of(version: str, cycles: list[dict[str, Any]]) -> dict[str, Any] | None:
    """The longest cycle name that `version` equals or starts with followed by a dot."""
    best = None
    for cycle in cycles:
        name = cycle["name"]
        longer = best is None or len(name) > len(best["name"])
        if longer and (version == name or version.startswith(name + ".")):
            best = cycle
    return best


def status_of(cycle: Mapping[str, Any], today: date) -> tuple[str, date] | None:
    """`("past", date)` or `("soon", date)` when the cycle is over or ends within 60 days."""
    day = _date(cycle["eol"]) if cycle.get("eol") else None
    if day is None:
        return ("past", today) if cycle.get("is_eol") is True else None
    if day <= today:
        return "past", day
    if day - today <= timedelta(days=WINDOW_DAYS):
        return "soon", day
    return None


def _alert(
    key: str, product: str, version: str, cycle: str, kind: str, day: date, now: datetime
) -> dict[str, Any]:
    verb = "reached end of life on" if kind == "past" else "reaches end of life on"
    stamp = now.isoformat(timespec="seconds")
    return {
        "id": match.alert_id(key, "product", product, version, f"eol-{cycle}", "eol"),
        "type": "eol",
        "state": "new",
        "project": key,
        "ecosystem": "product",
        "name": product,
        "version": version,
        "advisory": f"eol:{product}:{cycle}",
        "ids": [],
        "scope": "p",
        "direct": "d",
        "severity": "medium" if kind == "past" else "low",
        "summary": f"{product} {cycle} {verb} {day.isoformat()}",
        "eol": {"cycle": cycle, "date": day.isoformat()},
        "created": stamp,
        "modified": stamp,
    }


def evaluate(
    snapshots: list[Mapping[str, Any]],
    data: Mapping[str, list[dict[str, Any]]],
    existing: Mapping[str, list[dict[str, Any]]],
    now: datetime,
) -> match.Evaluation:
    """The `eol` alerts of every project after this update. `data` is `{slug: cycles}`; a product
    with no data keeps its alerts as they are."""
    out = match.Evaluation()
    today = now.date()
    for snap in snapshots:
        key = snap["project"]["key"]
        desired: dict[str, dict[str, Any]] = {}
        present: dict[str, set[str]] = {}
        by_cycle: dict[tuple[str, str], list[dict[str, Any]]] = {}
        for entry in snap.get("products") or []:
            if not (isinstance(entry, list) and len(entry) == 2 and entry[0] in SLUGS):
                continue
            product, version = entry
            present.setdefault(product, set()).add(version)
            cycles = data.get(SLUGS[product])
            cycle = cycle_of(version, cycles) if cycles and version else None
            found = status_of(cycle, today) if cycle else None
            if cycle and found:
                alert = _alert(key, product, version, cycle["name"], found[0], found[1], now)
                by_cycle.setdefault((product, cycle["name"]), []).append(alert)
        known = {o["id"] for o in existing.get(key, [])}
        for group in by_cycle.values():  # one alert per (project, product, cycle)
            group.sort(key=lambda a: (a["id"] not in known, a["version"]))
            desired[group[0]["id"]] = group[0]
        kept: list[dict[str, Any]] = []
        seen: set[str] = set()
        for old in existing.get(key, []):
            seen.add(old["id"])
            if old["id"] in desired:
                if old["state"] == "resolved":
                    fresh = desired[old["id"]]
                    reopened = {**fresh, "created": old.get("created", fresh["created"])}
                    kept.append(reopened)
                    out.created.append(reopened)
                else:
                    fresh = desired[old["id"]]
                    updated = {**old, "summary": fresh["summary"]}
                    if old.get("severity") != fresh["severity"]:
                        updated["severity"] = fresh["severity"]
                        updated["modified"] = fresh["modified"]
                    kept.append(updated)
                continue
            product = old["name"]
            versions = present.get(product, set())
            has_data = SLUGS.get(product, "") in data
            if old["state"] == "resolved" or (old["version"] in versions and not has_data):
                kept.append(old)
                continue
            reason = (
                "removed"
                if not versions
                else "upgraded"
                if old["version"] not in versions
                else "no_longer_eol"
            )
            done = {
                **old,
                "state": "resolved",
                "resolved_reason": reason,
                "resolved_at": now.isoformat(timespec="seconds"),
            }
            kept.append(done)
            out.resolved.append(done)
        for alert_id, alert in desired.items():
            if alert_id not in seen:
                kept.append(alert)
                out.created.append(alert)
        out.alerts[key] = sorted(kept, key=lambda a: a["id"])
    return out


def check_products(
    entries: Iterable[tuple[str, str]],
    store: Store,
    today: date,
) -> list[dict[str, Any]]:
    """Offline EOL status for `(product, version)` pairs using already-cached endoflife.date data.
    Returns one dict per past/soon cycle, sorted by `(status != 'past', product, version)`."""
    results: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()
    for product, version in sorted(set(entries)):
        slug = SLUGS.get(product)
        if not slug or not version:
            continue
        cached = read(store, slug)
        if not cached:
            continue
        cycle = cycle_of(version, cached["cycles"])
        if not cycle:
            continue
        found = status_of(cycle, today)
        if not found:
            continue
        key = (product, cycle["name"])
        if key in seen:
            continue
        seen.add(key)
        kind, day = found
        results.append(
            {
                "product": product,
                "version": version,
                "cycle": cycle["name"],
                "status": "eol" if kind == "past" else "eol_soon",
                "eol_date": day.isoformat(),
            }
        )
    results.sort(key=lambda r: (r["status"] != "eol", r["product"], r["version"]))
    return results
