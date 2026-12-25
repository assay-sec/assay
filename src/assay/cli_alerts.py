"""`assay alerts update | list | show | dismiss | affected` (AD-089, AD-262, AD-263). Exit 0 done;
2 usage; 3 for `update` when a requested source failed and for `affected` when the cache
cannot answer. `update` is the only command that uses
the network. Every text that came from an advisory goes through `intel.text.clean` and every link
is built from a validated id."""

from __future__ import annotations

import json
import shutil
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import typer

from assay.alerts import (
    digest,
    feeds,
    match,
    news,
    notify,
    refresh,
    source_state,
    status,
    store,
    views,
)
from assay.alerts import sources as catalogue
from assay.alerts.validate import MAX_LABEL
from assay.config import UsageError
from assay.gate import EXIT_USAGE
from assay.globalconfig import global_config_path, load_global
from assay.home import write_private
from assay.intel.store import Store
from assay.intel.text import clean

EXIT_SOURCE_FAILED = 3
alerts_app = typer.Typer(
    add_completion=False,
    no_args_is_help=True,
    help="Public advisories matched against the projects assay scanned (advisory only: nothing "
    "here changes a finding, a severity or a gate). Only `update` uses the network.",
)
NOT_CACHED = (
    "is not in the local advisory data, so this cannot be answered (exit 3). Run `assay alerts "
    "update` to download it. The cache only holds advisories that touch packages of your "
    'registered projects, so "not cached" also covers a valid advisory that hits none of your '
    "packages."
)
STATES = views.STATES


def _fail(message: str) -> typer.Exit:
    print(f"assay: error: {message}", file=sys.stderr)
    return typer.Exit(EXIT_USAGE)


def _now() -> datetime:
    return datetime.now(UTC)


def _emit(payload: dict[str, Any]) -> None:
    print(json.dumps({"v": 1, **payload}, indent=2, ensure_ascii=False))


def _announce(message: str) -> None:
    print(message, file=sys.stderr, flush=True)


def _line(a: dict[str, Any]) -> str:
    fix = f"  fix {a['fixed']}" if a["fixed"] else ""
    dev = " (dev)" if a["scope"] == "development" else ""
    what = f"eol {a['eol']['cycle']} {a['eol']['eol_date']}" if a.get("eol") else a["advisory"]
    return (
        f"{a['id']}  {a['state']:<9} {a['type']:<8} {what:<20} "
        f"{a['name']} {a['version']}{dev}  {a['label']}{fix}"
    )


@alerts_app.command("update")
def update_command(
    source: list[str] | None = typer.Option(
        None,
        "--source",
        help="osv, kev, epss, news, eol, a group (packages, servers, software, exploited, "
        "government, community) or a source id (repeatable). Only sources that are on are "
        "fetched. Default: osv, kev, epss, news, eol.",
    ),
    mode: str | None = typer.Option(
        None,
        "--mode",
        help="local (default: OSV dumps, nothing about a project is sent) or api (sends the "
        "ecosystem, name and version of your public dependencies to api.osv.dev).",
    ),
    force: bool = typer.Option(
        False, "--force", help="Read the OSV dumps again and ignore the one-hour wait."
    ),
    scheduled: bool = typer.Option(
        False,
        "--scheduled",
        hidden=True,
        help="Set by `assay schedule install-alerts`: log the exit code and, when "
        "alerts.notify is on, raise the one desktop notification.",
    ),
    as_json: bool = typer.Option(False, "--json", help="Print the result as JSON."),
) -> None:
    """Fetch the public advisory data and match it against every project. Exit 0 done, 2 usage,
    3 when a requested source failed (the others finish)."""
    code = EXIT_USAGE  # what the log line says if anything other than a clean exit ends it
    try:
        code = _update(source, mode, force, scheduled, as_json)
    except typer.Exit as stop:
        code = stop.exit_code
        raise
    finally:
        if scheduled:
            _announce(f"assay alerts update: exit {code} (scheduled run, not retried)")
    raise typer.Exit(code)


def _update(
    source: list[str] | None, mode: str | None, force: bool, scheduled: bool, as_json: bool
) -> int:
    try:
        cfg = load_global().alerts
    except UsageError as exc:
        raise _fail(str(exc)) from exc
    default = list(cfg.sources) if cfg else [*feeds.SOURCES, "news", "eol"]
    chosen = list(dict.fromkeys(source or default))
    overrides = dict(cfg.source_state) if cfg else {}
    for name in chosen:
        if not catalogue.known_name(name):
            raise _fail(
                f"unknown --source {clean(name, 60)!r}; use osv, kev, epss, news, eol, a group "
                "or an id from `assay alerts sources`"
            )
        row = catalogue.BY_ID.get(name)
        if source and row is not None and catalogue.state(row, overrides) != "on":
            raise _fail(_not_on(row, overrides))
    picked = mode or (cfg.mode if cfg else "local")
    if picked not in ("local", "api"):
        raise _fail(f"unknown --mode {picked!r}; use local or api")
    try:
        result = refresh.run(
            feeds.default_http(), _now(), chosen, picked, _announce, force, overrides=overrides
        )
    except UsageError as exc:
        raise _fail(str(exc)) from exc
    if as_json:
        _emit(
            {
                "ok": result.ok,
                "mode": picked,
                "lines": result.lines,
                "created": result.created,
                "resolved": result.resolved,
                "unmatched_ranges": result.unmatched,
                "unmatched_examples": [
                    {"ecosystem": clean(e, 60), "name": clean(n, 300), "version": clean(v, 128)}
                    for e, n, v in result.unmatched_examples
                ],
                "bytes": result.bytes,
                "sources": [
                    {**row, "error": clean(row.get("error"), 200) or ""} for row in result.sources
                ],
                "errors": result.failures,
                "last_update": result.last_update,
            }
        )
    else:
        for line in result.lines:
            print(line)
        if not result.ok:
            print(f"last complete update: {result.last_update.get('at') or 'never'}")
    for line in [*result.notes, *result.failures]:
        print(line, file=sys.stderr)
    code = 0 if result.ok else EXIT_SOURCE_FAILED
    if scheduled:
        notify.maybe_notify(
            result.created_alerts,
            bool(cfg and cfg.notify),
            notify.platform(),
            shutil.which,
            notify.default_runner(),
            _announce,
        )
    return code


@alerts_app.command("list")
def list_command(
    state: str = typer.Option(
        "open", "--state", help="open (new and seen), new, seen, dismissed, resolved or all."
    ),
    kind: str | None = typer.Option(
        None, "--type", help="malware, kev, advisory, eol, epss, action or news (headlines)."
    ),
    project: str | None = typer.Option(None, "--project", help="A project key or label."),
    since: str | None = typer.Option(
        None,
        "--since",
        help="YYYY-MM-DD: only alerts created since (open ones left out are counted).",
    ),
    as_json: bool = typer.Option(False, "--json", help="Print JSON."),
) -> None:
    """List the alerts, ranked: type, production before development, direct before transitive,
    severity, EPSS, date."""
    if state != "open" and state not in STATES:
        raise _fail(f"unknown --state {state!r}; use open, new, seen, dismissed, resolved or all")
    if kind is not None and kind not in (*match.TYPES, "news"):
        raise _fail(f"unknown --type {kind!r}; use {', '.join((*match.TYPES, 'news'))}")
    floor = None
    if since is not None:
        floor = match.parse_ts(since)
        if floor is None:
            raise _fail(f"--since needs a date like 2026-11-01, not {since!r}")
    if kind == "news":
        _list_news(as_json, floor)
        return
    payload = views.list_payload(state, kind, project, floor, _now())
    rows, counts, stale = payload["alerts"], payload["counters"], payload["stale"]
    every, omitted = payload["total"], payload["older_open_omitted"]
    if payload["damaged"]:
        print(
            f"assay: {payload['damaged']} alert(s) have an unreadable dismissal record in "
            "alerts.json; they are shown as new",
            file=sys.stderr,
        )
    if as_json:
        _emit(
            {
                "alerts": rows,
                "counters": counts,
                "stale": stale,
                "last_update": payload["last_update"],
                "older_open_omitted": omitted,
            }
        )
        return
    for r in rows:
        print(_line(r))
    if not rows:
        print(
            "no alerts"
            + (" (run `assay alerts update` to fetch advisory data)" if not every else "")
        )
    if omitted:
        print(f"{omitted} open alert(s) older than --since not shown")
    print(
        f"{counts['new']} new, {counts['open']} open, {counts['development_only']} development-only"
    )
    for s in stale:
        print(f"stale: {s['label']} last full scan {s['days']} days ago -> {s['command']}")


@alerts_app.command("digest")
def digest_command(
    since: str | None = typer.Option(
        None,
        "--since",
        help="YYYY-MM-DD: headlines dated and alerts resolved or dismissed since (every open "
        "alert is always listed). Default: seven days before the last stored update.",
    ),
    out: Path | None = typer.Option(
        None, "--out", help="Write the briefing to this file (0600, atomic) instead of stdout."
    ),
    as_json: bool = typer.Option(False, "--json", help="Print the data instead of markdown."),
) -> None:
    """A markdown briefing from the stored alerts and headlines only (no network): per alert
    what happened, who is hit and what to do; then the headlines."""
    now = _now()
    update = refresh.last_update()
    if since is not None:
        floor = match.parse_ts(since)
        if floor is None:
            raise _fail(f"--since needs a date like 2026-11-01, not {since!r}")
    else:
        last = match.parse_ts(update["at"])
        floor = last - timedelta(days=7) if last else None
    names = views.labels()
    snaps = refresh.snapshots()
    shown, closed, dismissed = [], [], 0
    for a in (a for alerts in store.read_all().values() for a in alerts):
        current = match.effective_state(a, now)
        if current in ("new", "seen"):
            shown.append(a)  # every open alert, whatever its age: the floor never hides one
        elif current == "resolved":
            done = match.parse_ts(a.get("resolved_at"))
            if floor is None or (done is not None and done >= floor):
                closed.append(a)
        elif current == "dismissed":
            info = a.get("dismissed")
            at = match.parse_ts(info.get("at")) if isinstance(info, dict) else None
            dismissed += floor is None or (at is not None and at >= floor)
    rows = [views.alert_view(dict(a), names, now) for a in match.ranked(shown)]
    resolved = [views.alert_view(dict(a), names, now) for a in match.ranked(closed)]
    items, _ = _stored_headlines(floor)
    day = floor.date().isoformat() if floor else None
    model = digest.build(rows, items, update, match.stale(snaps, now), day, resolved, dismissed)
    paths = {s["project"]["key"]: str(s["project"].get("path") or "") for s in snaps}
    text = json.dumps(model, indent=2, ensure_ascii=False) + "\n" if as_json else None
    text = text or digest.render(model, {k: v for k, v in paths.items() if v})
    if out is None:
        print(text, end="")
        return
    target = out.expanduser()
    if target.is_dir():
        raise _fail(f"--out {target} is a directory; give a file path")
    try:
        write_private(target, text)
    except OSError as exc:
        raise _fail(f"cannot write {target}: {exc.strerror or exc}") from exc
    print(f"wrote {target}")


@alerts_app.command("show")
def show_command(
    alert_id: str = typer.Argument(..., metavar="ID", help="An alert id from `assay alerts list`."),
    as_json: bool = typer.Option(False, "--json", help="Print JSON."),
) -> None:
    """Show one alert with its facts and links; a new alert becomes `seen`."""
    now = _now()
    try:
        alert = store.set_state(alert_id, "seen", now)
    except UsageError as exc:
        raise _fail(str(exc)) from exc
    view = views.alert_view(alert, views.labels(), now)
    if as_json:
        _emit({"alert": view})
        return
    print(_line(view))
    if view["summary"]:
        print(f"  {view['summary']}")
    print(f"  severity {view['severity']}, modified {view['modified']}, created {view['created']}")
    if view["fixed"]:
        print(f"  upgrade to {view['fixed']}")
    if view["epss"]:
        print(f"  EPSS {view['epss'].get('prev')} -> {view['epss'].get('now')}")
    if view["eol"]:
        end = view["eol"]
        when = f"{abs(end['days_left'])} days ago" if (end["days_left"] or 0) < 0 else "ahead"
        left = f" ({when})" if end["days_left"] is not None else ""
        print(f"  {end['product']} cycle {end['cycle']}: end of life {end['eol_date']}{left}")
    if view["kev_added"]:
        print(f"  added to CISA KEV on {view['kev_added']}")
    for link in view["links"]:
        print(f"  {link['url']}")


@alerts_app.command("dismiss")
def dismiss_command(
    alert_id: str = typer.Argument(..., metavar="ID", help="An alert id."),
    reason: str | None = typer.Option(None, "--reason", help="Why (kept with the alert)."),
    until: str | None = typer.Option(None, "--until", help="YYYY-MM-DD: the alert returns then."),
    as_json: bool = typer.Option(False, "--json", help="Print JSON."),
) -> None:
    """Dismiss an alert, for good or until a date."""
    stamp = None
    if until is not None:
        parsed = match.parse_ts(until)
        if parsed is None:
            raise _fail(f"--until needs a date like 2026-12-31, not {until!r}")
        stamp = parsed.isoformat(timespec="seconds")
    try:
        alert = store.set_state(
            alert_id, "dismissed", _now(), clean(reason, 200) if reason else None, stamp
        )
    except UsageError as exc:
        raise _fail(str(exc)) from exc
    if as_json:
        _emit({"alert": views.alert_view(alert, views.labels(), _now())})
    else:
        print(f"dismissed {alert_id}" + (f" until {until}" if until else ""))


@alerts_app.command("affected")
def affected_command(
    advisory: str = typer.Argument(..., metavar="ADVISORY-ID", help="A CVE, GHSA, MAL or OSV id."),
    as_json: bool = typer.Option(False, "--json", help="Print JSON."),
) -> None:
    """Which of your projects use a package version this advisory affects. Uses only data already
    cached by `assay alerts update`; no network."""
    payload = views.affected_payload(advisory)
    if payload is None:
        raise _fail(f"not a CVE, GHSA, MAL or OSV advisory id: {clean(advisory, 60)!r}")
    valid, known, rows = payload["advisory"], payload["answered"], payload["affected"]
    if as_json:
        _emit(payload)
        if not known:
            raise typer.Exit(EXIT_SOURCE_FAILED)
        return
    if not known:
        print(f"assay: {valid} {NOT_CACHED}", file=sys.stderr)
        raise typer.Exit(EXIT_SOURCE_FAILED)
    total = payload["projects_total"]
    count = len({r["project"] for r in rows})
    if not rows:
        print(f"0 of {total} projects affected")
        return
    print(f"{count} of {total} projects affected by {valid}")
    for r in rows:
        fix = f"  fix {r['fixed']}" if r["fixed"] else ""
        scope = "development" if r["scope"] == "d" else "production"
        direct = {"d": "direct", "t": "transitive"}.get(r["direct"], "unknown")
        print(
            f"  {clean(r['label'], MAX_LABEL)}  {clean(r['name'], 300)} {clean(r['version'], 128)}"
            f"  {scope}, {direct}{fix}"
        )


def _overrides() -> dict[str, str]:
    try:
        cfg = load_global().alerts
    except UsageError as exc:
        raise _fail(str(exc)) from exc
    return dict(cfg.source_state) if cfg else {}


def _not_on(row: catalogue.Source, overrides: dict[str, str]) -> str:
    if row.terms == "forbidden":
        return f"source {row.id} is forbidden and cannot be enabled: {clean(row.terms_note, 300)}"
    return f"source {row.id} is off: run `assay alerts sources enable {row.id}` first"


def _headline(item: dict[str, Any], row: catalogue.Source, snaps: list[Any]) -> dict[str, Any]:
    """A stored headline as every output shows it: text cleaned again, link re-checked."""
    return {
        "source": row.id,
        "group": row.group,
        "title": clean(item.get("title"), news.MAX_TITLE) or "",
        "link": news.safe_link(str(item.get("link", "")), row.link_hosts),
        "date": clean(item.get("date"), 20),
        "products": [p for p in item.get("products") or [] if isinstance(p, str)][:10],
        "matches": news.matches(item, snaps),
    }


def _stored_headlines(floor: datetime | None) -> tuple[list[dict[str, Any]], int]:
    """The stored headlines of the sources that are on, newest first, each with a re-checked link,
    from `floor` on (an undated one never passes a floor)."""
    rows = [
        r
        for r in catalogue.CATALOGUE
        if r.fetcher == "news" and catalogue.state(r, _overrides()) == "on"
    ]
    snaps = refresh.snapshots()
    by_id = {r.id: r for r in rows}
    items = [_headline(i, by_id[i["source"]], snaps) for i in news.load(Store(), rows)]
    items = [i for i in items if i["title"] and i["link"]]
    if floor is not None:
        items = [i for i in items if (d := match.parse_ts(i["date"])) is not None and d >= floor]
    return items, len(rows)


def _list_news(as_json: bool, floor: datetime | None = None) -> None:
    items, sources_on = _stored_headlines(floor)
    if as_json:
        _emit({"news": items, "sources": sources_on})
        return
    for i in items:
        mark = f"  matches {len(i['matches'])} project(s)" if i["matches"] else ""
        print(
            f"{(i['date'] or '')[:10]:<10} {i['source']:<18} {i['title']}{mark}\n"
            f"           {i['link']}"
        )
    if not items:
        print("no headlines (run `assay alerts update --source news`)")


# ---- the catalogue ---------------------------------------------------------------------------

sources_app = typer.Typer(
    add_completion=False,
    invoke_without_command=True,
    help="The public sources, their terms and state. `enable ID` and `disable ID` change the "
    "choice in ~/.assay/config.yaml; a source whose terms forbid local copies cannot be enabled.",
)
alerts_app.add_typer(sources_app, name="sources")
STATUS_KEY = {"kev": "kev", "epss": "epss", "endoflife": "endoflife"}


def _shown_state(row: catalogue.Source, overrides: dict[str, str]) -> str:
    state = catalogue.state(row, overrides)
    return "off" if state == "on" and not row.fetcher else state


def _ignored_choices(overrides: dict[str, str]) -> list[str]:
    """One note for every choice in the config that has no effect, so it is never silent."""
    notes = []
    for name, choice in sorted(overrides.items()):
        row = catalogue.BY_ID.get(name)
        shown = clean(name, 60)
        if row is None:
            notes.append(f"note: {shown} in alerts.source_state is not a source; ignored")
        elif row.terms == "forbidden" and choice == "on":
            notes.append(f"note: {row.id} is forbidden by its terms; `on` in the config is ignored")
        elif choice == "on" and not row.fetcher:
            notes.append(
                f"note: {row.id} is not wired in this version; `on` in the config is ignored"
            )
    return notes


def _source_rows(overrides: dict[str, str]) -> list[dict[str, Any]]:
    last = status.read(Store())
    out = []
    for s in catalogue.CATALOGUE:
        key = "osv" if s.fetcher == "osv" else s.id
        seen = last.get(key, {}) if s.fetcher else {}
        out.append(
            {
                "id": s.id,
                "name": s.name,
                "group": s.group,
                "url": s.url,
                "host": s.host,
                "format": s.format,
                "size_cap": s.size_cap,
                "terms": s.terms,
                "terms_note": s.terms_note,
                "default": s.default,
                "yields": s.yields,
                "products": list(s.products),
                "state": _shown_state(s, overrides),
                "fetcher": bool(s.fetcher),
                "wired": bool(s.fetcher),
                "last_fetch": clean(seen.get("at"), 40),
                "last_result": clean(seen.get("result"), 20),
                "bytes": seen.get("bytes") if isinstance(seen.get("bytes"), int) else None,
                "items": seen.get("items") if isinstance(seen.get("items"), int) else None,
                "error": clean(seen.get("error"), 200) or "",
            }
        )
    return out


@sources_app.callback()
def sources_command(
    ctx: typer.Context,
    as_json: bool = typer.Option(False, "--json", help="Print JSON."),
) -> None:
    """List every source with its state (on, off, forbidden), terms, last fetch and result."""
    if ctx.invoked_subcommand is not None:
        return
    overrides = _overrides()
    rows = _source_rows(overrides)
    notes = _ignored_choices(overrides)
    if as_json:
        _emit({"sources": rows, "notes": notes, "last_update": refresh.last_update()})
        return
    for r in rows:
        last = f"  last {r['last_fetch']} {r['last_result']}" if r["last_fetch"] else ""
        why = f"  ({r['terms']}: {r['terms_note']})" if r["state"] != "on" else ""
        shown = "off (not wired)" if r["state"] == "off" and not r["wired"] else r["state"]
        print(f"{shown:<15} {r['id']:<20} {r['group']:<10} {r['yields']:<9}{last}{why}")
    for note in notes:
        print(note)
    print(f"last update: {refresh.last_update()['at'] or 'never'}")


def _set_state(source_id: str, wanted: str) -> None:
    row = catalogue.BY_ID.get(source_id)
    if row is None:
        raise _fail(f"unknown source {clean(source_id, 60)!r}; run `assay alerts sources`")
    if row.terms == "forbidden":
        raise _fail(_not_on(row, {}))
    if wanted == "on" and not row.fetcher:
        raise _fail(f"source {row.id} has no fetcher in this version, so it cannot be enabled")
    try:
        source_state.set_state(global_config_path(), row.id, wanted, row.default)
    except UsageError as exc:
        raise _fail(str(exc)) from exc
    print(f"{row.id}: {wanted}")


@sources_app.command("enable")
def enable_command(source_id: str = typer.Argument(..., metavar="ID")) -> None:
    """Turn a source on (global config only). Exit 2 for an unknown or forbidden source."""
    _set_state(source_id, "on")


@sources_app.command("disable")
def disable_command(source_id: str = typer.Argument(..., metavar="ID")) -> None:
    """Turn a source off (global config only)."""
    _set_state(source_id, "off")
