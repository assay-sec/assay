"""`assay alerts digest` (criterion 44, AD-287): a markdown briefing built only from stored alerts
and stored headlines. Pure: the caller hands over the already cleaned alert views (links rebuilt
from validated ids) and headlines (links re-checked against the source's hosts); this module
escapes every outside text again so it cannot forge markdown structure."""

from __future__ import annotations

import re
import shlex
from collections.abc import Iterable, Mapping
from typing import Any

from assay.alerts import match

HEADLINE_LIMIT = 30
TITLES = {
    "malware": "Malware",
    "kev": "Known exploited (CISA KEV)",
    "advisory": "Advisories",
    "eol": "End of life",
    "epss": "EPSS rising",
    "action": "GitHub Actions",
}
_SPECIAL = re.compile(r"([\\`*_\[\]()<>|#~!])")
_URL_UNSAFE = {c: f"%{ord(c):02X}" for c in "()<>[]|`\\*_~ \"'"}


# What a GFM renderer links on its own: a scheme and `://`, a `www.` host or a bare email.
_AUTOLINK = re.compile(
    r"(?i)(?:[a-z][a-z0-9+.-]*://|www\.)[^\s]*|[a-z0-9._%+-]+@[a-z0-9-]+(?:\.[a-z0-9-]+)+"
)


def _plain(text: str) -> str:
    return _SPECIAL.sub(r"\\\1", text).replace("&", "&amp;")


def esc(text: object) -> str:
    """Outside text as plain markdown text: every markup character escaped, `&` as an entity, and
    a bare URL, `www.` host or email put in a code span so it cannot become a link."""
    raw, out, at = str(text or ""), [], 0
    for hit in _AUTOLINK.finditer(raw):
        out += [_plain(raw[at : hit.start()]), code(hit.group())]
        at = hit.end()
    return "".join(out) + _plain(raw[at:])


def code(text: object) -> str:
    """Inline code; a backtick inside cannot be escaped there, so it becomes a quote."""
    return "`" + str(text or "").replace("`", "'") + "`"


def url(value: str) -> str:
    """A link target (already validated printable ASCII) with the markdown-active characters
    percent-escaped."""
    return "".join(_URL_UNSAFE.get(c, c) for c in value)


def _plural(n: int, word: str) -> str:
    return f"{n} {word}{'' if n == 1 else 's'}"


def action_line(view: Mapping[str, Any], path: str | None) -> str:
    """What to do: upgrade, replace or move off, then the rescan command."""
    kind = view["type"]
    if kind == "eol" and view.get("eol"):
        end = view["eol"]
        todo = (
            f"move to a supported {esc(end['product'])} cycle "
            f"(cycle {esc(end['cycle'])} ends {esc(end['eol_date'])})"
        )
    elif view.get("fixed"):
        todo = f"upgrade to {esc(view['fixed'])}"
    elif kind == "malware":
        todo = "no fixed version: remove or replace the package"
    else:
        todo = "no fixed version published: watch the advisory or replace the package"
    scan = f"assay scan {shlex.quote(path)}" if path else ""
    if scan and "`" not in scan:
        return f"{todo}; then rescan with {code(scan)}"
    return f"{todo}; then rescan the project"


def _entry_ids(view: Mapping[str, Any]) -> str:
    ids = ", ".join(esc(i) for i in view["ids"][:3]) or esc(view["advisory"])
    if ids:
        return ids
    eol = view.get("eol")
    if isinstance(eol, Mapping) and eol.get("product") and eol.get("cycle"):
        return f"{esc(eol['product'])} {esc(eol['cycle'])}"
    return esc(view.get("name") or view.get("id") or "")


def _entry(view: Mapping[str, Any], paths: Mapping[str, str]) -> list[str]:
    ids = _entry_ids(view)
    what = esc(view["summary"] or view["advisory"])
    if view.get("eol"):
        what = (
            f"{esc(view['eol']['product'])} cycle {esc(view['eol']['cycle'])}: "
            f"end of life ({esc(view['eol']['eol_date'])})"
        )
    sev = f" ({esc(view['severity'])})" if view["severity"] != "unknown" else ""
    direct = {True: "direct", False: "transitive"}.get(
        view["direct"], "direct or transitive unknown"
    )
    who = (
        f"project {esc(view['label'] or view['project'])}, package "
        f"{esc(view['name'])} {esc(view['version'])} ({esc(view['ecosystem'])}), "
        f"{view['scope']}, {direct}"
    )
    lines = [
        f"- **{ids}**{sev}: {what}",
        f"  - Who is hit: {who}",
        f"  - What to do: {action_line(view, paths.get(view['project']))}",
    ]
    links = [f"[{esc(link['id'])}]({url(link['url'])})" for link in view["links"][:4]]
    if links:
        lines.append(f"  - Links: {', '.join(links)}")
    return lines


def build(
    views: Iterable[Mapping[str, Any]],
    headlines: list[Mapping[str, Any]],
    last_update: Mapping[str, Any],
    stale: list[Mapping[str, Any]],
    since: str | None,
    resolved: Iterable[Mapping[str, Any]] = (),
    dismissed: int = 0,
) -> dict[str, Any]:
    """The digest as data (`--json`): alerts in the order given, counts, health, stale list."""
    rows = list(views)
    return {
        "v": 1,
        "since": since,
        "last_update": dict(last_update),
        "counts": {
            "alerts": len(rows),
            "projects": len({r["project"] for r in rows}),
            "headlines": len(headlines),
            "stale": len(stale),
            **{k: sum(r["type"] == k for r in rows) for k in match.TYPES},
        },
        "alerts": rows,
        "resolved_since": list(resolved),
        "dismissed_since": dismissed,
        "headlines": headlines[:HEADLINE_LIMIT],
        "stale": list(stale),
    }


def render(model: Mapping[str, Any], paths: Mapping[str, str]) -> str:
    counts, update = model["counts"], model["last_update"]
    out = ["# Assay alerts digest", ""]
    out.append(f"Last update: {esc(update.get('at') or 'never')}")
    out.append(f"Since: {esc(model['since'] or 'the beginning')}")
    out.append(
        f"Counts: {_plural(counts['alerts'], 'alert')} in "
        f"{_plural(counts['projects'], 'project')}, "
        f"{_plural(counts['headlines'], 'headline')}"
    )
    out += ["", "## Source health", ""]
    health = update.get("sources") or {}
    for key in sorted(health):
        row = health[key]
        err = f" ({esc(row['error'])})" if not row["ok"] and row.get("error") else ""
        out.append(f"- {esc(key)}: {'ok' if row['ok'] else 'failed'}{err}")
    if not health:
        out.append("- no update has run yet: run `assay alerts update`")
    if model["stale"]:
        out += ["", "## Stale projects", ""]
        for s in model["stale"]:
            cmd = s["command"]
            how = f"rescan with {code(cmd)}" if "`" not in cmd else "rescan it"
            out.append(
                f"- {esc(s['label'] or s['key'])}: last full scan {s['days']} days ago, {how}"
            )
    by_type = {k: [r for r in model["alerts"] if r["type"] == k] for k in match.TYPES}
    for kind in match.TYPES:
        if by_type[kind]:
            out += ["", f"## {TITLES[kind]} ({len(by_type[kind])})", ""]
            for view in by_type[kind]:
                out += _entry(view, paths)
    if not model["alerts"]:
        out += ["", "No open alerts in this period."]
    since = esc(model["since"] or "the beginning")
    out += ["", f"## Resolved since {since}", ""]
    for r in model.get("resolved_since", []):
        ids = _entry_ids(r)
        when = f", {esc(r['resolved_at'][:10])}" if r.get("resolved_at") else ""
        out.append(
            f"- **{ids}** ({esc(r['id'])}): {esc(r['name'])} {esc(r['version'])}, project "
            f"{esc(r['label'] or r['project'])}: resolved ({esc(r['resolved_reason'] or 'unknown')}"
            f"{when})"
        )
    if not model.get("resolved_since"):
        out.append("No alert was resolved in this period.")
    n = model.get("dismissed_since", 0)
    out.append(f"{_plural(n, 'alert')} dismissed since {since}.")
    out += ["", "## Headlines", ""]
    for h in model["headlines"]:
        date = f", {esc(h['date'][:10])}" if h.get("date") else ""
        out.append(f"- [{esc(h['title'])}]({url(h['link'])}) ({esc(h['source'])}{date})")
    if not model["headlines"]:
        out.append("No headlines in this period.")
    return "\n".join(out) + "\n"
