"""What blocks a pull request, as one short table at the top of the comment: a package is one row
however many advisories it has, and every row says how to fix it. Pure: no network, no clock, no
file. The rows hold raw text of the target; `pr_comment.build` masks them with the whole model and
`lines` writes each cell as a code span that cannot end the cell."""

from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping
from typing import Any

from assay import remediation, suppress
from assay.controls.advisory import is_advisory
from assay.model import SEVERITY_RANK
from assay.osvscan.remedy import advisory_fixes, version_for_all

ROW_LIMIT = 10
PACKAGE_KINDS = ("sca", "image")
ICONS = {"critical": "🔴", "high": "🟠", "medium": "🟡", "low": "🔵", "info": "⚪"}


def blocking(
    doc: Mapping[str, Any], live: Iterable[Mapping[str, Any]], new_ids: frozenset[str] | None
) -> list[Mapping[str, Any]]:
    """The findings the recorded gate failed on, by the rule of `gate.decide`: at or above the
    recorded `fail_on`, or a verified credential; never a suppressed one, an advisory control or
    one the recorded noise policy leaves out. `new_ids` are the introduced ones of a compared run.
    Empty when the gate did not fail or the run did not record its threshold."""
    run = doc.get("run") or {}
    fail_on = run.get("fail_on")
    if run.get("exit_code") != 1 or fail_on not in SEVERITY_RANK:
        return []
    policy = (run.get("noise") or {}).get("policy")
    ignored = set(policy.get("ignored_ids") or []) if isinstance(policy, Mapping) else set()
    return [
        f
        for f in live
        if (new_ids is None or f["id"] in new_ids)
        and f["id"] not in ignored
        and not suppress.is_suppressed(f)
        and not is_advisory(f, doc.get("controls"))
        and (
            SEVERITY_RANK.get(f["severity"], -1) >= SEVERITY_RANK[fail_on]
            or (f.get("kind") == "secret" and f.get("state") == "confirmed")
        )
    ]


def recorded_new(run: Mapping[str, Any]) -> frozenset[str] | None:
    """The introduced ids a new-only run recorded, for a comment built without its baseline."""
    held = run.get("baseline")
    ids = held.get("new_ids") if isinstance(held, Mapping) else None
    return frozenset(str(i) for i in ids) if isinstance(ids, list) else None


def _key(f: Mapping[str, Any]) -> tuple[str, ...]:
    loc = f.get("location") or {}
    if f.get("kind") in PACKAGE_KINDS and loc.get("package"):
        place = loc.get("path") or loc.get("image") or ""
        return ("package", *(str(v or "") for v in (loc["package"], _version(loc), place)))
    return ("finding", str(f["title"]), where(loc))  # one place said twice is one row


def _version(loc: Mapping[str, Any]) -> object:
    return loc.get("installed_version")


def _fixes(installed: str, fixed: object) -> list[str]:
    """The scanner's own word is kept when its one fixed version cannot be placed above the
    installed one: a distribution may order its versions in a way Assay does not know."""
    raw = str(fixed or "").strip()
    return advisory_fixes(installed, raw) or ([raw] if raw and raw[0] != "<" else [])


def _upgrade(members: list[Mapping[str, Any]], doc: Mapping[str, Any]) -> dict[str, Any]:
    """The command of the run's own `remediation` for this package, else the lowest version that
    has the fix of every member; `unfixed` counts the members no version fixes yet."""
    loc = members[0]["location"]
    installed = str(_version(loc) or "")
    fixes = [_fixes(installed, f["location"].get("fixed_version")) for f in members]
    unfixed = {"unfixed": n} if (n := fixes.count([])) else {}
    items = doc.get("remediation")
    for item in items if isinstance(items, list) else []:
        if (
            isinstance(item, Mapping)
            and item.get("package") == loc["package"]
            and item.get("installed_version") == _version(loc)
            and (not item.get("path") or item["path"] == loc.get("path"))
            and item.get("fix_version")
        ):
            command = remediation.enrich_item(item).get("command")
            if command:
                return {"run": str(command), **unfixed}
            return {"upgrade": str(item["fix_version"]), **unfixed}
    best = version_for_all(fixes)
    return {"upgrade": best, **unfixed} if best else {}


def rows(
    found: Iterable[Mapping[str, Any]],
    pool: Iterable[Mapping[str, Any]],
    doc: Mapping[str, Any],
) -> list[dict[str, Any]]:
    """One row per package or finding, in the order of `found`. `pool` is every finding the comment
    could list, so a package row also counts its advisories below the threshold."""
    groups: dict[tuple[str, ...], list[Mapping[str, Any]]] = {}
    for f in found:
        groups.setdefault(_key(f), []).append(f)
    totals: dict[tuple[str, ...], int] = {}
    for f in pool:
        totals[_key(f)] = totals.get(_key(f), 0) + 1
    out: list[dict[str, Any]] = []
    for key, members in groups.items():
        first = max(members, key=lambda f: SEVERITY_RANK.get(f["severity"], -1))
        loc = first.get("location") or {}
        row: dict[str, Any] = {"severity": first["severity"], "ids": [f["id"] for f in members]}
        if key[0] == "package":
            row |= {"package": key[1], "installed": key[2], "where": key[3] or "-"}
            row |= {"blocking": len(members), "advisories": max(totals.get(key, 0), len(members))}
            row["fix"] = _upgrade(members, doc)
        else:
            row |= {"title": first["title"], "where": where(loc), "fix": {}}
            if first.get("kind") == "secret":
                book = remediation.secret_playbook(first.get("rule_id"), first["title"]) or {}
                row["fix"] = {"revoke": book.get("provider") or "", "url": book.get("url") or ""}
        out.append(row)
    return out


def where(loc: Mapping[str, Any]) -> str:
    for key in ("path", "file", "url", "image", "package"):
        if loc.get(key):
            line = f":{loc['line']}" if loc.get("line") and key in ("path", "file") else ""
            return f"{loc[key]}{line}"
    return "-"


def _cell(text: object, span: Callable[[object], str]) -> str:
    """`|` ends a table cell even inside a code span, so it becomes the broken bar."""
    return span(text).replace("|", "¦")


def _problem(row: Mapping[str, Any], span: Callable[[object], str]) -> str:
    if "package" not in row:
        n = len(row["ids"])
        return _cell(row["title"], span) + (f" ({n} findings)" if n > 1 else "")
    name = _cell(row["package"], span)
    if row["installed"]:
        name += f" {_cell(row['installed'], span)}"
    total, blocks = int(row["advisories"]), int(row["blocking"])
    text = f"{name}: {total} known vulnerabilit{'y' if total == 1 else 'ies'}"
    return text if total == blocks else f"{text}, {blocks} blocking"


def _fix(row: Mapping[str, Any], span: Callable[[object], str], links: bool) -> str:
    fix = row["fix"]
    rest = f" ({int(fix['unfixed'])} without a fixed version)" if fix.get("unfixed") else ""
    if fix.get("run"):
        return f"Run {_cell(fix['run'], span)}{rest}"
    if fix.get("upgrade"):
        return f"Upgrade to {_cell(fix['upgrade'], span)}{rest}"
    if "revoke" in fix:  # the provider and its page are constants of `remediation`
        at = fix["revoke"]
        if at and fix["url"] and links:
            at = f"[{at}]({fix['url']})"
        return f"Revoke it{f' ({at})' if at else ''}, then remove it from the code and git history"
    if "package" in row:
        return "No fixed version known"
    return f"Run {_cell('assay finding ' + str(row['ids'][0]), span)} for the details"


def lines(
    table: list[Mapping[str, Any]], span: Callable[[object], str], links: bool = True
) -> list[str]:
    out = ["| | Problem | Where | How to fix |", "|---|---|---|---|"]
    for row in table[:ROW_LIMIT]:
        sev = row["severity"] if row["severity"] in ICONS else "info"
        out.append(
            f"| {ICONS[sev]} {sev} | {_problem(row, span)} | {_cell(row['where'], span)} "
            f"| {_fix(row, span, links)} |"
        )
    out.append("")
    if len(table) > ROW_LIMIT:
        out += [f"+{len(table) - ROW_LIMIT} more that block, see findings.json", ""]
    return out


def upgrades(doc: Mapping[str, Any], limit: int) -> list[dict[str, Any]]:
    """The first `limit` upgrades of the run's `remediation`, each with its command."""
    raw = doc.get("remediation")
    if not isinstance(raw, list):
        return []
    out: list[dict[str, Any]] = []
    for item in raw:
        if not isinstance(item, Mapping) or not item.get("fix_version"):
            continue
        enriched = remediation.enrich_item(item)
        out.append(
            {
                "package": str(enriched.get("package") or ""),
                "installed": str(enriched.get("installed_version") or ""),
                "fix": str(enriched.get("fix_version") or ""),
                "fixes": len(enriched.get("fixes") or []),
                "major": bool(enriched.get("major_bump")),
                "carried_by": enriched.get("carried_by"),
                "command": enriched.get("command"),
            }
        )
        if len(out) >= limit:
            break
    return out


def upgrade_lines(model: Mapping[str, Any], span: Callable[[object], str]) -> list[str]:
    """`Suggested upgrades`, without the commands the table already gives."""
    said = {r["fix"].get("run") for r in model["blocking"][:ROW_LIMIT]}
    out: list[str] = []
    for r in model.get("remediation") or []:
        if r["command"] and r["command"] in said:
            continue
        tags = [f"fixes {int(r['fixes'])}"]
        if r.get("major"):
            tags.append("major")
        if r.get("carried_by"):
            tags.append(f"via {r['carried_by']}")
        row = f"- {span(r['package'])} {span(r['installed'])} -> {span(r['fix'])}"
        row += f" ({', '.join(tags)})"
        if r.get("command"):
            row += f" — run {span(r['command'])}"
        out.append(row)
    return ["### Suggested upgrades", *out, ""] if out else []
