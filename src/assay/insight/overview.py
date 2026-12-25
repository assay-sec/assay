"""The overview of one run (web-redesign door 5): gate, severity counts with the delta against the
previous run, coverage, what changed and the top risky items. Pure rules; `rejected` findings are
left out of every count and list."""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from pathlib import Path
from typing import Any

from assay import suppress
from assay.cli_clean import clean
from assay.config import UsageError
from assay.grounding.compute import evidence_line
from assay.insight import priority
from assay.insight.cache import DOCS
from assay.insight.finding import mask_payload
from assay.intel import view as intel_view
from assay.moved import without_moved
from assay.noise.supply_chain import is_test_path
from assay.noise_labels import labels_of, overlay
from assay.runs import (
    GATE_NAMES,
    SEVERITIES,
    _brief,
    diff_documents,
    is_scoped,
    resolve_run,
    run_ids,
    skipped_of,
)

MAX_CHANGE_ITEMS = 10
MAX_TOP = 5
MAX_SUPPRESSED_LINES = 20
_RANK = {sev: i for i, sev in enumerate(SEVERITIES)}


def live_findings(doc: Mapping[str, Any]) -> list[Mapping[str, Any]]:
    return [f for f in doc.get("findings", []) if f.get("state") != "rejected"]


def count_severities(findings: Iterable[Mapping[str, Any]]) -> dict[str, int]:
    counts = dict.fromkeys(SEVERITIES, 0)
    for f in findings:
        if f.get("severity") in counts:
            counts[f["severity"]] += 1
    return counts


_HINT_RANK = {"likely_real": 0, "needs_review": 1, "likely_noise": 2}


def _in_test_path(f: Mapping[str, Any]) -> bool:
    loc = f.get("location")
    path = loc.get("path") if isinstance(loc, Mapping) else None
    return isinstance(path, str) and is_test_path(path)


def rank_top(
    findings: Iterable[Mapping[str, Any]],
    limit: int = MAX_TOP,
    code_first: bool = False,
    scored: bool = False,
) -> list[dict[str, Any]]:
    """The risky items: with `scored` (AD-290) the advisory priority score first (the
    `base-image` band last, higher score first), then severity (critical first), `confirmed` before
    `needs_validation`,
    `recent: true` first, `likely_real` before `needs_review` before `likely_noise`, a path outside
    the test directories before one inside, title ascending, id ascending.
    `rejected` never appears. `code_first` (AD-245) puts every `image` finding after the others,
    except one that is actively exploited (KEV or EPSS 0.5 or more), which is never buried."""

    def key(f: Mapping[str, Any]) -> tuple[Any, ...]:
        return (
            1 if code_first and f.get("kind") == "image" and not priority.is_exploited(f) else 0,
            *(priority.sort_key(f) if scored else ()),
            _RANK.get(f["severity"], len(_RANK)),
            0 if f.get("state") == "confirmed" else 1,
            0 if f.get("recent") is True else 1,
            _HINT_RANK.get(_hint(f), 1),
            1 if _in_test_path(f) else 0,
            f["title"],
            f["id"],
        )

    live = [f for f in findings if f.get("state") != "rejected"]
    return [_brief(f) for f in sorted(live, key=key)[:limit]]


def _hint(f: Mapping[str, Any]) -> str | None:
    block = f.get("noise")
    return block.get("hint") if isinstance(block, Mapping) else None


def noise_groups(live: list[Mapping[str, Any]]) -> dict[str, Any] | None:
    """`shown <m> of <total>` and the groups with their signal codes (false-positive-reduction
    S1, criterion 15); None when no finding carries `noise` (an older run). Nothing is removed:
    a collapsed finding stays in `findings` and one `assay finding <id>` away."""
    if not any(_hint(f) for f in live):
        return None
    groups = []
    for hint in ("likely_real", "needs_review", "likely_noise"):  # likely noise comes last
        members = [f for f in live if _hint(f) == hint]
        signals: dict[str, int] = {}
        for f in members:
            for sig in f["noise"].get("signals", []):
                signals[sig["code"]] = signals.get(sig["code"], 0) + 1
        if members:
            groups.append(
                {"hint": hint, "count": len(members), "signals": dict(sorted(signals.items()))}
            )
    collapsed = sum(1 for f in live if _hint(f) == "likely_noise")
    return {"total": len(live), "shown": len(live) - collapsed, "groups": groups}


def _top(live: list[Mapping[str, Any]]) -> list[dict[str, Any]]:
    """The risky items: likely noise only fills what the others leave free, after them."""
    live = [f for f in live if not priority.is_stale(f)]  # AD-292: one line per lockfile
    quiet = rank_top([f for f in live if _hint(f) != "likely_noise"], scored=True)
    if len(quiet) >= MAX_TOP:
        return quiet
    noisy = [f for f in live if _hint(f) == "likely_noise"]
    return quiet + rank_top(noisy, MAX_TOP - len(quiet), scored=True)


def _with_evidence(
    top: list[dict[str, Any]], live: Iterable[Mapping[str, Any]]
) -> list[dict[str, Any]]:
    """The overview's top items carry the advisory evidence line (grounding S4); `rank_top` itself
    stays as the PR comment and the triggers read it."""
    by_id = {f["id"]: f for f in live}
    out = []
    for item in top:
        row = {
            **item,
            "evidence": evidence_line(by_id[item["id"]]),
            "priority": priority.priority(by_id[item["id"]]),  # AD-290: advisory, report time
        }
        block = intel_view.safe(by_id[item["id"]].get("intel"))
        if block is not None:  # cve-enrichment S2 (criterion 31): additive, never re-orders
            note: dict[str, Any] = {"canonical": block["canonical"]}
            if block["kev"]:
                note["kev"] = True
            if block["epss"]:
                note["epss"] = block["epss"]["score"]
            if intel_view.cvss_max(block) is not None:
                note["cvss_max"] = intel_view.cvss_max(block)
            row["intel"] = note
        out.append(row)
    return out


def _previous(repo: Path, run_id: str) -> tuple[str, Mapping[str, Any]] | None:
    """The run right before `run_id` whose findings.json can be read."""
    for other in run_ids(repo):  # newest first
        if other >= run_id:
            continue
        path = resolve_run(repo, other)
        if path is None:
            continue
        try:
            doc = DOCS.read(path)
        except UsageError:
            continue
        if is_scoped(doc):  # triggers: a few files, not a run to compare with
            continue
        return other, doc
    return None


def _previous_view(
    previous: tuple[str, Mapping[str, Any]], counts: dict[str, int]
) -> dict[str, Any]:
    """The run compared with: id, the date and the 7 character commit the page prints."""
    run_id, doc = previous
    commit = (doc.get("target") or {}).get("commit")
    return {
        "id": run_id,
        "counts": counts,
        "date": (doc.get("run") or {}).get("finished_at"),
        "commit": str(commit)[:7] if commit else None,
    }


def build_overview(repo: Path, findings_path: Path) -> dict[str, Any]:
    """The Overview of the run whose findings.json is `findings_path`; UsageError when it cannot
    be read."""
    doc = DOCS.read(findings_path)
    run_id = findings_path.parent.name
    run = doc.get("run") or {}
    marks = labels_of(repo)
    every = overlay(live_findings(doc), marks)
    live = suppress.counted(every)  # criterion 41: counts and lists leave the suppressed out
    counts = count_severities(live)
    previous = _previous(repo, run_id)
    prev_live = suppress.counted(live_findings(previous[1])) if previous else []
    prev_counts = count_severities(prev_live)
    delta = {s: counts[s] - prev_counts[s] for s in SEVERITIES} if previous else None
    diff = diff_documents({"findings": prev_live}, {"findings": live})
    present = {f["id"] for f in every}  # newly suppressed is not "left"
    diff["left"] = [f for f in diff["left"] if f["id"] not in present]
    if previous:
        diff["entered"] = suppress.known_in_base(diff["entered"], live_findings(previous[1]))
        without_moved(diff, live_findings(previous[1]), every)
    overview = {
        "run": {
            "id": run_id,
            "date": run.get("finished_at"),
            "commit": (doc.get("target") or {}).get("commit"),
            "exit_code": run.get("exit_code"),
            "gate": GATE_NAMES.get(run.get("exit_code"), "incomplete"),
            "reason": run.get("exit_reason"),
            "fail_on": run.get("fail_on"),
        },
        "counts": counts,
        "previous": _previous_view(previous, prev_counts) if previous else None,
        "delta": delta,
        "coverage": [
            {k: c.get(k) for k in ("tool", "kind", "status", "reason")}
            for c in doc.get("coverage", [])
        ],
        "changes": {
            "entered": len(diff["entered"]) if previous else 0,
            "left": len(diff["left"]) if previous else 0,
            "changed": len(diff["changed"]) if previous else 0,
            "items": {
                key: (diff[key][:MAX_CHANGE_ITEMS] if previous else [])
                for key in ("entered", "left", "changed")
            },
        },
        "top": _with_evidence(_top(live), live),
    } | skipped_of(doc)
    for key, rows in (  # AD-291, AD-292: one line each; the rows stay; keys only when non-empty
        ("base_images", priority.base_images(live)),
        ("stale_dependencies", priority.stale_dependencies(live)),
    ):
        if rows:
            overview[key] = rows
    noise = noise_groups(live)
    if noise is not None:
        overview["noise"] = noise
    marked = sorted(
        (f for f in every if suppress.mark_state(f) is not None),
        key=lambda f: (  # the ones ending soon first, so the capped list never hides them
            suppress.mark_state(f) != "expiring",
            f["suppression"].get("until") or "",
            f["id"],
        ),
    )
    if marked:
        overview["suppressed"] = {
            **suppress.block(marked),
            "items": [
                {
                    "status": f["suppression"].get("status"),
                    "severity": f["severity"],
                    "id": f["id"],
                    "title": f["title"],
                    "reason": f["suppression"].get("reason"),
                    "until": f["suppression"].get("until"),
                    "state": f["suppression"].get("state"),
                }
                for f in marked[:MAX_SUPPRESSED_LINES]
            ],
            "more": max(0, len(marked) - MAX_SUPPRESSED_LINES),
        }
    return mask_payload(overview)  # the redactor and the key patterns, as run_view does


def signed(n: int) -> str:
    return f"+{n}" if n > 0 else str(n)


def render_overview(overview: Mapping[str, Any]) -> str:
    """The gate, the severity line with deltas, the coverage and the top items, as text."""
    run = overview["run"]
    fail_on = run.get("fail_on")
    lines = [
        f"run {run['id']}  {run.get('date') or '-'}  commit {str(run.get('commit') or '-')[:7]}",
        f"gate: {run['gate']}"
        + (f" - {run['reason']}" if run.get("reason") else "")
        + f" (fail on: {fail_on if fail_on else 'not recorded'})",
    ]
    held = overview.get("suppressed")
    if held:
        lines.append(suppress.header(held))
    delta = overview["delta"]
    parts = []
    for s in SEVERITIES:
        part = f"{overview['counts'][s]} {s}"
        if delta is not None:
            part += f" ({signed(delta[s])})"
        parts.append(part)
    prev = overview["previous"]
    lines.append(
        ", ".join(parts) + (f"  vs {prev['id']}" if prev else "  (first run: nothing to compare)")
    )
    ch = overview["changes"]
    if prev:
        lines.append(
            f"changes: {ch['entered']} entered, {ch['left']} left, {ch['changed']} changed severity"
        )
    lines.append("coverage:")
    for c in overview["coverage"]:
        why = f" - {c['reason']}" if c.get("reason") else ""
        lines.append(f"  {c['tool']:<12}{c['kind']:<14}{c['status']}{why}")
    if held:
        lines.append("suppressed items:")
        for i in held["items"]:
            until = f"until {i['until'] or 'never'}" + (
                ", expired" if i["state"] == "expired" else ""
            )
            lines.append(
                f"  {i['status']:<15}{i['severity']:<9}{i['id']}  "
                f"{suppress.escape_text(i['title'])} - {suppress.escape_text(i['reason'])} "
                f"({until})"
            )
        if held["more"]:
            lines.append(f"  ... {held['more']} more (assay suppress list)")
    lines += [priority.base_image_line(b) for b in overview.get("base_images", [])]
    lines += [priority.stale_line(s) for s in overview.get("stale_dependencies", [])]
    noise = overview.get("noise")
    if noise:
        lines.append("findings:")
        lines.append(f"  shown {noise['shown']} of {noise['total']}")
        for g in noise["groups"]:
            label = g["hint"].replace("_", " ")
            codes = ", ".join(f"{c} {n}" for c, n in g["signals"].items()) or "no signals"
            lines.append(f"  {label} ({g['count']}): {codes}")
    lines.append("top risky items:")
    if not overview["top"]:
        lines.append("  none")
    for f in overview["top"]:
        score = f.get("priority")
        tail = f" [{score['score']} {score['band']}]" if score else ""
        lines.append(f"  {f['severity']:<9}{f['id']}  {f['title']} ({f['where']}){tail}")
        if f.get("evidence"):
            lines.append(f"            {f['evidence']}")
    return clean("\n".join(lines))
