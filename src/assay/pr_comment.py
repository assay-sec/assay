"""The pull request comment (pr-feedback S2, doors 1 and 4): the model built from a run and an
optional baseline run, and its markdown. Pure: no network, no clock, no file. Text that comes from
the target is masked first (`mask_payload`), then written as a one-line code span so a title cannot
mention a user, link, embed an image or open an autolink in the PR."""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from typing import Any

from assay import base_missed, config_trust, pr_table, repo_tool_config, suppress
from assay.comment_keys import SECTIONS
from assay.comment_policy import Policy
from assay.controls import view as controls_view
from assay.controls.advisory import is_advisory
from assay.gate import Baseline, introduced, not_rechecked, stale_text
from assay.insight import priority
from assay.insight.finding import mask_payload
from assay.insight.overview import (
    _HINT_RANK,
    count_severities,
    live_findings,
    rank_top,
    signed,
)
from assay.intel import view as intel_view
from assay.moved import without_moved
from assay.noise.supply_chain import is_test_path
from assay.runs import GATE_NAMES, SEVERITIES, diff_documents
from assay.tools import canary

MARKER = "<!-- assay-pr-comment -->"
INTEL_HINT = "KEV/EPSS not loaded: run assay intel update for exploitation data"
QUIET_MARKER = "<!-- assay-quiet -->"
NOT_RECHECKED_HELP = (
    'See "Findings that were not re-checked" in docs/integrations/github-actions.md.'
)
DEFAULT_MAX_CHARS = 60_000
MIN_MAX_CHARS = 1_000
MAX_MAX_CHARS = 65_536
NOISE_LIMIT = 15  # likely-noise items listed in the `<details>` block; the count is never cut
LIMITS = {
    "new": 15,
    "fixed": 10,
    "changed": 10,
    "top": 5,
    "gaps": 10,
    "expiring": 5,
    "expired": 10,
    "remediation": 5,
}
FIELD_CHARS = 120
REASON_CUT = 200
# a section is dropped whole, in this order, until the comment fits; the last one is a last resort
# (criterion 40: the expiring-soon list goes before Fixed, the expired list not before Top risks)
DROP_ORDER = (
    *("remediation", "expiring", "fixed", "changed", "top", "expired", "new", "gaps"),
    "blocking",
)
SUPPRESSED_KEYS = ("expiring", "expired")
INTEL_KEYS = ("new", "changed", "top")
SECTION_TITLES = {
    "blocking": "What blocks",
    "new": "New",
    "fixed": "Fixed",
    "changed": "Severity changed",
    "top": "Top risks",
    "remediation": "Suggested upgrades",
    "gaps": "Coverage gaps",
    "expiring": "Suppressed (expiring soon)",
    "expired": "Expired suppressions",
}
_RANK = {sev: i for i, sev in enumerate(SEVERITIES)}
_SPACE = re.compile(r"\s+")
# bidi controls (U+202A-202E, U+2066-2069, U+200E/F, U+061C) can reorder text in the PR
_BIDI = re.compile("[\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069]")
# NUL, ESC and the other C0/C1 controls (newline and tab are whitespace, handled by _SPACE)
_CONTROL = re.compile("[\x00-\x08\x0b-\x1f\x7f-\x9f]")


def _order(items: Iterable[Mapping[str, Any]]) -> list[dict[str, Any]]:
    """Severity (critical first), title, id: the tie-break of `rank_top`."""
    return sorted(
        (dict(i) for i in items),
        key=lambda f: (_RANK.get(f["severity"], len(_RANK)), f["title"], f["id"]),
    )


def _gaps(doc: Mapping[str, Any]) -> list[dict[str, Any]]:
    gaps: list[dict[str, Any]] = []
    for c in doc.get("coverage", []):
        if c.get("status") in ("failed", "skipped"):
            gap = {"tool": c.get("tool"), "status": c.get("status"), "reason": c.get("reason")}
            if gap not in gaps:  # sca, iac and image entries of one tool read the same
                gaps.append(gap)
    return gaps


def _history_notice(doc: Mapping[str, Any]) -> list[str]:
    """An opt-in `--history-refs head` run says so (trial finding 3)."""
    lines: list[str] = []
    narrowed = sorted(
        {
            str(c.get("tool"))
            for c in doc.get("coverage", [])
            if any(str(n).startswith("history: HEAD only") for n in c.get("notes") or [])
        }
    )
    if narrowed:  # opt-in narrowing is never silent (trial finding 3)
        lines.append(
            "History: HEAD only (`--history-refs head`), so secrets that exist only in other "
            f"branches or tags were not read by {', '.join(span(t) for t in narrowed)}"
        )
    return lines


_SKIPPED_NOTE = re.compile(r"^skipped files: (\d+) \((.*)\)$")
_REASONS = re.compile(r"^[a-z0-9_]+ \d+(, [a-z0-9_]+ \d+)*$")
_ERRORS_NOTE = re.compile(r"^errors: (.*)$")
_ERROR_TYPES = re.compile(r"^[A-Za-z0-9_ ]+ \d+(, [A-Za-z0-9_ ]+ \d+)*$")
_INCOMPLETE_NOTE = re.compile(
    r"^incomplete: \d+ files not fully analysed(; \d+ errors name no file)?$"
)
_OWN_IGNORE_NOTE = re.compile(r"^your \.semgrepignore is in effect \((\d+) files\)$")
_BUILTIN_ON = "built-in ignore: ON"
_SHALLOW_NOTE = re.compile(
    r"^history: shallow clone, (\d+) commit\(s\) scanned \(use fetch-depth: 0\)$"
)
_ALLOWLIST_ON = "default allowlist: ON"
_LANG_FAILED = re.compile(r"^([a-z+#-]+): failed \((.*)\)$")
_SUITE_NOTE = re.compile(r"^suite: (code-scanning|security-extended|security-and-quality)$")
_SUITE_FALLBACK = re.compile(
    r"^([a-z+#-]+): suite (code-scanning|security-extended|security-and-quality) unavailable, "
    r"ran code-scanning$"
)
_RULES_NOTE = re.compile(r"^rules: ([A-Za-z0-9/@ ,()_.-]{1,300})$")
_RULESET_FAILED = re.compile(r"^(p/[a-z0-9-]+): failed \((.*)\)$")
_NEEDS_BUILD = re.compile(r"^([a-z+#-]+) requires a build$")


def _coverage_notice(doc: Mapping[str, Any]) -> list[str]:
    """AD-280, AD-281: per Semgrep or Opengrep run, the lines that say what the engine did not
    analyse (files over the size cap or that failed to parse, errors, a rule that did not load),
    that the user's own `.semgrepignore` is in effect, and, loud and on its own line, that the
    engine's built-in ignore is on (it silently drops `tests/`, `vendor/`). No policy, `quiet`
    or size cut removes them."""
    lines: list[str] = []
    loud: list[str] = []
    run = doc.get("run")
    redaction = run.get("redaction") if isinstance(run, Mapping) else None
    if isinstance(redaction, Mapping):  # secrets masked less than usual: never silent
        loud.extend(
            f"**redaction: {span(n)}**" for n in redaction.get("notes") or [] if isinstance(n, str)
        )
    seen: set[tuple[str, str]] = set()
    no_build: dict[str, list[str]] = {}
    for c in doc.get("coverage", []):
        tool = str(c.get("tool"))
        name = tool if tool in ("semgrep", "opengrep") else span(tool)
        for note in c.get("notes") or []:
            text = str(note)
            shallow = _SHALLOW_NOTE.match(text)
            if shallow:
                if (tool, "shallow") not in seen:
                    seen.add((tool, "shallow"))
                    lines.append(
                        f"{name}: history: shallow clone, {int(shallow.group(1))} commit(s) "
                        "scanned (use `fetch-depth: 0`)"
                    )
                continue
            if text.startswith(_ALLOWLIST_ON):
                if (tool, "allowlist") not in seen:
                    seen.add((tool, "allowlist"))
                    loud.append(
                        f"**{name}: default allowlist: ON - node_modules/, lockfiles, images "
                        "and more are not scanned (the installed version is not the pinned one)**"
                    )
                continue
            suite = _SUITE_NOTE.match(text) if tool == "codeql" else None
            if suite and (tool, "suite") not in seen:
                seen.add((tool, "suite"))
                lines.append(f"codeql: suite {suite.group(1)}")
                continue
            fallback = _SUITE_FALLBACK.match(text) if tool == "codeql" else None
            if fallback and (tool, text) not in seen:
                seen.add((tool, text))
                lines.append(
                    f"codeql: {fallback.group(1)}: suite {fallback.group(2)} unavailable, "
                    "ran code-scanning"
                )
                continue
            if tool == "semgrep" and "(unpinned)" in text and _RULES_NOTE.match(text):
                if (tool, "unpinned") not in seen:
                    seen.add((tool, "unpinned"))
                    loud.append(
                        f"**{name}: {text} - the rules come from the registry as they are today, "
                        "not from a pinned copy (run `assay install --tools semgrep`)**"
                    )
                continue
            if tool == "semgrep" and text.startswith("not loaded: "):
                if (tool, "not-loaded") not in seen:
                    seen.add((tool, "not-loaded"))
                    names = text.removeprefix("not loaded: ").split(" (")[0]
                    loud.append(
                        f"**{name}: not loaded: {span(names)} - never installed, so this run "
                        "reads fewer rules (run `assay install --tools semgrep`)**"
                    )
                continue
            ruleset = _RULESET_FAILED.match(text) if tool == "semgrep" else None
            if ruleset and (tool, text) not in seen:
                seen.add((tool, text))
                lines.append(
                    f"{name}: {ruleset.group(1)} failed ({span(ruleset.group(2))}): "
                    "findings may be missing"
                )
                continue
            if tool == "codeql":
                failed = _LANG_FAILED.match(text)
                if failed and (tool, text) not in seen:
                    seen.add((tool, text))
                    lines.append(f"{tool}: {failed.group(1)} failed ({span(failed.group(2))})")
                built = _NEEDS_BUILD.match(text)
                if built:
                    no_build.setdefault(tool, []).append(built.group(1))
                    continue
            if text.startswith(_BUILTIN_ON):
                if (tool, _BUILTIN_ON) not in seen:
                    seen.add((tool, _BUILTIN_ON))
                    loud.append(
                        f"**{name}: {_BUILTIN_ON} - tests/, vendor/ and other paths of the "
                        "engine's own default list are not analysed (the installed version is "
                        "not the pinned one, so the flag that turns it off is not used)**"
                    )
                continue
            line = _coverage_line(name, text)
            if line is not None and (tool, text.split(":")[0]) not in seen:
                seen.add((tool, text.split(":")[0]))
                lines.append(line)
    for tool, langs in no_build.items():
        lines.append(f"{tool}: {', '.join(sorted(langs))} not analysed (no build mode)")
    return [*loud, *lines]


def _coverage_line(name: str, note: str) -> str | None:
    m = _SKIPPED_NOTE.match(note)
    if m:
        # plain text only for the closed shape of the note; anything else is a span
        shown = m.group(2) if _REASONS.match(m.group(2)) else span(m.group(2))
        return f"{name}: {int(m.group(1))} files skipped ({shown})"
    m = _ERRORS_NOTE.match(note)
    if m:
        shown = m.group(1) if _ERROR_TYPES.match(m.group(1)) else span(m.group(1))
        return f"{name}: errors: {shown}"
    m = _INCOMPLETE_NOTE.match(note)
    if m:
        return f"{name}: {note}"
    m = _OWN_IGNORE_NOTE.match(note)
    if m:
        return f"{name}: your .semgrepignore is in effect ({int(m.group(1))} files)"
    return None


def _canary_notice(doc: Mapping[str, Any]) -> list[str]:
    """oob-canary S4 (criterion 37): a canary that did not run is never a clean SSRF verdict; the
    line is not removed by a policy, `quiet` or a size cut."""
    lines: list[str] = []
    for c in doc.get("coverage", []):
        if c.get("tool") != canary.NAME:
            continue
        text = canary.not_run_text(c.get("status"), c.get("reason"))
        line = f"{span(text)}; SSRF through a callback was not checked" if text else None
        if line and line not in lines:
            lines.append(line)
    return lines


def _config_notice(doc: Mapping[str, Any]) -> list[str]:
    """head-config-trust door 4: `tools` / `fail_on` of the repository's assay.yaml that were
    ignored or clamped, as lines no policy, `quiet` or size cut removes."""
    run = doc.get("run")
    held = run.get("repo_config") if isinstance(run, Mapping) else None
    if not isinstance(held, Mapping):
        return []
    lines: list[str] = []
    ignored = list(held.get("ignored") or [])
    if ignored:
        shown = ", ".join(
            f"{i.get('key')} {span(i.get('value'))} (using {span(i.get('effective'))})"
            for i in ignored[:10]
        )
        more = f", +{len(ignored) - 10} more" if len(ignored) > 10 else ""
        lines.append(f"Config: ignored from the repository's assay.yaml: {shown}{more}")
    if held.get("recipe"):
        lines.append(
            f"Config: the repository's run recipe is honoured ({config_trust.RECIPE_FLAG}): "
            "its build and containers run this pull request's code"
        )
    files = repo_tool_config.parts(held.get("tool_files"))
    if files["neutralized"]:
        names = ", ".join(span(n) for n in files["neutralized"])
        lines.append(
            "Config: the repository's tool config was ignored: "
            f"{len(files['neutralized'])} file(s) ({names})"
        )
    if files["inline_neutralized"]:
        lines.append(
            "Config: inline skip markers were blanked in a sanitised copy: "
            + ", ".join(span(n) for n in files["inline_neutralized"])
        )
    if files["not_read"]:
        names = ", ".join(span(n) for n in files["not_read"])
        lines.append(f"Config: present but not read by this run: {names}")
    if files["active"]:
        lines.append(f"Config: cannot be ignored: {'; '.join(files['active'])}")
    if files["honored"]:
        names = ", ".join(span(n) for n in files["honored"])
        lines.append(
            f"Config: the repository's tool config is honoured ({repo_tool_config.FLAG}): {names}"
        )
    return lines


def _controls_notice(doc: Mapping[str, Any]) -> list[str]:
    """`controls: 3 failed, 21 unknown (see report)` (criterion 41) from the ASVS level 1 results of
    the block, with `N accepted` named when there are any, so an accepted gap is never hidden.
    Left out when the stage did not run; a block that cannot be read says so. One short line that
    no policy, `quiet` or size cut removes."""
    shown = controls_view.view(doc.get("controls"))
    if shown is None:
        return []
    if shown["invalid"]:
        if shown.get("too_large"):
            return [f"controls: block too large ({shown['too_large']} results), see report"]
        return ["controls: the controls block cannot be read (see report)"]
    n = shown["counts"]
    parts = [f"{n['failed']} failed", f"{n['unknown']} unknown"]
    if n["accepted"]:
        parts.append(f"{n['accepted']} accepted")
    if shown["l2_failed"]:
        parts.append(f"L2: {shown['l2_failed']} failed")
    return [f"controls: {', '.join(parts)} (see report)"]


def _access_notice(doc: Mapping[str, Any]) -> list[str]:
    """`access probes: 1 confirmed, 2 needs validation (see report)` (access-probes criterion 30):
    one line when the run has an access finding, none otherwise."""
    from assay.controls.probes.accesslib import ACCESS_RULES

    found = [f for f in doc.get("findings") or [] if f.get("rule_id") in ACCESS_RULES]
    if not found:
        return []
    confirmed = sum(1 for f in found if f.get("state") == "confirmed")
    pending = sum(1 for f in found if f.get("state") == "needs_validation")
    return [f"access probes: {confirmed} confirmed, {pending} needs validation (see report)"]


def _scope_notice(doc: Mapping[str, Any]) -> list[str]:
    """paths-exclude-trust door 3: what the repository's assay.yaml hid or lost, as markdown lines
    that no policy, `quiet` or size cut removes."""
    scope = doc.get("scope") or {}
    lines: list[str] = [
        *_history_notice(doc),
        *_coverage_notice(doc),
        *_canary_notice(doc),
        *_controls_notice(doc),
        *_access_notice(doc),
    ]
    ignored_n = scope.get("ignored_skipped")
    if isinstance(ignored_n, int) and ignored_n > 0:
        lines.append(f"Scope: {ignored_n} git-ignored paths not scanned")
    held_files = scope.get("tracked_hidden")
    if isinstance(held_files, Mapping) and held_files.get("files"):
        by = ", ".join(
            f"{span(k)} {int(n)}" for k, n in sorted((held_files.get("by") or {}).items())
        )
        names = ", ".join(span(p) for p in held_files.get("sample") or [])
        lines.append(
            f"Scope: {int(held_files['files'])} tracked file(s) in this tree are never scanned "
            f"({by}; `.assay/` is always out, `worktrees` is out by default): {names}"
        )
    repo = scope.get("repo")
    if not isinstance(repo, Mapping):
        return [*lines, *_config_notice(doc)]
    held = repo.get("narrowing") or {}
    parts = [
        f"{k} {span(', '.join(held[k]))}" for k in ("exclude", "skip", "include") if held.get(k)
    ]
    if parts:
        lines.append(
            f"Scope: the repository's assay.yaml hides {int(repo.get('files_hidden') or 0)} "
            f"file(s) in the working tree from this scan ({'; '.join(parts)}); Gitleaks and "
            "TruffleHog history scans get the excludes too"
        )
    ignored = list(repo.get("ignored") or [])
    if ignored:
        shown = ", ".join(f"{i.get('key')} {span(i.get('value'))}" for i in ignored[:10])
        more = f", +{len(ignored) - 10} more" if len(ignored) > 10 else ""
        lines.append(f"Scope: ignored from the repository's assay.yaml: {shown}{more}")
    return [*lines, *_config_notice(doc)]  # the Config lines come after the Scope lines


def _suppressed(live: list[Mapping[str, Any]]) -> dict[str, Any]:
    """Criterion 39: the count and the lists, read from the marks the scan recorded."""

    def item(f: Mapping[str, Any]) -> dict[str, Any]:
        m = f["suppression"]
        return {
            "id": m.get("id"),
            "until": m.get("until"),
            "finding": f["id"],
            "severity": f["severity"],
            "title": f["title"],
        }

    marked = [f for f in live if suppress.mark_state(f) is not None]
    by_until = sorted(marked, key=lambda f: (f["suppression"].get("until") or "", f["id"]))
    return {
        "count": suppress.block(marked)["count"],
        "expiring": [item(f) for f in by_until if suppress.mark_state(f) == "expiring"],
        "expired": [item(f) for f in by_until if suppress.mark_state(f) == "expired"],
    }


def _noise_block(
    live: list[Mapping[str, Any]], new: list[dict[str, Any]] | None
) -> dict[str, Any] | None:
    """false-positive-reduction S3 (criterion 31): the `likely_noise` findings (the new ones when
    a baseline is compared, else all) with their reasons; None when the run has no noise data.
    A floor finding is never `likely_noise`, and one that somehow is stays out of the block."""
    if not any(isinstance(f.get("noise"), Mapping) for f in live):
        return None
    wanted = {f["id"] for f in new} if new is not None else None
    members = [
        f
        for f in live
        if isinstance(f.get("noise"), Mapping)
        and f["noise"].get("hint") == "likely_noise"
        and not f["noise"].get("floor")
        and (wanted is None or f["id"] in wanted)
    ]
    if not members:
        return None  # no empty "0 likely noise" block
    members = _order(members)
    items = [
        {
            "severity": f["severity"],
            "title": f["title"],
            "where": _where(f),
            "reasons": [
                str(sig.get("reason", ""))
                for sig in f["noise"].get("signals", [])
                if sig.get("effect") == "noise"
            ],
        }
        for f in members[:NOISE_LIMIT]
    ]
    return {"count": len(members), "items": items, "more": max(0, len(members) - NOISE_LIMIT)}


def _where(f: Mapping[str, Any]) -> str:
    return pr_table.where(f.get("location") or {})


# A fetched fix version goes into the comment as plain text, so it must be a version and nothing
# that markdown can act on (`@`, `[`, `]`, `(`, `)`, `!`, `<`, a backtick, a space). One that is not
# is left out of the line.
_VERSION = re.compile(r"[0-9A-Za-z][0-9A-Za-z.+~_:-]{0,63}", re.ASCII)


def intel_line(finding: Mapping[str, Any]) -> dict[str, Any] | None:
    """cve-enrichment S2 (criterion 30): `KEV | EPSS 94% | CVSS 10.0 | fix 4.17.21`, only the
    fields present, with the canonical id's official link. None when there is nothing to say."""
    block = intel_view.safe(finding.get("intel"))
    if block is None or not block["links"]:
        return None
    parts: list[str] = []
    if block["kev"]:
        parts.append("KEV")
    if block["epss"]:
        parts.append(f"EPSS {round(block['epss']['score'] * 100)}%")
    top = intel_view.cvss_max(block)
    if top is not None:
        parts.append(f"CVSS {top:.1f}")
    versions = [v for fix in block["fixed_in"] for v in fix["versions"] if _VERSION.fullmatch(v)]
    versions = versions[:3]
    if versions:
        parts.append("fix " + ", ".join(versions))
    if not parts:
        return None
    return {"id": block["canonical"], "url": block["links"][0]["url"], "text": " | ".join(parts)}


def _bar(items: list[dict[str, Any]], minimum: str) -> list[dict[str, Any]]:
    """The items at `minimum` severity or above (`min_severity`)."""
    floor = _RANK[minimum]
    return [i for i in items if _RANK.get(i["severity"], len(_RANK)) <= floor]


def _attention_key(f: Mapping[str, Any]) -> tuple[Any, ...]:
    """The order a reader should meet findings in (trial finding 2): severity, then the noise
    hint (`likely_real` before `needs_review` before `likely_noise`; none counts as
    `needs_review`), then non-test paths before test paths, then path, line, title and id, so a
    planted secret is never behind the fixtures of a test directory."""
    noise = f.get("noise")
    hint = noise.get("hint") if isinstance(noise, Mapping) else None
    loc = f.get("location") or {}
    path = str(loc.get("path") or loc.get("file") or "")
    line = loc.get("line")
    return (
        1 if f.get("kind") == "image" else 0,  # AD-245: code and config before image CVEs
        _RANK.get(f["severity"], len(_RANK)),
        _HINT_RANK.get(hint, 1),
        1 if path and is_test_path(path) else 0,
        path,
        line if isinstance(line, int) else 0,
        f["title"],
        f["id"],
    )


def _order_attention(
    items: Iterable[Mapping[str, Any]], full: Iterable[Mapping[str, Any]]
) -> list[dict[str, Any]]:
    """`items` are the brief rows of the diff (no location or noise); the keys come from the full
    finding with the same id."""
    by_id = {f["id"]: f for f in full}
    return sorted(
        (dict(i) for i in items), key=lambda i: _attention_key({**i, **by_id.get(i["id"], {})})
    )


def build(
    run_id: str,
    doc: Mapping[str, Any],
    base: Baseline | None = None,
    max_chars: int = DEFAULT_MAX_CHARS,
    policy: Policy | None = None,
    inline: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """The door 4 model of `doc`, compared with `base` when given, fitted to `max_chars`. `policy`
    (pr-inline door 1) picks the sections, the threshold, the title and the marker id; the default
    policy gives the same model and markdown as before it existed. `inline` is the
    `pr_review.summary` of the inline comments, written as one line."""
    policy = policy or Policy()
    run = doc.get("run") or {}
    every = live_findings(doc)
    live = suppress.counted(every)  # criterion 39: a suppressed finding is not counted or listed
    counts = count_severities(live)
    recorded = run.get("baseline")
    model: dict[str, Any] = {
        "run": {
            "id": run_id,
            "gate": GATE_NAMES.get(run.get("exit_code"), "incomplete"),
            "reason": run.get("exit_reason"),
            "baseline": (
                {"id": recorded.get("id"), "commit": recorded.get("commit")}
                if isinstance(recorded, dict)
                else None
            ),
        },
        "counts": counts,
        "delta": None,
        "new": [],
        "fixed": [],
        "changed": [],
        "unchanged": 0,
        "fixed_total": 0,
        "not_rechecked": 0,
        "top": [],
        "blocking": [],
        "gaps": _gaps(doc),
        "more": {},
        "compared": base is not None,
        "truncated": False,
        "omitted": [],
    }
    new_ids: frozenset[str] = frozenset()
    entered_ids: frozenset[str] = frozenset()
    if not policy.is_default:
        model["policy"] = {
            "title": policy.title,
            "id": policy.id,
            "include": list(policy.include),
            "links": policy.links,
        }
    if inline is not None:
        model["inline"] = dict(inline)
    notice = _scope_notice(doc)
    if notice:
        model["scope_notice"] = notice
    if policy.mode == "on-failure" and model["run"]["gate"] == "passed" and not notice:
        model["quiet"] = True
    if base is not None:
        base_live = suppress.counted(live_findings(base.document))
        before = count_severities(base_live)
        model["delta"] = {s: counts[s] - before[s] for s in SEVERITIES}
        base_every = live_findings(base.document)
        diff = diff_documents({"findings": base_live}, {"findings": live})
        diff["entered"] = suppress.known_in_base(diff["entered"], base_every)
        moved_pairs = without_moved(diff, base_every, every)
        missed = base_missed.recorded(base.document, doc) & {f["id"] for f in diff["entered"]}
        if missed:  # old findings the scan of the base missed: said, never listed as New
            diff["entered"] = [f for f in diff["entered"] if f["id"] not in missed]
            notice = [*notice, base_missed.notice(len(missed))]
            model["scope_notice"] = notice
            model["quiet"] = False
        model["new"], model["fixed"], model["changed"] = (
            _order_attention(diff["entered"], live),
            _order(diff["left"]),
            _order(diff["changed"]),
        )
        entered_ids = frozenset(i["id"] for i in model["new"])
        still_there = {f["id"] for f in every}  # a finding that is only suppressed now is not fixed
        kept = [(f, t) for f, t in not_rechecked(base.document, doc) if f["id"] not in still_there]
        held = {f["id"] for f, _ in kept}  # dynamic-trust (AD-271): open, never Fixed
        model["fixed"] = [
            f for f in model["fixed"] if f["id"] not in still_there and f["id"] not in held
        ]
        both = {f["id"] for f in base_every} & {f["id"] for f in live}
        model["unchanged"] = (
            len(both) + moved_pairs + len(missed) - len(diff["changed"]) + len(held)
        )
        model["not_rechecked"] = len(held)
        if kept:
            stale = [(t, f["severity"], False) for f, t in kept]
            notice = [
                *notice,
                *(
                    f"Not re-checked: {c}. {NOT_RECHECKED_HELP}"
                    for c in stale_text(stale).split("; ")
                ),
            ]
            model["scope_notice"] = notice
            model["quiet"] = False
        new_ids = introduced(base.document, doc).ids
    if isinstance(run.get("suppressions"), dict):
        model["suppressed"] = _suppressed(every)
        for key in SUPPRESSED_KEYS:
            extra = len(model["suppressed"][key]) - LIMITS[key]
            if extra > 0:
                model["more"][key] = extra
                model["suppressed"][key] = model["suppressed"][key][: LIMITS[key]]
    top_pool = live
    if policy.only_new and base is not None:
        top_pool = [f for f in live if f["id"] in new_ids]
    hidden: set[str] = set()
    kept_top = _bar(list(top_pool), policy.min_severity)
    hidden |= {i["id"] for i in top_pool} - {i["id"] for i in kept_top}
    top_pool = kept_top
    # AD-291/292: unfixed image packages and stale dependencies are one summary line each
    # what the gate judged: only the new findings when the run itself had a baseline, else all
    judged = pr_table.recorded_new(run)
    if judged is None and base is not None and model["run"]["baseline"]:
        judged = new_ids
    stopped = _order_attention(pr_table.blocking(doc, live, judged), live)
    scoped = live if judged is None else [f for f in live if f["id"] in judged]
    model["blocking"] = pr_table.rows(stopped, scoped, doc)
    model["base_images"] = [{**b, "image": span(b["image"])} for b in priority.base_images(live)]
    model["stale"] = [
        {**s, "path": span(s["path"])}
        for s in priority.stale_dependencies(live, entered_ids if base is not None else None)
    ]
    top_pool = [f for f in top_pool if not priority.is_stale(f)]
    model["top"] = rank_top(top_pool, LIMITS["top"], code_first=True, scored=True)
    scored = {f["id"]: priority.priority(f) for f in top_pool}
    block = doc.get("controls")
    live_by_id = {f["id"]: f for f in live}
    for item in model["top"]:
        item["suffix"] = priority.suffix(scored[item["id"]])
        if is_advisory(live_by_id.get(item["id"], {}), block):
            item["suffix"] = " ".join(x for x in (item["suffix"], "(advisory, not gating)") if x)
    model["intel_loaded"] = any(f.get("intel") for f in every)
    # the hint is for runs that have a package finding intel could describe (not code-only runs)
    model["intel_possible"] = any(priority.is_dependency(f) and f.get("cve") for f in live)
    if policy.shows("noise") and policy.collapse_noise:
        # only_new unset or true: the new findings when compared; false: every live finding
        scope = model["new"] if base is not None and policy.only_new is not False else None
        noisy = _noise_block(live, scope)
        if noisy is not None:
            model["noise"] = noisy
    if base is not None:
        for item in model["top"]:
            item["new"] = item["id"] in new_ids
    for key in ("new", "fixed", "changed"):
        kept = _bar(model[key], policy.min_severity)
        hidden |= {i["id"] for i in model[key]} - {i["id"] for i in kept}
        model[key] = kept
    model["fixed_total"] = len(model["fixed"])  # before any cut
    if hidden:
        model["scope_notice"] = [
            *model.get("scope_notice", []),
            f"{len(hidden)} below min_severity ({policy.min_severity}) and not listed",
        ]
        model["quiet"] = False
    chosen = [g for g in model["gaps"] if _not_selected(g)]  # one line, so no cap
    model["gaps"] = [g for g in model["gaps"] if not _not_selected(g)]
    for key in ("new", "fixed", "changed", "gaps"):
        extra = len(model[key]) - LIMITS[key]
        if extra > 0:
            model["more"][key] = extra
            model[key] = model[key][: LIMITS[key]]
    model["gaps"] += chosen
    by_id = {f["id"]: intel_line(f) for f in every if f.get("intel") and policy.shows("intel")}
    proofs = {f["id"]: p for f in every if (p := canary.pr_parts(f)) is not None}
    for key in ("new", "changed", "top"):
        for item in model[key]:
            if by_id.get(item["id"]):
                item["intel"] = by_id[item["id"]]
            if item["id"] in proofs:
                item["canary"] = proofs[item["id"]]
    model["remediation"] = pr_table.upgrades(doc, LIMITS["remediation"])
    model = mask_payload(model)  # the whole text, before any cut
    return fit(model, max_chars)


def fit(model: dict[str, Any], max_chars: int) -> dict[str, Any]:
    """Drop whole sections, in `DROP_ORDER`, until the markdown is at most `max_chars`."""
    if len(render(model)) <= max_chars:
        return model
    model = {  # the intel lines go before any section (criterion 30)
        **model,
        **{
            k: [{i: v for i, v in it.items() if i != "intel"} for it in model[k]]
            for k in INTEL_KEYS
        },
    }
    if len(render(model)) <= max_chars:
        return model
    model = {**model, "truncated": True, "omitted": []}
    for key in DROP_ORDER:
        if len(render(model)) <= max_chars:
            break
        if key in SUPPRESSED_KEYS:
            held = model.get("suppressed")
            if held and held[key]:
                model = {
                    **model,
                    "suppressed": {**held, key: []},
                    "omitted": [*model["omitted"], SECTION_TITLES[key]],
                }
        elif model[key]:
            cut = {**model, key: []}
            if len(render(cut)) < len(render(model)):  # else it only repeated what is still there
                cut["omitted"] = [*model["omitted"], SECTION_TITLES[key]]
            model = cut
    noise = model.get("noise")
    if noise and noise["items"] and len(render(model)) > max_chars:
        model = {**model, "noise": {**noise, "items": [], "more": 0}}  # the count stays
    return model


def span(text: object, limit: int = FIELD_CHARS) -> str:
    """One line in a code span: no newline, backtick turned into `'`, cut at `limit`."""
    raw = _BIDI.sub("", str(text if text is not None else ""))
    flat = _CONTROL.sub("", _SPACE.sub(" ", raw)).strip().replace("`", "'")
    if len(flat) > limit:
        flat = flat[: limit - 3] + "..."
    return f"`{flat}`" if flat else "`-`"


def _more(model: Mapping[str, Any], key: str) -> list[str]:
    held = model["suppressed"][key] if key in SUPPRESSED_KEYS else model[key]
    n = model["more"].get(key, 0)
    return [f"- +{n} more"] if n and held else []


def _suppression_item(s: Mapping[str, Any]) -> str:
    return (
        f"- {span(s['id'])} until {span(s['until'] or 'never')}: **{_sev(s['severity'])}** "
        f"{span(s['title'])}"
    )


def _noise_lines(noise: Mapping[str, Any]) -> list[str]:
    lines = ["<details>", f"<summary>{int(noise['count'])} likely noise</summary>", ""]
    for i in noise["items"]:
        why = "; ".join(i["reasons"])
        lines.append(
            f"- **{_sev(i['severity'])}** {span(i['title'])} in {span(i['where'])}: {span(why)}"
        )
    if noise["more"] and noise["items"]:
        lines.append(f"- +{noise['more']} more")
    lines += ["", "</details>", ""]
    return lines


def _sev(value: object) -> str:
    """A severity is one of five words; anything else in an edited findings.json is a span."""
    return str(value) if value in _RANK else span(value)


def _item(f: Mapping[str, Any], links: bool = True) -> str:
    line = f"- **{_sev(f['severity'])}** {span(f['title'])} in {span(f['where'])}"
    if f.get("suffix"):  # Top risks: `(KEV, EPSS 0.61, fix 4.2.17)`, from the advisory priority
        line += f" {f['suffix']}"
    proof = f.get("canary")
    if proof:  # oob-canary S4: the parameter and the path, never the token
        line += (
            f"\n  - {canary.PR_PROOF}: parameter {span(proof['param'])}, path {span(proof['path'])}"
        )
    note = f.get("intel")
    if note and links:  # the id and url were validated by `intel.view`; the url is a fixed template
        line += f"\n  - [{note['id']}]({note['url']}): {note['text']}"
    elif note:
        line += f"\n  - {note['id']}: {note['text']}"
    return line


def marker_of(ident: str) -> str:
    return MARKER if ident == "assay" else f"<!-- assay-pr-comment:{ident} -->"


def _quiet(model: Mapping[str, Any], head: list[str]) -> str:
    """`mode: on-failure` and the gate passed: four lines, no lists (criterion 3)."""
    title = head[1]
    counts = ", ".join(
        f"{s} {model['counts'][s]}" + (f" ({signed(model['delta'][s])})" if model["delta"] else "")
        for s in SEVERITIES
    )
    return "\n".join([head[0], QUIET_MARKER, title, counts]) + "\n"


_GATE_ICONS = {"passed": "✅", "failed": "❌", "incomplete": "⚠️"}
# why a tool the run was told not to start is no gap to act on: one line names them all
_CHOSEN = ("disabled", "disabled by --only")


def _title(model: Mapping[str, Any], view: Mapping[str, Any]) -> str:
    """`## Assay: failed ❌ 2 new problems to fix`; the words before the icon never change."""
    gate = model["run"]["gate"]
    title = f"## {view.get('title', 'Assay')}: {gate} {_GATE_ICONS.get(gate, '⚠️')}"
    n = len(model["blocking"])
    if n:
        new = "new " if model["run"]["baseline"] else ""
        title += f" {n} {new}problem{'' if n == 1 else 's'} to fix"
    return title


def _status(model: Mapping[str, Any]) -> list[str]:
    """One line on what does not block: fixed, already there, suppressed, and the base."""
    parts: list[str] = []
    judged = bool(model["run"]["baseline"])  # else the gate counted the old ones too
    if model["compared"]:
        if model["fixed_total"]:
            parts.append(f"Fixes {model['fixed_total']}")
        known = model["unchanged"] - model["not_rechecked"]  # those have their own notice
        if known:
            parts.append(f"{known} already there{', not counted' if judged else ''}")
    held = model.get("suppressed")
    if held and held["count"]:
        parts.append(f"{held['count']} suppressed")
    if model["run"]["baseline"]:
        parts.append(f"new-only vs {span(model['run']['baseline']['id'])}")
    return [" · ".join(parts), ""] if parts else []


def _not_selected(gap: Mapping[str, Any]) -> bool:
    return gap["status"] == "skipped" and gap["reason"] in _CHOSEN


def _gap_lines(model: Mapping[str, Any], shown: Iterable[str]) -> list[str]:
    if not model["gaps"] or "gaps" not in shown:
        return []
    chosen = [g for g in model["gaps"] if _not_selected(g)]
    lines = ["### Coverage gaps"]
    for g in model["gaps"]:
        if g in chosen:
            continue
        text = canary.not_run_text(g["status"], g.get("reason")) if g["tool"] == "canary" else None
        text = text or f"{g['tool']} {g['status']}" + (f": {g['reason']}" if g["reason"] else "")
        lines.append(f"- {span(text)}")
    if chosen:
        lines.append(f"- Not selected: {', '.join(span(g['tool']) for g in chosen)}")
    return [*lines, *_more(model, "gaps"), ""]


def render(model: Mapping[str, Any]) -> str:
    """The answer first (gate, what blocks, how to fix it), then every list in one closed block.
    A notice about the scope and a tool that failed are never inside the block."""
    run = model["run"]
    truncated = model["truncated"]
    view = model.get("policy") or {}
    shown = view.get("include", SECTIONS)
    links = view.get("links", True)
    marker = marker_of(view.get("id", "assay"))
    title = _title(model, view)
    if model.get("quiet"):
        return _quiet(model, [marker, title])
    lines = [marker, title, ""]
    reason = (
        [span(run["reason"], REASON_CUT if truncated else FIELD_CHARS * 4), ""]
        if run.get("reason")
        else []
    )
    table = model["blocking"]
    lines += pr_table.lines(table, span, links) if table else reason
    lines += _status(model)
    if model.get("scope_notice"):
        lines += [*model["scope_notice"], ""]
    if not model["compared"] and run["baseline"]:
        lines += ["No baseline run given here: pass --baseline to list new and fixed findings", ""]
    elif not model["compared"]:
        lines += ["No baseline given: every finding is listed as current", ""]
    if not any(model["counts"].values()):
        lines += ["No findings", ""]
    elif (
        model["compared"] and not model["new"] and "New" not in model["omitted"] and "new" in shown
    ):
        lines += ["No new findings", ""]
    gaps = _gap_lines(model, shown)
    failed = any(g["status"] == "failed" for g in model["gaps"])
    if failed:
        lines += gaps
    lines += ["<details>", "<summary>All the details</summary>", ""]
    lines += [*(reason if table else []), *_details(model, shown, links)]
    lines += [*([] if failed else gaps), "</details>", ""]
    noise = model.get("noise")
    if noise is not None:  # criterion 31: after the severity table, collapsed, never omitted
        lines += _noise_lines(noise)
    if truncated and model["omitted"]:
        lines.append(
            f"Truncated: {', '.join(model['omitted'])} omitted; the full result is in findings.json"
        )
    return "\n".join(lines).rstrip() + "\n"


def _details(model: Mapping[str, Any], shown: Iterable[str], links: bool) -> list[str]:
    delta = model["delta"]
    lines = [
        ", ".join(
            f"{s} {model['counts'][s]}" + (f" ({signed(delta[s])})" if delta else "")
            for s in SEVERITIES
        ),
        "",
    ]
    if model.get("inline"):
        lines += [model["inline"]["line"], ""]
    held = model.get("suppressed")
    if held and "suppressed" in shown:
        lines += [f"Suppressed: {held['count']}", ""]
    listed: set[str] = set()
    scored = {f["id"]: f["suffix"] for f in model["top"] if f.get("suffix")}
    for key in ("new", "fixed", "changed"):
        items = model[key]
        if not items or key not in shown:
            continue
        total = len(items) + model["more"].get(key, 0)
        lines.append(f"### {SECTION_TITLES[key]} ({total})")
        for f in items:
            if key == "changed":
                lines.append(f"{_item(f, links)}: {_sev(f['from'])} -> {_sev(f['to'])}")
            else:
                lines.append(_item({**f, "suffix": scored.get(f["id"])}, links))
        lines += [*_more(model, key), ""]
        listed |= {f["id"] for f in items} if key == "new" else set()
    if model["compared"]:
        lines += [f"Unchanged: {model['unchanged']}", ""]
    top = [f for f in model["top"] if f["id"] not in listed]  # New has it already
    if top and "top" in shown:
        lines.append("### Top risks")
        for f in top:
            lines.append(_item(f, links) + (" (new)" if f.get("new") else ""))
        lines.append("")
    hint = not model.get("intel_loaded") and model.get("intel_possible")
    if model["top"] and "top" in shown and hint:
        lines += [INTEL_HINT, ""]
    if "top" in shown:
        lines += [priority.base_image_line(b) for b in model.get("base_images", [])]
        lines += [priority.stale_line(s) for s in model.get("stale", [])]
        if model.get("base_images") or model.get("stale"):
            lines.append("")
    if "top" in shown:
        lines += pr_table.upgrade_lines(model, span)
    for key in SUPPRESSED_KEYS:
        if held and held[key] and "suppressed" in shown:
            lines.append(f"### {SECTION_TITLES[key]}")
            lines += [_suppression_item(s) for s in held[key]]
            lines += [*_more(model, key), ""]
    return lines
