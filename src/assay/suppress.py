"""Suppressions (AD-108): a governed way to accept a risk or mark a false positive so the gate
stays honest. A suppression lives only in `<assay home>/suppressions/<slug>-<hash12>.json` (or a
`--suppressions FILE` outside the target), never in the scanned repository (AD-095: the target is
untrusted). The rules here are pure functions: matching, expiry, who may be suppressed, and the
partition of a run's findings. Only `add_entry` and `remove_entry` write, and only the CLI (and,
later, the user's own click in the dashboard) calls them: no agent surface does."""

from __future__ import annotations

import contextlib
import fcntl
import hashlib
import json
import os
import re
import secrets
import time
from collections.abc import Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field, replace
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from typing import Any

from assay.config import UsageError
from assay.grounding.fingerprint import PATTERN as FP_PATTERN
from assay.grounding.fingerprint import rule_key
from assay.home import FILE_MODE, assay_home
from assay.model import SEVERITY_RANK, Finding, Source
from assay.runs import default_run_id, read_document, resolve_run, run_ids
from assay.scope import GlobError, check_glob, glob_regex

STATUSES = ("accepted", "false_positive")
SCOPES = ("finding", "rule", "path")
VERSION = 1
MIN_REASON, MAX_REASON, MAX_OWNER = 10, 500, 64
MAX_ENTRIES, MAX_BYTES = 500, 256 * 1024
DEFAULT_DAYS, MAX_DAYS, CRITICAL_DAYS = 90, 365, 90
MAX_SECONDARY = 1024
EXPIRING_DAYS = 14
MAX_NESTING = 5000  # `[` and `{` in a file: a real one has a few per entry; more is hostile
LOCK_WAIT_S = 10.0
_PROBES = ("a", "a/b", "a/b/c.py", "src/x.js", "x.y", ".hidden", "d/.e/f")
TARGET_FILES = (".assay/suppressions.json", ".assay-ignore", ".assayignore")
_DATE = re.compile(r"^\d{4}-\d{2}-\d{2}$")


def mask_text(text: str) -> str:
    """`assay.notes.mask_text`, imported late: `assay.notes` reaches `assay.scan` through the
    report and hunt modules, and the scan imports this one."""
    from assay.notes import mask_text as mask

    return mask(text)


_BIDI = re.compile("[\u061c\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]")
_CONTROL = re.compile("[\x00-\x1f\x7f-\x9f\u2028\u2029]")
_UNSAFE = re.compile(
    "[\x00-\x1f\x7f-\x9f\u2028\u2029\u061c\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]"
)


def strip_bidi(text: str) -> str:
    """The text without bidirectional-override and zero-width characters."""
    return _BIDI.sub("", text)


def has_control(text: str) -> bool:
    return _CONTROL.search(text) is not None


def clean_text(text: str) -> str:
    """For a stored field read from a file: bidi controls dropped, other control characters
    (ESC, NUL, newlines) turned into one space each."""
    return _CONTROL.sub(" ", strip_bidi(text))


def escape_text(text: object) -> str:
    """For printing text that may come from a target or a hand edit: every control and bidi
    character shown as a `\\uXXXX` escape, so it cannot move the cursor or forge a line."""
    return _UNSAFE.sub(lambda m: f"\\u{ord(m.group()):04x}", str(text))


def too_broad(glob: str) -> bool:
    """Criterion 26, by meaning: the glob (repeated `*` and `/` collapsed, edge slashes dropped,
    a `[..]` class counted as `?`) has no path segment with a literal character other than `.`,
    or it matches every probe path. `*`, `**`, `**/**`, `***`, `*/**`, `**/`, `.`, `*.*` and
    `?` are all refused; `vendor/**` and `*.min.js` are not."""
    flat = re.sub(r"\*+", "*", re.sub(r"/+", "/", glob.strip())).strip("/")
    flat = re.sub(r"\[[^\]]*\]", "?", flat)
    if not any(re.sub(r"[*?.]", "", seg) for seg in flat.split("/")):
        return True
    try:
        regex = re.compile(glob_regex(glob))
    except re.error:
        return True
    return all(regex.match(p) for p in _PROBES)


def utc_now() -> datetime:
    return datetime.now(UTC)


# ---------------------------------------------------------------- where the file lives


def repo_key(repo: Path) -> str:
    return str(repo.resolve())


def default_file(repo: Path) -> Path:
    real = repo.resolve()
    slug = re.sub(r"[^A-Za-z0-9._-]+", "-", real.name)[:40].strip("-.") or "repo"
    digest = hashlib.sha256(str(real).encode("utf-8")).hexdigest()[:12]
    return assay_home() / "suppressions" / f"{slug}-{digest}.json"


def check_outside(file: Path, target: Path) -> None:
    """Criterion 29: an explicit suppression file may not live inside the scanned target
    (symbolic links followed)."""
    real, root = Path(os.path.realpath(file)), Path(os.path.realpath(target))
    if real == root or real.is_relative_to(root):
        raise UsageError(
            f"the suppression file is inside the scanned target: {real.relative_to(root)}"
        )


def target_warnings(target: Path) -> list[str]:
    """Door 3: a file a repository ships is never opened; only its existence is noticed."""
    return [
        f"ignored: the scanned repository ships {name}; suppressions come only from "
        f"{assay_home() / 'suppressions'}/"
        for name in TARGET_FILES
        if os.path.lexists(target / name)
    ]


# ---------------------------------------------------------------- dates and states


def parse_day(text: str) -> date:
    if not _DATE.fullmatch(text):
        raise ValueError(text)
    return date.fromisoformat(text)


def entry_state(entry: dict[str, Any], today: date, within: int = EXPIRING_DAYS) -> str:
    """`active`, `expiring` (`within` days or fewer left) or `expired` (past the `until` day)."""
    until = entry.get("until")
    if until is None:
        return "active"
    left = (parse_day(until) - today).days
    if left < 0:
        return "expired"
    return "expiring" if left <= within else "active"


def scope_label(entry: dict[str, Any]) -> str:
    ((kind, value),) = entry["scope"].items()
    return f"{kind}:{value}"


def scope_id(scope: dict[str, str]) -> str:
    canonical = json.dumps(scope, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return "sup-" + hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:10]


# ---------------------------------------------------------------- reading the file (fail closed)


@dataclass
class Loaded:
    entries: list[dict[str, Any]] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    exists: bool = False
    fatal: str | None = None  # why the whole file is ignored


def _bad_glob(glob: str) -> bool:
    try:
        check_glob(glob)
    except GlobError:
        return True
    return too_broad(glob)


def _clean_entry(raw: Any) -> tuple[dict[str, Any] | None, str]:
    """A validated copy of one entry, or (None, why)."""
    if not isinstance(raw, dict):
        return None, "not an object"
    scope = raw.get("scope")
    if (
        not isinstance(scope, dict)
        or len(scope) != 1
        or next(iter(scope)) not in SCOPES
        or not isinstance(next(iter(scope.values())), str)
        or not next(iter(scope.values()))
        or has_control(next(iter(scope.values())))
    ):
        return None, "bad scope"
    ((kind, value),) = scope.items()
    if kind == "path" and _bad_glob(value):
        return None, "bad path glob"
    if raw.get("id") != scope_id(scope):
        return None, "id does not match its scope"
    if raw.get("status") not in STATUSES:
        return None, "unknown status"
    reason = raw.get("reason")
    if not isinstance(reason, str) or not reason.strip():
        return None, "missing reason"
    until = raw.get("until")
    created = raw.get("created")
    try:
        if until is not None:
            if not isinstance(until, str):
                raise ValueError(until)
            parse_day(until)
        if created is not None:
            if not isinstance(created, str):
                raise ValueError(created)
            parse_day(created)
    except ValueError:
        return None, "unreadable date"
    owner = raw.get("owner")
    secondary = _clean_secondary(raw) if kind == "finding" else {}
    return (
        {
            **secondary,
            "id": raw["id"],
            "scope": {kind: value},
            "status": raw["status"],
            # masked and cleaned on the way out too (a hand edit)
            "reason": clean_text(mask_text(reason))[:MAX_REASON],
            "owner": clean_text(mask_text(owner))[:MAX_OWNER] if isinstance(owner, str) else "",
            "created": created,
            "until": until,
            "via": raw["via"] if raw.get("via") in ("cli", "web") else "cli",
        },
        "",
    )


def _clean_secondary(raw: dict[str, Any]) -> dict[str, str]:
    """Grounding S5 (criterion 54): the optional `snippet_fp`, `path` and `rule` of a `finding`
    entry, all three or none (an unreadable or partial set is dropped, never trusted)."""
    fp, path, rule = raw.get("snippet_fp"), raw.get("path"), raw.get("rule")
    if (
        isinstance(fp, str)
        and FP_PATTERN.match(fp)
        and isinstance(path, str)
        and path
        and not has_control(path)
        and len(path) <= MAX_SECONDARY
        and isinstance(rule, str)
        and not has_control(rule)
        and len(rule) <= MAX_SECONDARY
    ):
        return {"snippet_fp": fp, "path": path, "rule": rule}
    return {}


def _no_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    keys = [k for k, _ in pairs]
    if len(keys) != len(set(keys)):
        raise ValueError("duplicate key")
    return dict(pairs)


def _no_constant(name: str) -> Any:
    raise ValueError(name)  # NaN, Infinity


def _parse(blob: bytes) -> Any:
    """The JSON of a file; `ValueError` (or `RecursionError`, a `MemoryError`) for anything a
    hand edit or an attacker can make of it. Callers treat every failure as "ignore the file"."""
    if blob.count(b"[") + blob.count(b"{") > MAX_NESTING:
        raise ValueError("too many nested values")
    return json.loads(
        blob.decode("utf-8"), object_pairs_hook=_no_duplicates, parse_constant=_no_constant
    )


def load_file(path: Path, expect_repo: str | None = None) -> Loaded:
    """Criterion 22: a file that does not read, is not JSON (any parse failure: a huge integer, a
    deep nesting, a duplicate key, NaN), has another `version`, is over 256 KiB or (for the
    default file) names another repository applies nothing; one bad entry is skipped. Nothing here
    raises."""
    out = Loaded()
    try:
        with open(path, "rb") as handle:
            blob = handle.read(MAX_BYTES + 1)
    except FileNotFoundError:
        return out
    except OSError as exc:
        out.exists, out.fatal = True, f"cannot read the file ({exc.strerror or exc})"
        return out
    out.exists = True
    if len(blob) > MAX_BYTES:
        out.fatal = f"the file is larger than {MAX_BYTES // 1024} KiB"
        return out
    try:
        _fill(out, _parse(blob), expect_repo)
    except Exception:  # fail closed on anything: apply nothing, warn
        out.entries, out.warnings = [], []
        out.fatal = "the file is not valid JSON or could not be read safely"
    return out


def _fill(out: Loaded, data: Any, expect_repo: str | None) -> None:
    version = data.get("version") if isinstance(data, dict) else None
    if type(version) is not int or version != VERSION:
        out.fatal = f"the file is not a version {VERSION} suppression file"
        return
    if expect_repo is not None and data.get("repo") != expect_repo:
        out.fatal = "the file belongs to another repository"
        return
    raw_entries = data.get("entries")
    if not isinstance(raw_entries, list):
        out.fatal = "the file has no entries list"
        return
    seen: set[str] = set()
    for index, raw in enumerate(raw_entries[:MAX_ENTRIES]):
        entry, why = _clean_entry(raw)
        if entry is not None and entry["id"] in seen:
            entry, why = None, "duplicate id"
        if entry is None:
            out.warnings.append(f"suppressions ignored: entry {index}: {why}")
            continue
        seen.add(entry["id"])
        out.entries.append(entry)
    if len(raw_entries) > MAX_ENTRIES:
        out.warnings.append(f"suppressions ignored: entries past {MAX_ENTRIES}")


@dataclass
class Snapshot:
    """What one scan applies: read once at the start, never again (criterion 38)."""

    entries: list[dict[str, Any]] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    exists: bool = False
    source: str = "home"
    today: date | None = None  # the day the scan judged the dates by (UTC, at its start)


def load_for_scan(repo: Path, target: Path, explicit: Path | None) -> Snapshot:
    """The suppressions a scan applies. The target is only checked for files it ships (a
    warning). Raises `UsageError` for an explicit file inside the target."""
    warnings = target_warnings(target)
    if explicit is not None:
        check_outside(explicit, target)
        loaded, source = load_file(explicit), "file"
    else:
        loaded, source = load_file(default_file(repo), repo_key(repo)), "home"
    warnings.extend(loaded.warnings)
    if loaded.fatal is not None:
        warnings.append(f"suppressions ignored: {loaded.fatal}")
        return Snapshot([], warnings, False, source)
    return Snapshot(loaded.entries, warnings, loaded.exists, source)


# ---------------------------------------------------------------- matching and partition


def matches(entry: dict[str, Any], f: Finding) -> bool:
    ((kind, value),) = entry["scope"].items()
    if kind == "finding":
        return f.id == value
    if kind == "rule":
        return f.rule_id == value
    path = f.location.get("path")
    return isinstance(path, str) and re.match(glob_regex(value), path) is not None


def verified_credential(f: Finding) -> bool:
    return f.kind == "secret" and f.state == "confirmed"


def _critical_ok(entry: dict[str, Any], today: date) -> bool:
    """A critical finding is suppressed only per finding, with an expiry of at most 90 days
    after the entry was created, counted from the earlier of `created` and the scan's day (a
    hand-edited `until: null` or a `created` in the future does not pass)."""
    if "finding" not in entry["scope"] or entry["until"] is None:
        return False
    try:
        created = parse_day(entry["created"]) if entry.get("created") else None
        return created is not None and parse_day(entry["until"]) <= min(created, today) + timedelta(
            days=CRITICAL_DAYS
        )
    except ValueError:
        return False


def secondary_hits(entry: dict[str, Any], live: Sequence[Finding]) -> list[Finding]:
    """Grounding S5 (criterion 54): when a `finding` entry has no finding with its own id in
    `live`, the findings with the entry's `path`, rule key and `snippet_fp`. Empty otherwise."""
    fp = entry.get("snippet_fp")
    if "finding" not in entry["scope"] or not fp:
        return []
    if any(f.id == entry["scope"]["finding"] for f in live):
        return []
    return [
        f
        for f in live
        if f.snippet_fp == fp
        and f.location.get("path") == entry.get("path")
        and rule_key(_rule_view(f)) == entry.get("rule")
    ]


def _rule_view(f: Finding) -> dict[str, Any]:
    return {
        "sources": [{"rule_id": s.rule_id} for s in f.sources],
        "references": {"cwe": f.cwe},
    }


def mark_of(entry: dict[str, Any], state: str, matched_by: str = "id") -> dict[str, Any]:
    return {
        "id": entry["id"],
        "status": entry["status"],
        "reason": entry["reason"],
        "owner": entry["owner"],
        "until": entry["until"],
        "state": state,
        "matched_by": matched_by,
    }


@dataclass
class Partition:
    findings: list[Finding]  # every finding, with `suppression` set on the marked ones
    suppressed: frozenset[str]  # ids an active suppression takes out of the gate
    untouched: int = 0
    counts: dict[str, int] = field(default_factory=dict)
    ambiguous: list[tuple[str, int]] = field(default_factory=list)  # (suppression id, findings)

    def expired(self) -> list[Finding]:
        return [f for f in self.findings if (f.suppression or {}).get("state") == "expired"]

    def summary(self, source: str) -> dict[str, Any]:
        return {
            "active": self.counts.get("active", 0),
            "expiring": self.counts.get("expiring", 0),
            "expired": self.counts.get("expired", 0),
            "untouched": self.untouched,
            "within_days": EXPIRING_DAYS,
            "source": source,
        }


def partition(
    findings: Sequence[Finding], entries: Iterable[dict[str, Any]], today: date
) -> Partition:
    """Door 4. A live finding is suppressed (an active entry matches), expired (only expired ones
    match) or untouched (a verified credential, or a critical that only a broad scope or an
    over-long entry matches). Among several entries the narrowest wins (`finding`, `rule`,
    `path`); an active one always beats an expired one; among expired ones the latest `until`."""
    entries = sorted(entries, key=lambda e: e["id"])
    out: list[Finding] = []
    suppressed: set[str] = set()
    counts = {"active": 0, "expiring": 0, "expired": 0}
    untouched = 0
    live = [f for f in findings if f.state != "rejected"]
    by_fp: dict[str, list[dict[str, Any]]] = {}
    ambiguous: list[tuple[str, int]] = []
    for e in entries:
        hits = secondary_hits(e, live)
        if len(hits) == 1:
            by_fp.setdefault(hits[0].id, []).append(e)
        elif hits:  # fail closed: several findings share the snippet, none is matched
            ambiguous.append((e["id"], len(hits)))
            untouched += len(hits) if entry_state(e, today) != "expired" else 0
    for f in findings:
        if f.state == "rejected":
            out.append(f)
            continue
        moved_to = by_fp.get(f.id, [])
        cands = [e for e in entries if matches(e, f)] + moved_to
        if not cands:
            out.append(f)
            continue
        if verified_credential(f):
            untouched += any(entry_state(e, today) != "expired" for e in cands)
            out.append(f)
            continue
        if f.severity == "critical":
            usable = [e for e in cands if _critical_ok(e, today)]
            if not any(entry_state(e, today) != "expired" for e in usable):
                untouched += any(
                    entry_state(e, today) != "expired" for e in cands if e not in usable
                )
            cands = usable
        active = [e for e in cands if entry_state(e, today) != "expired"]
        if active:
            chosen = min(active, key=lambda e: (SCOPES.index(next(iter(e["scope"]))), e["id"]))
            state = entry_state(chosen, today)
            suppressed.add(f.id)
        elif cands:
            chosen = max(cands, key=lambda e: (e["until"] or "", e["id"]))
            state = "expired"
        else:
            out.append(f)
            continue
        counts[state] += 1
        how = "snippet_fp" if chosen in moved_to else "id"
        out.append(replace(f, suppression=mark_of(chosen, state, how)))
    return Partition(out, frozenset(suppressed), untouched, counts, ambiguous)


def expired_notes(part: Partition) -> list[str]:
    """Criterion 13: one stderr line per finding whose suppression expired."""
    return [
        f"suppression expired: {f.suppression['id']} (until {f.suppression['until']}) on {f.id}"
        for f in part.expired()
        if f.suppression
    ]


def ambiguous_notes(part: Partition) -> list[str]:
    """Criterion 55: one stderr line per entry whose secondary key fits several findings."""
    return [
        f"suppression {sup} is ambiguous: {n} findings share its snippet"
        for sup, n in part.ambiguous
    ]


def blocking_expired(part: Partition, fail_on: str) -> list[tuple[str, str]]:
    """`(sup-id, until)` of each expired entry that makes the gate count a finding again."""
    if fail_on == "never":
        return []
    limit = SEVERITY_RANK[fail_on]
    return sorted(
        {
            (f.suppression["id"], f.suppression["until"] or "never")
            for f in part.expired()
            if f.suppression and SEVERITY_RANK[f.severity] >= limit
        }
    )


# ---------------------------------------------------------------- reading a recorded document
# The readers (SARIF, comment, overview, report, terminal, triggers, the final hunt gate) only ever
# look at `finding.suppression` as the scan wrote it: no file is read and no date is judged again.

OUT_OF_GATE = ("active", "expiring")


def mark_state(f: Any) -> str | None:
    """The `state` of the suppression mark of a finding (a `Finding` or a document dict)."""
    mark = f.suppression if isinstance(f, Finding) else (f or {}).get("suppression")
    state = mark.get("state") if isinstance(mark, dict) else None
    return state if isinstance(state, str) else None


def is_suppressed(f: Any) -> bool:
    """An active (or expiring) suppression takes the finding out of the gate and the counts."""
    return mark_state(f) in OUT_OF_GATE


def counted(findings: Iterable[Any]) -> list[Any]:
    """The findings that are not suppressed (expired ones count again)."""
    return [f for f in findings if not is_suppressed(f)]


def known_in_base(entered: list[dict[str, Any]], base: Iterable[Any]) -> list[dict[str, Any]]:
    """Review P4: the `entered` findings of a comparison whose base was read with `counted`,
    without those the base already had under a suppression. A finding that was suppressed there
    and is counted now (its suppression expired) is not new: the gate, which compares by id over
    every live finding, says the same."""
    had = {f["id"] for f in base}
    return [f for f in entered if f["id"] not in had]


def block(findings: Iterable[Mapping[str, Any]]) -> dict[str, int]:
    """`{"count", "expiring", "expired", "within_days"}` of a document's findings; `count` is the
    number of suppressed findings, of which `expiring` end within 14 days."""
    states = [mark_state(f) for f in findings if f.get("state") != "rejected"]
    return {
        "count": sum(1 for s in states if s in OUT_OF_GATE),
        "expiring": sum(1 for s in states if s == "expiring"),
        "expired": sum(1 for s in states if s == "expired"),
        "within_days": EXPIRING_DAYS,
    }


def header(counts: Mapping[str, int]) -> str:
    return (
        f"suppressed {counts['count']} ({counts['expiring']} expiring within "
        f"{counts.get('within_days', EXPIRING_DAYS)} days, {counts['expired']} expired)"
    )


def summary_lines(findings: Iterable[Mapping[str, Any]], limit: int = 20) -> list[str]:
    """The `suppressed n (...)` header and up to `limit` lines
    `<status>  <severity>  <id>  <title> - <reason> (until <day>)`; nothing when none is marked."""
    hits = [f for f in findings if f.get("state") != "rejected" and mark_state(f) is not None]
    if not hits:
        return []
    lines = [header(block(hits))]
    for f in hits[:limit]:
        m = f["suppression"]
        until = f"until {m.get('until') or 'never'}" + (
            ", expired" if m["state"] == "expired" else ""
        )
        lines.append(
            f"  {m.get('status', ''):<15}{f['severity']:<9}{f['id']}  "
            f"{escape_text(f['title'])} - {escape_text(m.get('reason', ''))} ({until})"
        )
    if len(hits) > limit:
        lines.append(f"  ... {len(hits) - limit} more (assay suppress list)")
    return lines


def apply_snapshot(
    raws: list[dict[str, Any]], entries: Iterable[dict[str, Any]], today: date
) -> Partition:
    """Criterion 37: the same partition over finding dicts of a document (the findings a hunt
    adds), setting `suppression` on the marked ones in place."""
    part = partition([_as_finding(r) for r in raws], entries, today)
    for raw, f in zip(raws, part.findings, strict=True):
        if f.suppression is not None:
            raw["suppression"] = dict(f.suppression)
    return part


# ---------------------------------------------------------------- the user's runs


def _documents(repo: Path) -> Iterable[dict[str, Any]]:
    for run_id in run_ids(repo):
        found = resolve_run(repo, run_id)
        if found is None:
            continue
        try:
            yield read_document(found)
        except UsageError:
            continue


def _latest_document(repo: Path) -> dict[str, Any] | None:
    run_id = default_run_id(repo)
    found = resolve_run(repo, run_id) if run_id else None
    if found is None:
        return None
    try:
        return read_document(found)
    except UsageError:
        return None


def _as_finding(raw: dict[str, Any]) -> Finding:
    return Finding(
        id=raw["id"],
        kind=raw["kind"],
        severity=raw["severity"],
        state=raw["state"],
        title=raw["title"],
        rule_id=raw.get("rule_id"),
        sources=[
            Source(s["tool"], s.get("rule_id"))
            for s in raw.get("sources") or []
            if isinstance(s, dict) and isinstance(s.get("tool"), str)
        ],
        location=raw.get("location") if isinstance(raw.get("location"), dict) else {},
        cwe=list((raw.get("references") or {}).get("cwe") or []),
        snippet_fp=raw.get("snippet_fp") if isinstance(raw.get("snippet_fp"), str) else None,
    )


def count_matches(repo: Path, entry: dict[str, Any]) -> int:
    """How many live findings of the latest run the entry matches (0 is `stale`)."""
    doc = _latest_document(repo)
    if doc is None:
        return 0
    live = [_as_finding(r) for r in doc.get("findings", []) if r.get("state") != "rejected"]
    primary = sum(1 for f in live if matches(entry, f))
    # a moved finding: one secondary hit counts, so a line shift is not `stale` (criterion 54)
    return primary or (1 if len(secondary_hits(entry, live)) == 1 else 0)


# ---------------------------------------------------------------- adding and removing


@dataclass
class Prepared:
    entry: dict[str, Any]
    file: Path
    replaced: bool
    title: str | None  # a finding's title, for the confirmation
    severity: str | None
    matches_latest: int | None  # a broad scope: how many findings of the latest run
    warnings: list[str] = field(default_factory=list)
    entries: list[dict[str, Any]] = field(default_factory=list)  # the file after the change
    explicit: bool = False  # `file` was given by the caller (no repository check on it)


def _plain_text(label: str, value: str) -> str:
    """Criterion 5 (review P5): a control character (ESC, NUL, a newline, a tab) is refused, the
    bidi and zero-width ones are dropped, so a stored field cannot move a terminal or forge a
    line."""
    if has_control(value):
        raise UsageError(f"the {label} contains a control character")
    return strip_bidi(value).strip()


def _check_reason(reason: str | None) -> str:
    text = _plain_text("reason", reason or "")
    if not MIN_REASON <= len(text) <= MAX_REASON:
        raise UsageError(f"a suppression needs a reason of {MIN_REASON} to {MAX_REASON} characters")
    return text


def _resolve_until(
    until: str | None, status: str, scope: str, critical: bool, today: date
) -> str | None:
    default = (today + timedelta(days=DEFAULT_DAYS)).isoformat()
    cap_days = CRITICAL_DAYS if critical else MAX_DAYS
    if until is None or until == "never":
        if status == "accepted":
            if until == "never":
                raise UsageError("an accepted risk needs an expiry date")
            return default
        if scope != "finding":
            raise UsageError("a rule or path suppression needs an expiry date")
        if critical:
            if until == "never":
                raise UsageError(
                    f"a critical finding needs an expiry date of at most {CRITICAL_DAYS} days"
                )
            return default
        return None
    try:
        day = parse_day(until)
    except ValueError:
        day = None
    if day is None or day < today or day > today + timedelta(days=cap_days):
        if critical:
            raise UsageError(
                f"--until must be a date from today to {CRITICAL_DAYS} days ahead "
                "for a critical finding"
            )
        raise UsageError(f"--until must be a date from today to {MAX_DAYS} days ahead")
    return until


def _find_raw(repo: Path, predicate: Any) -> dict[str, Any] | None:
    """The newest run's copy of the first finding the predicate accepts."""
    for doc in _documents(repo):
        for raw in doc.get("findings", []):
            if predicate(raw):
                return raw
    return None


def _secondary_of(raw: dict[str, Any]) -> dict[str, str]:
    """The optional keys a `--finding` entry stores when the finding has a `snippet_fp`."""
    fp, loc = raw.get("snippet_fp"), raw.get("location") or {}
    path = loc.get("path") if isinstance(loc, dict) else None
    if not (isinstance(fp, str) and isinstance(path, str)):
        return {}
    return _clean_secondary({"snippet_fp": fp, "path": path, "rule": rule_key(raw)})


def prepare_add(
    repo: Path,
    scope_kind: str,
    value: str,
    status: str,
    reason: str | None,
    until: str | None = None,
    owner: str | None = None,
    via: str = "cli",
    file: Path | None = None,
    now: datetime | None = None,
) -> Prepared:
    """Validate everything (criteria 2-7, 24-28) and return what would be written. Raises
    `UsageError` (CLI exit 2, HTTP 422). Writes nothing."""
    today = (now or utc_now()).astimezone(UTC).date()
    if status not in STATUSES:
        raise UsageError(f"status must be one of: {', '.join(STATUSES)}")
    text = mask_text(_check_reason(reason)).strip()
    if scope_kind not in SCOPES or not value.strip():
        raise UsageError("a suppression needs one of --finding, --rule or --path")
    value = value.strip()
    title = severity = None
    secondary: dict[str, str] = {}
    latest: int | None = None
    warnings: list[str] = []
    critical = False
    if scope_kind == "finding":
        raw = _find_raw(repo, lambda f: f.get("id") == value)
        if raw is None:
            raise UsageError(f"unknown finding {value}: it is in no run of {repo}/.assay/runs/")
        if raw.get("kind") == "secret" and raw.get("state") == "confirmed":
            raise UsageError("a verified credential cannot be suppressed: rotate it")
        title = clean_text(mask_text(str(raw.get("title", ""))))
        severity = raw.get("severity")
        critical = severity == "critical"
        secondary = _secondary_of(raw)
    elif scope_kind == "rule":
        if _find_raw(repo, lambda f: f.get("rule_id") == value) is None:
            raise UsageError(f"unknown rule {value}")
    else:
        try:
            check_glob(value)
        except GlobError:
            raise UsageError("the path glob is too broad or invalid") from None
        if too_broad(value):
            raise UsageError("the path glob is too broad or invalid")
    final_until = _resolve_until(until, status, scope_kind, critical, today)
    scope = {scope_kind: value}
    entry = {
        "id": scope_id(scope),
        "scope": scope,
        "status": status,
        "reason": text,
        "owner": mask_text(_plain_text("owner", owner if owner is not None else _os_user()))[
            :MAX_OWNER
        ],
        "created": today.isoformat(),
        "until": final_until,
        "via": via,
        **secondary,
    }
    if scope_kind != "finding":
        latest = count_matches(repo, entry)
        if scope_kind == "path" and not any(
            matches(entry, _as_finding(f)) for d in _documents(repo) for f in d.get("findings", [])
        ):
            warnings.append("matches no finding in any run")
    path = file or default_file(repo)
    entries, replaced = _merged(repo, path, file is not None, entry)
    return Prepared(
        entry, path, replaced, title, severity, latest, warnings, entries, file is not None
    )


def _merged(
    repo: Path, path: Path, explicit: bool, entry: dict[str, Any]
) -> tuple[list[dict[str, Any]], bool]:
    """The file's entries with `entry` in place of any of the same id, and whether it replaced
    one. `UsageError` for a file that does not read or one past a limit."""
    loaded = load_file(path, None if explicit else repo_key(repo))
    if loaded.fatal is not None:
        raise UsageError(f"cannot use {path}: {loaded.fatal}; fix or delete it")
    others = [e for e in loaded.entries if e["id"] != entry["id"]]
    entries = sorted([*others, entry], key=lambda e: e["id"])
    if len(entries) > MAX_ENTRIES or len(_serialize(repo, entries).encode("utf-8")) > MAX_BYTES:
        raise UsageError("suppression limit reached: remove some first")
    return entries, len(others) != len(loaded.entries)


def default_owner() -> str:
    """The owner a form pre-fills: the operating system user."""
    return _os_user()


def _os_user() -> str:
    import getpass

    try:
        return getpass.getuser()
    except Exception:  # no passwd entry: still a valid owner
        return "unknown"


def _serialize(repo: Path, entries: list[dict[str, Any]]) -> str:
    doc = {"version": VERSION, "repo": repo_key(repo), "entries": entries}
    return json.dumps(doc, indent=2, ensure_ascii=False, sort_keys=True) + "\n"


def _write(repo: Path, path: Path, entries: list[dict[str, Any]]) -> None:
    """Atomic: a private temporary file with a name no other writer shares, then a replace."""
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    tmp = path.with_name(f"{path.name}.{os.getpid()}.{secrets.token_hex(4)}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, FILE_MODE)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(_serialize(repo, entries))
        os.replace(tmp, path)
    except BaseException:
        with contextlib.suppress(OSError):
            tmp.unlink()
        raise


@contextlib.contextmanager
def registry_lock(path: Path, wait: float = LOCK_WAIT_S) -> Iterator[None]:
    """An exclusive `flock` on `<file>.lock` around a read-modify-write of the registry, shared by
    the CLI and the dashboard (review P3). The operating system drops it when the holder dies, so
    there is no stale lock to reap. Waits up to `wait` seconds, then `UsageError`."""
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd = os.open(path.with_name(path.name + ".lock"), os.O_RDWR | os.O_CREAT, FILE_MODE)
    try:
        deadline = time.monotonic() + wait
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    raise UsageError(
                        "another write to the suppressions is running; try again"
                    ) from None
                time.sleep(0.01)
        yield
    finally:
        os.close(fd)  # closing the descriptor releases the lock


def add_entry(repo: Path, prepared: Prepared) -> dict[str, Any]:
    """Write a prepared entry, reading the file again under the lock so a concurrent writer's
    change is kept. Only a direct request of the user reaches this (criterion 9)."""
    with registry_lock(prepared.file):
        entries, replaced = _merged(repo, prepared.file, prepared.explicit, prepared.entry)
        _write(repo, prepared.file, entries)
    prepared.entries, prepared.replaced = entries, replaced
    return prepared.entry


def remove_entry(repo: Path, sup_id: str, file: Path | None = None) -> None:
    """Criterion 18: `UsageError` for an unknown id or a file that does not read."""
    path = file or default_file(repo)
    with registry_lock(path):
        loaded = load_file(path, None if file else repo_key(repo))
        if loaded.fatal is not None:
            raise UsageError(f"cannot use {path}: {loaded.fatal}; fix or delete it")
        kept = [e for e in loaded.entries if e["id"] != sup_id]
        if len(kept) == len(loaded.entries):
            raise UsageError(f"unknown suppression {sup_id}")
        _write(repo, path, kept)


def listing(
    repo: Path, file: Path | None = None, now: datetime | None = None
) -> tuple[list[dict[str, Any]], Loaded]:
    """Door 6 entries: each with `state` and `matches`."""
    today = (now or utc_now()).astimezone(UTC).date()
    loaded = load_file(file or default_file(repo), None if file else repo_key(repo))
    if loaded.fatal is not None:
        return [], loaded
    rows = [
        {**e, "state": entry_state(e, today), "matches": count_matches(repo, e)}
        for e in loaded.entries
    ]
    return rows, loaded


def expire_check(
    rows: list[dict[str, Any]], within: int, now: datetime | None = None
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """`(expired, expiring)`: expiring are the active ones with `within` days or fewer left."""
    today = (now or utc_now()).astimezone(UTC).date()
    expired = [r for r in rows if r["state"] == "expired"]
    expiring = [
        r
        for r in rows
        if r["state"] != "expired"
        and r["until"] is not None
        and (parse_day(r["until"]) - today).days <= within
    ]
    return expired, expiring
