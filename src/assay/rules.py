"""Which CodeQL suite and which Semgrep registry rulesets a scan uses, and the pin of the rulesets
(app-controls S1, AD-296, AD-297).

The choices are pure functions: the closed lists, the head-config-trust clamp (a repository's own
`assay.yaml` may only BROADEN the CodeQL suite and only ADD rulesets; the global config and flags
may narrow) and the check of a downloaded ruleset against `semgrep-rules.lock`. The rules are the
user's own download (Semgrep Rules License v1.0: internal use, no redistribution): they are never
committed to the repository and never put in the image. Network and the file system go through the
functions `fetch_all`, `write_lock` and `load_pinned`, which tests drive with a fake downloader."""

from __future__ import annotations

import contextlib
import fcntl
import hashlib
import json
import os
import shutil
import tempfile
import threading
import urllib.request
import uuid
from collections.abc import Callable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import yaml

from assay.home import write_private, write_private_bytes
from assay.jsonguard import yaml_load
from assay.tools.locate import tools_dir

# -- the closed lists --------------------------------------------------------------------------

# narrowest to broadest: `security-and-quality` holds the other two (measured: 203, 105, 89 JS)
SUITES = ("code-scanning", "security-extended", "security-and-quality")
DEFAULT_SUITE = "security-extended"
RULESETS = (
    "p/default",
    "p/owasp-top-ten",
    "p/security-audit",
    "p/cwe-top-25",
    "p/findsecbugs",
    "p/python",
    "p/jwt",
    "p/insecure-transport",
)
DEFAULT_RULESETS = ("p/default", "p/owasp-top-ten")
# absolute floor of a download, so a truncated or hollowed ruleset is never pinned (measured
# 2026-11-23: p/default 1074 rules, p/owasp-top-ten 560); any other pack needs at least one rule
MIN_RULES = {"p/default": 800, "p/owasp-top-ten": 300}
SHRINK_RATIO = 0.7  # a refresh below this share of the pinned count is refused

REGISTRY_HOST = "semgrep.dev"
REGISTRY_URL = "https://semgrep.dev/c/{name}"
MAX_RULESET_BYTES = 40 * 1024 * 1024  # p/default is about 9 MB; a registry change of 4x stops
LOCK_NAME = "semgrep-rules.lock"
RULES_DIR = "semgrep-rules"
# the run's work-folder copies live in this folder; see `strip_pin_prefix`
PIN_DIR = "assay-pinned-rules"
PIN_MARKER = PIN_DIR + "."
REFRESH_HINT = "run `assay install --refresh-rules`"

SUITE_REASON = "narrower than the effective suite"
RULESET_REASON = "a repository cannot remove a ruleset"


class RulesError(Exception):
    """A ruleset could not be fetched, read or verified; the message says why."""


def check_suite(value: str) -> str:
    if value not in SUITES:
        raise ValueError(f"codeql.suite must be one of {', '.join(SUITES)}")
    return value


def check_rulesets(values: Sequence[str]) -> list[str]:
    """The names, or `ValueError` naming the first one outside the closed list."""
    for name in values:
        if name not in RULESETS:
            raise ValueError(
                f"unknown semgrep ruleset {name!r}; valid rulesets: {', '.join(RULESETS)}"
            )
    return list(values)


# -- head-config-trust: the repository may only broaden ----------------------------------------


def resolve_suite(trusted: str | None, repo: str | None) -> tuple[str, list[dict[str, str]]]:
    """`(suite, ignored)`. `trusted` is the flag or the global config (None: the default). A
    repository value narrower than that is dropped and recorded; a broader one is honoured."""
    base = trusted or DEFAULT_SUITE
    if repo is None or repo == base:
        return base, []
    if SUITES.index(repo) > SUITES.index(base):
        return repo, []
    return base, [{"key": "codeql.suite", "value": repo, "effective": base, "reason": SUITE_REASON}]


def resolve_rulesets(
    trusted: Sequence[str] | None, repo: Sequence[str] | None
) -> tuple[list[str], list[dict[str, str]]]:
    """`(rulesets, ignored)`. The repository's names that are not yet in the effective list are
    added; each name it leaves out of that list is a removal, ignored and recorded."""
    base = list(trusted) if trusted else list(DEFAULT_RULESETS)
    if repo is None:
        return base, []
    effective = [*base, *(n for n in repo if n not in base)]
    shown = ",".join(effective)
    ignored = [
        {"key": "semgrep.rulesets", "value": n, "effective": shown, "reason": RULESET_REASON}
        for n in base
        if n not in repo
    ]
    return effective, ignored


# -- the lock ----------------------------------------------------------------------------------


def lock_path() -> Path:
    return tools_dir() / LOCK_NAME


def rules_root() -> Path:
    return tools_dir() / RULES_DIR


_held = threading.local()


@contextlib.contextmanager
def locked(lock_file: Path | None = None) -> Iterator[None]:
    """An exclusive `flock` on `<lock>.lck` around an install, a refresh or a prune, so a prune
    never deletes the folder of an install that has renamed its stage but not yet written the
    lock. Re-entrant in one thread; two threads or processes take turns."""
    path = (lock_file or lock_path()).with_name((lock_file or lock_path()).name + ".lck")
    if getattr(_held, "depth", 0):
        _held.depth += 1
        try:
            yield
        finally:
            _held.depth -= 1
        return
    _private_dir(path.parent)
    fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        _held.depth = 1
        yield
    finally:
        _held.depth = 0
        os.close(fd)  # closing the descriptor releases the lock


def _private_dir(path: Path) -> None:
    """Create `path` (and parents) and make a folder this call created `0700`."""
    if path.is_dir():
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    with contextlib.suppress(FileExistsError):
        path.mkdir(mode=0o700)


def file_stem(name: str) -> str:
    return name.replace("/", "_")


def short(digest: str) -> str:
    return digest[:12]


def read_lock(path: Path | None = None) -> dict[str, dict[str, Any]] | None:
    """The `rulesets` of the lock, or None when there is no lock. A lock that cannot be read is
    an error, never read as "no lock" (that would silently go back to the unpinned registry)."""
    path = path or lock_path()
    if not path.is_file():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        rulesets = data["rulesets"]
        if not isinstance(rulesets, dict):
            raise TypeError("rulesets")
        for name, entry in rulesets.items():
            if not (isinstance(entry["sha256"], str) and isinstance(entry["file"], str)):
                raise TypeError(name)
    except (OSError, ValueError, KeyError, TypeError) as exc:
        raise RulesError(f"{path.name} is unreadable ({exc}); {REFRESH_HINT}") from exc
    return rulesets


def write_lock(entries: Mapping[str, Mapping[str, Any]], path: Path | None = None) -> None:
    """Write the lock atomically and `0600` (a private temporary file, then a rename)."""
    path = path or lock_path()
    body = json.dumps({"version": 1, "rulesets": dict(entries)}, indent=2, sort_keys=True) + "\n"
    write_private(path, body)


@dataclass
class Pinned:
    """What a scan loads: `files` (name, path of a verified copy, sha256) for the rulesets read
    from the lock; `unpinned` (names read from the registry, no lock); `failed` (name, why) for a
    ruleset of the effective list the run cannot load."""

    files: list[tuple[str, Path, str]] = field(default_factory=list)
    unpinned: list[str] = field(default_factory=list)
    failed: list[tuple[str, str]] = field(default_factory=list)
    # no lock: a default ruleset that was never installed (a note, not a failure: today's
    # behaviour is `p/default` alone)
    not_loaded: list[str] = field(default_factory=list)
    locked: bool = False


def load_pinned(names: Sequence[str], workdir: Path, lock_file: Path | None = None) -> Pinned:
    """Verify each wanted ruleset against the lock and copy the verified bytes into `workdir`.

    No lock: `p/default` and any ruleset the user named beyond the defaults come from the registry
    (`unpinned`); a default ruleset that was never installed is `failed` with a reason, never
    silent. With a lock: a ruleset the lock lacks is `failed` ("not installed"); a file whose
    sha256 differs from the lock, or that is gone, raises `RulesError` (the tool fails; nothing is
    downloaded again)."""
    out = Pinned()
    lock = read_lock(lock_file)
    if lock is None:
        for name in names:
            if name == "p/default" or name not in DEFAULT_RULESETS:
                out.unpinned.append(name)
            else:
                out.not_loaded.append(name)
        return out
    out.locked = True
    dest = workdir / PIN_DIR
    _private_dir(dest)
    for name in names:
        entry = lock.get(name)
        if entry is None:
            out.failed.append(
                (name, "not in semgrep-rules.lock; install it with `assay install --tools semgrep`")
            )
            continue
        source = (lock_file.parent if lock_file else tools_dir()) / entry["file"]
        try:
            blob = source.read_bytes()
        except OSError as exc:
            raise RulesError(
                f"ruleset {name} changed since install (file unreadable: {exc.strerror}); "
                f"{REFRESH_HINT}"
            ) from exc
        digest = hashlib.sha256(blob).hexdigest()
        if digest != entry["sha256"]:
            raise RulesError(f"ruleset {name} changed since install; {REFRESH_HINT}")
        copy = dest / f"{file_stem(name)}.yaml"
        write_private_bytes(copy, blob)  # semgrep reads the bytes that were just verified
        out.files.append((name, copy, digest))
    return out


def strip_pin_prefix(rule_id: str) -> str:
    """The registry's own rule id of `rule_id`, a rule id Semgrep built from a config file read
    by path. Semgrep puts the file's FOLDER in front as dotted words, and it drops or changes
    characters of the folder name (measured with 1.176.0: a space is dropped, a leading dot gives
    `..`), so the prefix cannot be rebuilt. The copies therefore live in a folder named
    `PIN_DIR`, a name Semgrep keeps as it is, and everything up to and including the LAST
    `PIN_MARKER` is cut. A registry rule id never contains the marker (`count_rules` refuses a
    file that does), so what follows the last one is the id, whatever the work folder was."""
    cut = rule_id.rfind(PIN_MARKER)
    return rule_id[cut + len(PIN_MARKER) :] if cut >= 0 else rule_id


def rules_note(pinned: Pinned) -> str:
    """The `rules:` line of the Semgrep notes (criterion 3 and 7)."""
    parts = [f"{n}@{short(d)}" for n, _p, d in pinned.files]
    parts += [f"{n} (unpinned)" for n in pinned.unpinned]
    return "rules: " + ", ".join(parts) if parts else "rules: none loaded"


def not_loaded_note(pinned: Pinned) -> str | None:
    """The loud note for default rulesets that were never installed (no lock yet)."""
    if not pinned.not_loaded:
        return None
    return (
        f"not loaded: {', '.join(pinned.not_loaded)} (not installed; "
        "run `assay install --tools semgrep` to pin and load them)"
    )


# -- fetch at install time ---------------------------------------------------------------------


class _RegistryOnly(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[no-untyped-def]
        if not host_ok(newurl):
            raise RulesError(f"refused a redirect to {urlsplit(newurl).hostname or 'a bad URL'}")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def host_ok(url: str) -> bool:
    parts = urlsplit(url)
    return parts.scheme == "https" and parts.hostname == REGISTRY_HOST and not parts.username


def download_ruleset(url: str, dest: Path, max_bytes: int = MAX_RULESET_BYTES) -> None:
    """Stream `url` to `dest`: https, host `semgrep.dev` (also across redirects), size capped."""
    if not host_ok(url):
        raise RulesError(f"refused a ruleset URL outside https://{REGISTRY_HOST}: {url}")
    opener = urllib.request.build_opener(_RegistryOnly)
    request = urllib.request.Request(url, headers={"User-Agent": "assay-install"})  # noqa: S310
    try:
        with opener.open(request, timeout=120) as reply, dest.open("wb") as out:
            done = 0
            while chunk := reply.read(1024 * 1024):
                done += len(chunk)
                if done > max_bytes:
                    raise RulesError(f"ruleset is larger than {max_bytes // 1024**2} MB: refused")
                out.write(chunk)
    except RulesError:
        raise
    except Exception as exc:  # network, TLS, HTTP status
        raise RulesError(f"download failed: {exc}") from exc


def count_rules(blob: bytes) -> int:
    """Parse a downloaded ruleset as data (no code runs) and return its number of rules. Depth and
    alias-expansion guards come from `jsonguard.yaml_load`. `RulesError` when it is not a Semgrep
    rules document."""
    try:
        data = yaml_load(blob)
    except (yaml.YAMLError, ValueError, UnicodeDecodeError) as exc:
        raise RulesError(f"not a readable rules file: {str(exc)[:120]}") from exc
    rules = data.get("rules") if isinstance(data, dict) else None
    if not isinstance(rules, list) or not rules:
        raise RulesError("not a Semgrep rules file: no `rules` list")
    if not all(isinstance(r, dict) and isinstance(r.get("id"), str) for r in rules):
        raise RulesError("not a Semgrep rules file: a rule has no id")
    if any(PIN_MARKER in r["id"] for r in rules):
        raise RulesError(f"a rule id contains {PIN_MARKER!r}, which Assay reserves; refused")
    return len(rules)


def check_count(
    name: str, rules: int, pinned: Mapping[str, Any] | None, allow_shrink: bool
) -> None:
    """Refuse a ruleset that is too small to be the real one (a silent false negative)."""
    floor = MIN_RULES.get(name, 1)
    if rules < floor:
        raise RulesError(
            f"only {rules} rules, fewer than the {floor} that {name} always has: "
            "truncated or hollowed download refused"
        )
    before = pinned.get("rules") if pinned else None
    if isinstance(before, int) and not allow_shrink and rules < SHRINK_RATIO * before:
        raise RulesError(
            f"{rules} rules, below {int(SHRINK_RATIO * 100)}% of the {before} pinned now; "
            "refused (pass --allow-shrink if the registry really shrank)"
        )


Downloader = Callable[[str, Path], None]


def fetch_all(
    names: Sequence[str],
    downloader: Downloader = download_ruleset,
    now: Callable[[], datetime] = lambda: datetime.now(UTC),
    say: Callable[[str], None] = lambda _m: None,
    lock_file: Path | None = None,
    keep: Mapping[str, Mapping[str, Any]] | None = None,
    allow_shrink: bool = False,
) -> dict[str, dict[str, Any]]:
    """Download every ruleset in `names` and write them and the lock, or write nothing. `keep`
    holds lock entries that stay as they are (a ruleset added later does not move the others).

    Everything lands in a staging folder first; only when each download parsed does the folder
    become `semgrep-rules/<date>-<id>/` and the lock move (an atomic rename), so an offline or
    failed install leaves the previous pin untouched. A download with fewer rules than
    `MIN_RULES` allows is refused, and so is one below `SHRINK_RATIO` of the count already pinned
    for that name, unless `allow_shrink`. Runs under `locked()`. Returns the new lock entries."""
    lock_file = lock_file or lock_path()
    with locked(lock_file):
        return _fetch_all(names, downloader, now, say, lock_file, keep, allow_shrink)


def _fetch_all(
    names: Sequence[str],
    downloader: Downloader,
    now: Callable[[], datetime],
    say: Callable[[str], None],
    lock_file: Path,
    keep: Mapping[str, Mapping[str, Any]] | None,
    allow_shrink: bool,
) -> dict[str, dict[str, Any]]:
    root = lock_file.parent / RULES_DIR
    _private_dir(root)
    previous = read_lock(lock_file) or {}
    stage = Path(tempfile.mkdtemp(prefix=".tmp-rules-", dir=root))
    try:
        stamp = now().strftime("%Y-%m-%d")
        entries: dict[str, dict[str, Any]] = {}
        final = root / f"{stamp}-{uuid.uuid4().hex[:6]}"
        for name in names:
            if name not in RULESETS:
                raise RulesError(f"{name}: not in the closed list of rulesets")
            say(f"downloading {name}")
            staged = stage / f"{file_stem(name)}.yaml"
            try:
                downloader(REGISTRY_URL.format(name=name), staged)
                staged.chmod(0o600)
                blob = staged.read_bytes()
                rules = count_rules(blob)
                check_count(name, rules, previous.get(name), allow_shrink)
            except (RulesError, OSError) as exc:
                raise RulesError(f"{name}: {exc}") from exc
            entries[name] = {
                "sha256": hashlib.sha256(blob).hexdigest(),
                "fetched": now().strftime("%Y-%m-%dT%H:%M:%SZ"),
                "rules": rules,
                "file": f"{RULES_DIR}/{final.name}/{staged.name}",
            }
        stage.rename(final)
        merged = {**(keep or {}), **entries}
        write_lock(merged, lock_file)
        return merged
    finally:
        shutil.rmtree(stage, ignore_errors=True)
        _prune(root, keep=_kept(lock_file))


def _kept(lock_file: Path) -> set[str]:
    try:
        lock = read_lock(lock_file) or {}
    except RulesError:
        return set()
    return {Path(e["file"]).parent.name for e in lock.values()}


def _prune(root: Path, keep: set[str]) -> None:
    """Remove rule folders no lock entry points to (older installs), and stale staging."""
    if not keep:
        return
    for child in root.iterdir():
        if child.is_dir() and child.name not in keep and not child.name.startswith(".tmp-rules-"):
            shutil.rmtree(child, ignore_errors=True)


def doctor_rows(lock_file: Path | None = None) -> list[dict[str, Any]]:
    """For `assay doctor`: one row per pinned ruleset (name, sha256 prefix, date, rule count and
    whether the file still matches), or [] when nothing is pinned. A damaged lock is one row."""
    path = lock_file or lock_path()
    try:
        lock = read_lock(path)
    except RulesError as exc:
        return [{"name": LOCK_NAME, "status": "damaged", "detail": str(exc)}]
    if lock is None:
        return []
    rows = []
    for name, entry in sorted(lock.items()):
        try:
            ok = hashlib.sha256((path.parent / entry["file"]).read_bytes()).hexdigest()
            status = "ok" if ok == entry["sha256"] else "changed"
        except OSError:
            status = "missing"
        rows.append(
            {
                "name": name,
                "sha256": short(entry["sha256"]),
                "fetched": str(entry.get("fetched", ""))[:10],
                "rules": entry.get("rules"),
                "status": status,
            }
        )
    return rows
