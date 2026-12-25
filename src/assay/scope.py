"""Scan scope: which paths of the target the static stage reads.

The rule is a pure function (`Scope.in_scope`): include, exclude, what the repository's own
`.gitignore` files ignore, and `.assay/` (AD-081, always out). Every adapter translates the same
`Scope` into what its tool accepts; what a tool cannot express is dropped from the findings by
the normalization (`filter_findings`), so the scope holds even for a tool that ignores a flag.

Globs are gitignore-style and relative to the target root: a pattern with a `/` in it (other than
a trailing one) is anchored at the root, one without matches at any depth, `*` and `?` stay
inside one path segment, `**` crosses segments, and a pattern also covers everything below a
directory it matches.
"""

from __future__ import annotations

import os
import re
from collections.abc import Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any

from assay.git_safety import GIT
from assay.runner import Runner

ASSAY_DIR = ".assay"
DEFAULT_INCLUDE = ("**",)
# Named lists of globs the user can switch off (AD-120). `worktrees` is on by default: those are
# copies of the repository that coding agents check out inside it, the same code again under
# another path. Every other preset is off by default, so nothing is skipped without a choice.
PRESETS: dict[str, tuple[str, ...]] = {
    "tests": (
        "tests/",
        "test/",
        "__tests__/",
        "spec/",
        "*_test.*",
        "*.spec.*",
        "test_*.py",
        "fixtures/",
        "testdata/",
        "e2e/",
    ),
    "docs": ("docs/", "*.md"),
    "vendor": ("vendor/", "third_party/", "node_modules/", "bower_components/"),
    "generated": ("dist/", "build/", "*.min.js", "*.bundle.js", "coverage/"),
    "logs": ("log/", "logs/", "*.log"),
    "worktrees": (".claude/worktrees/",),
}
DEFAULT_SKIP = ("worktrees",)
GIT_IGNORED_CHOICES = ("skip", "scan")
# only the repository's own `.gitignore` files: never the user's global excludes file, never
# `.git/info/exclude`, so the scope is the same on every machine (criterion 13)
LS_IGNORED = [
    *GIT,
    "-c",
    "core.excludesFile=",
    "ls-files",
    "--others",
    "--ignored",
    "--exclude-per-directory=.gitignore",
    "--directory",
    "-z",
]


class GlobError(ValueError):
    """A pattern that cannot be read as a gitignore-style glob."""


def check_glob(glob: str) -> str:
    """The glob itself, or `GlobError` naming what is wrong with it."""
    if not glob.strip():
        raise GlobError("empty glob")
    if glob.startswith("!"):
        raise GlobError(f"{glob!r}: negation (!) is not supported; use exclude")
    if _CONTROL.search(glob):
        raise GlobError(f"{glob!r}: control character")
    if ".." in glob.strip("/").split("/"):
        raise GlobError(f"{glob!r}: `..` leaves the target")
    try:
        glob_regex(glob)
    except re.error as exc:
        raise GlobError(f"{glob!r}: {exc}") from exc
    return glob


def _body(pattern: str) -> str:
    out: list[str] = []
    i = 0
    while i < len(pattern):
        c = pattern[i]
        if pattern.startswith("**/", i):
            out.append("(.*/)?")
            i += 3
        elif pattern.startswith("/**", i) and i + 3 == len(pattern):
            out.append("/.*")
            i += 3
        elif pattern.startswith("**", i):
            out.append(".*")
            i += 2
        elif c == "*":
            out.append("[^/]*")
            i += 1
        elif c == "?":
            out.append("[^/]")
            i += 1
        elif c == "[":
            end = pattern.find("]", i + 2)
            if end == -1:
                raise re.error("unclosed [")
            cls = pattern[i + 1 : end]
            if cls.startswith("!"):
                cls = "^" + cls[1:]
            out.append("[" + cls.replace("\\", "\\\\") + "]")
            i = end + 1
        elif c == "\\" and i + 1 < len(pattern):
            out.append(re.escape(pattern[i + 1]))
            i += 2
        else:
            out.append(re.escape(c))
            i += 1
    return "".join(out)


def glob_regex(glob: str, root: str | None = None) -> str:
    """A regex (RE2-compatible, for Gitleaks and TruffleHog too) for a path that matches the glob
    or lies below a directory it matches. With `root`, it matches the absolute path under it."""
    dir_only = glob.endswith("/")
    pattern = glob.rstrip("/")
    anchored = pattern.startswith("/") or "/" in pattern
    pattern = pattern.lstrip("/")
    head = "^" + (re.escape(root.rstrip("/")) + "/" if root else "")
    head += "" if anchored else "(.*/)?"
    tail = "/.*" if dir_only else "(/.*)?"
    return f"{head}{_body(pattern)}{tail}$"


def literal_regex(path: str, root: str | None = None) -> str:
    """A regex for one exact path (a file) or, with a trailing `/`, everything under a directory."""
    head = "^" + (re.escape(root.rstrip("/")) + "/" if root else "")
    if path.endswith("/"):
        return f"{head}{re.escape(path.rstrip('/'))}/.*$"
    return f"{head}{re.escape(path)}$"


def _doublestar(glob: str) -> str:
    """A root-relative glob a doublestar matcher (Trivy, CodeQL) reads: no leading or trailing
    slash, and `**/` in front of a pattern that matches at any depth."""
    pattern = glob.rstrip("/")
    anchored = pattern.startswith("/") or "/" in pattern
    pattern = pattern.lstrip("/")
    return pattern if anchored else f"**/{pattern}"


def _escape_glob(path: str) -> str:
    return re.sub(r"([*?\[\]\\])", r"\\\1", path)


_CONTROL = re.compile(r"[\x00-\x1f\x7f]")


def printable(text: str) -> str:
    """The text with every control character written as `\\xNN`, safe for a terminal or a log."""
    return _CONTROL.sub(lambda m: f"\\x{ord(m.group()):02x}", text)


def _plain(path: str) -> bool:
    """A name with no control character. One that has one (a newline in a file name) is never
    written into a tool's exclude list: those lists are line or string based, so that file is
    over-scanned, which is safe, and `in_scope` still drops its findings in the normalization."""
    return _CONTROL.search(path) is None


def _norm(path: str) -> str:
    path = path.replace("\\", "/")
    while path.startswith("./"):
        path = path[2:]
    return path.lstrip("/")


@dataclass
class Scope:
    """The resolved scope of one scan."""

    include: tuple[str, ...] = DEFAULT_INCLUDE
    exclude: tuple[str, ...] = ()
    git_ignored: str = "skip"
    # the presets in force (`build_scope` fills it; one a narrowed `include` names is left out),
    # kept apart from `exclude` so the ledger can name them, and how many files each one skipped
    presets: tuple[str, ...] = ()
    skipped_files: dict[str, int] = field(default_factory=dict, compare=False)
    # what the repository's `.gitignore` files ignore: `dir/` for a directory, else a file
    ignored: tuple[str, ...] = ()
    warnings: tuple[str, ...] = ()
    _ignored_files: frozenset[str] = field(default=frozenset(), repr=False, compare=False)
    _ignored_dirs: frozenset[str] = field(default=frozenset(), repr=False, compare=False)
    _include_re: list[re.Pattern[str]] = field(default_factory=list, repr=False, compare=False)
    _exclude_re: list[re.Pattern[str]] = field(default_factory=list, repr=False, compare=False)

    def __post_init__(self) -> None:
        self._ignored_dirs = frozenset(e for e in self.ignored if e.endswith("/"))
        self._ignored_files = frozenset(e for e in self.ignored if not e.endswith("/"))
        self._include_re = [re.compile(glob_regex(g)) for g in self.include]
        self._exclude_re = [
            re.compile(glob_regex(g)) for g in (*self.default_exclude, *self.exclude)
        ]

    @property
    def default_exclude(self) -> tuple[str, ...]:
        return tuple(g for p in self.presets for g in PRESETS[p])

    @property
    def skips_ignored(self) -> bool:
        return self.git_ignored == "skip"

    @property
    def restricts(self) -> bool:
        """True when `include` narrows the scan below the whole target."""
        return tuple(self.include) != DEFAULT_INCLUDE

    def is_ignored(self, path: str) -> bool:
        """An ignored file, or anything under an ignored directory: one set lookup per ancestor
        of the path, not one comparison per ignored entry."""
        path = _norm(path)
        if path in self._ignored_files or path + "/" in self._ignored_dirs:
            return True
        if not self._ignored_dirs:
            return False
        cut = path.find("/")
        while cut != -1:
            if path[: cut + 1] in self._ignored_dirs:
                return True
            cut = path.find("/", cut + 1)
        return False

    def in_scope(self, path: str, *, history: bool = False) -> bool:
        """Does the scan read this path (relative to the target root)? A finding from the git
        history is not dropped for being in a path that is ignored today: it may have been
        committed before; only include and exclude decide it (criterion 5)."""
        path = _norm(path)
        if path == ASSAY_DIR or path.startswith(ASSAY_DIR + "/"):
            return False
        if not any(r.match(path) for r in self._include_re):
            return False
        if any(r.match(path) for r in self._exclude_re):
            return False
        return history or not (self.skips_ignored and self.is_ignored(path))

    # translations ------------------------------------------------------------------------

    def _skipped_entries(self, history: bool) -> tuple[list[str], list[str]]:
        """(ignored entries to skip, explicit exclude globs); `.assay` is added by the caller."""
        ignored = (
            [p for p in self.ignored if _plain(p)] if self.skips_ignored and not history else []
        )
        return ignored, [*self.default_exclude, *self.exclude]

    def skip_regexes(self, root: str | None, history: bool = False) -> list[str]:
        """Regexes of every path to skip, for Gitleaks and TruffleHog. `.assay/` is always in,
        except in `history` mode where paths are repository-relative and only an explicit
        exclude applies."""
        ignored, explicit = self._skipped_entries(history)
        out = [] if history else [literal_regex(ASSAY_DIR + "/", root)]
        out += [literal_regex(p, root) for p in ignored]
        out += [glob_regex(g, root) for g in explicit]
        return out

    def include_regexes(self, root: str | None) -> list[str]:
        return [glob_regex(g, root) for g in self.include] if self.restricts else []

    def semgrep_excludes(self) -> list[str]:
        ignored, explicit = self._skipped_entries(False)
        return ["/" + _escape_glob(p) for p in ignored] + explicit

    def semgrep_includes(self) -> list[str]:
        return list(self.include) if self.restricts else []

    def trivy_dirs_and_files(self) -> tuple[list[str], list[str]]:
        """(`--skip-dirs` values, `--skip-files` values): an explicit exclude can name either."""
        ignored, explicit = self._skipped_entries(False)
        dirs = [_escape_glob(p.rstrip("/")) for p in ignored if p.endswith("/")]
        files = [_escape_glob(p) for p in ignored if not p.endswith("/")]
        patterns = [_doublestar(g) for g in explicit]
        return dirs + patterns, files + patterns

    def codeql_filters(self) -> str:
        """The legacy `LGTM_INDEX_FILTERS` text: one `exclude:` line per skipped path."""
        ignored, explicit = self._skipped_entries(False)
        lines = [f"exclude:{ASSAY_DIR}"]
        lines += [f"exclude:{_escape_glob(p.rstrip('/'))}" for p in ignored]
        lines += [f"exclude:{_doublestar(g)}" for g in explicit]
        return "\n".join(lines)

    # ledger ----------------------------------------------------------------------------

    def to_json(self, findings_dropped: dict[str, int] | None = None) -> dict[str, Any]:
        out: dict[str, Any] = {
            "include": list(self.include),
            "exclude": list(self.exclude),
            "skipped": [
                {"preset": p, "globs": list(PRESETS[p]), "files": self.skipped_files.get(p)}
                for p in self.presets
            ],
            "git_ignored": self.git_ignored,
            "ignored_skipped": len(self.ignored) if self.skips_ignored else 0,
            "findings_dropped": dict(findings_dropped or {}),
        }
        if self.warnings:
            out["warnings"] = list(self.warnings)
        return out


def effective_presets(skip: Iterable[str], include: Iterable[str]) -> tuple[str, ...]:
    """The presets that stay on: one is dropped when a narrowed `include` names its folder (a glob
    that matches the folder or points inside it, such as `.claude/worktrees/**` or `tests/**`).
    A preset of file patterns (`*.log`) is never dropped this way: `exclude` is the tool for it."""
    include = tuple(include)
    kept = []
    for name in skip:
        dirs = [g for g in PRESETS[name] if g.endswith("/")]
        named = include != DEFAULT_INCLUDE and any(
            re.match(glob_regex(g), d.rstrip("/") + "/x") or g.lstrip("/").startswith(d)
            for g in include
            if g not in DEFAULT_INCLUDE  # a bare `**` names no folder
            for d in dirs
        )
        if not named:
            kept.append(name)
    return tuple(kept)


def count_skipped(root: Path, scope: Scope) -> dict[str, int]:
    """How many files each skipped preset kept out of the scan (git-ignored ones are counted by
    `ignored_skipped`, not here), so the ledger never skips in silence."""
    regexes = {name: [re.compile(glob_regex(g)) for g in PRESETS[name]] for name in scope.presets}
    counts = dict.fromkeys(regexes, 0)
    if not regexes:
        return counts
    for dirpath, dirnames, filenames in os.walk(root):
        rel_dir = Path(dirpath).relative_to(root).as_posix()
        rel_dir = "" if rel_dir == "." else rel_dir + "/"
        dirnames[:] = [
            d
            for d in dirnames
            if d not in (".git", ASSAY_DIR)
            and not (scope.skips_ignored and scope.is_ignored(rel_dir + d + "/"))
        ]
        for name in filenames:
            path = rel_dir + name
            if scope.skips_ignored and scope.is_ignored(path):
                continue
            for preset, rxs in regexes.items():
                if any(rx.match(path) for rx in rxs):
                    counts[preset] += 1
                    break  # a file counts once, for the first preset that names it
    return counts


def list_ignored(target: Path, runner: Runner) -> tuple[list[str], str | None]:
    """The paths the target's own `.gitignore` files ignore, and a warning when git cannot say."""
    out = runner(LS_IGNORED, cwd=target, timeout=120)
    if out.rc != 0:
        why = out.stderr.strip().splitlines()[-1] if out.stderr.strip() else f"git exited {out.rc}"
        return [], f"git-ignored paths not listed ({why}); nothing was skipped as ignored"
    entries = [e for e in out.stdout.split("\0") if e and e != ".git/"]
    return sorted(entries), None


@dataclass
class ResolvedPaths:
    """`paths` after the layers are merged (door 1)."""

    include: tuple[str, ...] = DEFAULT_INCLUDE
    exclude: tuple[str, ...] = ()
    git_ignored: str = "skip"
    # the presets to skip (after the layers) and the layer that decided each one
    skip: tuple[str, ...] = DEFAULT_SKIP
    skip_origins: dict[str, str] = field(default_factory=dict)
    # where each include glob came from: `repo`, `flag` or `global`
    origins: dict[str, str] = field(default_factory=dict)
    # the same for each exclude glob (the first layer that named it)
    exclude_origins: dict[str, str] = field(default_factory=dict)


def _layer(layer: Any) -> tuple[list[str] | None, list[str], str | None]:
    """(include or None, exclude, git_ignored or None) of a `paths` layer, given as a
    `PathsConfig`, a mapping with the same keys, or None."""
    if layer is None:
        return None, [], None
    get = layer.get if isinstance(layer, Mapping) else lambda k: getattr(layer, k, None)
    include, exclude, ignored = get("include"), get("exclude"), get("git_ignored")
    return (list(include) if include is not None else None), list(exclude or []), ignored


def _preset_layer(layer: Any) -> tuple[list[str], list[str]]:
    if layer is None:
        return [], []
    get = layer.get if isinstance(layer, Mapping) else lambda k: getattr(layer, k, None)
    return list(get("skip") or []), list(get("scan") or [])


def check_presets(names: Iterable[str]) -> list[str]:
    """The preset names, or `GlobError` naming the unknown one."""
    out = list(names)
    for name in out:
        if name not in PRESETS:
            raise GlobError(f"unknown preset {name!r}; use one of {', '.join(PRESETS)}")
    return out


def _union(*lists: Iterable[str]) -> list[str]:
    seen: dict[str, None] = {}
    for items in lists:
        for item in items:
            seen.setdefault(item, None)
    return list(seen)


def resolve_paths(
    *,
    repo: Any = None,
    global_layer: Any = None,
    flag_include: Iterable[str] = (),
    flag_exclude: Iterable[str] = (),
    include_ignored: bool = False,
    flag_skip: Iterable[str] = (),
    flag_scan: Iterable[str] = (),
) -> ResolvedPaths:
    """The merge rule of door 1. `repo` and `global_layer` are `paths` blocks (a `PathsConfig` or
    a mapping): the `~/.assay/config.yaml` reader of the global-config feature passes its block
    as `global_layer`.

    - `include`: the repository file's replaces the global one; `--include` adds to whichever
      applies (with neither, the flags alone are the include list); default `**`
    - `exclude`: the union of global, repository and flags, in that order
    - `git_ignored`: `--include-ignored` > repository > global > `skip`
    - presets (AD-120): per preset, `--scan` > `--skip` > repository > global > default (only
      `worktrees` is skipped by default); inside one layer `scan` wins over `skip`
    """
    g_inc, g_exc, g_ign = _layer(global_layer)
    r_inc, r_exc, r_ign = _layer(repo)
    flags_inc = list(flag_include)
    origins: dict[str, str] = {}
    base: list[str] = []
    if r_inc is not None:
        base = r_inc
        origins.update({g: "repo" for g in r_inc})
    elif g_inc is not None:
        base = g_inc
        origins.update({g: "global" for g in g_inc})
    include = _union(base, flags_inc)
    for g in flags_inc:
        origins[g] = "flag"
    ignored = "scan" if include_ignored else (r_ign or g_ign or "skip")
    flags_exc = list(flag_exclude)
    exclude_origins: dict[str, str] = {}
    for name, items in (("global", g_exc), ("repo", r_exc), ("flag", flags_exc)):
        for g in items:
            exclude_origins.setdefault(g, name)
    state = {name: name in DEFAULT_SKIP for name in PRESETS}
    skip_origins = {name: "default" for name in PRESETS}
    layers = (
        ("global", _preset_layer(global_layer)),
        ("repo", _preset_layer(repo)),
        ("flag", (list(flag_skip), list(flag_scan))),
    )
    for origin, (skips, scans) in layers:
        for name in PRESETS:
            if name in scans:
                state[name], skip_origins[name] = False, origin
            elif name in skips:
                state[name], skip_origins[name] = True, origin
    return ResolvedPaths(
        skip=tuple(n for n in PRESETS if state[n]),
        skip_origins={n: skip_origins[n] for n in PRESETS if state[n]},
        include=tuple(include) if include else DEFAULT_INCLUDE,
        exclude=tuple(_union(g_exc, r_exc, flags_exc)),
        git_ignored=ignored,
        origins=origins,
        exclude_origins=exclude_origins,
    )


_ORIGIN_NAMES = {
    "repo": "the repository's assay.yaml",
    "global": "the global config",
    "flag": "flags",
}


def has_scannable_file(root: Path, scope: Scope) -> bool:
    """False only when the target holds files and the scope leaves none of them to scan (an
    empty target is not the scope's doing)."""
    seen_any = False
    for dirpath, dirnames, filenames in os.walk(root):
        rel_dir = Path(dirpath).relative_to(root).as_posix()
        rel_dir = "" if rel_dir == "." else rel_dir + "/"
        kept = []
        for d in dirnames:
            if d in (".git", ASSAY_DIR):
                continue
            if scope.skips_ignored and scope.is_ignored(rel_dir + d + "/"):
                seen_any = True  # an ignored folder: assume it holds files
                continue
            kept.append(d)
        dirnames[:] = kept
        for name in filenames:
            seen_any = True
            if scope.in_scope(rel_dir + name):
                return True
    return not seen_any


def _no_file_message(resolved: ResolvedPaths) -> str:
    parts = []
    if resolved.include != DEFAULT_INCLUDE:
        for origin in ("repo", "global", "flag"):
            globs = [g for g in resolved.include if resolved.origins.get(g) == origin]
            if globs:
                parts.append(f"include from {_ORIGIN_NAMES[origin]}: {globs}")
    for origin in ("repo", "global", "flag"):
        globs = [g for g, o in resolved.exclude_origins.items() if o == origin]
        if globs:
            parts.append(f"exclude from {_ORIGIN_NAMES[origin]}: {globs}")
    if resolved.git_ignored == "skip":
        parts.append("git-ignored paths are skipped")
    if resolved.skip:
        parts.append(f"skipped presets: {list(resolved.skip)}")
    return "the scope leaves no file to scan (" + "; ".join(parts) + ")"


def unmatched_includes(root: Path, scope: Scope) -> list[str]:
    """The include globs that match no file the scan could read (ignored paths do not count
    while they are skipped; excludes are not applied, so the answer is about the glob)."""
    pending = {g: re.compile(glob_regex(g)) for g in scope.include if g not in DEFAULT_INCLUDE}

    def skipped(path: str) -> bool:
        return scope.skips_ignored and scope.is_ignored(path)

    for dirpath, dirnames, filenames in os.walk(root):
        rel_dir = Path(dirpath).relative_to(root).as_posix()
        rel_dir = "" if rel_dir == "." else rel_dir + "/"
        dirnames[:] = [
            d for d in dirnames if d not in (".git", ASSAY_DIR) and not skipped(rel_dir + d + "/")
        ]
        for name in filenames:
            path = rel_dir + name
            if skipped(path):
                continue
            for glob in [g for g, rx in pending.items() if rx.match(path)]:
                del pending[glob]
        if not pending:
            break
    return list(pending)


def scoped_files(root: Path, scope: Scope) -> Iterator[str]:
    """Every file under `root` (relative, `/`-separated) that `scope.in_scope` admits."""
    for dirpath, dirnames, filenames in os.walk(root):
        rel_dir = Path(dirpath).relative_to(root).as_posix()
        rel_dir = "" if rel_dir == "." else rel_dir + "/"
        dirnames[:] = [
            d
            for d in dirnames
            if d not in (".git", ASSAY_DIR)
            and not (scope.skips_ignored and scope.is_ignored(rel_dir + d + "/"))
        ]
        for name in filenames:
            if scope.in_scope(rel_dir + name):
                yield rel_dir + name


def restrict_scope(root: Path, scope: Scope, restrict: Sequence[str]) -> Scope:
    """`--restrict-to` (triggers door 7): the scope narrowed to the files it already admitted that
    match some `restrict` glob, so `--exclude`, `paths.exclude` and git-ignored still win. With the
    default include the globs that match a file become the include; with a narrowed include each
    admitted file is named, anchored and escaped. `GlobError` when no file is left."""
    regexes = {g: re.compile(glob_regex(g)) for g in restrict}
    hits: dict[str, bool] = dict.fromkeys(restrict, False)
    files: list[str] = []
    for path in scoped_files(root, scope):
        matched = [g for g, rx in regexes.items() if rx.match(path)]
        if matched:
            files.append(path)
            for g in matched:
                hits[g] = True
    if not files:
        raise GlobError(
            "--restrict-to matches no file the scope admits "
            f"({', '.join(repr(g) for g in restrict)}); paths.include, excludes and git-ignored "
            "paths still apply"
        )
    if tuple(scope.include) == DEFAULT_INCLUDE:
        include = tuple(g for g in restrict if hits[g])
    else:
        include = tuple("/" + _escape_glob(f) for f in files if _plain(f))
        if not include:
            raise GlobError("--restrict-to leaves no file a tool can be told to read")
    return replace(scope, include=include)


def resolve_scope(
    target: Path,
    is_git: bool,
    runner: Runner,
    resolved: ResolvedPaths,
    restrict: Sequence[str] = (),
) -> Scope:
    """The scope of a scan, checked: an include that matches nothing is a `GlobError` when it
    came from the repository file or a flag (exit 2), and a ledger warning when it came from the
    global file. `restrict` (`--restrict-to`) intersects the result with a set of globs."""
    scope = build_scope(
        target,
        is_git,
        runner,
        include=resolved.include,
        exclude=resolved.exclude,
        git_ignored=resolved.git_ignored,
        skip=resolved.skip,
    )
    if restrict:
        scope = restrict_scope(target, scope, restrict)
        resolved = replace(
            resolved, include=scope.include, origins=dict.fromkeys(scope.include, "flag")
        )
    warnings = list(scope.warnings)
    for glob in unmatched_includes(target, scope):
        origin = resolved.origins.get(glob, "repo")
        if origin == "global":
            warnings.append(f"global include {glob!r} matches no file in this target")
        else:
            raise GlobError(f"{glob!r}: include matches no file in the target")
    scope.warnings = tuple(warnings)
    scope.skipped_files = count_skipped(target, scope)
    # a global include that matches nothing is already a warning, not an exit 2 (criterion 10)
    global_unmatched = any(w.startswith("global include") for w in warnings)
    if not global_unmatched and not has_scannable_file(target, scope):
        raise GlobError(_no_file_message(resolved))
    return scope


def build_scope(
    target: Path,
    is_git: bool,
    runner: Runner,
    *,
    include: Iterable[str] = DEFAULT_INCLUDE,
    exclude: Iterable[str] = (),
    git_ignored: str = "skip",
    skip: Iterable[str] = DEFAULT_SKIP,
) -> Scope:
    """The scope of a scan. A target that is not a git repository has nothing ignored; with
    `git_ignored="scan"` nothing is listed either, since nothing is skipped."""
    ignored: list[str] = []
    warnings: list[str] = []
    if is_git and git_ignored == "skip":
        ignored, warning = list_ignored(target, runner)
        if warning:
            warnings.append(warning)
    return Scope(
        include=tuple(include),
        exclude=tuple(exclude),
        git_ignored=git_ignored,
        presets=effective_presets(skip, include),
        ignored=tuple(ignored),
        warnings=tuple(warnings),
    )


def filter_findings(findings: Iterable[Any], scope: Scope) -> tuple[list[Any], int]:
    """Normalization: drop a finding whose file is out of scope (criterion 8). A finding with a
    commit is from the git history. Findings with no `path` (images, URLs) are never dropped."""
    kept: list[Any] = []
    dropped = 0
    for f in findings:
        path = f.location.get("path")
        history = bool(f.location.get("commit"))
        if f.location.get("local") is True and f.kind == "agent-config":
            kept.append(f)  # a git-ignored agent file the stage read on purpose (AD-209)
            continue
        if isinstance(path, str) and path and not scope.in_scope(path, history=history):
            dropped += 1
        else:
            kept.append(f)
    return kept, dropped
