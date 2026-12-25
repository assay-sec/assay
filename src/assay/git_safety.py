"""Git on a repository Assay did not write (AD-273, AD-274). A repository's own `.git/config`
can name a program that git then runs: `diff.<name>.textconv`, `diff.<name>.command` and
`filter.<name>.clean` have an attacker-chosen name, so no `GIT_CONFIG_*` override can neutralise
them. The history tools (Gitleaks `git`, TruffleHog `git`) run `git log -p`, which runs a textconv
driver. So history is read through a work dir whose `.git` links the objects and refs of the
target and has a config of its own (`clean_source`); the target's config is only read, to report
the keys that could run a program (`exec_keys`, `config_finding`)."""

from __future__ import annotations

import contextlib
import os
import re
import shutil
from collections.abc import Iterator, Sequence
from dataclasses import dataclass
from pathlib import Path

from assay.model import Finding, Source, finding_id
from assay.redact import Redactor
from assay.runner import Runner

# the argv base of every git Assay starts on a target, and the flags that keep a diff from
# running a program; the central environment (`assay.runner.tool_env`) adds the same fsmonitor key
GIT = ["git", "-c", "core.fsmonitor=false"]
NO_DIFF_PROGRAMS = ["--no-ext-diff", "--no-textconv"]

RULE_ID = "git-config-exec"
FALSE_WORDS = {"false", "no", "off", "0", ""}
# the only keys a clean config keeps: they say how the objects are stored, not what to run
KEEP_KEY = re.compile(r"core\.repositoryformatversion|extensions\.[a-z0-9]+")
KEEP_VALUE = re.compile(r"[A-Za-z0-9._-]{1,40}")
HEAD_OK = re.compile(r"ref: refs/\S+|[0-9a-f]{40}|[0-9a-f]{64}")
MAX_KEYS_SHOWN = 8

# (section, variable names or None for any, category): the closed list of keys that run a program
_BY_VARIABLE: dict[str, tuple[str, ...]] = {
    "diff": ("textconv", "command"),
    "filter": ("clean", "smudge", "process"),
    "merge": ("driver", "recursive"),
    "difftool": ("cmd", "path"),
    "mergetool": ("cmd", "path"),
    "trailer": ("command", "cmd"),
    "browser": ("cmd", "path"),
    "man": ("cmd", "path"),
    "gpg": ("program",),
    "credential": ("helper",),
    "remote": ("receivepack", "uploadpack"),
}
_CORE = {
    "pager",
    "editor",
    "sshcommand",
    "gitproxy",
    "hookspath",
    "askpass",
    "alternaterefscommand",
}


class GitDirError(Exception):
    """The repository's git directory cannot be read or isolated; the message names the path."""


@dataclass(frozen=True)
class GitDirs:
    gitdir: Path  # HEAD, config.worktree
    common: Path  # objects, refs, packed-refs, config (the same folder unless a linked worktree)


def _split(key: str) -> tuple[str, str, str]:
    section, _, rest = key.partition(".")
    sub, dot, var = rest.rpartition(".")
    return (section.lower(), sub if dot else "", (var if dot else rest).lower())


def classify(key: str, value: str = "") -> str | None:
    """The category of a config key that can make git run a program, else None. The key as
    `git config --list` prints it: section and variable lower case, subsection as written."""
    section, sub, var = _split(key)
    if section == "core":
        if var == "fsmonitor":
            return None if value.strip().lower() in FALSE_WORDS else "core.fsmonitor"
        return f"core.{var}" if var in _CORE else None
    if section == "diff" and not sub and var == "external":
        return "diff.external"
    if section == "sequence" and var == "editor":
        return "sequence.editor"
    if section == "interactive" and var == "difffilter":
        return "interactive.difffilter"
    if section == "uploadpack" and var == "packobjectshook":
        return "uploadpack.packObjectsHook"
    if section == "pager":
        return (
            None if value.strip().lower() in FALSE_WORDS | {"true", "yes", "on", "1"} else "pager"
        )
    if section == "alias":
        return "alias" if value.lstrip().startswith("!") else None
    if section == "submodule" and var == "update":
        return "submodule.update" if value.lstrip().startswith("!") else None
    if section == "protocol" and sub == "ext" and var == "allow":
        return None if value.strip().lower() == "never" else "protocol.ext"
    if section in ("include", "includeif") and var == "path":
        return "include"
    if section in _BY_VARIABLE and var in _BY_VARIABLE[section] and (sub or section == "gpg"):
        return f"{section}.{var}"
    if section == "credential" and var == "helper":
        return "credential.helper"
    return None


REDACTED_SUBSECTION = "<redacted-subsection>"
_LONG_RUN = re.compile(r"[A-Za-z0-9_-]{20,}")
MAX_SUBSECTION = 60


def display_name(key: str) -> str:
    """The key name that may be shown. A name is attacker text and can carry a credential
    (`credential.https://user:TOKEN@host.helper`), so a subsection that holds `://` or `@`, is
    over 60 characters or has a token-like run is replaced by `<redacted-subsection>`; control
    characters are dropped and the name is cut at 80 characters."""
    clean = "".join(c for c in key if c.isprintable())
    section, dot, rest = clean.partition(".")
    sub, dot2, var = rest.rpartition(".")
    if dot and dot2 and sub:
        if "://" in sub or "@" in sub or len(sub) > MAX_SUBSECTION or _LONG_RUN.search(sub):
            sub = REDACTED_SUBSECTION
        clean = f"{section}.{sub}.{var}"
    return clean[:80]


# The severity of an exec-capable key (fix pass F2). The protection never depends on this table:
# the history is always read through a clean git directory; the table only says how loud the
# report is. A key with no ordinary use in a checkout is HIGH (the default for every key
# `classify` names and this table does not soften). A key that is ordinary tooling, though it can
# name a program, is MEDIUM: visible in the report, not a gate on `--fail-on high`.
MEDIUM_CATEGORIES = frozenset(
    {
        "core.hookspath",  # husky, pre-commit, lefthook
        "core.pager",
        "core.editor",
        "core.askpass",
        "core.gitproxy",
        "sequence.editor",
        "interactive.difffilter",
        "pager",
        "merge.driver",
        "merge.recursive",
        "difftool.cmd",
        "difftool.path",
        "mergetool.cmd",
        "mergetool.path",
        "trailer.command",
        "trailer.cmd",
        "browser.cmd",
        "browser.path",
        "man.cmd",
        "man.path",
    }
)
BENIGN_FILTER = "lfs"  # filter.lfs.* is benign only while it runs git-lfs
LFS_PROGRAM = re.compile(r"git[- ]lfs(\s|$)")


def _include_outside(value: str, target: Path | None, base: Path | None) -> bool:
    v = value.strip()
    if v.startswith("~") or target is None:
        return v.startswith(("/", "~"))
    path = Path(v) if v.startswith("/") else (base or target / ".git") / v
    try:
        Path(os.path.normpath(path)).relative_to(Path(os.path.normpath(target.resolve())))
    except ValueError:
        return True
    return False


def tier(
    key: str, value: str = "", target: Path | None = None, base: Path | None = None
) -> str | None:
    """`high` or `medium` for an exec-capable key, None for any other key. `target` and `base`
    (the folder of the config file) tell whether an `include.path` leaves the repository."""
    category = classify(key, value)
    if category is None:
        return None
    section, sub, var = _split(key)
    if section == "filter" and sub.lower() == BENIGN_FILTER:
        return "medium" if LFS_PROGRAM.match(value.strip()) else "high"
    if section == "credential" and var == "helper":
        return "high" if sub else "medium"  # a URL-scoped helper has no ordinary local use
    if category == "include":
        return "high" if _include_outside(value, target, base) else "medium"
    return "medium" if category in MEDIUM_CATEGORIES else "high"


def exec_keys(entries: Sequence[tuple[str, str]]) -> list[str]:
    """The key names (never the values) of a config that can run a program, sorted, each once,
    through `display_name`."""
    return sorted({display_name(key) for key, value in entries if classify(key, value)})


def parse_list_z(text: str) -> list[tuple[str, str]]:
    """`git config --list -z`: `key\\nvalue\\0` entries (a key with no value has no newline)."""
    out = []
    for item in text.split("\0"):
        if item:
            key, _, value = item.partition("\n")
            out.append((key, value))
    return out


def git_dirs(target: Path) -> GitDirs:
    """Where the repository's data lives: `.git` as a folder, or as a file `gitdir: PATH` (a
    linked worktree or a submodule), with `commondir` followed."""
    dot = target / ".git"
    try:
        if dot.is_dir() and not dot.is_symlink():
            gitdir = dot
        elif dot.is_file() and not dot.is_symlink():
            head = dot.read_text(encoding="utf-8", errors="replace").splitlines()[:1]
            if not head or not head[0].startswith("gitdir:"):
                raise GitDirError(f"{dot} is not a gitdir file")
            gitdir = (target / head[0][len("gitdir:") :].strip()).resolve()
        else:
            raise GitDirError(f"{dot} is not a git directory or a gitdir file")
        common = gitdir
        common_file = gitdir / "commondir"
        if common_file.is_file():
            common = (gitdir / common_file.read_text(encoding="utf-8").strip()).resolve()
    except (OSError, IndexError) as exc:
        raise GitDirError(f"cannot read {dot}: {exc}") from exc
    if not gitdir.is_dir() or not (common / "objects").is_dir():
        raise GitDirError(f"{dot} does not lead to a git directory with objects")
    return GitDirs(gitdir, common)


def _label(path: Path, target: Path) -> str:
    """The config file as shown in a finding: relative to the target when it lives there."""
    try:
        return str(path.relative_to(target))
    except ValueError:
        pass
    try:
        return str(path.resolve().relative_to(target.resolve()))
    except ValueError:
        return str(path)


def read_config_files(
    target: Path, runner: Runner
) -> tuple[GitDirs, list[tuple[Path, str, list[tuple[str, str]]]]]:
    """The repository's own config files, listed by git itself with `--file` (no repository
    discovery, no ownership check, no includes followed: `include.path` is a key like another).
    One item per file: (path, label shown in a finding, entries)."""
    dirs = git_dirs(target)
    files = []
    for path in (dirs.common / "config", dirs.gitdir / "config.worktree"):
        if not path.is_file():
            continue
        done = runner(["git", "config", "--file", str(path), "--list", "-z", "--no-includes"])
        if done.rc != 0:
            raise GitDirError(f"cannot read {path}: {(done.stderr or '').strip()[:200]}")
        files.append((path, _label(path, target), parse_list_z(done.stdout)))
    return dirs, files


def read_config(target: Path, runner: Runner) -> tuple[GitDirs, list[tuple[str, str]]]:
    dirs, files = read_config_files(target, runner)
    return dirs, [entry for _, _, entries in files for entry in entries]


def clean_config(entries: Sequence[tuple[str, str]]) -> str:
    """A config with the storage keys only (`core.repositoryformatversion`, `extensions.*`)."""
    lines = ["[core]", "\trepositoryformatversion = 0"]
    extra = []
    for key, value in entries:
        k = key.lower()
        if k == "core.repositoryformatversion":
            lines[1] = (
                f"\trepositoryformatversion = {value}" if KEEP_VALUE.fullmatch(value) else lines[1]
            )
        elif KEEP_KEY.fullmatch(k) and KEEP_VALUE.fullmatch(value):
            extra.append(f"\t{k.split('.', 1)[1]} = {value}")
    return "\n".join(lines) + ("\n[extensions]\n" + "\n".join(extra) if extra else "") + "\n"


WORKTREE_REFS = "assay-worktrees"
SHA = re.compile(r"[0-9a-f]{40}|[0-9a-f]{64}")


def _link_children(src: Path, dst: Path) -> None:
    dst.mkdir(parents=True, exist_ok=True)
    for child in sorted(src.iterdir()):
        if not (dst / child.name).exists():
            (dst / child.name).symlink_to(child.resolve(), target_is_directory=child.is_dir())


def _detached_heads(dirs: GitDirs) -> list[tuple[str, str]]:
    """(name, commit) of every other worktree whose HEAD is a bare commit: the commits that only
    that worktree's detached HEAD reaches (`git log --all` read `worktrees/*/HEAD` before)."""
    found = []
    folder = dirs.common / "worktrees"
    if folder.is_dir() and not folder.is_symlink():
        for entry in sorted(folder.iterdir()):
            found.append((entry.name, entry / "HEAD"))
    if dirs.gitdir != dirs.common:
        found.append(("main-worktree", dirs.common / "HEAD"))
    heads = []
    for name, head in found:
        try:
            text = head.read_text(encoding="utf-8").strip() if not head.is_symlink() else ""
        except OSError:
            continue
        if SHA.fullmatch(text):
            heads.append((name, text))
    return heads


def _worktree_refs(dirs: GitDirs, git: Path, runner: Runner, notes: list[str] | None) -> None:
    """A ref file per detached worktree HEAD under `refs/assay-worktrees/`, written into the clean
    directory only (a data file with a commit id: nothing executable crosses)."""
    refs = git / "refs" / WORKTREE_REFS
    used: set[str] = set()
    for index, (name, sha) in enumerate(_detached_heads(dirs)):
        safe = re.sub(r"[^A-Za-z0-9_-]", "_", name).strip("_") or "w"
        if safe in used or safe != name:
            safe = f"{safe}-{index}"
        used.add(safe)
        probe = runner([*GIT, "--git-dir", str(git), "cat-file", "-e", f"{sha}^{{commit}}"])
        if probe.rc != 0:
            if notes is not None:
                notes.append(
                    f"history: the detached HEAD of worktree {display_name(name)} names a commit "
                    "that is not in the object store; that worktree is not read"
                )
            continue
        refs.mkdir(parents=True, exist_ok=True)
        (refs / safe).write_text(sha + "\n", encoding="utf-8")


def build_clean_source(
    target: Path,
    root: Path,
    runner: Runner,
    extra_files: Sequence[str] = (),
    notes: list[str] | None = None,
) -> Path:
    """`root/.git` with the objects and refs of `target` linked (never copied), `HEAD`,
    `packed-refs` and `shallow` copied, a clean config and an empty index (TruffleHog wants one).
    `refs` is a folder of links to the target's ref folders, so the detached HEADs of linked
    worktrees can be added beside them (`refs/assay-worktrees/<name>`, a copy of the commit id).
    No worktree file is copied but `extra_files` (regular files of the target's top level that
    only configure a tool, e.g. `.gitleaks.toml`). Returns `root`."""
    dirs, entries = read_config(target, runner)
    if root.exists():
        shutil.rmtree(root)
    git = root / ".git"
    git.mkdir(parents=True)
    for name in ("objects", "reftable"):
        src = dirs.common / name
        if src.is_dir():
            (git / name).symlink_to(src.resolve(), target_is_directory=True)
    if (dirs.common / "refs").is_dir():
        refs_src = dirs.common / "refs"
        (git / "refs").mkdir()
        for child in sorted(refs_src.iterdir()):
            if child.name == WORKTREE_REFS and child.is_dir():
                _link_children(child, git / "refs" / WORKTREE_REFS)
            else:
                (git / "refs" / child.name).symlink_to(
                    child.resolve(), target_is_directory=child.is_dir()
                )
    head = dirs.gitdir / "HEAD"
    try:
        head_text = head.read_text(encoding="utf-8").strip()
    except OSError as exc:
        raise GitDirError(f"cannot read {head}: {exc}") from exc
    if head.is_symlink() or not HEAD_OK.fullmatch(head_text):
        raise GitDirError(f"{head} is not a plain ref or commit")
    (git / "HEAD").write_text(head_text + "\n", encoding="utf-8")
    for name in ("packed-refs", "shallow"):
        src = dirs.common / name
        if src.is_file() and not src.is_symlink():
            shutil.copyfile(src, git / name)
    (git / "config").write_text(clean_config(entries), encoding="utf-8")
    done = runner(["git", "read-tree", "--empty"], cwd=root)
    if done.rc != 0:
        raise GitDirError(f"cannot prepare the history source: {(done.stderr or '').strip()[:200]}")
    _worktree_refs(dirs, git, runner, notes)
    for name in extra_files:
        src = target / name
        if src.is_file() and not src.is_symlink():
            shutil.copyfile(src, root / name)
    return root


@contextlib.contextmanager
def clean_source(
    target: Path,
    workdir: Path,
    name: str,
    runner: Runner,
    extra_files: Sequence[str] = (),
    notes: list[str] | None = None,
) -> Iterator[Path]:
    """`build_clean_source` in `workdir/name`, removed when the block ends (the links go, the
    objects they lead to stay)."""
    root = workdir / name
    try:
        yield build_clean_source(target, root, runner, extra_files, notes)
    finally:
        shutil.rmtree(root, ignore_errors=True)


def config_finding(
    keys: Sequence[str],
    tool: str,
    path: str = ".git/config",
    severity: str = "high",
    redactor: Redactor | None = None,
) -> Finding:
    """A repository whose config can run a program. `path` is the config file the keys came
    from; the id is the same from every tool, so the merge keeps one finding."""
    shown = ", ".join(keys[:MAX_KEYS_SHOWN]) + (", ..." if len(keys) > MAX_KEYS_SHOWN else "")
    evidence = f"keys: {shown}; the history was read through a clean git directory"[:500]
    return Finding(
        id=finding_id("iac", [RULE_ID, path]),
        kind="iac",
        severity=severity,  # type: ignore[arg-type]
        state="confirmed",
        title="Git config of the repository can run a program",
        rule_id=RULE_ID,
        sources=[Source(tool, RULE_ID)],
        location={"path": path, "line": None},
        evidence=redactor.text(evidence) if redactor else evidence,
    )


def config_findings(
    target: Path, runner: Runner, tool: str, redactor: Redactor | None = None
) -> list[Finding]:
    """One `git-config-exec` finding per config file that holds an exec-capable key, its severity
    the highest tier among the keys (empty when the config cannot be read: the history read then
    fails on its own)."""
    try:
        _dirs, files = read_config_files(target, runner)
    except GitDirError:
        return []
    findings = []
    for path, label, entries in files:
        tiers: dict[str, str] = {}
        for key, value in entries:
            level = tier(key, value, target, path.parent)
            if level is None:
                continue
            name = display_name(key)
            if tiers.get(name) != "high":
                tiers[name] = level
        if not tiers:
            continue
        ordered = sorted(tiers, key=lambda n: (tiers[n] != "high", n))
        names = [f"{n} [{tiers[n]}]" for n in ordered]
        severity = "high" if "high" in tiers.values() else "medium"
        findings.append(config_finding(names, tool, label, severity, redactor))
    return findings


def history_refusal(target: Path, runner: Runner) -> str | None:
    """Why the history of `target` cannot be read when it has a `.git` but git does not accept it
    as a repository (None: no `.git`, so it is plainly not a repository, or git reads it). Most
    often git's ownership check ("dubious ownership"): a mount owned by another user than the one
    running Assay. The ask is a failed tool, never a silent plain-files scan (fix pass F4)."""
    if not os.path.lexists(target / ".git"):
        return None
    done = runner([*GIT, "-C", str(target), "rev-parse", "--git-dir"], timeout=60)
    if done.rc == 0:
        return None
    stderr = " ".join((done.stderr or "").split())[:300]
    if "dubious ownership" in stderr or "detected dubious" in stderr:
        return (
            "history not scanned: git refuses this repository (detected dubious ownership: "
            "the folder is owned by another user). Mount the workspace at /src (the image "
            "trusts that path) or add the path to safe.directory; --no-history skips the history"
        )
    return f"history not scanned: git cannot read the .git of this repository ({stderr})"


def commits_unreadable_or_present(root: Path, refs: str, runner: Runner) -> str | None:
    """Used when a history tool says it scanned 0 commits: None when the clean source really has
    none (an empty repository), else why that cannot be believed (git's own error, or the id of a
    commit it can list)."""
    if refs == "head":
        argv = [*GIT, "-C", str(root), "rev-list", "-n", "1", "HEAD"]
    else:
        argv = [*GIT, "-C", str(root), "rev-list", "-n", "1", "--all"]
    done = runner(argv, timeout=60)
    if done.rc != 0:
        text = " ".join((done.stderr or "").split())
        if refs == "head" and "unknown revision" in text:
            return None  # an unborn HEAD: no commit yet
        return text[:300] or f"git rev-list exited {done.rc}"
    return "the repository has commits" if done.stdout.strip() else None


def shallow_commits(target: Path, runner: Runner, refs: str = "all") -> int | None:
    """The number of commits a history scan can read when the target is a shallow clone (AD-283),
    else None. Through `GIT`, so the target's own config runs nothing."""
    out = runner([*GIT, "-C", str(target), "rev-parse", "--is-shallow-repository"], timeout=60)
    if out.rc != 0 or out.stdout.strip() != "true":
        return None
    which = "HEAD" if refs == "head" else "--all"
    count = runner([*GIT, "-C", str(target), "rev-list", "--count", which], timeout=60)
    try:
        return int(count.stdout.strip())
    except ValueError:
        return None
