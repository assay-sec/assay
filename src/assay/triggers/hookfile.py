"""The git hook file and the install, uninstall and status rules (triggers S2, door 1).

The hook is a fixed shell script (`render`). It holds the absolute path of the `assay` that
installed it and nothing from the repository. Writing it never touches git config: the hook
directory comes from `git rev-parse --git-path`, and a `core.hooksPath` shows as a hook path that
is not under the repository's own `hooks/` folder."""

from __future__ import annotations

import os
import shlex
import shutil
import stat
import sys
from dataclasses import dataclass, field
from pathlib import Path

from assay.git_safety import GIT
from assay.runner import Runner

EVENTS = ("pre-push", "post-commit")
VERSION = 1
MARKER_PREFIX = "# assay-hook v"
MARKER = f"{MARKER_PREFIX}{VERSION} (managed by assay; remove with: assay hook uninstall)"
CHAINED = ".pre-assay"


class HookError(Exception):
    """A refusal that is exit 2: the message is what the person reads."""


@dataclass
class HookTarget:
    """Where the hooks of a repository live."""

    root: Path
    hooks_dir: Path
    hooks_path: str | None  # core.hooksPath as git resolves it, else None

    def path(self, event: str) -> Path:
        return self.hooks_dir / event

    def chained(self, event: str) -> Path:
        return self.hooks_dir / f"{event}{CHAINED}"


def assay_executable() -> str:
    """The absolute path of the `assay` that runs now (what the hook will call)."""
    argv0 = Path(sys.argv[0])
    if argv0.name.startswith("assay") and argv0.is_file():
        return str(argv0.resolve())
    found = shutil.which("assay")
    if found:
        return str(Path(found).resolve())
    return str(Path(sys.executable).with_name("assay"))


def run_line(assay: str, event: str) -> str:
    return (
        f"{shlex.quote(assay)} hook run --from-hook --event {event} "
        '--repo "$(git rev-parse --show-toplevel)" "$@"'
    )


def render(event: str, assay: str) -> str:
    """The hook of `event` (door 1). The pre-push stdin is a pipe git writes once: it is saved
    to a temporary file and handed to each consumer."""
    lines = [
        "#!/bin/sh",
        MARKER,
        "unset GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE",
        'hook_dir=$(dirname "$0")',
    ]
    feed = ""
    if event == "pre-push":
        lines += [
            'tmp=$(mktemp "${TMPDIR:-/tmp}/assay-hook.XXXXXX") || exit 0',
            "trap 'rm -f \"$tmp\"' EXIT",
            'cat > "$tmp"',
        ]
        feed = ' < "$tmp"'
    lines += [
        f'if [ -x "$hook_dir/{event}{CHAINED}" ]; then',
        f'  "$hook_dir/{event}{CHAINED}" "$@"{feed} || exit $?',
        "fi",
        # ASSAY_HOOK=0 turns off Assay's part only; a chained hook above has already run
        '[ "$ASSAY_HOOK" = "0" ] && exit 0',
        f"ASSAY={shlex.quote(assay)}",
        'if [ ! -x "$ASSAY" ]; then',
        '  echo "assay: $ASSAY not found; hook skipped" >&2',
        "  exit 0",
        "fi",
        f'"$ASSAY" hook run --from-hook --event {event} '
        f'--repo "$(git rev-parse --show-toplevel)" "$@"{feed}',
        # only an exact exit 1 (a configured block) stops the push; an assay that cannot run
        # (126, 127), a crash or a signal is not a verdict (fail open)
        "rc=$?",
        '[ "$rc" = "1" ] && exit 1',
        '[ "$rc" != "0" ] && echo "assay: exited $rc; not blocking" >&2',
        "exit 0",
    ]
    return "\n".join(lines) + "\n"


def is_ours(text: str) -> bool:
    second = text.splitlines()[1] if len(text.splitlines()) > 1 else ""
    return second.startswith(MARKER_PREFIX)


def version_of(text: str) -> int | None:
    second = text.splitlines()[1] if len(text.splitlines()) > 1 else ""
    head = second[len(MARKER_PREFIX) :].split(" ", 1)[0]
    return int(head) if head.isdigit() else None


def recorded_executable(text: str) -> str | None:
    for line in text.splitlines():
        if line.startswith("ASSAY="):
            try:
                parts = shlex.split(line[len("ASSAY=") :])
            except ValueError:
                return None
            return parts[0] if len(parts) == 1 else None
    return None


def unedited(event: str, text: str) -> bool:
    """Ours, and byte for byte the template for the executable it records."""
    path = recorded_executable(text)
    return is_ours(text) and path is not None and text == render(event, path)


def read_text(path: Path) -> str | None:
    """The file's text, or None when it is absent; a symlink or a directory reads as foreign."""
    try:
        if path.is_symlink() or not path.is_file():
            return None if not path.exists() and not path.is_symlink() else "\0not a plain file\n"
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return "\0unreadable\n"


def state_of(target: HookTarget, event: str) -> str:
    """`installed`, `chained`, `foreign`, `edited` or `absent` (criterion 38)."""
    text = read_text(target.path(event))
    if text is None:
        return "absent"
    if not is_ours(text):
        return "foreign"
    if not unedited(event, text) and version_of(text) == VERSION:
        return "edited"
    return "chained" if target.chained(event).exists() else "installed"


def locate(runner: Runner, repo: Path) -> HookTarget:
    """The hook folder of `repo`, or `HookError('not a git work tree')` (criterion 39). Only
    `git rev-parse` runs here, never `git config`."""

    def rev(*args: str) -> str | None:
        out = runner([*GIT, "rev-parse", *args], cwd=repo, timeout=30)
        return out.stdout.strip() if out.rc == 0 else None

    if rev("--is-inside-work-tree") != "true":
        raise HookError("not a git work tree")
    root, common, via = rev("--show-toplevel"), rev("--git-common-dir"), rev("--git-path", "hooks")
    if not (root and common and via):
        raise HookError("not a git work tree")
    own = (repo / common / "hooks").resolve()
    actual = (repo / via).resolve()
    return HookTarget(Path(root).resolve(), actual, None if actual == own else via)


@dataclass
class Plan:
    event: str
    path: Path
    action: str  # write, rewrite, chain, already, conflict
    content: str = ""
    problem: str = ""


@dataclass
class Report:
    plans: list[Plan] = field(default_factory=list)


def plan_install(target: HookTarget, events: list[str], assay: str, chain: bool) -> list[Plan]:
    """What `install` would do per event; any `conflict` stops the whole install untouched."""
    plans: list[Plan] = []
    for event in events:
        path, content = target.path(event), render(event, assay)
        text = read_text(path)
        if text is None:
            plans.append(Plan(event, path, "write", content))
        elif is_ours(text):
            ver = version_of(text)
            if text == content:
                plans.append(Plan(event, path, "already", content))
            elif ver is not None and ver < VERSION:
                plans.append(Plan(event, path, "rewrite", content))
            elif unedited(event, text):
                plans.append(Plan(event, path, "rewrite", content))  # only the executable moved
            else:
                plans.append(
                    Plan(
                        event,
                        path,
                        "conflict",
                        problem=f"{event} was edited; remove it with "
                        "`assay hook uninstall --force` first",
                    )
                )
        elif not chain:
            plans.append(
                Plan(
                    event,
                    path,
                    "conflict",
                    problem=f"{event} already exists and is not Assay's; rerun with --chain to "
                    "keep it, or remove it first",
                )
            )
        elif target.chained(event).exists():
            plans.append(
                Plan(
                    event,
                    path,
                    "conflict",
                    problem=f"{target.chained(event).name} already exists; "
                    "remove or rename it first",
                )
            )
        else:
            plans.append(Plan(event, path, "chain", content))
    return plans


def _write(path: Path, content: str) -> None:
    tmp = path.with_name(f".{path.name}.assay-tmp")
    tmp.write_text(content, encoding="utf-8")
    tmp.chmod(0o755)
    os.replace(tmp, path)


def apply_install(target: HookTarget, plans: list[Plan]) -> None:
    target.hooks_dir.mkdir(parents=True, exist_ok=True)
    for plan in plans:
        if plan.action == "already":
            continue
        if plan.action == "chain":
            os.replace(plan.path, target.chained(plan.event))  # a rename keeps its mode
        _write(plan.path, plan.content)


@dataclass
class Removal:
    event: str
    path: Path
    action: str  # remove, restore, none, edited
    detail: str = ""


def plan_uninstall(target: HookTarget, events: list[str], force: bool) -> list[Removal]:
    out: list[Removal] = []
    for event in events:
        path = target.path(event)
        text = read_text(path)
        if text is None or not is_ours(text):
            out.append(Removal(event, path, "none"))
        elif not unedited(event, text) and version_of(text) == VERSION and not force:
            out.append(
                Removal(event, path, "edited", f"{event} was edited; use --force to remove it")
            )
        else:
            has_chain = target.chained(event).exists()
            out.append(Removal(event, path, "restore" if has_chain else "remove"))
    return out


def apply_uninstall(target: HookTarget, removals: list[Removal]) -> None:
    for item in removals:
        if item.action in ("remove", "restore"):
            item.path.unlink()
        if item.action == "restore":
            os.replace(target.chained(item.event), item.path)


def mode_of(path: Path) -> int:
    return stat.S_IMODE(path.stat().st_mode)
