"""The repository's own tool configuration and ignore files (head-config-trust, AD-236).

Gitleaks, Semgrep and Trivy discover files in the scanned repository that decide what they report
(`.gitleaks.toml`, `.semgrepignore`, `.trivyignore`, ...). In a pull request the head writes them.
A baseline run (or `--untrusted-repo-config`) starts the tools with explicit arguments that replace
or switch off what a tool lets us; this module lists what the repository carries, says which file
the run neutralised and which one no flag can switch off, and counts the inline marker that has no
switch. Pure functions over a directory; the ledger is `run.repo_config.tool_files`.
"""

from __future__ import annotations

import os
from collections.abc import Collection, Mapping, Sequence
from pathlib import Path
from typing import Any

# root-level files a tool discovers by itself: file name -> tool
FILES = {
    ".gitleaks.toml": "gitleaks",
    ".gitleaksignore": "gitleaks",
    ".semgrepignore": "semgrep",
    ".trivyignore": "trivy",
    ".trivyignore.yaml": "trivy",
    "trivy.yaml": "trivy",
    "trivy-secret.yaml": "trivy",
    # zizmor (AD-251): `--no-config` and `--no-ignores` close all four in a hardened run
    "zizmor.yml": "zizmor",
    "zizmor.yaml": "zizmor",
    ".github/zizmor.yml": "zizmor",
    ".github/zizmor.yaml": "zizmor",
    # Checkov and kube-linter (AD-299): listed only when the engine runs; the sanitised copy leaves
    # these out (a file of this name is never copied in a hardened run)
    ".checkov.yaml": "checkov",
    ".checkov.yml": "checkov",
    ".kube-linter.yaml": "kube-linter",
    ".kube-linter.yml": "kube-linter",
}
IAC_ENGINES = frozenset({"checkov", "kube-linter"})
# Semgrep has no documented flag that switches `.semgrepignore` off; the internal
# `--x-ignore-semgrepignore-files` does (see `tools/semgrep.py`, version-guarded). Without it the
# file stays `active`. A nested `.semgrepignore` counts too (Semgrep 1.176.0 reads them).
SEMGREPIGNORE = ".semgrepignore"
MAX_DIRS = 20000
# Trivy runs here with `--scanners vuln,misconfig` and no `--ignorefile` of the repository: it never
# opens these two (an accurate label, not a switched-off one)
NOT_READ = frozenset({".trivyignore.yaml", "trivy-secret.yaml"})
# inline markers no flag switches off (Trivy has none for `#trivy:ignore:`)
INLINE = {"trivy:ignore": b"trivy:ignore"}
MAX_BYTES = 1024 * 1024
MAX_FILES = 20000
FLAG = "--trust-repo-tool-config"


def _lines(path: Path) -> int | None:
    try:
        if path.is_symlink() or path.stat().st_size > MAX_BYTES:
            return None
        return path.read_bytes().count(b"\n")
    except OSError:
        return None


def inline_counts(root: Path, files: Sequence[str]) -> tuple[dict[str, int], bool]:
    """How many scanned files hold each inline marker, and whether the file limit cut the walk."""
    counts: dict[str, int] = {}
    cut = len(files) > MAX_FILES
    for rel in files[:MAX_FILES]:
        path = root / rel
        try:
            if path.is_symlink() or not path.is_file() or path.stat().st_size > MAX_BYTES:
                continue
            blob = path.read_bytes()
        except OSError:
            continue
        for name, needle in INLINE.items():
            if needle in blob:
                counts[name] = counts.get(name, 0) + 1
    return counts, cut


def iac_markers(
    root: Path,
    files: Sequence[str],
    running: Collection[str],
    closed: Collection[str],
) -> tuple[dict[str, int], bool]:
    """How many inline skip markers of each kind the files an IaC engine reads hold (AD-299). The
    markers of an engine that runs on a sanitised copy are blanked there (`inline_neutralized`)."""
    from assay.tools import iac_copy

    blanked: dict[str, int] = {}
    cut = len(files) > MAX_FILES
    for engine in sorted(running):
        for rel in files[:MAX_FILES]:
            if iac_copy.is_config(rel) is not None or not iac_copy.might_read(engine, rel):
                continue
            path = root / rel
            try:
                if (
                    path.is_symlink()
                    or not path.is_file()
                    or path.stat().st_size > iac_copy.MAX_FILE_BYTES
                ):
                    continue
                blob = path.read_bytes()
            except OSError:
                continue
            if not iac_copy.reads(engine, rel, blob):
                continue
            for name, count in iac_copy.count_markers(blob).items():
                if engine == "checkov" and name == iac_copy.KUBE_LINTER:
                    continue
                if engine == "kube-linter" and name != iac_copy.KUBE_LINTER:
                    continue
                if engine in closed:
                    blanked[name] = blanked.get(name, 0) + count
    return blanked, cut


def nested_semgrepignore(root: Path) -> tuple[list[str], bool]:
    """Relative paths of every `.semgrepignore` below the root (not the root's own), and whether
    the walk stopped at `MAX_DIRS` directories. `.git` and `.assay` are not entered."""
    found: list[str] = []
    for seen, (dirpath, dirnames, filenames) in enumerate(os.walk(root), 1):
        if seen > MAX_DIRS:
            return found, True
        dirnames[:] = sorted(d for d in dirnames if d not in (".git", ".assay"))
        if dirpath != str(root) and SEMGREPIGNORE in filenames:
            found.append((Path(dirpath) / SEMGREPIGNORE).relative_to(root).as_posix())
    return found, False


def detect(
    root: Path,
    harden: bool,
    files: Sequence[str] = (),
    trusted_flag: bool = False,
    semgrep_ignore_off: bool = False,
    gitleaksignore_closed: bool = True,
    iac_running: Collection[str] = (),
    iac_closed: Collection[str] = (),
) -> dict[str, Any] | None:
    """`tool_files` of door 3, or None when the repository carries nothing of the kind.

    `harden`: the run passes the neutralising arguments. `files`: the scanned files, read for the
    inline markers only when `harden` is on. `trusted_flag`: `--trust-repo-tool-config` was given
    with a baseline, so honouring is the operator's choice and the notice says so.
    `semgrep_ignore_off`: the Semgrep argv carries `--x-ignore-semgrepignore-files`.
    `gitleaksignore_closed`: gitleaks runs from an empty cwd (and `.git` as source in history
    mode), so no `.gitleaksignore` of the repository reaches it.
    `iac_running`: the IaC engines (checkov, kube-linter) that run. `iac_closed`: those that run on
    a sanitised copy (hardened, at the pinned version), where their config files and inline skip
    markers never reach the engine (AD-299); the others keep their files `active`."""
    closed = {
        SEMGREPIGNORE: semgrep_ignore_off,
        ".gitleaksignore": gitleaksignore_closed,
        # Trivy runs with `--scanners vuln,misconfig` (no secret scanner) and never reads
        # `.trivyignore.yaml` unless it is named by `--ignorefile`: Trivy never opens them (state
        # `not_read`, not `neutralized`: nothing was switched off)
    }
    found = []
    for name, tool in FILES.items():
        if tool in IAC_ENGINES and tool not in iac_running:
            continue  # the engine does not run: the file is nobody's input
        path = root / name
        if path.is_file() or path.is_symlink():
            if name in NOT_READ:
                state = "not_read"
            elif tool in IAC_ENGINES:
                state = "neutralized" if harden and tool in iac_closed else "active"
            else:
                state = "neutralized" if harden and closed.get(name, True) else "active"
            found.append({"tool": tool, "path": name, "lines": _lines(path), "state": state})
    truncated = False
    if harden or trusted_flag:
        nested, truncated = nested_semgrepignore(root)
        for rel in nested:
            state = "neutralized" if harden and semgrep_ignore_off else "active"
            found.append(
                {"tool": "semgrep", "path": rel, "lines": _lines(root / rel), "state": state}
            )
    out: dict[str, Any] = {"mode": "neutralized" if harden else "honored"}
    if trusted_flag:
        out["reason"] = FLAG
    if found:
        out["files"] = found
    if truncated:
        out["semgrepignore_truncated"] = True
    if harden:
        counts, cut = inline_counts(root, files)
        if counts:
            out["inline"] = counts
        if cut:
            out["inline_truncated"] = True
        if iac_running:
            blanked, _cut = iac_markers(root, files, iac_running, iac_closed)
            if blanked:
                out["inline_neutralized"] = blanked
    if (
        not found
        and not truncated
        and "inline" not in out
        and "inline_truncated" not in out
        and "inline_neutralized" not in out
    ):
        return None
    return out


def parts(held: Mapping[str, Any] | None) -> dict[str, list[str]]:
    """What the notices say: `neutralized` and `active` descriptions, and `honored` when the
    operator chose it with `--trust-repo-tool-config`. A plain local scan has no notice."""
    out: dict[str, list[str]] = {
        "neutralized": [],
        "active": [],
        "honored": [],
        "not_read": [],
        "inline_neutralized": [],
    }
    if not held:
        return out
    honored = held.get("mode") == "honored"
    for item in held.get("files") or []:
        name = str(item.get("path"))
        if honored:
            if held.get("reason"):
                out["honored"].append(name)
        elif item.get("state") == "neutralized":
            out["neutralized"].append(name)
        elif item.get("state") == "not_read":
            out["not_read"].append(name)
        else:
            out["active"].append(f"{name} ({item.get('tool')}: no flag turns it off)")
    if held.get("semgrepignore_truncated") and not honored:
        out["active"].append(
            f"nested .semgrepignore files past {MAX_DIRS} directories were not searched"
        )
    for marker, count in (held.get("inline_neutralized") or {}).items():
        out["inline_neutralized"].append(f"{marker} x{int(count)}")
    for marker, count in (held.get("inline") or {}).items():
        out["active"].append(f"{marker} in {int(count)} file(s) (no flag turns it off)")
    return out
