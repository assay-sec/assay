"""Find the lockfiles under a target, read each with its parser and build the inventory.

Reads files only: never runs a package manager, never follows a symbolic link."""

from __future__ import annotations

import hashlib
import json
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from assay.scope import Scope
from assay.supply_chain import ci
from assay.supply_chain.model import DOCKER, Dependency, Unreadable
from assay.supply_chain.parsers import match

SKIP_DIRS = frozenset(
    {".git", "node_modules", ".venv", "venv", "Pods", ".tox", "__pycache__", ".gradle", "vendor"}
)
MAX_FILE_BYTES = 50 * 1024 * 1024
MAX_XML_BYTES = 5 * 1024 * 1024


@dataclass
class LockfileEntry:
    path: str
    status: str  # read | unreadable
    packages: int = 0
    reason: str | None = None
    sha256: str | None = None
    notes: list[str] = field(default_factory=list)

    def to_json(self) -> dict[str, Any]:
        out: dict[str, Any] = {"path": self.path, "status": self.status, "packages": self.packages}
        if self.sha256:
            out["sha256"] = self.sha256
        if self.reason:
            out["reason"] = self.reason
        if self.notes:
            out["notes"] = list(self.notes)
        return out


@dataclass
class Inventory:
    dependencies: list[Dependency] = field(default_factory=list)
    lockfiles: list[LockfileEntry] = field(default_factory=list)
    sources: list[LockfileEntry] = field(default_factory=list)  # workflows, actions, Dockerfiles
    notes: list[str] = field(default_factory=list)

    def to_json(self) -> dict[str, Any]:
        return {
            "schema": 1,
            "lockfiles": [x.to_json() for x in self.lockfiles],
            "dependencies": [d.to_json() for d in self.dependencies],
            "sources": [x.to_json() for x in self.sources],
            "notes": list(self.notes),
        }

    def dumps(self) -> str:
        return json.dumps(self.to_json(), indent=2, ensure_ascii=False) + "\n"


def find_files(root: Path, scope: Scope | None = None) -> list[str]:
    """Relative paths of every file under `root` that the scope reads, sorted, without symlinks
    and skipped dirs."""
    found: list[str] = []
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        rel_dir = Path(dirpath).relative_to(root).as_posix()
        prefix = "" if rel_dir == "." else f"{rel_dir}/"
        dirnames[:] = sorted(
            d
            for d in dirnames
            if d not in SKIP_DIRS
            and not Path(dirpath, d).is_symlink()
            and (scope is None or not scope.is_ignored(f"{prefix}{d}/"))
        )
        for name in sorted(filenames):
            full = Path(dirpath, name)
            rel = f"{prefix}{name}"
            if not full.is_symlink() and (scope is None or scope.in_scope(rel)):
                found.append(rel)
    return found


def build(root: Path, scope: Scope | None = None) -> Inventory:
    inv = Inventory()
    files = find_files(root, scope)
    for rel in files:
        name = rel.rsplit("/", 1)[-1]
        parser, reason = match(name, rel)
        if parser is None and reason is None:
            continue
        full = root / rel
        if parser is None:
            inv.lockfiles.append(LockfileEntry(rel, "unreadable", reason=reason))
            continue
        try:
            size = full.stat().st_size
            limit = MAX_XML_BYTES if name == "pom.xml" else MAX_FILE_BYTES
            if size > limit:
                raise Unreadable(f"file is {size} bytes, over the {limit} byte limit")
            raw = full.read_bytes()
            text = raw.decode("utf-8", errors="replace")
            directory = full.parent

            def sibling(other: str, directory: Path = directory) -> str | None:
                p = directory / other
                if p.is_symlink() or not p.is_file() or p.stat().st_size > MAX_FILE_BYTES:
                    return None
                return p.read_text(encoding="utf-8", errors="replace")

            parsed = parser(rel, text, sibling)
        except Unreadable as exc:
            inv.lockfiles.append(LockfileEntry(rel, "unreadable", reason=str(exc)))
            continue
        except OSError as exc:
            inv.lockfiles.append(LockfileEntry(rel, "unreadable", reason=f"cannot read: {exc}"))
            continue
        except Exception as exc:  # a parser bug on odd input must not stop the inventory
            inv.lockfiles.append(
                LockfileEntry(
                    rel, "unreadable", reason=f"parser error: {type(exc).__name__}: {exc}"
                )
            )
            continue
        inv.lockfiles.append(
            LockfileEntry(
                rel,
                "read",
                packages=len(parsed.dependencies),
                sha256=hashlib.sha256(raw).hexdigest(),
                notes=parsed.notes,
            )
        )
        inv.dependencies.extend(parsed.dependencies)
    _read_ci(root, inv, scope, files=files)
    inv.dependencies.sort(key=lambda d: (d.path, d.ecosystem, d.name, d.version))
    return inv


NO_IMAGE_SOURCE = "no structured advisory source for images"


def _read_ci(
    root: Path, inv: Inventory, scope: Scope | None = None, *, files: list[str] | None = None
) -> None:
    """Workflows, composite actions and Dockerfiles (S2): `uses:` and `FROM` references."""
    for rel in files if files is not None else find_files(root, scope):
        name = rel.rsplit("/", 1)[-1]
        if ci.is_workflow(rel) or ci.is_composite_action(rel):
            parse, label = ci.parse_workflow, "workflow"
        elif ci.is_dockerfile(name):
            parse, label = ci.parse_dockerfile, "dockerfile"
        else:
            continue
        try:
            full = root / rel
            if full.stat().st_size > MAX_FILE_BYTES:
                raise OSError("file over the size limit")
            parsed = parse(rel, full.read_text(encoding="utf-8", errors="replace"))
        except OSError as exc:
            inv.sources.append(LockfileEntry(rel, "unreadable", reason=f"cannot read: {exc}"))
            continue
        if label == "workflow" and not parsed.dependencies and not ci.is_workflow(rel):
            continue  # an action.yml that is not composite has no `uses:`
        inv.sources.append(
            LockfileEntry(rel, "read", packages=len(parsed.dependencies), notes=parsed.notes)
        )
        inv.dependencies.extend(parsed.dependencies)
    if any(d.ecosystem == DOCKER for d in inv.dependencies):
        inv.notes.append(NO_IMAGE_SOURCE)
