"""The process side of the inventory: `uses:` of GitHub workflows and composite actions, and the
`FROM` images of Dockerfiles. Pure functions over file text; nothing is fetched or run."""

from __future__ import annotations

import re
from pathlib import PurePosixPath

from assay.supply_chain.model import (
    BUILD,
    CI,
    DOCKER,
    GH_ACTIONS,
    Dependency,
    ParsedLockfile,
)

SHA_RE = re.compile(r"[0-9a-f]{40}")
DIGEST_RE = re.compile(r"sha256:[0-9a-f]{64}")
_USES = re.compile(r"""^\s*(?:-\s+)?uses\s*:\s*(?:"([^"]*)"|'([^']*)'|([^\s#]+))""")
_FROM = re.compile(r"^\s*FROM\s+(.*)$", re.IGNORECASE)


def is_workflow(rel: str) -> bool:
    p = PurePosixPath(rel)
    return p.suffix in (".yml", ".yaml") and p.parent.as_posix().endswith(".github/workflows")


def is_composite_action(rel: str) -> bool:
    return PurePosixPath(rel).name in ("action.yml", "action.yaml")


def is_dockerfile(name: str) -> bool:
    low = name.lower()
    return low == "dockerfile" or low.startswith("dockerfile.") or low.endswith(".dockerfile")


def split_image(ref: str) -> tuple[str, str | None, str | None]:
    """`registry:5000/org/img:tag@sha256:...` -> (name, tag, digest)."""
    digest = None
    if "@" in ref:
        ref, digest = ref.split("@", 1)
    tag = None
    last = ref.rsplit("/", 1)[-1]
    if ":" in last:
        ref, tag = ref.rsplit(":", 1)
    return ref, tag, digest


def image_dependency(ref: str, path: str, scope: str) -> Dependency:
    name, tag, digest = split_image(ref)
    pinned = bool(digest and DIGEST_RE.fullmatch(digest))
    version = tag or (digest if digest else "latest")
    return Dependency(
        DOCKER, name, version, path, hash=digest, scope=scope, direct=True, chain=[name],
        uses=ref, pinned=pinned,
    )  # fmt: skip


def parse_workflow(rel: str, text: str) -> ParsedLockfile:
    out = ParsedLockfile()
    for line in text.splitlines():
        if line.lstrip().startswith("#"):
            continue
        m = _USES.match(line)
        if not m:
            continue
        ref = next(g for g in m.groups() if g is not None).strip()
        if ref.startswith("./") or ref == ".":
            out.dependencies.append(
                Dependency(GH_ACTIONS, ref, "local", rel, scope=CI, direct=True, chain=[ref],
                           uses=ref, local=True)
            )  # fmt: skip
        elif ref.startswith("docker://"):
            out.dependencies.append(image_dependency(ref.removeprefix("docker://"), rel, CI))
        elif "@" in ref and "/" in ref.split("@", 1)[0]:
            name, version = ref.split("@", 1)
            out.dependencies.append(
                Dependency(
                    GH_ACTIONS,
                    name,
                    version,
                    rel,
                    hash=version if SHA_RE.fullmatch(version) else None,
                    scope=CI,
                    direct=True,
                    chain=[name],
                    uses=ref,
                    pinned=bool(SHA_RE.fullmatch(version)),
                )
            )
        else:
            out.notes.append(f"uses not understood: {ref}")
    return out


def parse_dockerfile(rel: str, text: str) -> ParsedLockfile:
    out = ParsedLockfile()
    stages: set[str] = set()
    joined = re.sub(r"\\\s*\n", " ", text)
    for line in joined.splitlines():
        m = _FROM.match(line)
        if not m:
            continue
        words = [w for w in m.group(1).split() if not w.startswith("--")]
        if not words:
            continue
        ref = words[0]
        if len(words) >= 3 and words[1].lower() == "as":
            stages.add(words[2].lower())
        if ref.lower() == "scratch" or ref.lower() in stages:
            continue
        if "$" in ref:
            out.notes.append(f"FROM {ref}: image set by a build argument, not resolvable")
            continue
        out.dependencies.append(image_dependency(ref, rel, BUILD))
    return out
