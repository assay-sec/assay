"""The tools that run in a container (AD-198): ZAP, Nuclei, curl, sqlmap and the attack box.
`assay doctor` and `assay --version` ask the local daemon, once, whether each pinned image is
there. Nothing is pulled and no container is started."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol

from assay.dynamic import docker as images
from assay.hunt.box_image import (
    BOX_IMAGE,
    SOURCE_ROOT,
    label_templates,
    label_tools,
    recipe_state,
)

LABEL_VERSION = "org.opencontainers.image.version"
IMAGES_HINT = "assay install --images"


@dataclass(frozen=True)
class ContainerTool:
    name: str
    image: str


CONTAINER_TOOLS = (
    ContainerTool("zap", images.ZAP_IMAGE),
    ContainerTool("nuclei", images.NUCLEI_IMAGE),
    ContainerTool("curl", images.CURL_IMAGE),
    ContainerTool("sqlmap", images.SQLMAP_IMAGE),
    ContainerTool("attack-box", BOX_IMAGE),
    ContainerTool("canary", images.SQLMAP_IMAGE),  # the receiver runs from the runner image
)
# `assay install --tools <name>` for these is a usage error with a pointer (AD-199); sqlmap is
# also an installable tree, so it keeps its own path
IMAGE_ONLY = tuple(t.name for t in CONTAINER_TOOLS if t.name != "sqlmap")


def install_note(name: str) -> str:
    return (
        f"{name} runs as a container image, not a binary: install it with "
        "`assay install --images` (needs 15 GB free)"
    )


class _Inspector(Protocol):
    def inspect_images(self, refs: list[str]) -> dict[str, dict] | None: ...


def short_version(ref: str, info: dict) -> str:
    """The image's own version label, else the tag of a tag ref, else the first 12 hex of the
    digest."""
    label = (info.get("labels") or {}).get(LABEL_VERSION)
    if label:
        return str(label)
    if "@" not in ref:
        return ref.rsplit(":", 1)[-1]
    return ref.split("@sha256:", 1)[1][:12]


def inspect(ops: _Inspector) -> dict[str, dict] | None:
    return ops.inspect_images([t.image for t in CONTAINER_TOOLS])


def doctor_rows(
    found: dict[str, dict] | None, sqlmap_tree: bool, root: Path = SOURCE_ROOT
) -> list[dict[str, Any]]:
    """One row per container tool. `status` is ok, missing, unknown (daemon not reachable) or, for
    the attack box only, stale (its `io.assay.box.recipe` label is not the recipe digest of
    `root`, AD-411). The box row also carries `recipe`, `tools` and `templates` from labels."""
    rows = []
    for t in CONTAINER_TOOLS:
        info = None if found is None else found.get(t.image)
        row: dict[str, Any] = {
            "name": t.name,
            "image": t.image,
            "present": None if found is None else info is not None,
            "version": short_version(t.image, info) if info else None,
            "required": False,  # a container tool never decides doctor's exit code
        }
        ok = info is not None
        if t.name == "sqlmap":
            row["tree"] = sqlmap_tree
            ok = ok and sqlmap_tree
        row["status"] = "unknown" if found is None else ("ok" if ok else "missing")
        if t.name == "attack-box":
            labels = (info or {}).get("labels")
            row["recipe"] = recipe_state(root, info)
            row["tools"] = label_tools(labels)
            row["templates"] = label_templates(labels)
            if row["recipe"] == "stale":
                row["status"] = "stale"
        row["hint"] = None if row["status"] != "missing" else _hint(t.name, row)
        rows.append(row)
    return rows


def _hint(name: str, row: dict[str, Any]) -> str:
    parts = []
    if not row["present"]:
        parts.append(IMAGES_HINT)
    if name == "sqlmap" and not row["tree"]:
        parts.append("assay install --tools sqlmap")
    return " and ".join(parts)


def container_versions(ops: _Inspector, sqlmap_version: str | None) -> dict[str, str | None]:
    """`--version` values: the local version of each container tool, None when absent."""
    found = inspect(ops) or {}
    out: dict[str, str | None] = {}
    for t in CONTAINER_TOOLS:
        info = found.get(t.image)
        if t.name == "sqlmap":
            out[t.name] = sqlmap_version if info and sqlmap_version else None
        else:
            out[t.name] = short_version(t.image, info) if info else None
    return out
