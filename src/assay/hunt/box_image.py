"""The attack box image: its recipe and the one function that builds it (AD-408, AD-410).

`assay install --images` and a hunt start both call `box_image`, so the box is built one way.
The docker build context is the repository root, because the box installs semgrep and sqlmap
from the same hashed requirements files the host installer uses.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from assay.dynamic.docker import DockerOps
from assay.runner import Outcome

BOX_IMAGE = "assay-attack-box:0.1.0"
BOX_DOCKERFILE_REL = "docker/attack-box/Dockerfile"
REQUIREMENTS_REL = "src/assay/tools/requirements"
BOX_RECIPE_ARG = "ASSAY_BOX_RECIPE"
LABEL_RECIPE = "io.assay.box.recipe"
LABEL_TOOLS = "io.assay.box.tools"
LABEL_TEMPLATES = "io.assay.box.templates"
LABEL_RE = re.compile(r"^[A-Za-z0-9._+=,:-]{1,300}$")
TOOL_RE = re.compile(r"^[A-Za-z0-9._+-]{1,40}$")
BOX_TOOLS_FILE = "/opt/assay/box-tools.json"
MANIFEST_MAX = 65536
REBUILD_LINE = "attack box image is older than its recipe; rebuilding"
# the source checkout this module lives in: .../src/assay/hunt/box_image.py -> the repo root
SOURCE_ROOT = Path(__file__).resolve().parents[3]


def manifest_version(root: Path, tool: str) -> str:
    """The version `src/assay/tools/manifest.json` pins for `tool` (semgrep, sqlmap)."""
    data = json.loads((root / "src/assay/tools/manifest.json").read_text(encoding="utf-8"))
    return str(data["tools"][tool]["version"])


def recipe_files(root: Path) -> list[str]:
    """The repository-relative paths the recipe covers, in digest order (door 5)."""
    return [
        BOX_DOCKERFILE_REL,
        f"{REQUIREMENTS_REL}/semgrep-{manifest_version(root, 'semgrep')}.txt",
        f"{REQUIREMENTS_REL}/sqlmap-{manifest_version(root, 'sqlmap')}.txt",
    ]


def recipe_digest(root: Path) -> str:
    """sha256 over the Dockerfile and the two requirements files, each preceded by its path and a
    NUL byte. Raises OSError naming the file when one is missing."""
    h = hashlib.sha256()
    for rel in recipe_files(root):
        h.update(rel.encode() + b"\0" + (root / rel).read_bytes())
    return h.hexdigest()


def current_digest(root: Path) -> str | None:
    """`recipe_digest`, or None when the recipe sources are missing (a no-checkout install)."""
    try:
        return recipe_digest(root)
    except (OSError, ValueError, KeyError):
        return None


def recipe_state(root: Path, info: dict[str, Any] | None) -> str:
    """`current`, `stale` or `unknown` for the local image `info` (from `inspect_images`): unknown
    when the image or the sources are not there, stale when the label is absent or differs. The
    label detects an old recipe, not a tampered image (AD-410)."""
    digest = current_digest(root)
    if info is None or digest is None:
        return "unknown"
    return "current" if (info.get("labels") or {}).get(LABEL_RECIPE) == digest else "stale"


def label_tools(labels: dict[str, Any] | None) -> list[dict[str, str]]:
    """The `io.assay.box.tools` pairs sorted by name; `[]` when absent or any value is malformed
    (nothing the label holds is ever printed unchecked, criterion 26)."""
    raw = (labels or {}).get(LABEL_TOOLS)
    if not isinstance(raw, str) or not LABEL_RE.match(raw):
        return []
    tools = []
    for pair in raw.split(","):
        name, sep, version = pair.partition("=")
        if not sep or not TOOL_RE.match(name) or not TOOL_RE.match(version):
            return []
        tools.append({"name": name, "version": version})
    return sorted(tools, key=lambda t: t["name"])


def label_templates(labels: dict[str, Any] | None) -> str | None:
    raw = (labels or {}).get(LABEL_TEMPLATES)
    return raw if isinstance(raw, str) and TOOL_RE.match(raw) else None


@dataclass(frozen=True)
class BoxResult:
    """What `box_image` did. `state`: `current` (present, label equal), `unknown` (present, recipe
    cannot be compared; used as is), `built` (built because missing or forced), `rebuilt` (was
    stale, rebuilt), `stale_used` (was stale, the rebuild failed; `outcome` is the failure),
    `failed` (a missing or forced image failed to build), `uninspected` (present, sources there,
    but the daemon could not answer for the image; used as is, `reason` says why)."""

    state: str
    outcome: Outcome | None = None
    reason: str = ""


def box_image(
    ops: DockerOps,
    root: Path,
    *,
    build_args: dict[str, str] | None = None,
    force: bool = False,
    present: bool | None = None,
    say: Callable[[str], None] | None = None,
) -> BoxResult:
    """Make sure the attack box is there and current. A missing image (or `force`) is built; a
    present one whose `io.assay.box.recipe` label differs from the recipe digest is rebuilt; one
    that cannot be compared (daemon cannot be asked, no recipe sources) is used as is.
    A missing recipe source with an image to build raises OSError. `present` lets a caller reuse
    its own presence check."""
    exists = ops.image_exists(BOX_IMAGE) if present is None else present
    digest = current_digest(root)
    if not exists or force:
        args = {BOX_RECIPE_ARG: recipe_digest(root), **(build_args or {})}
        built = ops.build(BOX_IMAGE, root / BOX_DOCKERFILE_REL, root, build_args=args)
        return BoxResult("built" if built.rc == 0 else "failed", built)
    if digest is None:
        return BoxResult("unknown")
    found = ops.inspect_images([BOX_IMAGE])
    if found is None:
        return BoxResult("uninspected", reason="docker image inspect failed")
    if BOX_IMAGE not in found:
        return BoxResult("uninspected", reason="the image is missing from the inspect answer")
    state = recipe_state(root, found.get(BOX_IMAGE))
    if state != "stale":
        return BoxResult("current" if state == "current" else "unknown")
    if say is not None:
        say(REBUILD_LINE)
    args = {BOX_RECIPE_ARG: digest, **(build_args or {})}
    built = ops.build(BOX_IMAGE, root / BOX_DOCKERFILE_REL, root, build_args=args)
    return BoxResult("rebuilt" if built.rc == 0 else "stale_used", built)


def parse_box_tools(text: str) -> dict:
    """The baked `/opt/assay/box-tools.json` as a dict, or `{}` when it is too big, not JSON or
    not schema 1. Entries are validated again by `box_tools_line`."""
    if len(text) > MANIFEST_MAX:
        return {}
    try:
        data = json.loads(text)
    except ValueError:
        return {}
    return data if isinstance(data, dict) and data.get("schema") == 1 else {}
