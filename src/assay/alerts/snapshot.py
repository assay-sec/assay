"""What a full scan leaves about a project, as a plain dict (AD-261, door 1). Pure: no I/O.

Only what the plan lists goes in: public, queryable dependencies as five-value tuples, the
count of the others, CI actions, base images from public registries, and the advisory ids the
run already reported. Never the git remote, lockfile paths, chains, hashes, registry URLs,
finding text or any secret: the inventory is read field by field, so a new inventory field cannot
leak into a snapshot."""

from __future__ import annotations

import json
from collections.abc import Iterable, Mapping
from typing import Any

from assay.alerts import products, validate
from assay.alerts.validate import Refused
from assay.intel.ids import normalize
from assay.supply_chain.model import (
    DEVELOPMENT,
    DOCKER,
    ECOSYSTEMS,
    GH_ACTIONS,
    NO_OSV_ECOSYSTEM,
)

SCHEMA = 1
PUBLIC_IMAGE_REGISTRIES = frozenset(
    {"docker.io", "ghcr.io", "quay.io", "mcr.microsoft.com", "gcr.io", "registry.k8s.io"}
)
ADVISORY_KINDS = ("sca", "supply-chain")
MAX_KNOWN_IDS = 5000


def _direct(value: object) -> str:
    return "d" if value is True else "t" if value is False else "u"


def _registry_of(image: str) -> str:
    """The registry host of an image name: the first path part when it looks like a host,
    else Docker Hub."""
    first, sep, _ = image.partition("/")
    if sep and ("." in first or ":" in first or first == "localhost"):
        return first.lower()
    return "docker.io"


def public_image(name: str) -> bool:
    return _registry_of(name) in PUBLIC_IMAGE_REGISTRIES


def _text(value: object) -> str | None:
    return value if isinstance(value, str) and value else None


def _stored(name: str, version: str, pinned: int) -> tuple[str, str, int]:
    """A name and version that will be stored: printable and bounded, else the document is
    refused."""
    return (
        validate.bounded(name, "a dependency name", validate.MAX_NAME),
        validate.bounded(version, "a dependency version", validate.MAX_VERSION),
        pinned,
    )


def known_ids(document: Mapping[str, Any]) -> list[str]:
    """Advisory ids (and aliases, when `finding.intel` has them) that the run's sca and
    supply-chain findings already report."""
    found: set[str] = set()

    def add(raw: object) -> None:
        canonical = normalize(raw)
        if (
            canonical is not None
            and not canonical.startswith("CWE-")
            and len(canonical) <= validate.MAX_ID
            and validate.printable(canonical)
        ):
            found.add(canonical)

    for finding in document.get("findings") or []:
        if not isinstance(finding, Mapping) or finding.get("kind") not in ADVISORY_KINDS:
            continue
        add(finding.get("rule_id"))
        refs = finding.get("references")
        if isinstance(refs, Mapping):
            add(refs.get("advisory"))
            add(refs.get("cve"))
            for alias in refs.get("aliases") or []:
                add(alias)
        intel = finding.get("intel")
        if isinstance(intel, Mapping):
            add(intel.get("canonical"))
            for alias in intel.get("aliases") or []:
                add(alias)
    return sorted(found)[:MAX_KNOWN_IDS]


def build(
    inventory: Mapping[str, Any],
    document: Mapping[str, Any],
    *,
    key: str,
    label: str,
    path: str,
    run_id: str | None,
    runtimes: Iterable[tuple[str, str]] = (),
) -> dict[str, Any]:
    """The snapshot of one project from `inventory.json` and the run's `findings.json`. `Refused`
    (one line) when a field the snapshot uses has the wrong type or form: see `alerts.validate`."""
    deps: set[tuple[str, str, str, str, str]] = set()
    private: set[tuple[str, str, str]] = set()
    actions: set[tuple[str, str, int]] = set()
    images: set[tuple[str, str, int]] = set()
    entries = inventory.get("dependencies")
    if entries is None:
        entries = []
    if not isinstance(entries, list):
        raise Refused("inventory dependencies is not a list")
    if len(entries) > validate.MAX_DEPENDENCIES:
        raise Refused(f"inventory has more than {validate.MAX_DEPENDENCIES} dependencies")
    for entry in entries:
        if not isinstance(entry, Mapping):
            raise Refused("an inventory dependency is not an object")
        raw = [entry.get(k) for k in ("ecosystem", "name", "version")]
        if any(v is not None and not isinstance(v, str) for v in raw):
            raise Refused("an inventory dependency has a field that is not a string")
        if raw[0] is not None and raw[0] not in ECOSYSTEMS:
            raise Refused("an inventory dependency has an unknown ecosystem")
        eco, name, version = (_text(v) for v in raw)
        if eco is None or name is None or version is None:
            continue
        local = entry.get("local") is True
        pinned = 1 if entry.get("pinned") is True else 0
        if eco == GH_ACTIONS:
            if not local and "source" not in entry and entry.get("private_index") is not True:
                owner_repo = "/".join(name.split("/")[:2])
                actions.add(_stored(owner_repo, version, pinned))
            continue
        if eco == DOCKER:
            if public_image(name):
                images.add(_stored(name, version, pinned))
            continue
        if local or "source" in entry or entry.get("private_index") is True:
            private.add((eco, name, version))
        elif eco not in NO_OSV_ECOSYSTEM:
            scope = "d" if entry.get("scope") == DEVELOPMENT else "p"
            n, v = _stored(name, version, 0)[:2]
            deps.add((eco, n, v, scope, _direct(entry.get("direct"))))
    run = document.get("run") if isinstance(document.get("run"), Mapping) else {}
    target = document.get("target") if isinstance(document.get("target"), Mapping) else {}
    out = {
        "schema": SCHEMA,
        "project": {
            "key": key,
            "label": validate.clean_text(label, validate.MAX_LABEL),
            "path": validate.clean_text(path, validate.MAX_PATH),
            "last_scan": validate.finished_at(run.get("finished_at")),
            "run_id": run_id,
            "commit": validate.commit(target.get("commit")),
            "assay_version": validate.assay_version(run.get("assay_version")),
        },
        "deps": [list(d) for d in sorted(deps)],
        "private_count": len(private),
        "actions": [list(a) for a in sorted(actions)],
        "images": [list(i) for i in sorted(images)],
        "known_ids": known_ids(document),
        "products": products.stored(
            {
                *(p for p in (products.from_image(n, v) for n, v, _ in images) if p),
                *products.from_ecosystems(d[0] for d in deps),
                *products.from_dependencies((d[0], d[1], d[2]) for d in deps),
                *runtimes,
            }
        ),
    }
    size = len(json.dumps(out, separators=(",", ":"), ensure_ascii=False).encode("utf-8"))
    if size > validate.MAX_SNAPSHOT_BYTES:
        raise Refused(f"the snapshot would be {size} bytes, over {validate.MAX_SNAPSHOT_BYTES}")
    return out


def counts_by_ecosystem(snapshot: Mapping[str, Any]) -> dict[str, int]:
    out: dict[str, int] = {}
    for dep in snapshot.get("deps") or []:
        out[dep[0]] = out.get(dep[0], 0) + 1
    return dict(sorted(out.items()))
