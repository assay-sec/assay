"""Package SBOM documents from the inventory (sbom-licences S1, AD-311).

Pure: the caller hands in `Dependency` entries; nothing here reads a file, runs a binary or opens
a socket. The output is deterministic (sorted and de-duplicated by purl, ids derived from the
purls, no timestamp) and holds no absolute path."""

from __future__ import annotations

import re
import uuid
from collections.abc import Iterable
from dataclasses import replace
from typing import Any
from urllib.parse import quote

from assay.redact import mask_secrets_walk
from assay.supply_chain.model import Dependency, strip_url_credentials

FORMATS = ("cyclonedx-json", "spdx-json")
_NAMESPACE = uuid.UUID("6f4b1c0e-6d0a-5c1e-9a57-0a55a7000001")  # fixed: ids must not vary
_EPOCH = "1970-01-01T00:00:00Z"  # SPDX requires `created`; a fixed value keeps the file stable
# purl-spec types/<type>-definition.json (checked 2026-11-23): the namespace and the name "shall be
# lowercased" for golang, composer and github (and pub: "all package names lowercase"); PyPI has its
# own rule below; npm, maven, cargo, gem, nuget, cocoapods and docker keep the case
_LOWERCASE_ECOSYSTEMS = frozenset({"Go", "Packagist", "GitHub Actions", "Pub"})
_PYPI_SEP = re.compile(r"[-_.]+")


def _q(text: str) -> str:
    return quote(strip_url_credentials(text), safe="")


def _path(name: str) -> str:
    return "/".join(_q(p) for p in name.split("/"))


def purl(dep: Dependency) -> str | None:
    """The package URL of one inventory entry, or None for an ecosystem outside the table."""
    eco, name, ver = dep.ecosystem, dep.name, dep.version
    if not name:
        return None
    at = f"@{_q(ver)}" if ver else ""
    if eco in _LOWERCASE_ECOSYSTEMS:
        name = name.lower()
        dep = replace(dep, name=name)  # osv_name for a GitHub action follows the same case
    if eco == "npm":
        return f"pkg:npm/{_path(name)}{at}"
    if eco == "PyPI":
        return f"pkg:pypi/{_PYPI_SEP.sub('-', name).lower()}{at}"
    if eco == "Go":
        return f"pkg:golang/{_path(name)}{at}"
    if eco == "RubyGems":
        return f"pkg:gem/{_q(name)}{at}"
    if eco == "Maven":
        group, _, artifact = name.partition(":")
        return f"pkg:maven/{_q(group)}/{_q(artifact)}{at}" if artifact else None
    if eco == "crates.io":
        return f"pkg:cargo/{_q(name)}{at}"
    if eco == "Packagist":
        return f"pkg:composer/{_path(name)}{at}"
    if eco == "NuGet":
        return f"pkg:nuget/{_q(name)}{at}"
    if eco == "Pub":
        return f"pkg:pub/{_q(name)}{at}"
    if eco == "CocoaPods":
        return f"pkg:cocoapods/{_q(name)}{at}"
    if eco == "GitHub Actions":
        return f"pkg:github/{_path(dep.osv_name)}{at}"
    if eco == "Docker":
        return f"pkg:docker/{_path(name)}{at}"
    return None


def _entries(deps: Iterable[Dependency]) -> tuple[list[tuple[str, Dependency]], int]:
    """`[(purl, dependency)]` sorted by purl, one per purl (the first lockfile path wins), and
    the number of entries left out for having no purl."""
    first: dict[str, Dependency] = {}
    skipped = 0
    for dep in sorted(deps, key=lambda d: (d.path, d.ecosystem, d.name, d.version)):
        p = purl(dep)
        if p is None:
            skipped += 1
        else:
            first.setdefault(p, dep)
    return sorted(first.items()), skipped


def _serial(purls: list[str]) -> str:
    return str(uuid.uuid5(_NAMESPACE, "\n".join(purls)))


def _cyclonedx(deps: Iterable[Dependency], project: str = "project") -> dict[str, Any]:
    from assay import __version__

    entries, skipped = _entries(deps)
    purls = [p for p, _ in entries]
    components = []
    for p, dep in entries:
        comp: dict[str, Any] = {
            "type": "container" if dep.ecosystem == "Docker" else "library",
            "bom-ref": p,
            "name": dep.name,
            "purl": p,
            "properties": [{"name": "assay:lockfile", "value": dep.path}],
        }
        if dep.version:
            comp["version"] = dep.version
        components.append(comp)
    tool = {"type": "application", "name": "assay", "version": __version__}
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{_serial(purls)}",
        "version": 1,
        "metadata": {
            "tools": {"components": [tool]},
            "component": {"type": "application", "name": project, "bom-ref": "assay:root"},
            "properties": [{"name": "assay:skipped-no-purl", "value": str(skipped)}],
        },
        "components": components,
    }


def _spdx(deps: Iterable[Dependency], project: str = "project") -> dict[str, Any]:
    from assay import __version__

    entries, skipped = _entries(deps)
    uid = _serial([p for p, _ in entries])
    packages = []
    for n, (p, dep) in enumerate(entries, 1):
        packages.append(
            {
                "SPDXID": f"SPDXRef-Package-{n}",
                "name": dep.name,
                "versionInfo": dep.version or "NOASSERTION",
                "downloadLocation": "NOASSERTION",
                "filesAnalyzed": False,
                "licenseConcluded": "NOASSERTION",
                "licenseDeclared": "NOASSERTION",
                "copyrightText": "NOASSERTION",
                "comment": f"lockfile: {dep.path}",
                "externalRefs": [
                    {
                        "referenceCategory": "PACKAGE-MANAGER",
                        "referenceType": "purl",
                        "referenceLocator": p,
                    }
                ],
            }
        )
    return {
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": project,
        "documentNamespace": f"https://assay.invalid/spdx/{uid}",
        "creationInfo": {"created": _EPOCH, "creators": [f"Tool: assay-{__version__}"]},
        "packages": packages,
        "comment": f"assay:skipped-no-purl={skipped}",
        "relationships": [
            {
                "spdxElementId": "SPDXRef-DOCUMENT",
                "relationshipType": "DESCRIBES",
                "relatedSpdxElement": p["SPDXID"],
            }
            for p in packages
        ],
    }


def cyclonedx(deps: Iterable[Dependency], project: str = "project") -> dict[str, Any]:
    # the last guard: no secret shape leaves in a file made to be shared
    return mask_secrets_walk(_cyclonedx(deps, project))


def spdx(deps: Iterable[Dependency], project: str = "project") -> dict[str, Any]:
    return mask_secrets_walk(_spdx(deps, project))


def skipped_count(deps: Iterable[Dependency]) -> int:
    return _entries(deps)[1]
