"""Android (Gradle, Maven), Apple (SwiftPM, CocoaPods), Dart (pub) and .NET (NuGet)."""

from __future__ import annotations

import re
import tomllib
import xml.etree.ElementTree as ET
from collections.abc import Callable
from typing import Any

import yaml

from assay.jsonguard import loads, yaml_load
from assay.supply_chain.model import (
    COCOAPODS,
    DEVELOPMENT,
    MAVEN,
    NUGET,
    PRODUCTION,
    PUB,
    SWIFT,
    Dependency,
    Graph,
    ParsedLockfile,
    Unreadable,
)
from assay.supply_chain.parsers import gradle_verification

Sibling = Callable[[str], str | None]


def _scope_of_configs(configs: list[str]) -> str:
    """A gradle.lockfile entry is development when every configuration it appears in is a test
    one (`testCompileClasspath`, `androidTestRuntimeClasspath`, ...)."""
    if configs and all(re.search(r"[tT]est", c) for c in configs):
        return DEVELOPMENT
    return PRODUCTION


def attach_sources_hashes(out: ParsedLockfile, sibling: Sibling) -> None:
    """Set `hash` (sha256 of the `-sources.jar`) from `gradle/verification-metadata.xml` beside
    the lockfile, when it records one. A file that cannot be read adds a note and no hash."""
    text = sibling("gradle/verification-metadata.xml")
    if text is None:
        return
    try:
        hashes = gradle_verification.parse_sources_hashes(text)
    except Unreadable as exc:
        out.notes.append(f"gradle/verification-metadata.xml ignored: {exc}")
        return
    for dep in out.dependencies:
        group, _, artifact = dep.name.partition(":")
        dep.hash = hashes.get((group, artifact, dep.version))


def parse_gradle_lockfile(rel: str, text: str, sibling: Sibling) -> ParsedLockfile:
    out = ParsedLockfile()
    seen = False
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        seen = True
        if line.startswith("empty="):
            continue
        coords, _, configs = line.partition("=")
        parts = coords.split(":")
        if len(parts) != 3:
            raise Unreadable(f"unexpected gradle.lockfile line: {line[:60]!r}")
        group, artifact, version = parts
        out.dependencies.append(
            Dependency(
                MAVEN,
                f"{group}:{artifact}",
                version,
                rel,
                scope=_scope_of_configs([c for c in configs.split(",") if c]),
                chain=[f"{group}:{artifact}"],
            )
        )
    if not seen:
        return out
    attach_sources_hashes(out, sibling)
    out.notes.append("gradle.lockfile records no edges: direct unknown, chain is the package alone")
    return out


_EXACT_MAVEN_VER = re.compile(r"^[0-9][\w.+-]*$")


def _toml_version(
    value: Any, versions: dict[str, Any], _seen: frozenset[str] = frozenset()
) -> str | None:
    if isinstance(value, str):
        return value
    if isinstance(value, dict):
        ref = value.get("ref")
        if isinstance(ref, str) and ref not in _seen:
            return _toml_version(versions.get(ref), versions, _seen | {ref})
        first: str | None = None
        for key in ("strictly", "require", "prefer"):
            cand = value.get(key)
            if isinstance(cand, str):
                if _EXACT_MAVEN_VER.match(cand):
                    return cand
                if first is None:
                    first = cand
        return first
    return None


def parse_libs_versions_toml(rel: str, text: str, sibling: Sibling) -> ParsedLockfile:
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError as exc:
        raise Unreadable(f"not valid TOML: {exc}") from exc
    versions = data.get("versions") or {}
    out = ParsedLockfile()
    for lib in (data.get("libraries") or {}).values():
        module: str | None = None
        version: str | None = None
        if isinstance(lib, str):
            parts = lib.split(":")
            if len(parts) == 3:
                module, version = f"{parts[0]}:{parts[1]}", parts[2]
        elif isinstance(lib, dict):
            if isinstance(lib.get("module"), str):
                module = lib["module"]
            elif lib.get("group") and lib.get("name"):
                module = f"{lib['group']}:{lib['name']}"
            version = _toml_version(lib.get("version"), versions)
        if module and version and re.match(r"^[0-9][\w.+-]*$", version):
            out.dependencies.append(
                Dependency(MAVEN, module, version, rel, direct=True, chain=[module])
            )
    out.notes.append("version catalog declares dependencies: scope is production, never resolved")
    return out


def parse_pom(rel: str, text: str, sibling: Sibling) -> ParsedLockfile:
    if "<!DOCTYPE" in text or "<!ENTITY" in text:
        raise Unreadable("DOCTYPE or ENTITY declarations are refused")
    try:
        # DOCTYPE and ENTITY were refused above, so no entity can expand
        root = ET.fromstring(text)  # noqa: S314
    except ET.ParseError as exc:
        raise Unreadable(f"not valid XML: {exc}") from exc

    def local(tag: str) -> str:
        return tag.rsplit("}", 1)[-1]

    def child(el: ET.Element, name: str) -> ET.Element | None:
        for c in el:
            if local(c.tag) == name:
                return c
        return None

    props: dict[str, str] = {}
    properties = child(root, "properties")
    if properties is not None:
        for p in properties:
            props[local(p.tag)] = (p.text or "").strip()
    for key in ("version", "groupId"):
        el = child(root, key)
        if el is not None and el.text:
            props[f"project.{key}"] = el.text.strip()

    def expand(value: str) -> str:
        for _ in range(5):
            value = re.sub(r"\$\{([^}]+)\}", lambda m: props.get(m.group(1), m.group(0)), value)
        return value

    out = ParsedLockfile()
    deps_el = child(root, "dependencies")
    if deps_el is not None:
        for dep in deps_el:
            if local(dep.tag) != "dependency":
                continue
            fields = {local(c.tag): (c.text or "").strip() for c in dep}
            group, artifact = (
                expand(fields.get("groupId", "")),
                expand(fields.get("artifactId", "")),
            )
            version = expand(fields.get("version", ""))
            if not (group and artifact and version) or "${" in version + group + artifact:
                continue
            if not re.match(r"^[0-9][\w.+-]*$", version):  # a range or a managed version
                continue
            scope = DEVELOPMENT if fields.get("scope") == "test" else PRODUCTION
            name = f"{group}:{artifact}"
            out.dependencies.append(
                Dependency(MAVEN, name, version, rel, scope=scope, direct=True, chain=[name])
            )
    out.notes.append("pom.xml lists declared dependencies only: versions managed elsewhere skipped")
    return out


def _swift_name(url: str) -> str:
    name = re.sub(r"^[a-z+]+://", "", url.strip())
    name = re.sub(r"^git@([^:]+):", r"\1/", name)
    name = re.sub(r"^[^@/]+@", "", name)
    return re.sub(r"\.git$", "", name).rstrip("/")


def parse_package_resolved(rel: str, text: str, sibling: Sibling) -> ParsedLockfile:
    try:
        data = loads(text)
    except ValueError as exc:
        raise Unreadable(f"not valid JSON: {exc}") from exc
    if not isinstance(data, dict):
        raise Unreadable("not a JSON object")
    pins = data.get("pins")
    if pins is None and isinstance(data.get("object"), dict):  # version 1
        pins = data["object"].get("pins")
    if not isinstance(pins, list):
        raise Unreadable("no `pins` array")
    out = ParsedLockfile()
    for pin in pins:
        state = pin.get("state") or {}
        url = pin.get("location") or pin.get("repositoryURL") or ""
        version = state.get("version")
        if not url or not isinstance(version, str):
            continue  # a branch or bare revision pin has no version to match
        name = _swift_name(url)
        out.dependencies.append(
            Dependency(SWIFT, name, version, rel, hash=state.get("revision"), chain=[name])
        )
    out.notes.append(
        "Package.resolved records no edges: direct unknown, chain is the package alone"
    )
    return out


def parse_podfile_lock(rel: str, text: str, sibling: Sibling) -> ParsedLockfile:
    try:
        data = yaml_load(text)
    except yaml.YAMLError as exc:
        raise Unreadable(f"not valid YAML: {exc}") from exc
    if not isinstance(data, dict) or not isinstance(data.get("PODS"), list):
        raise Unreadable("no PODS list")
    checksums = data.get("SPEC CHECKSUMS") or {}
    checkout = data.get("CHECKOUT OPTIONS") or {}
    graph = Graph()
    edges: list[tuple[str, str]] = []

    def base(spec: str) -> tuple[str, str | None]:
        m = re.match(r"^(\S+) \(([^)]*)\)$", spec.strip())
        if m:
            return m.group(1).split("/")[0], m.group(2)
        return spec.split(" ")[0].split("/")[0], None

    for entry in data["PODS"]:
        spec, deps = next(iter(entry.items())) if isinstance(entry, dict) else (entry, [])
        name, version = base(str(spec))
        if version is None:
            continue
        if name not in graph.nodes:
            commit = (checkout.get(name) or {}).get(":commit")
            graph.add(
                name,
                Dependency(COCOAPODS, name, version, rel, hash=commit or checksums.get(name)),
            )
        for dep in deps or []:
            edges.append((name, base(str(dep))[0]))
    for a, b in edges:
        if a != b:
            graph.edge(a, b)
    for dep in data.get("DEPENDENCIES") or []:
        graph.root(base(str(dep))[0], PRODUCTION)
    out = ParsedLockfile(graph.resolve())
    out.notes.append(
        "CocoaPods is not an OSV ecosystem: inventoried, not matched against advisories"
    )
    return out


def parse_pubspec_lock(rel: str, text: str, sibling: Sibling) -> ParsedLockfile:
    try:
        data = yaml_load(text)
    except yaml.YAMLError as exc:
        raise Unreadable(f"not valid YAML: {exc}") from exc
    if not isinstance(data, dict) or not isinstance(data.get("packages"), dict):
        raise Unreadable("no `packages` mapping")
    out = ParsedLockfile()
    for name, info in data["packages"].items():
        if not isinstance(info, dict) or not info.get("version"):
            continue
        if info.get("source") not in (None, "hosted", "git"):
            continue  # sdk and path packages are not downloaded from a registry
        kind = str(info.get("dependency", ""))
        desc = info.get("description")
        desc = desc if isinstance(desc, dict) else {}
        out.dependencies.append(
            Dependency(
                PUB,
                str(name),
                str(info["version"]),
                rel,
                hash=desc.get("sha256") or desc.get("resolved-ref"),
                scope=DEVELOPMENT if kind == "direct dev" else PRODUCTION,
                direct=kind.startswith("direct"),
                chain=[str(name)],
            )
        )
    out.notes.append("pubspec.lock records no edges: chain is the package alone")
    return out


def parse_nuget_lock(rel: str, text: str, sibling: Sibling) -> ParsedLockfile:
    try:
        data = loads(text)
    except ValueError as exc:
        raise Unreadable(f"not valid JSON: {exc}") from exc
    frameworks = data.get("dependencies") if isinstance(data, dict) else None
    if not isinstance(frameworks, dict):
        raise Unreadable("no `dependencies` object")
    graph = Graph()
    for tfm in frameworks.values():
        for name, info in (tfm or {}).items():
            if not isinstance(info, dict) or info.get("type") == "Project":
                continue
            version = info.get("resolved")
            if not isinstance(version, str):
                continue
            key = f"{name}@{version}"
            graph.add(key, Dependency(NUGET, name, version, rel, hash=info.get("contentHash")))
            if info.get("type") == "Direct":
                graph.root(key, PRODUCTION)
    for tfm in frameworks.values():
        for name, info in (tfm or {}).items():
            if not isinstance(info, dict) or not isinstance(info.get("resolved"), str):
                continue
            src = f"{name}@{info['resolved']}"
            for dep in info.get("dependencies") or {}:
                tinfo = (tfm or {}).get(dep)
                if isinstance(tinfo, dict) and isinstance(tinfo.get("resolved"), str):
                    graph.edge(src, f"{dep}@{tinfo['resolved']}")
    out = ParsedLockfile(graph.resolve())
    out.notes.append("packages.lock.json has no dev scope: every package counted as production")
    return out
