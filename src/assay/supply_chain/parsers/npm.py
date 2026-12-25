"""npm, yarn (classic and berry), pnpm and bun (`bun.lock`, the text format)."""

from __future__ import annotations

import re
from collections.abc import Callable
from typing import Any

import yaml

from assay.jsonguard import TooDeep, loads, yaml_load
from assay.supply_chain.model import (
    DEVELOPMENT,
    NPM,
    PRODUCTION,
    Dependency,
    Graph,
    ParsedLockfile,
    Unreadable,
    npm_is_public,
    npm_source,
)

Sibling = Callable[[str], str | None]
MANIFEST_TOO_DEEP = "package.json nests too deeply to read: direct/dev scope was not inferred"
NO_MANIFEST = "no package.json beside the lockfile: scope and direct inferred from the graph"


def _json(text: str) -> Any:
    try:
        return loads(text)
    except ValueError as exc:
        raise Unreadable(f"not valid JSON: {exc}") from exc


def _manifest_roots(graph: Graph, sibling: Sibling, key_of: Callable[[str], str | None]) -> bool:
    raw = sibling("package.json")
    if raw is None:
        return False
    try:
        pkg = loads(raw)
    except ValueError:
        return False
    for field, scope in (
        ("dependencies", PRODUCTION),
        ("optionalDependencies", PRODUCTION),
        ("peerDependencies", PRODUCTION),
        ("devDependencies", DEVELOPMENT),
    ):
        for name in (pkg.get(field) or {}) if isinstance(pkg, dict) else ():
            key = key_of(name)
            if key is not None:
                graph.root(key, scope)
    return True


def parse_package_lock(rel: str, text: str, sibling: Sibling) -> ParsedLockfile:
    """package-lock.json and npm-shrinkwrap.json, lockfileVersion 1, 2 and 3."""
    data = _json(text)
    if not isinstance(data, dict):
        raise Unreadable("not a JSON object")
    graph = Graph()
    out = ParsedLockfile()
    packages = data.get("packages")
    if isinstance(packages, dict):
        for path, info in packages.items():
            if not path or not isinstance(info, dict) or info.get("link"):
                continue
            version = info.get("version")
            name = info.get("name") or path.rsplit("node_modules/", 1)[-1]
            if not isinstance(version, str) or "node_modules/" not in path:
                continue
            graph.add(
                path,
                Dependency(
                    NPM,
                    name,
                    version,
                    rel,
                    hash=info.get("integrity"),
                    source=npm_source(info.get("resolved")),
                    public_registry=True if npm_is_public(info.get("resolved")) else None,
                ),
            )
            if info.get("dev"):
                graph.nodes[path].scope = DEVELOPMENT

        def resolve(frm: str, dep: str) -> str | None:
            """Node resolution: nearest node_modules/<dep> walking up from `frm`."""
            base = frm
            while True:
                cand = f"{base}/node_modules/{dep}" if base else f"node_modules/{dep}"
                if cand in graph.nodes:
                    return cand
                if not base:
                    return None
                idx = base.rfind("/node_modules/")
                base = base[:idx] if idx >= 0 else ""

        for path, info in packages.items():
            if not isinstance(info, dict) or info.get("link"):
                continue
            is_workspace = path == "" or ("node_modules/" not in path and path not in graph.nodes)
            deps = {
                **(info.get("dependencies") or {}),
                **(info.get("optionalDependencies") or {}),
                **(info.get("peerDependencies") or {}),
            }
            for dep in deps:
                target = resolve(path, dep)
                if target is not None and path in graph.nodes:
                    graph.edge(path, target)
                elif target is not None and is_workspace:
                    graph.root(target, PRODUCTION)
            if is_workspace:
                for dep in info.get("devDependencies") or {}:
                    target = resolve(path, dep)
                    if target is not None:
                        graph.root(target, DEVELOPMENT)
        if "" not in packages:
            _manifest_roots(graph, sibling, lambda n: resolve("", n))
    elif isinstance(data.get("dependencies"), dict):  # lockfileVersion 1: nested tree

        def walk(tree: dict[str, Any], prefix: str, parents: list[str]) -> None:
            for name, info in tree.items():
                if not isinstance(info, dict) or not isinstance(info.get("version"), str):
                    continue
                key = f"{prefix}{name}"
                dep = Dependency(
                    NPM,
                    name,
                    info["version"],
                    rel,
                    hash=info.get("integrity"),
                    source=npm_source(info.get("resolved")),
                    public_registry=True if npm_is_public(info.get("resolved")) else None,
                )
                if info.get("dev"):
                    dep.scope = DEVELOPMENT
                graph.add(key, dep)
                nested = info.get("dependencies")
                if isinstance(nested, dict):
                    walk(nested, f"{key}>", [*parents, key])
                for req in info.get("requires") or {}:
                    graph.edge(key, f"@req:{req}:{'>'.join([*parents, key])}")

        walk(data["dependencies"], "", [])
        # `requires` resolve to the nearest enclosing scope, else the top level
        fixed: dict[str, list[str]] = {}
        for src_key in list(graph.edges):
            for placeholder in graph.edges[src_key]:
                _, req, scope_path = placeholder.split(":", 2)
                parts = scope_path.split(">")
                for i in range(len(parts), -1, -1):
                    cand = ">".join([*parts[:i], req])
                    if cand in graph.nodes:
                        fixed.setdefault(src_key, []).append(cand)
                        break
        graph.edges = fixed
        _manifest_roots(graph, sibling, lambda n: n if n in graph.nodes else None)
    else:
        raise Unreadable("no `packages` or `dependencies` object")
    out.dependencies = graph.resolve()
    if graph.inferred:
        out.notes.append(NO_MANIFEST)
    return out


def parse_yarn_lock(rel: str, text: str, sibling: Sibling) -> ParsedLockfile:
    if "__metadata:" in text:
        return _yarn_berry(rel, text, sibling)
    entries: list[tuple[list[str], dict[str, Any]]] = []
    current: tuple[list[str], dict[str, Any]] | None = None
    section: str | None = None
    for raw in text.splitlines():
        if not raw.strip() or raw.lstrip().startswith("#"):
            continue
        indent = len(raw) - len(raw.lstrip())
        line = raw.strip()
        if indent == 0 and line.endswith(":"):
            specs = [s.strip().strip('"') for s in line[:-1].split(",")]
            current = (specs, {"deps": {}})
            entries.append(current)
            section = None
        elif current is None:
            continue
        elif indent == 2:
            if line.endswith(":"):
                section = line[:-1].strip('"')
                continue
            section = None
            key, _, value = line.partition(" ")
            current[1][key.strip('"')] = value.strip().strip('"')
        elif indent >= 4 and section in ("dependencies", "optionalDependencies"):
            name, _, rng = line.partition(" ")
            current[1]["deps"][name.strip('"')] = rng.strip().strip('"')
    if not entries or not any("version" in e for _, e in entries):
        raise Unreadable("no yarn.lock entries")
    graph = Graph()
    spec_to_key: dict[str, str] = {}
    by_name: dict[str, str] = {}

    def _yarn_classic_name(spec: str) -> str:
        # Handle npm aliases like `my-lodash@npm:lodash@^4.17.21` or `@scope/a@npm:@scope/b@^1`
        at = spec.find("@", 1)
        if at > 0 and spec[at + 1 :].startswith("npm:"):
            aliased = spec[at + 5 :]
            return aliased.rsplit("@", 1)[0] if "@" in aliased[1:] else aliased
        return spec.rsplit("@", 1)[0]

    for specs, info in entries:
        if "version" not in info:
            continue
        name = _yarn_classic_name(specs[0])
        key = f"{name}@{info['version']}"
        graph.add(
            key,
            Dependency(
                NPM,
                name,
                info["version"],
                rel,
                hash=info.get("integrity"),
                source=npm_source(info.get("resolved")),
                public_registry=True if npm_is_public(info.get("resolved")) else None,
            ),
        )
        for spec in specs:
            spec_to_key[spec] = key
        by_name[name] = key
    for specs, info in entries:
        if "version" not in info:
            continue
        key = f"{_yarn_classic_name(specs[0])}@{info['version']}"
        for dep, rng in info["deps"].items():
            target = spec_to_key.get(f"{dep}@{rng}")
            if target:
                graph.edge(key, target)
    # a manifest range may resolve to a different version than another, so match by spec
    raw = sibling("package.json")
    deep = False
    if raw is not None:
        try:
            pkg = loads(raw)
        except TooDeep:
            pkg, deep = {}, True
        except ValueError:
            pkg = {}
        for field, scope in (
            ("dependencies", PRODUCTION),
            ("optionalDependencies", PRODUCTION),
            ("devDependencies", DEVELOPMENT),
        ):
            for dep, rng in ((pkg.get(field) or {}) if isinstance(pkg, dict) else {}).items():
                target = spec_to_key.get(f"{dep}@{rng}") or by_name.get(dep)
                if target:
                    graph.root(target, scope)
    out = ParsedLockfile(graph.resolve())
    if deep:
        out.notes.append(MANIFEST_TOO_DEEP)
    if graph.inferred:
        out.notes.append(NO_MANIFEST)
    return out


def _yarn_berry(rel: str, text: str, sibling: Sibling) -> ParsedLockfile:
    try:
        data = yaml_load(text)
    except yaml.YAMLError as exc:
        raise Unreadable(f"not valid YAML: {exc}") from exc
    if not isinstance(data, dict):
        raise Unreadable("not a YAML mapping")
    graph = Graph()
    spec_to_key: dict[str, str] = {}
    by_name: dict[str, str] = {}
    berry_name_re = re.compile(r"^(@[^/@]+/[^/@]+|[^/@]+)@(.+)$")

    def _berry_name(resolution: str, specs_text: str) -> str:
        m = berry_name_re.match(resolution)
        if m:
            return m.group(1)
        return resolution.rsplit("@", 1)[0] if resolution else specs_text.split("@")[0]

    for specs, info in data.items():
        if specs == "__metadata" or not isinstance(info, dict) or "version" not in info:
            continue
        resolution = str(info.get("resolution") or "")
        if "@npm:" not in resolution and "@" not in resolution:
            continue
        if "@workspace:" in resolution:
            continue
        name = _berry_name(resolution, str(specs))
        version = str(info["version"])
        key = f"{name}@{version}"
        is_npm = "@npm:" in resolution or ("@patch:" in resolution and "@npm%3A" in resolution)
        source = None if is_npm else resolution
        graph.add(
            key,
            Dependency(NPM, name, version, rel, hash=info.get("checksum"), source=source),
        )
        by_name[name] = key
        for spec in str(specs).split(","):
            spec_to_key[spec.strip()] = key
    for specs, info in data.items():
        if specs == "__metadata" or not isinstance(info, dict) or "version" not in info:
            continue
        resolution = str(info.get("resolution") or "")
        key = f"{_berry_name(resolution, str(specs))}@{info['version']}"
        if key not in graph.nodes:
            continue
        for dep, rng in (info.get("dependencies") or {}).items():
            target = spec_to_key.get(f"{dep}@npm:{rng}") or spec_to_key.get(f"{dep}@{rng}")
            if target:
                graph.edge(key, target)
    raw = sibling("package.json")
    deep = False
    if raw is not None:
        try:
            pkg = loads(raw)
        except TooDeep:
            pkg, deep = {}, True
        except ValueError:
            pkg = {}
        for field, scope in (("dependencies", PRODUCTION), ("devDependencies", DEVELOPMENT)):
            for dep, rng in ((pkg.get(field) or {}) if isinstance(pkg, dict) else {}).items():
                target = (
                    spec_to_key.get(f"{dep}@npm:{rng}")
                    or spec_to_key.get(f"{dep}@{rng}")
                    or by_name.get(dep)
                )
                if target:
                    graph.root(target, scope)
    out = ParsedLockfile(graph.resolve())
    if deep:
        out.notes.append(MANIFEST_TOO_DEEP)
    if graph.inferred:
        out.notes.append(NO_MANIFEST)
    return out


_PNPM_KEY = re.compile(r"^/?(?P<name>(?:@[^/@]+/)?[^/@]+)[@/](?P<ver>[^()@]+)(?:\(.*)?$")


def _pnpm_split(key: str) -> tuple[str, str] | None:
    m = _PNPM_KEY.match(key)
    if not m:
        return None
    ver = m["ver"]
    if "://" in ver:
        return m["name"], ver
    if "/" in ver:
        return None
    return m["name"], re.sub(r"_.*$", "", ver)  # v5 peer suffix `1.0.0_react@18`


def parse_pnpm_lock(rel: str, text: str, sibling: Sibling) -> ParsedLockfile:
    try:
        data = yaml_load(text)
    except yaml.YAMLError as exc:
        raise Unreadable(f"not valid YAML: {exc}") from exc
    if not isinstance(data, dict) or not isinstance(data.get("packages"), dict):
        if (
            isinstance(data, dict)
            and not data.get("packages")
            and (data.get("lockfileVersion") or data.get("importers"))
        ):
            return ParsedLockfile()
        raise Unreadable("no `packages` mapping")
    graph = Graph()
    packages: dict[str, Any] = data["packages"]
    snapshots: dict[str, Any] = (
        data.get("snapshots") if isinstance(data.get("snapshots"), dict) else {}
    )
    for key, info in packages.items():
        split = _pnpm_split(str(key))
        if split is None or not isinstance(info, dict):
            continue
        name, version = split
        res = info.get("resolution") or {}
        source = None
        if res.get("tarball"):
            source = npm_source(res["tarball"])
        elif res.get("repo") or res.get("type") in ("git", "directory"):
            source = npm_source(res.get("repo") or res.get("directory") or res.get("type"))
        graph.add(
            f"{name}@{version}",
            Dependency(
                NPM,
                name,
                version,
                rel,
                hash=res.get("integrity"),
                source=source,
                public_registry=True if npm_is_public(res.get("tarball")) else None,
            ),
        )
    edge_src = snapshots if snapshots else packages
    for key, info in edge_src.items():
        split = _pnpm_split(str(key))
        if split is None or not isinstance(info, dict):
            continue
        src = f"{split[0]}@{split[1]}"
        for dep, ver in {
            **(info.get("dependencies") or {}),
            **(info.get("optionalDependencies") or {}),
        }.items():
            ver = str(ver)
            cand = _pnpm_split(ver) if (ver.startswith("/") or "@" in ver[1:]) else None
            target = f"{cand[0]}@{cand[1]}" if cand else f"{dep}@{re.sub(r'[(_].*$', '', ver)}"
            if target in graph.nodes:
                graph.edge(src, target)
    importers = data.get("importers")
    if not isinstance(importers, dict):
        importers = {".": data}
    for imp in importers.values():
        if not isinstance(imp, dict):
            continue
        for field, scope in (
            ("dependencies", PRODUCTION),
            ("optionalDependencies", PRODUCTION),
            ("devDependencies", DEVELOPMENT),
        ):
            for dep, spec in (imp.get(field) or {}).items():
                ver = spec.get("version") if isinstance(spec, dict) else spec
                if not isinstance(ver, str):
                    continue
                cand = _pnpm_split(ver) if (ver.startswith("/") or "@" in ver[1:]) else None
                target = (
                    f"{cand[0]}@{cand[1]}"
                    if cand
                    else f"{dep}@{re.sub(r'[(_].*$', '', ver.lstrip('/'))}"
                )
                if target in graph.nodes:
                    graph.root(target, scope)
    out = ParsedLockfile(graph.resolve())
    if graph.inferred:
        out.notes.append("no importers declared: scope and direct inferred from the graph")
    return out


def _strip_jsonc(text: str) -> str:
    """Drop `//` comments, `/* ... */` comments, and trailing commas outside strings (bun.lock)."""
    no_comments: list[str] = []
    in_str = False
    esc = False
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if in_str:
            no_comments.append(ch)
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == '"':
                in_str = False
            i += 1
        elif ch == '"':
            in_str = True
            no_comments.append(ch)
            i += 1
        elif ch == "/" and i + 1 < n and text[i + 1] == "/":
            i += 2
            while i < n and text[i] != "\n":
                i += 1
        elif ch == "/" and i + 1 < n and text[i + 1] == "*":
            i += 2
            while i + 1 < n and not (text[i] == "*" and text[i + 1] == "/"):
                i += 1
            i = min(n, i + 2)
        else:
            no_comments.append(ch)
            i += 1
    cleaned = "".join(no_comments)
    out: list[str] = []
    in_str = False
    esc = False
    i = 0
    m = len(cleaned)
    while i < m:
        ch = cleaned[i]
        if in_str:
            out.append(ch)
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == '"':
                in_str = False
        elif ch == '"':
            in_str = True
            out.append(ch)
        elif ch == ",":
            j = i + 1
            while j < m and cleaned[j] in " \t\r\n":
                j += 1
            if j < m and cleaned[j] in "}]":
                pass
            else:
                out.append(ch)
        else:
            out.append(ch)
        i += 1
    return "".join(out)


def parse_bun_lock(rel: str, text: str, sibling: Sibling) -> ParsedLockfile:
    data = _json(_strip_jsonc(text))
    if not isinstance(data, dict) or not isinstance(data.get("packages"), dict):
        raise Unreadable("no `packages` object")
    graph = Graph()
    for pkg_key, entry in data["packages"].items():
        if not isinstance(entry, list) or not entry or not isinstance(entry[0], str):
            continue
        ident = entry[0]  # name@version
        if "@" not in ident[1:]:
            continue
        name, _, version = ident.rpartition("@")
        if version.startswith(("workspace:", "file:", "link:")):
            continue
        meta = entry[2] if len(entry) > 2 and isinstance(entry[2], dict) else {}
        integrity = entry[3] if len(entry) > 3 and isinstance(entry[3], str) else None
        registry = entry[1] if len(entry) > 1 and isinstance(entry[1], str) else ""
        source = npm_source(registry) if registry else None
        if source is None and ":" in version:  # github:user/repo, git+..., https tarball
            source = npm_source(version)
        graph.add(
            pkg_key,
            Dependency(
                NPM,
                name,
                version,
                rel,
                hash=integrity,
                source=source,
                public_registry=True if npm_is_public(registry) else None,
            ),
        )
        graph.nodes[pkg_key].chain = []
        for dep in {**meta.get("dependencies", {}), **meta.get("optionalDependencies", {})}:
            nested = f"{pkg_key}/{dep}"
            graph.edge(pkg_key, nested if nested in data["packages"] else dep)
    for ws_path, ws in (data.get("workspaces") or {}).items():
        if not isinstance(ws, dict):
            continue
        for field, scope in (
            ("dependencies", PRODUCTION),
            ("optionalDependencies", PRODUCTION),
            ("devDependencies", DEVELOPMENT),
        ):
            for dep in ws.get(field) or {}:
                nested = f"{ws_path}/{dep}" if ws_path else dep
                if nested in graph.nodes:
                    graph.root(nested, scope)
                elif dep in graph.nodes:
                    graph.root(dep, scope)
    out = ParsedLockfile(graph.resolve())
    if graph.inferred:
        out.notes.append("no workspace declares dependencies: scope and direct inferred")
    return out
