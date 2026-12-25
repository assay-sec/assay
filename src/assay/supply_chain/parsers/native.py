"""Go (go.sum), RubyGems (Gemfile.lock), Cargo (Cargo.lock), Packagist (composer.lock)."""

from __future__ import annotations

import re
import tomllib
from collections.abc import Callable
from urllib.parse import urlsplit

from assay.jsonguard import loads
from assay.supply_chain.model import (
    CARGO,
    DEVELOPMENT,
    GO,
    PACKAGIST,
    PRODUCTION,
    RUBYGEMS,
    Dependency,
    Graph,
    ParsedLockfile,
    Unreadable,
)

Sibling = Callable[[str], str | None]


def go_replaced(go_mod: str | None) -> set[str]:
    """The module paths a go.mod `replace` directive redirects (to a local path or to another
    module): the proxy does not serve what the build actually uses for them."""
    out: set[str] = set()
    if go_mod is None:
        return out
    block = False
    for line in go_mod.splitlines():
        text = line.split("//")[0].strip()
        if text.startswith("replace (") or text == "replace(":
            block = True
            continue
        if block and text == ")":
            block = False
            continue
        spec = text[len("replace ") :] if text.startswith("replace ") and "(" not in text else None
        if block:
            spec = text
        if spec and "=>" in spec:
            left = spec.split("=>")[0].split()
            if left:
                out.add(left[0].strip('"`'))
    return out


def parse_go_sum(rel: str, text: str, sibling: Sibling) -> ParsedLockfile:
    """One dependency per module version. `go.mod` beside it gives `direct` (the `// indirect`
    comment marks the transitive ones). Go has no production/development split."""
    zips: dict[tuple[str, str], str] = {}
    mods: dict[tuple[str, str], str] = {}
    for line in text.splitlines():
        parts = line.split()
        if not parts:
            continue
        if len(parts) != 3 or not parts[2].startswith("h1:"):
            raise Unreadable(f"unexpected go.sum line: {line[:60]!r}")
        module, version, h1 = parts
        if version.endswith("/go.mod"):
            mods[(module, version[: -len("/go.mod")])] = h1
        else:
            zips[(module, version)] = h1
    direct: dict[str, bool] | None = None
    mod_versions: set[tuple[str, str]] | None = None
    raw = sibling("go.mod")
    if raw is not None:
        direct = {}
        mod_versions = set()
        block = False
        for line in raw.splitlines():
            code = line.split("//", 1)[0].strip()
            if re.match(r"^require\s*\($", code):
                block = True
                continue
            if block and code == ")":
                block = False
                continue
            spec = (
                code[len("require") :].strip()
                if code.startswith("require ") and "(" not in code
                else None
            )
            if block:
                spec = code
            if spec:
                fields = spec.split()
                if len(fields) >= 2:
                    mod = fields[0].strip('"')
                    ver = fields[1].strip('"')
                    direct[mod] = "// indirect" not in line
                    mod_versions.add((mod, ver))
    replaced = go_replaced(raw)
    out = ParsedLockfile()
    if mod_versions:
        # Drop `/go.mod`-only historical MVS entries neither zip-hashed nor active in go.mod
        active_mods = {k for k in mods if k in mod_versions}
        entries = sorted(set(zips) | active_mods)
    else:
        entries = sorted(set(zips) | set(mods))
    for module, version in entries:
        dep = Dependency(
            GO,
            module,
            version.removeprefix("v"),
            rel,
            # the zip's h1: only: the `/go.mod` line hashes one file and cannot verify a download
            hash=zips.get((module, version)),
            chain=[module],
            # a dotted first path element and no `replace`: a module the public proxy can serve
            public_registry=True
            if "." in module.split("/")[0] and module not in replaced
            else None,
        )
        if direct is not None and module in direct:
            dep.direct = direct[module]
        out.dependencies.append(dep)
    if direct is None:
        out.notes.append("no go.mod beside go.sum: direct unknown")
    out.notes.append("go.sum records no edges: chain is the module alone")
    return out


_GEM_SPEC = re.compile(r"^ {4}(\S+) \(([^)]+)\)\s*$")
_GEM_DEP = re.compile(r"^ {6}(\S+)(?: \(.*\))?\s*$")
_GEM_CHECKSUM = re.compile(r"^ {2}(\S+) \(([^)]+)\) (sha256=\S+)")


def _gemfile_groups(text: str) -> dict[str, str]:
    """name -> scope from a Gemfile: gems in a `group :development/:test` block or with a
    `group:` option are development when every group is development-like."""
    scopes: dict[str, str] = {}
    stack: list[str] = []
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip()
        group = re.match(r"group\s+(.*?)\s+do\b", line)
        if group:
            stack.append(group.group(1))
            continue
        if re.match(r"(if|unless|case)\b", line) or re.match(
            r"(platforms?|source|git|path|install_if)\b.*\bdo\b", line
        ):
            stack.append("")
            continue
        if line == "end" and stack:
            stack.pop()
            continue
        gem = re.match(r"gem\s+['\"]([^'\"]+)['\"](.*)", line)
        if not gem:
            continue
        inline = re.search(r"groups?:\s*(\[[^\]]*\]|:\w+)", gem.group(2))
        groups = " ".join([*stack, inline.group(1) if inline else ""])
        names = re.findall(r":(\w+)", groups)
        prod = not names or any(n not in ("development", "test") for n in names)
        scopes[gem.group(1)] = PRODUCTION if prod else DEVELOPMENT
    return scopes


_PUBLIC_GEM_HOSTS = frozenset({"rubygems.org", "index.rubygems.org"})


def _gem_public(remote: str) -> bool:
    """A `remote:` of the Gemfile.lock that is the public RubyGems registry (or its documented
    index host), over https."""
    parts = urlsplit(remote)
    return parts.scheme == "https" and (parts.hostname or "") in _PUBLIC_GEM_HOSTS


def parse_gemfile_lock(rel: str, text: str, sibling: Sibling) -> ParsedLockfile:
    lines = text.splitlines()
    if not any(x.strip() == "DEPENDENCIES" or x.startswith(("GEM", "GIT", "PATH")) for x in lines):
        raise Unreadable("no GEM or DEPENDENCIES section")
    section = ""
    remotes: list[str] = []
    graph = Graph()
    current: str | None = None
    revision: str | None = None
    declared: list[str] = []
    checksums: dict[tuple[str, str], str] = {}
    for line in lines:
        if line and not line.startswith(" "):
            section = line.strip()
            revision = None
            current = None
            remotes = []
            continue
        if section in ("GEM", "GIT", "PATH"):
            remote = re.match(r"^ {2}remote: (\S+)", line)
            if remote:
                remotes.append(remote.group(1))
            rev = re.match(r"^ {2}revision: (\S+)", line)
            if rev:
                revision = rev.group(1)
            spec = _GEM_SPEC.match(line)
            if spec:
                name, version = spec.groups()
                version = (
                    version.split("-")[0]
                    if re.search(r"-(x86|arm|java|mswin|mingw)", version)
                    else version
                )
                current = name
                if section != "PATH":
                    public = section == "GEM" and bool(remotes) and all(map(_gem_public, remotes))
                    graph.add(
                        name,
                        Dependency(
                            RUBYGEMS,
                            name,
                            version,
                            rel,
                            hash=revision,
                            public_registry=True if public else None,
                        ),
                    )
                continue
            dep = _GEM_DEP.match(line)
            if dep and current and current in graph.nodes:
                graph.edge(current, dep.group(1))
        elif section == "DEPENDENCIES":
            m = re.match(r"^ {2}(\S+?)!?(?: \(.*\))?!?\s*$", line)
            if m:
                declared.append(m.group(1))
        elif section == "CHECKSUMS":
            m = _GEM_CHECKSUM.match(line)
            if m:
                c_name, c_ver, c_hash = m.group(1), m.group(2), m.group(3)
                checksums[(c_name, c_ver)] = c_hash
                if re.search(r"-(x86|arm|java|mswin|mingw)", c_ver):
                    checksums.setdefault((c_name, c_ver.split("-")[0]), c_hash)
    for name, dep in graph.nodes.items():
        dep.hash = checksums.get((name, dep.version)) or dep.hash
    raw = sibling("Gemfile")
    groups = _gemfile_groups(raw) if raw is not None else {}
    for name in declared:
        graph.root(name, groups.get(name, PRODUCTION))
    out = ParsedLockfile(graph.resolve())
    if raw is None:
        out.notes.append("no Gemfile beside the lockfile: every direct gem counted as production")
    return out


def parse_cargo_lock(rel: str, text: str, sibling: Sibling) -> ParsedLockfile:
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError as exc:
        raise Unreadable(f"not valid TOML: {exc}") from exc
    packages = data.get("package")
    if packages is None:
        return ParsedLockfile()
    if not isinstance(packages, list):
        raise Unreadable("`package` is not an array of tables")
    graph = Graph()
    by_name: dict[str, list[str]] = {}
    members: list[dict] = []
    for pkg in packages:
        name, version = pkg.get("name"), pkg.get("version")
        if not isinstance(name, str) or not isinstance(version, str):
            continue
        if "source" not in pkg:  # a workspace member or path crate, not a downloaded one
            members.append(pkg)
            continue
        key = f"{name} {version}"
        graph.add(key, Dependency(CARGO, name, version, rel, hash=pkg.get("checksum")))
        by_name.setdefault(name, []).append(key)

    def target_of(spec: str) -> str | None:
        parts = spec.split()
        cands = by_name.get(parts[0], [])
        if len(parts) >= 2:
            for c in cands:
                if c == f"{parts[0]} {parts[1]}":
                    return c
        return cands[0] if len(cands) == 1 else None

    for pkg in packages:
        if "source" not in pkg or f"{pkg.get('name')} {pkg.get('version')}" not in graph.nodes:
            continue
        for spec in pkg.get("dependencies") or []:
            tgt = target_of(spec)
            if tgt:
                graph.edge(f"{pkg['name']} {pkg['version']}", tgt)
    dev_names: set[str] = set()
    raw = sibling("Cargo.toml")
    manifest: dict = {}
    if raw is not None:
        try:
            manifest = tomllib.loads(raw)
        except tomllib.TOMLDecodeError:
            manifest = {}
        dev_names = set(manifest.get("dev-dependencies") or {})
    for member in members:
        for spec in member.get("dependencies") or []:
            tgt = target_of(spec)
            if tgt:
                name = spec.split()[0]
                graph.root(
                    tgt, DEVELOPMENT if name in dev_names and raw is not None else PRODUCTION
                )
    if manifest and not members:
        prod_names = set(manifest.get("dependencies") or {}) | set(
            manifest.get("build-dependencies") or {}
        )
        for name in dev_names - prod_names:
            for key in by_name.get(name, []):
                graph.root(key, DEVELOPMENT)
        for name in prod_names:
            for key in by_name.get(name, []):
                graph.root(key, PRODUCTION)
    out = ParsedLockfile(graph.resolve())
    if raw is None:
        out.notes.append("no Cargo.toml beside Cargo.lock: dev-dependencies counted as production")
    return out


def parse_composer_lock(rel: str, text: str, sibling: Sibling) -> ParsedLockfile:
    try:
        data = loads(text)
    except ValueError as exc:
        raise Unreadable(f"not valid JSON: {exc}") from exc
    if not isinstance(data, dict) or not ("packages" in data or "packages-dev" in data):
        raise Unreadable("no `packages` or `packages-dev`")
    graph = Graph()
    prod_names: set[str] = set()
    for section, scope in (("packages", PRODUCTION), ("packages-dev", DEVELOPMENT)):
        for pkg in data.get(section) or []:
            name, version = pkg.get("name"), pkg.get("version")
            if not isinstance(name, str) or not isinstance(version, str):
                continue
            dist = pkg.get("dist") or {}
            source = pkg.get("source") or {}
            graph.add(
                name,
                Dependency(
                    PACKAGIST,
                    name,
                    version.removeprefix("v"),
                    rel,
                    hash=dist.get("shasum") or source.get("reference") or None,
                    scope=scope,
                ),
            )
            if scope == PRODUCTION:
                prod_names.add(name)
            for dep in pkg.get("require") or {}:
                graph.edge(name, dep)
    raw = sibling("composer.json")
    manifest: dict = {}
    if raw is not None:
        try:
            manifest = loads(raw)
        except ValueError:
            manifest = {}
    if isinstance(manifest, dict) and manifest:
        for name in manifest.get("require") or {}:
            graph.root(name, PRODUCTION)
        for name in manifest.get("require-dev") or {}:
            graph.root(name, DEVELOPMENT)
    out = ParsedLockfile(graph.resolve())
    # the lockfile section is authoritative for scope
    for name, dep in graph.nodes.items():
        dep.scope = PRODUCTION if name in prod_names else DEVELOPMENT
    if graph.inferred:
        out.notes.append("no composer.json beside the lockfile: direct inferred from the graph")
    return out
