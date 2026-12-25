"""PyPI: requirements*.txt, poetry.lock, uv.lock, Pipfile.lock."""

from __future__ import annotations

import re
import tomllib
from collections.abc import Callable
from typing import Any
from urllib.parse import urlsplit

from assay.jsonguard import loads
from assay.supply_chain.model import (
    DEVELOPMENT,
    PRODUCTION,
    PYPI,
    Dependency,
    Graph,
    ParsedLockfile,
    Unreadable,
)

Sibling = Callable[[str], str | None]


_PUBLIC_PYPI_HOSTS = frozenset({"pypi.org", "files.pythonhosted.org"})
_INDEX_OPTION = re.compile(
    r"^\s*(?:--index-url|--extra-index-url|--find-links|-i|-f)(?:\s+|=)(\S+)", re.M
)
_INCLUDE = re.compile(r"^\s*(?:-r|--requirement|-c|--constraint)(?:\s+|=)(\S+)", re.M)


def pypi_url_public(url: object) -> bool:
    """An https URL on the public PyPI hosts."""
    if not isinstance(url, str):
        return False
    parts = urlsplit(url.strip())
    return parts.scheme == "https" and (parts.hostname or "") in _PUBLIC_PYPI_HOSTS


def _first_private(urls: list[str]) -> bool:
    return any(not pypi_url_public(u) for u in urls)


def _private_index(text: str, sibling: Callable[[str], str | None], depth: int = 0) -> bool:
    """True when the requirements file, or a file it includes (`-r`/`-c`, two levels), names an
    index or link location that is not public PyPI, or includes a file this check cannot read:
    pip then asks that index too, so every package of the file may come from it. Only the
    alerts registry reads this (`Dependency.private_index`); the scan is not affected."""
    found = _first_private(_INDEX_OPTION.findall(text))
    if found or depth >= 2:
        return found
    for name in _INCLUDE.findall(text):
        if name.startswith(("http:", "https:", "/")) or ".." in name.split("/"):
            return True  # a file this check cannot read may set an index
        inc = sibling(name)
        if inc is None:
            return True
        if _private_index(inc, sibling, depth + 1):
            return True
    return False


def norm(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def _toml(text: str) -> dict[str, Any]:
    try:
        return tomllib.loads(text)
    except tomllib.TOMLDecodeError as exc:
        raise Unreadable(f"not valid TOML: {exc}") from exc


_REQ = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?\s*===?\s*([^\s;\\#]+)")


def parse_requirements(rel: str, text: str, sibling: Sibling) -> ParsedLockfile:
    """Pinned `name==version` lines. `--hash` options and pip-compile `# via` comments are read."""
    dev = bool(re.search(r"(dev|test|lint|docs)", rel.rsplit("/", 1)[-1], re.I))
    scope = DEVELOPMENT if dev else PRODUCTION
    logical: list[str] = []
    starts: list[int] = []  # the physical line each logical line begins on
    buf = ""
    start = 0
    for number, raw in enumerate(text.splitlines(), 1):
        if not buf:
            start = number
        if raw.rstrip().endswith("\\"):
            buf += raw.rstrip()[:-1] + " "
            continue
        logical.append(buf + raw)
        starts.append(start)
        buf = ""
    private_index_named = _private_index(text, sibling)
    deps: dict[str, Dependency] = {}
    via: dict[str, list[str]] = {}
    last: str | None = None
    for line, line_no in zip(logical, starts, strict=True):
        stripped = line.strip()
        comment = re.match(r"^#\s+via\s*(.*)$", stripped)
        if comment and last:
            via.setdefault(last, [])
            parents = comment.group(1).strip()
            if parents:
                via[last].append(parents)
            continue
        cont = re.match(r"^#\s{1,}(\S.*)$", stripped)
        if cont and last and last in via and not stripped.startswith("# via"):
            via[last].append(cont.group(1).strip())
            continue
        body = stripped.split(" #", 1)[0].strip()
        match = _REQ.match(body)
        if not match:
            continue
        name = norm(match.group(1))
        hashes = re.findall(r"--hash=(\w+:[0-9a-f]+)", body)
        deps[name] = Dependency(
            PYPI,
            name,
            match.group(2),
            rel,
            hash=hashes[0] if hashes else None,
            public_registry=None if private_index_named else True,
            private_index=private_index_named,
            line=line_no,
        )
        deps[name].scope = scope
        last = name
        # inline `# via x` on the same line
        inline = re.search(r"#\s*via\s+(.*)$", line)
        if inline:
            via.setdefault(name, []).append(inline.group(1).strip())
    if not deps and not any(x.strip() and not x.lstrip().startswith(("#", "-")) for x in logical):
        return ParsedLockfile()
    graph = Graph()
    for name, dep in deps.items():
        graph.add(name, dep)
    has_via = bool(via)
    for name in deps:
        parents = via.get(name)
        if not parents:
            graph.root(name, deps[name].scope)
            continue
        direct = False
        for entry in parents:
            for token in re.split(r"[,\s]+", entry):
                if token.startswith("-r") or token.startswith("-c") or token.endswith(".in"):
                    direct = True
                elif norm(token) in deps:
                    graph.edge(norm(token), name)
        if direct:
            graph.root(name, deps[name].scope)
    out = ParsedLockfile(graph.resolve())
    for d in out.dependencies:  # a pin is production or development by file name, not by graph
        d.scope = scope
    if not has_via:
        out.notes.append("no `# via` comments: every pin counted as direct, chain unknown")
    return out


def parse_poetry_lock(rel: str, text: str, sibling: Sibling) -> ParsedLockfile:
    data = _toml(text)
    packages = data.get("package")
    if not isinstance(packages, list):
        raise Unreadable("no [[package]] tables")
    graph = Graph()
    by_name: dict[str, list[str]] = {}
    pending_edges: list[tuple[str, str]] = []
    for pkg in packages:
        name, version = norm(str(pkg.get("name", ""))), pkg.get("version")
        if not name or not isinstance(version, str):
            continue
        src = pkg.get("source")
        public = src is None or (
            isinstance(src, dict)
            and src.get("type") == "legacy"
            and pypi_url_public(src.get("url"))
        )
        dep = Dependency(
            PYPI,
            name,
            version,
            rel,
            public_registry=True if public else None,
            private_index=not public,
        )
        files = pkg.get("files") or []
        if files and isinstance(files[0], dict) and files[0].get("hash"):
            dep.hash = files[0]["hash"]
        key = f"{name}@{version}"
        graph.add(key, dep)
        by_name.setdefault(name, []).append(key)
        groups = pkg.get("groups")
        if pkg.get("category") == "dev" or (
            isinstance(groups, list) and groups and "main" not in groups
        ):
            dep.scope = DEVELOPMENT
        for dname in pkg.get("dependencies") or {}:
            pending_edges.append((key, norm(dname)))
    for src_key, dname in pending_edges:
        for dst_key in by_name.get(dname, []):
            graph.edge(src_key, dst_key)
    raw = sibling("pyproject.toml")
    if raw is not None:
        try:
            proj = tomllib.loads(raw)
        except tomllib.TOMLDecodeError:
            proj = {}
        _pyproject_roots(graph, proj, by_name)
    out = ParsedLockfile(graph.resolve())
    if graph.inferred:
        out.notes.append("no usable pyproject.toml: scope and direct inferred from the graph")
    return out


def _req_name(spec: str) -> str:
    return norm(re.split(r"[\s\[<>=!~;(@]", spec.strip(), maxsplit=1)[0])


def _pyproject_roots(
    graph: Graph, proj: dict[str, Any], by_name: dict[str, list[str]] | None = None
) -> None:
    def add_root(name: str, scope: str) -> None:
        if by_name is not None:
            for key in by_name.get(name, []):
                graph.root(key, scope)
        else:
            graph.root(name, scope)

    poetry = (proj.get("tool") or {}).get("poetry") or {}
    for name in poetry.get("dependencies") or {}:
        add_root(norm(name), PRODUCTION)
    for name in poetry.get("dev-dependencies") or {}:
        add_root(norm(name), DEVELOPMENT)
    for group_name, group in (poetry.get("group") or {}).items():
        group_scope = PRODUCTION if group_name == "main" else DEVELOPMENT
        for name in (group or {}).get("dependencies") or {}:
            add_root(norm(name), group_scope)
    project = proj.get("project") or {}
    for spec in project.get("dependencies") or []:
        add_root(_req_name(spec), PRODUCTION)
    for specs in (project.get("optional-dependencies") or {}).values():
        for spec in specs:
            add_root(_req_name(spec), PRODUCTION)
    for specs in (proj.get("dependency-groups") or {}).values():
        for spec in specs:
            if isinstance(spec, str):
                add_root(_req_name(spec), DEVELOPMENT)


def parse_uv_lock(rel: str, text: str, sibling: Sibling) -> ParsedLockfile:
    data = _toml(text)
    packages = data.get("package")
    if not isinstance(packages, list):
        raise Unreadable("no [[package]] tables")
    graph = Graph()
    by_name: dict[str, list[str]] = {}
    pending_edges: list[tuple[str, str, str | None]] = []
    project_keys: list[tuple[str, dict[str, Any]]] = []
    for pkg in packages:
        name = norm(str(pkg.get("name", "")))
        source = pkg.get("source") or {}
        if "virtual" in source or "editable" in source:
            project_keys.append((name, pkg))
            continue
        version = pkg.get("version")
        if not name or not isinstance(version, str):
            continue
        public = isinstance(source, dict) and pypi_url_public(source.get("registry"))
        dep = Dependency(
            PYPI,
            name,
            version,
            rel,
            public_registry=True if public else None,
            private_index=not public,
        )
        sdist = pkg.get("sdist") or {}
        wheels = pkg.get("wheels") or []
        dep.hash = sdist.get("hash") or (wheels[0].get("hash") if wheels else None)
        key = f"{name}@{version}"
        graph.add(key, dep)
        by_name.setdefault(name, []).append(key)
        for d in pkg.get("dependencies") or []:
            pending_edges.append((key, norm(d["name"]), d.get("version")))
        for group in (pkg.get("optional-dependencies") or {}).values():
            for d in group:
                pending_edges.append((key, norm(d["name"]), d.get("version")))

    def targets_of(dname: str, dver: str | None) -> list[str]:
        if isinstance(dver, str) and f"{dname}@{dver}" in graph.nodes:
            return [f"{dname}@{dver}"]
        return by_name.get(dname, [])

    for src_key, dname, dver in pending_edges:
        for dst_key in targets_of(dname, dver):
            graph.edge(src_key, dst_key)
    for _, pkg in project_keys:
        for d in pkg.get("dependencies") or []:
            for dst_key in targets_of(norm(d["name"]), d.get("version")):
                graph.root(dst_key, PRODUCTION)
        for group in (pkg.get("optional-dependencies") or {}).values():
            for d in group:
                for dst_key in targets_of(norm(d["name"]), d.get("version")):
                    graph.root(dst_key, PRODUCTION)
        for group in (pkg.get("dev-dependencies") or {}).values():
            for d in group:
                for dst_key in targets_of(norm(d["name"]), d.get("version")):
                    graph.root(dst_key, DEVELOPMENT)
    out = ParsedLockfile(graph.resolve())
    if graph.inferred:
        out.notes.append("no project package in uv.lock: scope and direct inferred")
    return out


def parse_pipfile_lock(rel: str, text: str, sibling: Sibling) -> ParsedLockfile:
    try:
        data = loads(text)
    except ValueError as exc:
        raise Unreadable(f"not valid JSON: {exc}") from exc
    if not isinstance(data, dict) or not ("default" in data or "develop" in data):
        raise Unreadable("no `default` or `develop` section")
    direct: dict[str, set[str]] = {PRODUCTION: set(), DEVELOPMENT: set()}
    raw = sibling("Pipfile")
    have_pipfile = raw is not None
    if raw is not None:
        try:
            pf = tomllib.loads(raw)
        except tomllib.TOMLDecodeError:
            pf = {}
            have_pipfile = False
        direct[PRODUCTION] = {norm(n) for n in (pf.get("packages") or {})}
        direct[DEVELOPMENT] = {norm(n) for n in (pf.get("dev-packages") or {})}
    out = ParsedLockfile()
    meta = data.get("_meta") if isinstance(data.get("_meta"), dict) else {}
    sources = [x for x in meta.get("sources") or [] if isinstance(x, dict)]
    source_public = {str(x.get("name")): pypi_url_public(x.get("url")) for x in sources}
    all_public = bool(sources) and all(source_public.values())
    for section, scope in (("default", PRODUCTION), ("develop", DEVELOPMENT)):
        for name, info in (data.get(section) or {}).items():
            version = info.get("version") if isinstance(info, dict) else None
            if not isinstance(version, str) or not version.startswith("=="):
                continue
            hashes = info.get("hashes") or []
            n = norm(name)
            index = info.get("index") if isinstance(info, dict) else None
            public = source_public.get(str(index), False) if index is not None else all_public
            out.dependencies.append(
                Dependency(
                    PYPI,
                    n,
                    version[2:],
                    rel,
                    hash=hashes[0] if hashes else None,
                    scope=scope,
                    direct=(n in direct[scope]) if have_pipfile else None,
                    chain=[n],
                    public_registry=True if public else None,
                    private_index=not public and (bool(sources) or index is not None),
                )
            )
    if not have_pipfile:
        out.notes.append("no Pipfile beside the lockfile: direct unknown, chain unknown")
    else:
        out.notes.append("Pipfile.lock records no edges: chain is the package alone")
    return out
