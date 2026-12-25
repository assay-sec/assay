"""The inventory data model: one `Dependency` per exact package version in one lockfile.

Every later slice (advisories, code analysis, CI actions, images) reads this and nothing else."""

from __future__ import annotations

import re
from collections import deque
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

PRODUCTION = "production"
DEVELOPMENT = "development"

# The ecosystem names are OSV's (https://osv-vulnerabilities.storage.googleapis.com/ecosystems.txt)
# except CocoaPods, which OSV does not cover: it is inventoried and never queried.
NPM = "npm"
PYPI = "PyPI"
GO = "Go"
RUBYGEMS = "RubyGems"
MAVEN = "Maven"
SWIFT = "SwiftURL"
COCOAPODS = "CocoaPods"
PUB = "Pub"
CARGO = "crates.io"
PACKAGIST = "Packagist"
NUGET = "NuGet"
# S2: CI actions are queried (OSV ecosystem "GitHub Actions", package name `owner/repo`); base
# images use the pseudo-ecosystem "Docker", which OSV has no advisories for (never queried).
GH_ACTIONS = "GitHub Actions"
DOCKER = "Docker"
CI = "ci"
BUILD = "build"
# every ecosystem name an inventory entry can carry (the registry refuses any other)
ECOSYSTEMS = frozenset(
    {NPM, PYPI, GO, RUBYGEMS, MAVEN, SWIFT, COCOAPODS, PUB, CARGO, PACKAGIST, NUGET}
    | {GH_ACTIONS, DOCKER}
)
NO_OSV_ECOSYSTEM = frozenset({COCOAPODS, DOCKER})
PUBLIC_NPM_HOSTS = frozenset({"registry.npmjs.org", "registry.yarnpkg.com"})
NETWORK_SCHEMES = ("http", "https", "git+https", "git+http", "git+ssh", "ssh")
NOT_PUBLIC_NOTE = "not public registry: skipped"


_URL_IN_TEXT = re.compile(
    r"(?P<scheme>[A-Za-z][A-Za-z0-9+.\-]*://)(?:[^/?#@\s]*@)?(?P<rest>[^?#\s]*)(?:\?[^#\s]*)?"
)


def strip_url_credentials(text: str) -> str:
    """`text` with the userinfo (`user:pass@`, `token@`) and the query string of every URL in it
    dropped; the fragment (a git revision) stays. Pure; text with no URL comes back unchanged."""
    return _URL_IN_TEXT.sub(lambda m: m.group("scheme") + m.group("rest"), text)


def npm_source(resolved: object) -> str | None:
    """Where an npm-family lockfile says the package came from, when that is not the public
    registry (a private registry, git, a file or tarball URL); None for the public registry or
    when the lockfile does not say. Credentials and queries are dropped from the URL."""
    if not isinstance(resolved, str) or not resolved.strip():
        return None
    text = resolved.strip()
    parts = urlsplit(text)
    if parts.scheme == "https" and (parts.hostname or "") in PUBLIC_NPM_HOSTS:
        return None
    if (
        parts.scheme in ("http", "https", "git+https", "git+http", "git+ssh", "ssh")
        and parts.netloc
    ):
        host = parts.hostname or ""
        port = f":{parts.port}" if parts.port else ""
        return f"{parts.scheme}://{host}{port}{parts.path}"
    return text.split("#", 1)[0].split("?", 1)[0]


def npm_is_public(resolved: object) -> bool:
    """True only when the lockfile's `resolved` URL is https on a public npm registry host: the
    positive evidence the dependency policy needs before it sends a package name anywhere."""
    if not isinstance(resolved, str):
        return False
    parts = urlsplit(resolved.strip())
    return parts.scheme == "https" and (parts.hostname or "") in PUBLIC_NPM_HOSTS


@dataclass
class Dependency:
    ecosystem: str
    name: str
    version: str
    path: str  # the lockfile (or manifest) this version came from, relative to the target
    hash: str | None = None  # integrity, checksum or git revision recorded by the lockfile
    scope: str = PRODUCTION  # production | development
    direct: bool | None = None  # None: the file cannot tell
    chain: list[str] = field(default_factory=list)  # names from the direct dependency to this one
    # S2 (workflows, Dockerfiles): the reference as written, whether it is fixed to a digest or
    # a full commit SHA, and whether it is a local path (never queried)
    uses: str | None = None
    pinned: bool | None = None
    local: bool = False
    # where the lockfile says the package came from when that is not the public registry
    source: str | None = None
    # True when the file this entry comes from names an index or link location that is not public
    # PyPI (a requirements file's `--extra-index-url`, a private poetry/uv/Pipfile source), so the
    # name may be private. Read only by the alerts registry snapshot; `public` and `queryable`
    # ignore it, so the scan looks the package up exactly as before.
    private_index: bool = False
    # True when the lockfile itself shows the public registry (an npm `resolved` on a public host,
    # a `remote: https://rubygems.org/`, a PyPI entry with no private source, a Go module path
    # with a dot and no `replace`); None: it does not say. The dependency policy (AD-229) asks a
    # public registry about a package only when this is True, or, for npm, when the repository
    # configures no registry. Never written to the inventory output.
    public_registry: bool | None = None
    # criterion 15a: set once the code stage found no source to analyse (a jar without sources)
    compiled: str | None = None
    # set once the registry answered 404/410 for the exact version (unpublished or taken down)
    removed: str | None = None
    # the 1-based line of the manifest or lockfile that declares this version, when the parser
    # knows it (requirements files); None otherwise. Never a line inside the downloaded package
    line: int | None = None

    def __post_init__(self) -> None:
        # a lockfile can carry `git+https://user:token@host/...` as the version; it is never kept
        # (the inventory, the findings and the SBOM all read this field)
        if isinstance(self.version, str) and "://" in self.version:
            self.version = strip_url_credentials(self.version)

    @property
    def public(self) -> bool:
        """True unless the lockfile points at a private registry, git, a file or a tarball URL."""
        return self.source is None

    @property
    def queryable(self) -> bool:
        return self.ecosystem not in NO_OSV_ECOSYSTEM and not self.local and self.public

    @property
    def osv_name(self) -> str:
        """The package name OSV knows: for an action `owner/repo`, without a sub-path."""
        if self.ecosystem == GH_ACTIONS:
            return "/".join(self.name.split("/")[:2])
        return self.name

    def key(self) -> tuple[str, str, str]:
        return (self.ecosystem, self.name, self.version)

    def to_json(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "ecosystem": self.ecosystem,
            "name": self.name,
            "version": self.version,
            "hash": self.hash,
            "scope": self.scope,
            "direct": self.direct,
            "chain": list(self.chain),
            "path": self.path,
        }
        if self.uses is not None:
            out["uses"] = self.uses
            out["pinned"] = self.pinned
        if self.local:
            out["local"] = True
        if self.compiled is not None:
            out["compiled"] = self.compiled
        if self.removed is not None:
            out["removed"] = self.removed
        if self.source is not None:
            out["source"] = self.source
            out["note"] = NOT_PUBLIC_NOTE
        if self.private_index:
            out["private_index"] = True
        return out


@dataclass
class ParsedLockfile:
    """What one parser returns: the dependencies and notes about what it could not know."""

    dependencies: list[Dependency] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)


class Unreadable(Exception):
    """The file is not in the format its name promises."""


class Graph:
    """Resolve scope, `direct` and `chain` for a lockfile that records dependency edges.

    `add(key, dep)` registers a node, `edge(a, b)` says `a` depends on `b`, `root(key, scope)`
    says the project itself declares the node. Scope is `production` when a production root
    reaches the node, else `development`; the chain is the shortest path from a root. With no
    root declared at all the roots are the nodes nobody depends on, and `inferred` is True."""

    def __init__(self) -> None:
        self.nodes: dict[str, Dependency] = {}
        self.edges: dict[str, list[str]] = {}
        self.roots: dict[str, str] = {}
        self.inferred = False

    def add(self, key: str, dep: Dependency) -> None:
        self.nodes.setdefault(key, dep)

    def edge(self, a: str, b: str) -> None:
        self.edges.setdefault(a, []).append(b)

    def root(self, key: str, scope: str = PRODUCTION) -> None:
        if self.roots.get(key) != PRODUCTION:
            self.roots[key] = scope

    def resolve(self) -> list[Dependency]:
        roots = {k: s for k, s in self.roots.items() if k in self.nodes}
        if not roots:
            self.inferred = True
            targets = {t for ts in self.edges.values() for t in ts}
            roots = {k: self.nodes[k].scope for k in self.nodes if k not in targets}
        reached: dict[str, list[str]] = {}
        for wanted in (PRODUCTION, DEVELOPMENT):
            queue: deque[tuple[str, list[str]]] = deque(
                (k, [self.nodes[k].name]) for k, s in roots.items() if s == wanted
            )
            while queue:
                key, chain = queue.popleft()
                if key in reached:
                    continue
                reached[key] = chain
                self.nodes[key].scope = wanted
                for nxt in self.edges.get(key, []):
                    if nxt in self.nodes and nxt not in reached:
                        queue.append((nxt, [*chain, self.nodes[nxt].name]))
        for key, dep in self.nodes.items():
            if key in reached:
                dep.chain = reached[key]
                dep.direct = key in roots
            else:  # no root reaches it
                dep.chain = [dep.name]
                dep.direct = None
        return list(self.nodes.values())
