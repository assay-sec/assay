"""Express-style mount resolution for the rate-limit control (pure, linear, bounded).

A limiter covers a route only when it is applied to the app or router the route lives on (or to a
router above it) and the limiter's path prefix matches the part of the route path below that
container. Routers are followed across files: `app.use('/api/auth', authRouter)` with
`const authRouter = require('./routes/auth')` joins `/api/auth` to the paths of that file."""

from __future__ import annotations

import posixpath
import re
from dataclasses import dataclass, field

from assay.controls.model import Repo

MAX_EDGES = 400
MAX_CHAINS = 8
MAX_DEPTH = 6
_EXT = (".js", ".ts", ".mjs", ".cjs", ".jsx", ".tsx")
_Q = r"""['"`]"""
_APP = re.compile(r"\b(?:const|let|var)\s+(\w{1,40})\s*=\s*(?:express|fastify|Fastify|new\s+Koa)\(")
_ROUTER = re.compile(
    r"\b(?:const|let|var)\s+(\w{1,40})\s*=\s*(?:new\s+)?(?:express\.)?Router\(|"
    r"\b(?:const|let|var)\s+(\w{1,40})\s*=\s*require\(\s*['\"]express['\"]\s*\)\.Router\("
)
_IMPORT = re.compile(
    r"\b(?:const|let|var)\s+(?:\{\s*)?(\w{1,40})(?:\s*:\s*(\w{1,40}))?\s*\}?\s*=\s*require\(\s*"
    rf"{_Q}(\.[^'\"`\n]{{1,200}}){_Q}|"
    rf"\bimport\s+(?:\*\s+as\s+)?(?:\{{\s*)?(\w{{1,40}})(?:\s+as\s+(\w{{1,40}}))?\s*\}}?\s+from\s+"
    rf"{_Q}(\.[^'\"`\n]{{1,200}}){_Q}"
)
_USE = re.compile(
    rf"\b(?P<r>\w{{1,40}})\.use\(\s*(?:{_Q}(?P<p>[^'\"`\n]{{0,100}}){_Q}\s*,\s*)?(?P<rest>[^\n]{{0,300}})"
)
_LIMITER = re.compile(
    r"\brateLimit\(|\bslowDown\(|\b\w{0,30}[Ll]imiter\w{0,30}|\b\w{0,30}[Tt]hrottl\w{0,30}"
)
_REQUIRE = re.compile(rf"require\(\s*{_Q}(\.[^'\"`\n]{{1,200}}){_Q}\s*\)")
_LAST_ARG = re.compile(r"(\w{1,40})\s*\)\s*;?\s*$")


@dataclass(frozen=True)
class Use:
    container: tuple[str, str]
    prefix: str
    line: int
    limiter: bool


def join(*parts: str) -> str:
    out = "/" + "/".join(p.strip("/") for p in parts if p.strip("/"))
    return out


def under(prefix: str, rel: str) -> bool:
    """`rel` is the prefix or lies below it, segment-wise (`/api` covers `/api/auth/login`)."""
    pre = [s for s in prefix.split("/") if s]
    seg = [s for s in rel.split("/") if s]
    return seg[: len(pre)] == pre


@dataclass
class Graph:
    apps: set[tuple[str, str]] = field(default_factory=set)
    routers: set[tuple[str, str]] = field(default_factory=set)
    mounts: list[tuple[tuple[str, str], str, tuple[str, str]]] = field(default_factory=list)
    uses: list[Use] = field(default_factory=list)
    parents: dict[tuple[str, str], list[tuple[tuple[str, str], str]]] = field(default_factory=dict)

    def chains(self, start: tuple[str, str], rel: str) -> list[list[tuple[tuple[str, str], str]]]:
        """Every container path from `start` up to a root, with the route path relative to each."""
        out: list[list[tuple[tuple[str, str], str]]] = []

        def climb(node: tuple[str, str], rel_path: str, acc: list, depth: int) -> None:
            acc = [*acc, (node, rel_path)]
            ups = self.parents.get(node, [])
            if not ups or depth >= MAX_DEPTH:
                out.append(acc)
                return
            for parent, prefix in ups:
                if len(out) >= MAX_CHAINS:
                    return
                if any(parent == c for c, _r in acc):
                    continue  # a cycle
                climb(parent, join(prefix, rel_path), acc, depth + 1)

        climb(start, rel if rel.startswith("/") else "/" + rel, [], 0)
        return out


def _resolve(repo_files: set[str], here: str, rel: str) -> str | None:
    base = posixpath.normpath(posixpath.join(posixpath.dirname(here), rel))
    cands = [base, *(base + e for e in _EXT), *(posixpath.join(base, "index" + e) for e in _EXT)]
    for c in cands:
        if c in repo_files:
            return c
    return None


def build(repo: Repo) -> Graph:
    g = Graph()
    files = set(repo.files)
    raw_mounts: list[tuple[str, str, str, str, int]] = []  # file, parent, prefix, child expr
    imports: dict[str, dict[str, str]] = {}
    for path in repo.source("js"):
        low = repo.low(path)
        if ".use(" not in low and "router(" not in low and "express(" not in low:
            continue
        imp = imports.setdefault(path, {})
        for n, line in repo.lines(path):
            m = _APP.search(line)
            if m:
                g.apps.add((path, m.group(1)))
            m = _ROUTER.search(line)
            if m:
                g.routers.add((path, m.group(1) or m.group(2)))
            m = _IMPORT.search(line)
            if m:
                name = m.group(2) or m.group(1) or m.group(5) or m.group(4)
                rel = m.group(3) or m.group(6)
                target = _resolve(files, path, rel) if rel else None
                if name and target:
                    imp[name] = target
            m = _USE.search(line)
            if m and len(raw_mounts) + len(g.uses) < MAX_EDGES:
                recv, prefix, rest = m.group("r"), m.group("p") or "", m.group("rest")
                is_lim = bool(_LIMITER.search(rest))
                if is_lim:
                    g.uses.append(Use((path, recv), prefix, n, True))
                child = None
                rq = _REQUIRE.search(rest)
                if rq:
                    child = "require:" + rq.group(1)
                else:
                    la = _LAST_ARG.search(rest.rstrip())
                    if la:
                        child = la.group(1)
                if child:
                    raw_mounts.append((path, recv, prefix, child, n))
    for path, recv, prefix, child, _n in raw_mounts:
        parent = (path, recv)
        targets: list[tuple[str, str]] = []
        if child.startswith("require:"):
            t = _resolve(files, path, child[8:])
            if t:
                targets = sorted(r for r in g.routers if r[0] == t)
        elif (path, child) in g.routers:
            targets = [(path, child)]
        else:
            t = imports.get(path, {}).get(child)
            if t:
                targets = sorted(r for r in g.routers if r[0] == t)
        for tgt in targets:
            if tgt != parent:
                g.parents.setdefault(tgt, []).append((parent, prefix))
    return g


def covering_use(g: Graph, file: str, recv: str, url: str, any_app_ok: bool) -> Use | None:
    """The limiter application that covers a route registered on `recv` of `file` at `url`
    (every mount chain must be covered), or None."""
    start = (file, recv)
    chains = g.chains(start, url)
    first: Use | None = None
    for chain in chains:
        hit = None
        for container, rel in chain:
            for u in g.uses:
                if u.container == container and under(u.prefix, rel):
                    hit = u
                    break
            if hit:
                break
        if hit is None and any_app_ok and len(chain) == 1 and start not in g.parents:
            # a router that is never mounted in the repository: an app-level limiter counts
            for u in g.uses:
                if u.container in g.apps and under(u.prefix, url):
                    hit = u
                    break
        if hit is None:
            return None
        first = first or hit
    return first


def full_url(g: Graph, file: str, recv: str, url: str) -> str:
    chains = g.chains((file, recv), url)
    return chains[0][-1][1] if chains else url
