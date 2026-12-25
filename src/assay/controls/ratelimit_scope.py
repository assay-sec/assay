"""Where a limiter applies, beyond a line window (pure, bounded): NestJS decorators per route,
nginx `location` paths, ingress paths and Rack::Attack rule paths."""

from __future__ import annotations

import re

from assay.controls.model import Repo

_NEST_LIMIT = re.compile(r"@Throttle\b|@UseGuards\([^)]{0,120}ThrottlerGuard")
_NEST_SKIP = re.compile(r"@SkipThrottle\b")
_STOP = re.compile(r"[;}]\s*$|\bclass\s+\w+")
MAX_UP = 600


def _decorator_lines(repo: Repo, path: str, line: int) -> list[tuple[int, str]]:
    """The decorator stack of the handler or class that starts at `line`: the `@...` lines above it
    (stopping at the end of the previous member) and directly below it."""
    out: list[tuple[int, str]] = []
    for n in range(line - 1, max(0, line - 9), -1):
        t = repo.window(path, n, n)
        text = t[0] if t else ""
        if _STOP.search(text) and not text.strip().startswith("@"):
            break
        out.append((n, text))
    below = line + 1
    while below <= line + 6:
        w = repo.window(path, below, below)
        text = w[0] if w else ""
        if not text.strip().startswith("@"):
            break
        out.append((below, text))
        below += 1
    out.append((line, repo.window(path, line, line)[0] if repo.window(path, line, line) else ""))
    return out


def _controller_line(repo: Repo, path: str, line: int) -> int | None:
    lo = max(1, line - MAX_UP)
    for n in range(line, lo - 1, -1):
        w = repo.window(path, n, n)
        if w and "@Controller" in w[0]:
            return n
    return None


def nest_limiter(repo: Repo, path: str, line: int, global_on: bool) -> tuple[int, str] | None:
    """`(line, kind)` of the limiter that covers the NestJS handler at `line`, or None. Coverage is
    per route: a decorator on this handler, one on its controller class, or a global guard.
    `@SkipThrottle` on the handler or the class removes it."""
    handler = _decorator_lines(repo, path, line)
    ctrl = _controller_line(repo, path, line)
    klass: list[tuple[int, str]] = _decorator_lines(repo, path, ctrl) if ctrl else []
    # the class line itself and the decorators between `@Controller` and `class`
    if ctrl:
        for n in range(ctrl + 1, ctrl + 5):
            w = repo.window(path, n, n)
            text = w[0] if w else ""
            klass.append((n, text))
            if "class " in text:
                break
    if any(_NEST_SKIP.search(t) for _n, t in handler + klass):
        return None
    for n, t in handler:
        if _NEST_LIMIT.search(t):
            return n, "handler"
    for n, t in klass:
        if _NEST_LIMIT.search(t):
            return n, "controller"
    return (line, "global") if global_on else None


# -- nginx location ---------------------------------------------------------------------------

_LOC = re.compile(r"^\s*location\s+(?P<mod>=|\^~|~\*|~)?\s*(?P<p>\S+)\s*\{")
MAX_BACK = 80


def _loc_of(text: str) -> tuple[str, str] | None:
    m = _LOC.match(text)
    if not m:
        return None
    mod = m.group("mod") or ""
    return ("exact" if mod == "=" else "regex" if mod.startswith("~") else "prefix"), m.group("p")


def nginx_location(repo: Repo, path: str, line: int) -> tuple[str, str] | None:
    """`(mode, path)` of the `location` block that holds `line`, or None when it sits in the http
    or server block (it then applies to every path). Mode is exact, prefix or regex."""
    here = repo.window(path, line, line)
    own = _loc_of(here[0]) if here else None
    if own:
        return own  # `location /x { limit_req zone=z; }` on one line
    depth = 0
    for n in range(line - 1, max(0, line - MAX_BACK), -1):
        w = repo.window(path, n, n)
        text = w[0] if w else ""
        depth += text.count("}") - text.count("{")
        if depth < 0:
            return _loc_of(text)  # the opener of the enclosing block (None: http or server)
    return None


def path_matches(site_path: tuple[str, str], url: str) -> bool:
    """Does a path restriction `(mode, path)` match the route url?"""
    mode, p = site_path
    u = "/" + url.strip("/")
    if mode == "regex":
        seg = [s for s in u.lower().split("/") if s]
        text = p.lower()
        return bool(seg) and all(s in text for s in seg[-1:])
    q = "/" + p.strip("/")
    if mode == "exact":
        return u == q
    return q == "/" or u == q or u.startswith(q.rstrip("/") + "/")


# -- ingress paths and Rack::Attack paths ------------------------------------------------------

_ING_PATH = re.compile(r"^\s*-?\s*path\s*:\s*['\"]?(?P<p>/[^\s'\"]*)")
_RACK_PATH = re.compile(r"['\"](?P<p>/[\w/\-:.]{1,100})['\"]")


def ingress_paths(repo: Repo, path: str, line: int) -> tuple[tuple[str, str], ...]:
    """The paths of the Ingress document that holds `line` (empty: no path rule found)."""
    lines = repo.line_list(path)
    lo = line - 1
    while lo > 0 and lines[lo - 1].strip() != "---":
        lo -= 1
    hi = line
    while hi < len(lines) and lines[hi].strip() != "---":
        hi += 1
    out = []
    for t in lines[lo:hi]:
        m = _ING_PATH.match(t)
        if m:
            out.append(("prefix", m.group("p")))
    return tuple(out[:20])


def rack_paths(repo: Repo, path: str, line: int) -> tuple[tuple[str, str], ...]:
    """Paths named inside a Rack::Attack throttle block (up to its `end`); empty: none named."""
    block: list[str] = []
    for text in repo.window(path, line, line + 12):
        block.append(text)
        if text.strip() == "end":
            break
    found = _RACK_PATH.findall(" ".join(block))
    return tuple(("prefix", p) for p in found[:20])
