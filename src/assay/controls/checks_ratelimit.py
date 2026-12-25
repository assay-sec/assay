"""CTRL-V6.3.1-1: do the auth routes of the repository have a limiter (pure).

Routes are found by framework patterns (login, signin, register, signup, reset, forgot, otp,
verify). A limiter is a library call applied near the route or globally, or an ingress, proxy or
gateway setting found in the same repository. A library that is only imported is not a limiter."""

from __future__ import annotations

import re
from dataclasses import dataclass, field, replace

from assay.controls import ratelimit_express as rx
from assay.controls import ratelimit_scope as scope
from assay.controls.detect import Detected
from assay.controls.model import CheckResult, Evidence, Pat, Repo, pat, scan_lines
from assay.controls.ratelimit_lockout import Lockout, lockout_for, lockout_reach

LOCKOUT_ONLY = "account lockout, no per-client limiter"

RULE = "controls-no-rate-limit"
AUTH_WORDS = (
    "login",
    "signin",
    "sign-in",
    "sign_in",
    "register",
    "signup",
    "sign-up",
    "sign_up",
    "reset",
    "forgot",
    "otp",
    "verify",
)
KW_ALIAS = {"sign-in": "signin", "sign_in": "signin", "sign-up": "signup", "sign_up": "signup"}
GATEWAY_NOTE = "may be enforced outside the repository (gateway/WAF): accept with a reason if so"
MAX_ROUTES = 200
MAX_SITES = 400
NEAR_ABOVE = {"php": 30, "java": 10, "py": 10, "js": 6, "rb": 10, "go": 12}
NEAR_BELOW = 4


def keywords(text: str) -> frozenset[str]:
    low = text.lower()
    return frozenset(KW_ALIAS.get(w, w) for w in AUTH_WORDS if w in low)


@dataclass(frozen=True)
class Route:
    path: str
    line: int
    method: str
    url: str
    kw: frozenset[str]
    lang: str
    recv: str = ""  # the app or router a JavaScript route is registered on
    kind: str = ""  # nest, django_contrib or empty
    rel: str = ""  # the path as written on its router, when `url` holds the joined mount path

    def note(self) -> str:
        return f"auth route {self.method} {self.url} at {self.path}:{self.line}"


@dataclass(frozen=True)
class Site:
    """A place a limiter is configured or applied."""

    path: str
    line: int
    lib: str
    scope: str  # local (decorator or argument), global (app or settings), infra (proxy, gateway)
    kw: frozenset[str]  # auth words the library protects (lockout libraries); empty: any route
    prefix: str | None = None  # a URL prefix it is mounted on (`app.use('/auth', limiter)`)
    name: str = ""  # the detector that found it
    paths: tuple[tuple[str, str], ...] = ()  # (mode, path) it is restricted to; empty: no limit


_Q = r"""['"`]"""
ROUTE_PATS: dict[str, dict[str, Pat]] = {
    "js": {
        "call": pat(
            (".get(", ".post(", ".put(", ".patch(", ".delete(", ".all(", ".route("),
            r"""\b(?P<r>\w{0,30}(?:[Rr]outer|[Aa]pp|[Ss]erver|[Rr]outes?)|fastify|api|v\d)\."""
            r"""(?P<m>get|post|put|patch|delete|all|route)\(\s*['"`](?P<p>[^'"`\n]{1,200})['"`]""",
        ),
        "nest": pat(
            ("@get", "@post", "@put", "@patch", "@delete", "@all"),
            r"""@(?P<m>Get|Post|Put|Patch|Delete|All)\(\s*(?:['"`](?P<p>[^'"`\n]{0,200})['"`])?""",
        ),
        "ctrl": pat(("@controller",), r"""@Controller\(\s*['"`](?P<p>[^'"`\n]{0,200})['"`]"""),
    },
    "py": {
        "deco": pat(
            ("@",),
            r"""^\s*@\w{1,30}(?:\.\w{1,30})?\.(?P<m>route|get|post|put|patch|delete)\(\s*"""
            r"""[rR]?['"](?P<p>[^'"\n]{0,200})['"]""",
        ),
        "django": pat(
            ("path(", "url("),
            r"""\b(?P<m>path|re_path|url)\(\s*[rR]?['"](?P<p>[^'"\n]{0,200})['"]""",
        ),
        "drf": pat((".register(",), r"""\.register\(\s*[rR]?['"](?P<p>[^'"\n]{1,100})['"]"""),
        "django_auth": pat(("django.contrib.auth.urls",), r"django\.contrib\.auth\.urls"),
    },
    "rb": {
        "verb": pat(
            ("get ", "post ", "put ", "patch ", "delete ", "match "),
            r"""^\s*(?P<m>get|post|put|patch|delete|match)\s+['"]/?(?P<p>[^'"\n]{1,200})['"]""",
        ),
        "res": pat(("resource",), r"""^\s*resources?\s+:(?P<p>\w{1,40})"""),
        "devise": pat(("devise_for",), r"""^\s*devise_for\s+:(?P<p>\w{1,40})"""),
    },
    "java": {
        "map": pat(
            ("mapping(",),
            r"""@(?P<m>Get|Post|Put|Patch|Delete|Request)Mapping\(\s*(?:(?:value|path)\s*=\s*)?"""
            r"""\{?\s*['"](?P<p>[^'"\n]{0,200})['"]""",
        ),
    },
    "php": {
        "route": pat(
            ("route::",),
            r"""Route::(?P<m>get|post|put|patch|delete|any|resource)\(\s*['"](?P<p>[^'"\n]{0,200})['"]""",
        ),
        "auth": pat(("auth::routes",), r"Auth::routes\("),
    },
    "go": {
        "std": pat(
            ("handlefunc(", "handle("),
            r"""\bHandle(?:Func)?\(\s*"(?P<p>[^"\n]{0,200})\"""",
        ),
        "verb": pat(
            (".get(", ".post(", ".put(", ".patch(", ".delete(", ".any("),
            r"""\.(?P<m>GET|POST|PUT|PATCH|DELETE|Any|Get|Post|Put|Patch|Delete)\(\s*"(?P<p>[^"\n]{0,200})\"""",
        ),
    },
}
RESOURCE_KW = {
    "sessions": "login",
    "passwords": "reset",
    "registrations": "register",
    "confirmations": "verify",
    "unlocks": "reset",
}
_CTRL_PREFIX = "_ctrl_"


def find_routes(repo: Repo) -> list[Route]:
    out: list[Route] = []
    for lang, rules in ROUTE_PATS.items():
        prefix_by_file: dict[str, str] = {}
        for path, n, name, line, m in scan_lines(repo, repo.source(lang), rules):
            if len(out) >= MAX_ROUTES:
                return out
            gd = m.groupdict()
            raw = gd.get("p")
            method = (gd.get("m") or "ANY").upper()
            if name == "ctrl" or (
                lang == "java" and gd.get("m") == "Request" and not _is_method(line)
            ):
                prefix_by_file[path] = raw or ""
                if lang == "java":
                    continue
                continue
            if name == "django":
                method = "ANY"
            if name == "django_auth":
                out.extend(_django_contrib_routes(path, n, line, lang))
                continue
            if name == "auth":
                out.append(
                    Route(
                        path,
                        n,
                        "ANY",
                        "Auth::routes()",
                        frozenset({"login", "register", "reset"}),
                        lang,
                    )
                )
                continue
            if name == "devise":
                out.append(
                    Route(
                        path,
                        n,
                        "ANY",
                        f"devise_for :{raw}",
                        frozenset({"login", "register", "reset"}),
                        lang,
                    )
                )
                continue
            if name == "res":
                kw = RESOURCE_KW.get(raw or "")
                if kw:
                    out.append(Route(path, n, "ANY", f"resources :{raw}", frozenset({kw}), lang))
                continue
            if raw is None:
                raw = ""
            if "://" in raw:
                continue
            if name == "std" or lang == "go":
                parts = raw.split(" ", 1)
                if len(parts) == 2 and parts[0].isupper():
                    method, raw = parts[0], parts[1]
            if name == "nest" and path in prefix_by_file:
                raw = prefix_by_file[path].rstrip("/") + "/" + raw.lstrip("/")
            if lang == "java" and path in prefix_by_file:
                raw = prefix_by_file[path].rstrip("/") + "/" + raw.lstrip("/")
            if method == "ROUTE":
                method = "ANY"
                if ".post(" in line.lower():
                    method = "POST"
            if name == "deco" and method == "ROUTE":
                method = "ANY"
            kw = keywords(raw)
            if kw:
                out.append(
                    Route(
                        path,
                        n,
                        method,
                        raw or "/",
                        kw,
                        lang,
                        gd.get("r") or "",
                        "nest" if name == "nest" else "",
                    )
                )
    return out


# `django.contrib.auth.urls` includes these views; the auth ones are rate-limit relevant
_DJANGO_CONTRIB = (
    ("login/", "login"),
    ("password_reset/", "reset"),
    ("reset/<uidb64>/<token>/", "reset"),
)
_DJANGO_INCLUDE = re.compile(
    r"""path\(\s*[rR]?['"](?P<p>[^'"\n]{0,100})['"]\s*,\s*include\(\s*['"]django\.contrib\.auth\.urls"""
)


def _django_contrib_routes(path: str, n: int, line: str, lang: str) -> list[Route]:
    m = _DJANGO_INCLUDE.search(line)
    prefix = m.group("p") if m else ""
    return [
        Route(path, n, "ANY", prefix + tail, frozenset({kw}), lang, "", "django_contrib")
        for tail, kw in _DJANGO_CONTRIB
    ]


def _is_method(line: str) -> bool:
    return "method" in line.lower()


SITE_PATS: dict[str, Pat] = {
    # JavaScript and TypeScript
    "js_register": pat(
        ("rate-limit", "ratelimit"),
        r"""register\(\s*(?:require\(\s*['"][@\w/-]{0,40}rate-limit['"]\s*\)|\w{0,30}[Rr]ate[Ll]imit\w{0,20})""",
    ),
    "nest_global": pat(
        ("throttlerguard",),
        r"""useGlobalGuards\([^)]{0,60}ThrottlerGuard|provide\s*:\s*APP_GUARD[^\n]{0,60}ThrottlerGuard|"""
        r"""useClass\s*:\s*ThrottlerGuard""",
    ),
    # Python
    "py_limit": pat(
        ("limit(", "ratelimit", "throttle", "ratelimiter("),
        r"""^\s*@\w{1,30}\.(?:limit|shared_limit)\(|@(?:method_decorator\(\s*)?ratelimit\(|"""
        r"""throttle_classes\s*=|@throttle_classes\(|Depends\(\s*RateLimiter\(""",
    ),
    "py_default": pat(
        ("default_limits", "default_throttle_classes"),
        r"""default_limits\s*=\s*\[|DEFAULT_THROTTLE_CLASSES['"]?\s*[:=]\s*\[?\s*(?:['"]|$)""",
    ),
    "py_axes": pat(("axesbackend", "'axes'", '"axes"'), r"""AxesBackend|['"]axes['"]"""),
    # Ruby
    "rb_throttle": pat(
        ("throttle(",),
        r"""Rack::Attack\.throttle\(|^\s*throttle\(\s*['"]""",
    ),
    "rb_lockable": pat((":lockable",), r""":lockable\b"""),
    # Java
    "java_anno": pat(
        ("@ratelimiter", "@ratelimiting", "bucket.builder", "bucket4j.builder"),
        r"""@RateLimiter\(|@RateLimiting\(|@RateLimit\(|Bucket\.builder\(\)|Bucket4j\.builder\(\)""",
    ),
    # PHP (Laravel)
    "php_throttle": pat(
        ("throttle",),
        r"""middleware\([^)]{0,60}throttle|['"]throttle:\d|throttleApi\(""",
    ),
    # Go
    "go_limit": pat(
        ("tollbooth.limit", "httprate.limit"),
        r"""tollbooth\.Limit\w{0,20}\(|httprate\.Limit\w{0,20}\(""",
    ),
    "go_use": pat((".use(",), r"""\.Use\(\s*\w{0,30}[Ll]imit\w{0,30}"""),
}
CONFIG_SITE_PATS: dict[str, Pat] = {
    "java_yaml": pat(
        ("bucket4j:", "requestratelimiter"), r"""^\s*bucket4j\s*:|RequestRateLimiter"""
    ),
}
INFRA_PATS: dict[str, Pat] = {
    "nginx_ingress": pat(
        ("nginx.ingress.kubernetes.io/limit-",),
        r"""nginx\.ingress\.kubernetes\.io/limit-(?:rps|rpm|connections|burst-multiplier)""",
    ),
    "nginx_conf": pat(("limit_req",), r"""\blimit_req(?:_zone)?\b"""),
    "traefik": pat(
        ("ratelimit",),
        r"""^\s*rateLimit\s*:|traefik\.http\.middlewares\.[\w-]{1,60}\.ratelimit\.""",
    ),
    "envoy": pat(
        ("local_ratelimit", "http.ratelimit", "ratelimit.v3"),
        r"""local_ratelimit|envoy\.filters\.http\.ratelimit|ratelimit\.v3""",
    ),
    "kong": pat(
        ("rate-limiting",),
        r"""(?:name|plugin)\s*:\s*['"]?rate-limiting(?:-advanced)?\b""",
    ),
}
# name -> (library label, scope). A global site with no auth word nearby limits every route.
SITE_KIND = {
    "js_register": ("fastify rate limit", "global"),
    "nest_global": ("@nestjs/throttler", "global"),
    "py_limit": ("rate limit decorator", "local"),
    "py_default": ("default limits or throttling", "global"),
    "py_axes": ("django-axes", "global"),
    "rb_throttle": ("rack-attack", "global"),
    "rb_lockable": ("devise lockable", "global"),
    "java_anno": ("bucket4j or resilience4j", "local"),
    "java_yaml": ("bucket4j", "global"),
    "php_throttle": ("laravel throttle", "local"),
    "go_limit": ("go rate limiter", "global"),
    "go_use": ("go rate limiter", "global"),
}
LOCKOUT_LIBS = ("django-axes", "devise lockable")
JS_NAME = re.compile(
    r"""\b(?:const|let|var)\s+(\w{1,40})\s*=\s*(?:rateLimit|slowDown|new\s+RateLimiter\w{0,20})\("""
)


def find_sites(repo: Repo) -> list[Site]:
    out = _sites(repo)
    return out[:MAX_SITES]


def _sites(repo: Repo) -> list[Site]:
    """Places a limiter is applied. A keyword near a site proves nothing: scope comes from the
    site's own arguments, a path it names or the framework's mount rules (see `covered`)."""
    out: list[Site] = []
    for path, n, name, _line, _m in scan_lines(repo, repo.source(), SITE_PATS):
        lib, scope_ = SITE_KIND[name]
        kw = frozenset({"login", "signin"}) if lib in LOCKOUT_LIBS else frozenset()
        paths = scope.rack_paths(repo, path, n) if name == "rb_throttle" else ()
        out.append(Site(path, n, lib, scope_, kw, None, name, paths))
    for path, n, name, _line, _m in scan_lines(repo, repo.config(), CONFIG_SITE_PATS):
        out.append(Site(path, n, SITE_KIND[name][0], "global", frozenset(), None, name))
    infra = []
    for path, n, name, line, _m in scan_lines(repo, repo.config(), INFRA_PATS):
        paths: tuple[tuple[str, str], ...] = ()
        if name == "nginx_conf":
            if re.match(r"\s*limit_req_zone\b", line):
                name = "nginx_zone"  # a declaration: it applies where `limit_req` names the zone
            else:
                loc = scope.nginx_location(repo, path, n)
                paths = (loc,) if loc else ()
        elif name == "nginx_ingress":
            paths = scope.ingress_paths(repo, path, n)
        infra.append(Site(path, n, name, "infra", frozenset(), None, name, paths))
    if any(s.name == "nginx_conf" for s in infra):
        infra = [s for s in infra if s.name != "nginx_zone"]  # the applications say where
    out.extend(infra)
    return out


def limiter_names(repo: Repo) -> dict[str, frozenset[str]]:
    """JavaScript limiter objects by file: `const loginLimiter = rateLimit(...)`."""
    names: dict[str, set[str]] = {}
    for path in repo.source("js"):
        if not any(g in repo.low(path) for g in ("ratelimit", "slowdown", "ratelimiter")):
            continue
        for _n, line in repo.lines(path):
            m = JS_NAME.search(line)
            if m:
                names.setdefault(path, set()).add(m.group(1))
    return {k: frozenset(v) for k, v in names.items()}


def _route_args_limited(route: Route, repo: Repo, names: dict[str, frozenset[str]]) -> bool:
    """A JavaScript route that passes a limiter object or call as an argument."""
    if route.lang != "js":
        return False
    mine = names.get(route.path, frozenset())
    text = " ".join(repo.window(route.path, route.line, route.line + 3))
    if "ratelimit(" in text.lower() or "slowdown(" in text.lower() or "ratelimit:" in text.lower():
        return True
    return any(re.search(r"\b" + re.escape(n) + r"\b", text) for n in mine)


_DEF = re.compile(
    r"^\s*(?:async\s+def\s|def\s|function\s|class\s|(?:public|private|protected)\s)|"
    r"^\s*(?:const|let|var)\s+\w+\s*=\s*(?:async\s*)?\("
)


def _attached(repo: Repo, route: Route, site: Site) -> bool:
    """A decorator-style limiter belongs to the route when no function starts between them (a
    Laravel middleware group wraps the routes inside it, so only the distance counts there)."""
    if route.lang == "php":
        return True
    lo, hi = sorted((route.line, site.line))
    return not any(_DEF.match(t) for t in repo.window(route.path, lo + 1, hi - 1))


def _java_uses_class(repo: Repo, route: Route, site: Site) -> bool:
    """A limiter class of another file is applied when the controller names that class."""
    if route.lang != "java" or site.path == route.path:
        return False
    cls = site.path.rsplit("/", 1)[-1].rsplit(".", 1)[0]
    return bool(re.search(r"\b" + re.escape(cls) + r"\b", repo.text(route.path) or ""))


def covered(
    route: Route,
    sites: list[Site],
    repo: Repo,
    names: dict[str, frozenset[str]],
    graph: rx.Graph | None = None,
) -> Site | None:
    """The site that limits `route`, or None. Coverage needs an actual application: a route
    argument, a decorator on the route, a use on the app or router the route lives on (resolved
    across files), a global setting or a gateway rule whose path matches. A keyword near a
    limiter, or a limiter on another router or route, covers nothing."""
    if _route_args_limited(route, repo, names):
        return Site(route.path, route.line, "express-rate-limit", "local", route.kw)
    if route.kind == "nest":
        glob = any(s.name == "nest_global" for s in sites)
        hit = scope.nest_limiter(repo, route.path, route.line, glob)
        if hit is not None:
            return Site(route.path, hit[0], "@nestjs/throttler", "local", route.kw)
        return _infra_cover(route, sites)
    if route.lang == "js" and route.recv and graph is not None:
        use = rx.covering_use(graph, route.path, route.recv, route.rel or route.url, True)
        if use is not None:
            return Site(use.container[0], use.line, "express-rate-limit", "local", route.kw)
    above = NEAR_ABOVE.get(route.lang, 8)
    for s in sites:
        if route.kind == "django_contrib" and s.name not in ("py_axes",) and s.scope != "infra":
            continue  # DRF throttles and decorators never reach the contrib views
        if s.scope == "infra":
            if _path_ok(s, route):
                return s
        elif s.scope == "global":
            if s.name in ("go_limit", "go_use") and not (
                s.path == route.path and s.line <= route.line
            ):
                continue
            if (not s.kw or s.kw & route.kw) and _path_ok(s, route):
                return s
        elif (
            s.path == route.path
            and -NEAR_BELOW <= route.line - s.line <= above
            and _attached(repo, route, s)
        ) or _java_uses_class(repo, route, s):
            return s
    return None


def _path_ok(s: Site, route: Route) -> bool:
    return not s.paths or any(scope.path_matches(p, route.url) for p in s.paths)


def _infra_cover(route: Route, sites: list[Site]) -> Site | None:
    for s in sites:
        if s.scope == "infra" and _path_ok(s, route):
            return s
    return None


@dataclass
class Found:
    routes: list[Route]
    sites: list[Site]
    notes: list[str] = field(default_factory=list)


def _joined(route: Route, graph: rx.Graph) -> Route:
    """A JavaScript route with the mount paths of its routers joined (across files)."""
    if route.lang != "js" or not route.recv or route.kind:
        return route
    url = rx.full_url(graph, route.path, route.recv, route.url)
    return replace(route, url=url, rel=route.url) if url != route.url else route


def check(repo: Repo, fw: Detected) -> CheckResult:
    routes = find_routes(repo)
    if not routes:
        if fw.other:
            return CheckResult("unknown", f"no detector for {', '.join(fw.other)}")
        return CheckResult("unknown", "no auth route detected")
    sites = find_sites(repo)
    names = limiter_names(repo)
    graph = rx.build(repo)
    routes = [_joined(r, graph) for r in routes]
    locked_files = lockout_for(repo)
    bad: list[Route] = []
    locked: list[tuple[Route, Lockout]] = []
    good: dict[tuple[str, int], Site] = {}
    for r in routes:
        s = covered(r, sites, repo, names, graph)
        if s is not None:
            good[(s.path, s.line)] = s
            continue
        lock = lockout_reach(r.path, repo, locked_files) if locked_files else None
        if lock is None:
            bad.append(r)
        else:
            locked.append((r, lock))
    if bad:
        ev = [Evidence(r.path, r.line, r.url, rule=RULE) for r in bad[:20]]
        lib_note = ""
        if sites:
            lib_note = "a limiter exists in the repository but is not applied to these routes; "
        also = f". {len(locked)} other route(s) covered by account lockout only" if locked else ""
        detail = (
            f"{len(bad)} auth route(s) without a limiter: "
            + ", ".join(f"{r.method} {r.url} ({r.path}:{r.line})" for r in bad[:8])
            + f"{also}. {lib_note}{GATEWAY_NOTE}"
        )
        return CheckResult(
            "failed", "no limiter on an auth route", ev, RULE, detail, [r.note() for r in routes]
        )
    ev = [Evidence(s.path, s.line, None, rule=RULE) for s in list(good.values())[:20]]
    kinds = sorted({s.lib for s in good.values()})
    if not locked:
        return CheckResult(
            "passed", f"limiter found: {', '.join(kinds)}", ev, notes=[r.note() for r in routes]
        )
    seen: set[tuple[str, int]] = set()
    for _r, lock in locked:
        for e in lock.evidence():
            if (e.path or "", e.line or 0) not in seen and len(ev) < 20:
                seen.add((e.path or "", e.line or 0))
                ev.append(e)
    reason = (
        LOCKOUT_ONLY
        if not good
        else (f"limiter found: {', '.join(kinds)}; account lockout on {len(locked)} route(s)")
    )
    marked = {(r.path, r.line, r.url) for r, _l in locked}
    notes = [
        r.note()
        + ("; covered by account lockout only" if (r.path, r.line, r.url) in marked else "")
        for r in routes
    ]
    return CheckResult("passed", reason, ev, notes=notes)
