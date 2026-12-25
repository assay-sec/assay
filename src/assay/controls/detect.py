"""Framework detection (pure): dependency manifests first, then the import lines at the top of
source files. Nothing runs; every input is a file list and bounded texts from `Repo`."""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from assay import jsonguard
from assay.controls.model import Repo, lang_of

# (name, ecosystem, dependency tokens). A token matches a whole dependency name, never a prefix:
# `flask` does not match `flask-limiter`.
SUPPORTED: tuple[tuple[str, str, tuple[str, ...]], ...] = (
    ("express", "js", ("express",)),
    ("fastify", "js", ("fastify",)),
    ("nestjs", "js", ("@nestjs/core", "@nestjs/common")),
    ("flask", "py", ("flask",)),
    ("fastapi", "py", ("fastapi",)),
    ("django", "py", ("django",)),
    ("drf", "py", ("djangorestframework", "rest_framework")),
    ("rails", "rb", ("rails",)),
    ("spring", "java", ("spring-boot", "spring-web", "spring-webmvc", "springframework")),
    ("laravel", "php", ("laravel/framework",)),
    ("gin", "go", ("github.com/gin-gonic/gin",)),
)
# frameworks with no detector: named so an `unknown` can say `no detector for <name>`
OTHER: tuple[tuple[str, str, tuple[str, ...]], ...] = (
    ("koa", "js", ("koa",)),
    ("hapi", "js", ("@hapi/hapi",)),
    ("sails", "js", ("sails",)),
    ("adonisjs", "js", ("@adonisjs/core",)),
    ("restify", "js", ("restify",)),
    ("bottle", "py", ("bottle",)),
    ("tornado", "py", ("tornado",)),
    ("pyramid", "py", ("pyramid",)),
    ("aiohttp", "py", ("aiohttp",)),
    ("sanic", "py", ("sanic",)),
    ("falcon", "py", ("falcon",)),
    ("sinatra", "rb", ("sinatra",)),
    ("micronaut", "java", ("micronaut",)),
    ("quarkus", "java", ("quarkus",)),
    ("ktor", "java", ("io.ktor",)),
    ("symfony", "php", ("symfony/framework-bundle",)),
    ("slim", "php", ("slim/slim",)),
    ("actix-web", "rs", ("actix-web",)),
    ("axum", "rs", ("axum",)),
    ("rocket", "rs", ("rocket",)),
    ("phoenix", "ex", ("phoenix",)),
    ("aspnetcore", "cs", ("microsoft.aspnetcore",)),
)
# import prefixes (lower case, `\\` read as `/`) that show a framework in source
IMPORT_PREFIXES: tuple[tuple[str, str, tuple[str, ...]], ...] = (
    ("express", "js", ("express",)),
    ("fastify", "js", ("fastify",)),
    ("nestjs", "js", ("@nestjs",)),
    ("koa", "js", ("koa",)),
    ("flask", "py", ("flask",)),
    ("fastapi", "py", ("fastapi",)),
    ("django", "py", ("django",)),
    ("drf", "py", ("rest_framework",)),
    ("aiohttp", "py", ("aiohttp",)),
    ("sanic", "py", ("sanic",)),
    ("tornado", "py", ("tornado",)),
    ("bottle", "py", ("bottle",)),
    ("spring", "java", ("org.springframework",)),
    ("micronaut", "java", ("io.micronaut",)),
    ("quarkus", "java", ("io.quarkus",)),
    ("ktor", "java", ("io.ktor",)),
    ("laravel", "php", ("illuminate",)),
    ("gin", "go", ("github.com/gin-gonic/gin",)),
    ("go-net-http", "go", ("net/http",)),
)
MANIFEST_LIMIT = 60
HEAD_LINES = 80  # import lines are read from the top of a source file only

_IMPORT = re.compile(
    r"""(?:from\s+['"](?P<js1>[@\w./-]{1,80})['"]|require\(\s*['"](?P<js2>[@\w./-]{1,80})['"]"""
    r"""|^\s*(?:from|import)\s+(?P<py>[\w.]{1,80})|^\s*import\s+(?:static\s+)?(?P<java>[\w.]{1,100})"""
    r"""|^\s*use\s+(?P<php>[\w\\]{1,100})|^\s*import\s+"(?P<go>[\w./-]{1,100})"|^\s+"(?P<go2>[\w./-]{1,100})"\s*$)"""
)


@dataclass
class Detected:
    frameworks: list[str] = field(default_factory=list)
    other: list[str] = field(default_factory=list)
    evidence: dict[str, str] = field(default_factory=dict)  # framework -> file that shows it

    def has(self, name: str) -> bool:
        return name in self.frameworks

    def note(self) -> str:
        names = ", ".join(self.frameworks) or "none"
        extra = f"; no detector for: {', '.join(self.other)}" if self.other else ""
        return f"frameworks: {names}{extra}"


def has_dep(text: str, name: str) -> bool:
    """`name` as a whole dependency name in a manifest text (case-insensitive)."""
    pattern = r"(?<![\w.@/-])" + re.escape(name.lower()) + r"(?![\w.-])"
    return re.search(pattern, text.lower()) is not None


def _package_json_deps(text: str) -> str:
    try:
        data = jsonguard.loads(text)
    except Exception:
        return text
    names: list[str] = []
    if isinstance(data, dict):
        for key in ("dependencies", "devDependencies", "peerDependencies"):
            block = data.get(key)
            if isinstance(block, dict):
                names.extend(str(k) for k in block)
    return "\n".join(names)


def _is_manifest(path: str) -> str | None:
    name = path.rsplit("/", 1)[-1].lower()
    if name == "package.json":
        return "js"
    if name in ("pyproject.toml", "pipfile", "setup.py", "setup.cfg") or (
        name.startswith("requirements") and name.endswith(".txt")
    ):
        return "py"
    if name == "gemfile":
        return "rb"
    if name in ("pom.xml", "build.gradle", "build.gradle.kts"):
        return "java"
    if name == "composer.json":
        return "php"
    if name == "go.mod":
        return "go"
    if name == "cargo.toml":
        return "rs"
    if name == "mix.exs":
        return "ex"
    if name.endswith(".csproj"):
        return "cs"
    return None


def _import_names(repo: Repo, path: str) -> list[str]:
    out: list[str] = []
    for n, line in repo.lines(path):
        if n > HEAD_LINES:
            break
        m = _IMPORT.search(line)
        if m:
            out.append(next(v for v in m.groupdict().values() if v))
    return out


def detect(repo: Repo) -> Detected:
    found = Detected()
    tables = SUPPORTED + OTHER
    manifests = [(p, _is_manifest(p)) for p in repo.files]
    manifests = [(p, e) for p, e in manifests if e][:MANIFEST_LIMIT]
    for path, eco in manifests:
        text = repo.text(path) or ""
        body = _package_json_deps(text) if eco == "js" else text
        for name, e, tokens in tables:
            if e != eco or name in found.evidence:
                continue
            if eco == "java":  # maven and gradle coordinates: `spring-boot-starter-web` is spring
                hit = any(t in body.lower() for t in tokens)
            else:
                hit = any(has_dep(body, t) for t in tokens)
            if hit:
                found.evidence[name] = path
    for path in repo.source():
        lang = lang_of(path)
        for imp in _import_names(repo, path):
            low = imp.lower().replace("\\", "/")
            for name, e, prefixes in IMPORT_PREFIXES:
                if (
                    e == lang
                    and name not in found.evidence
                    and any(low == p or low.startswith((p + ".", p + "/")) for p in prefixes)
                ):
                    found.evidence[name] = path
    if "config/routes.rb" in repo.files and "rails" not in found.evidence:
        found.evidence["rails"] = "config/routes.rb"
    supported = {n for n, _e, _t in SUPPORTED} | {"go-net-http"}
    order = [s[0] for s in SUPPORTED] + ["go-net-http"]
    found.frameworks = [n for n in order if n in found.evidence]
    found.other = [n for n, _e, _t in OTHER if n in found.evidence and n not in supported]
    return found
