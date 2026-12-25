"""The closed product list of the alert panel (S6, criteria 54-55, AD-264, AD-266). Pure: no I/O
except `from_repo`, which reads a few small version files of a local project.

A product is a public software name (`nginx`, `postgresql`). The list is closed: a title is tagged
only with a name below, as a whole word and ignoring case, and a snapshot stores only names below,
so a private image or package name can never reach `~/.assay` through it."""

from __future__ import annotations

import json
import re
from collections.abc import Iterable, Mapping
from pathlib import Path

import yaml

from assay.jsonguard import yaml_load
from assay.supply_chain import ci as sc_ci

# canonical name -> aliases (the canonical name is always an alias of itself)
PRODUCTS: dict[str, tuple[str, ...]] = {
    "nginx": (),
    "apache-httpd": ("apache httpd", "httpd", "apache http server"),
    "haproxy": (),
    "traefik": (),
    "caddy": (),
    "envoy": (),
    "postgresql": ("postgres", "postgre"),
    "mysql": (),
    "mariadb": (),
    "mongodb": ("mongo",),
    "redis": (),
    "elasticsearch": (),
    "memcached": (),
    "sqlite": (),
    "rabbitmq": (),
    "kafka": ("apache kafka",),
    "openssl": (),
    "openssh": (),
    "curl": ("libcurl",),
    "git": (),
    "linux-kernel": ("linux kernel",),
    "kubernetes": ("k8s",),
    "docker": (),
    "containerd": (),
    "terraform": (),
    "ansible": (),
    "vault": ("hashicorp vault",),
    "grafana": (),
    "jenkins": (),
    "gitlab": (),
    "node": ("node.js", "nodejs"),
    "python": ("cpython",),
    "go": ("golang",),
    "rust": (),
    "ruby": (),
    "php": (),
    "java": ("openjdk",),
    "dotnet": (".net",),
    "django": (),
    "flask": (),
    "fastapi": (),
    "rails": ("ruby on rails",),
    "laravel": (),
    "spring": ("spring boot", "spring framework"),
    "express": ("express.js", "expressjs"),
    "react": ("reactjs", "react.js"),
    "nextjs": ("next.js",),
    "vue": ("vue.js", "vuejs"),
    "angular": (),
    "wordpress": (),
    "log4j": (),
}
PRODUCT_NAMES = frozenset(PRODUCTS)
_ALIAS_TO_NAME = {a: n for n, aliases in PRODUCTS.items() for a in (n, *aliases)}
_TITLE = re.compile(
    r"(?<![\w.+-])("
    + "|".join(re.escape(a) for a in sorted(_ALIAS_TO_NAME, key=len, reverse=True))
    + r")(?![\w+-])",
    re.IGNORECASE,
)
# image repository names (last path part) that name a product
_IMAGES = {
    **{n: n for n in PRODUCTS},
    "httpd": "apache-httpd",
    "postgres": "postgresql",
    "mongo": "mongodb",
    "golang": "go",
    "openjdk": "java",
    "eclipse-temurin": "java",
    "temurin": "java",
    "amazoncorretto": "java",
    "node": "node",
    "nodejs": "node",
    "hashicorp/vault": "vault",
    "elastic/elasticsearch": "elasticsearch",
    "grafana/grafana": "grafana",
    "jenkins/jenkins": "jenkins",
    "traefik": "traefik",
}
# asdf / mise names in `.tool-versions`
_TOOL_NAMES = {
    "nodejs": "node",
    "node": "node",
    "python": "python",
    "ruby": "ruby",
    "golang": "go",
    "java": "java",
    "php": "php",
    "rust": "rust",
    "terraform": "terraform",
    "kubectl": "kubernetes",
    "redis": "redis",
    "postgres": "postgresql",
    "mysql": "mysql",
    "mongodb": "mongodb",
    "nginx": "nginx",
    "ansible": "ansible",
}
ECOSYSTEM_PRODUCTS = {
    "npm": "node",
    "PyPI": "python",
    "RubyGems": "ruby",
    "Go": "go",
    "crates.io": "rust",
    "Maven": "java",
    "Packagist": "php",
    "NuGet": "dotnet",
}
# (ecosystem, lower-cased package name) -> closed product name for versioned framework tracking
FRAMEWORK_DEPS: dict[tuple[str, str], str] = {
    ("PyPI", "django"): "django",
    ("PyPI", "flask"): "flask",
    ("PyPI", "fastapi"): "fastapi",
    ("RubyGems", "rails"): "rails",
    ("npm", "next"): "nextjs",
    ("npm", "react"): "react",
    ("npm", "vue"): "vue",
    ("npm", "@angular/core"): "angular",
    ("npm", "express"): "express",
    ("Packagist", "laravel/framework"): "laravel",
    ("Maven", "org.springframework.boot:spring-boot"): "spring",
    ("Maven", "org.springframework.boot:spring-boot-starter"): "spring",
    ("Maven", "org.apache.logging.log4j:log4j-core"): "log4j",
}
_VERSION = re.compile(r"v?([0-9]+(?:\.[0-9]+){0,3})")
_EXACT_PY_REQ = re.compile(r"^(?:==|~=|v)?\s*([0-9]+(?:\.[0-9]+){1,2})(?:\.\*)?$")
_EXACT_NODE_ENG = re.compile(r"^(?:v|=|~|\^)?\s*([0-9]+(?:\.[0-9]+){0,2})(?:\.x|\.\*)?$")
MAX_FILE = 4096
MAX_PRODUCTS = 200


def tag(title: str) -> list[str]:
    """The products a title names, as whole words, ignoring case: "NGINX 1.27 buffer overflow"
    names nginx; "nodemailer" does not name node. Sorted, no repeats."""
    return sorted({_ALIAS_TO_NAME[m.group(1).lower()] for m in _TITLE.finditer(title)})


def version_of(text: str) -> str:
    """The leading numeric version of a tag or file line (`v20.11.1` -> `20.11.1`, `1.27-alpine`
    -> `1.27`), else ''."""
    found = _VERSION.match(text.strip())
    return found.group(1) if found else ""


def from_image(name: str, tag_text: str) -> tuple[str, str] | None:
    """`nginx`, `1.27` -> (`nginx`, `1.27`); a name that is not on the closed list -> None."""
    parts = name.lower().split("/")
    product = _IMAGES.get("/".join(parts[-2:])) or _IMAGES.get(parts[-1])
    return (product, version_of(tag_text)) if product else None


def from_ecosystems(ecosystems: Iterable[str]) -> set[tuple[str, str]]:
    return {(ECOSYSTEM_PRODUCTS[e], "") for e in ecosystems if e in ECOSYSTEM_PRODUCTS}


def from_dependencies(deps: Iterable[tuple[str, str, str]]) -> set[tuple[str, str]]:
    """Extract versioned framework products from `(ecosystem, name, version)` dependency tuples."""
    out: set[tuple[str, str]] = set()
    for eco, name, version in deps:
        product = FRAMEWORK_DEPS.get((eco, name.lower()))
        if product:
            out.add((product, version_of(version)))
    return out


def _small(path: Path) -> str | None:
    try:
        if path.is_symlink() or not path.is_file() or path.stat().st_size > 1024 * 1024:
            return None
        return path.read_bytes()[:MAX_FILE].decode("utf-8", "replace")
    except OSError:
        return None


MAX_COMPOSE = 1024 * 1024
MAX_SERVICES = 200
_COMPOSE_GLOBS = ("compose.y*ml", "docker-compose*.y*ml")


def _image_parts(image: str) -> tuple[str, str]:
    """`registry/name`, `tag` of an image reference (a digest and an unexpanded variable in the
    tag are dropped)."""
    ref = image.strip().split("@")[0]
    name, sep, tag = ref.rpartition(":")
    if not sep or "/" in tag:
        name, tag = ref, ""
    return name, tag


def _compose_images(path: Path) -> set[tuple[str, str]]:
    from assay.alerts.snapshot import public_image  # lazy: snapshot imports this module

    try:
        if path.is_symlink() or not path.is_file() or path.stat().st_size > MAX_COMPOSE:
            return set()
        document = yaml_load(path.read_bytes().decode("utf-8"))
    except (OSError, UnicodeDecodeError, ValueError, yaml.YAMLError, RecursionError, MemoryError):
        return set()  # YamlTooDeep and YamlTooLarge are ValueErrors or YAMLErrors: unreadable
    services = document.get("services") if isinstance(document, dict) else None
    out: set[tuple[str, str]] = set()
    if not isinstance(services, dict):
        return out
    for service in list(services.values())[:MAX_SERVICES]:
        image = service.get("image") if isinstance(service, dict) else None
        if not isinstance(image, str) or not image or len(image) > 300:
            continue
        name, tag = _image_parts(image)
        if not name or not public_image(name):
            continue
        found = from_image(name, tag)
        if found:
            out.add(found)
    return out


def _compose_files(root: Path, compose: str | None) -> list[Path]:
    files: list[Path] = []
    for pattern in _COMPOSE_GLOBS:
        files.extend(sorted(root.glob(pattern)))
    if compose:
        try:
            wanted = (root / compose).resolve()
            if wanted.is_relative_to(root.resolve()):
                files.append(wanted)
        except (OSError, ValueError):
            pass
    return files


def _dockerfile_images(root: Path) -> set[tuple[str, str]]:
    from assay.alerts.snapshot import public_image

    out: set[tuple[str, str]] = set()
    try:
        entries = sorted(root.iterdir())
    except OSError:
        return out
    for path in entries:
        if not sc_ci.is_dockerfile(path.name):
            continue
        text = _small(path)
        if not text:
            continue
        for dep in sc_ci.parse_dockerfile(path.name, text).dependencies:
            if not public_image(dep.name):
                continue
            found = from_image(dep.name, dep.version)
            if found:
                out.add(found)
    return out


def _manifest_runtimes(root: Path) -> set[tuple[str, str]]:
    """Extract pinned runtime versions from `pyproject.toml` (`requires-python`) and
    `package.json` (`engines.node`), skipping open lower-bound floors like `>=3.10` or `>=18`."""
    out: set[tuple[str, str]] = set()
    py = _small(root / "pyproject.toml")
    if py:
        m = re.search(r"""requires-python\s*=\s*["']([^"']+)["']""", py)
        if m:
            exact = _EXACT_PY_REQ.fullmatch(m.group(1).strip())
            if exact:
                out.add(("python", exact.group(1)))
    pkg_text = _small(root / "package.json")
    if pkg_text:
        try:
            pkg = json.loads(pkg_text)
        except ValueError:
            pkg = None
        engines = pkg.get("engines") if isinstance(pkg, dict) else None
        node_spec = engines.get("node") if isinstance(engines, dict) else None
        if isinstance(node_spec, str):
            exact = _EXACT_NODE_ENG.fullmatch(node_spec.strip())
            if exact:
                out.add(("node", exact.group(1)))
    return out


def from_repo(root: Path, compose: str | None = None) -> set[tuple[str, str]]:
    """The runtime versions a project pins in plain files: `.nvmrc`, `.node-version`,
    `.python-version`, `.ruby-version`, the `go` line of `go.mod`, `.tool-versions`, pinned
    `pyproject.toml`/`package.json` runtimes, root `Dockerfile`s, and the public `image:` of its
    compose files (`compose.y*ml`, `docker-compose*.y*ml`, the run recipe's `compose` path). Only
    closed product names and numeric versions are returned; a link, a large file or an unreadable
    YAML is ignored."""
    out: set[tuple[str, str]] = set()
    for path in _compose_files(root, compose):
        out |= _compose_images(path)
    out |= _dockerfile_images(root)
    out |= _manifest_runtimes(root)
    for file, product in (
        (".nvmrc", "node"),
        (".node-version", "node"),
        (".python-version", "python"),
        (".ruby-version", "ruby"),
    ):
        text = _small(root / file)
        if text:
            first_line = next(
                (
                    line.split("#", 1)[0].strip()
                    for line in text.splitlines()
                    if line.split("#", 1)[0].strip()
                ),
                "",
            )
            if first_line:
                out.add((product, version_of(first_line)))
    text = _small(root / "go.mod")
    if text:
        found = re.search(r"^go\s+([0-9]+(?:\.[0-9]+){1,2})(?:\s*//.*)?\s*$", text, re.MULTILINE)
        if found:
            out.add(("go", found.group(1)))
    text = _small(root / ".tool-versions")
    for line in (text or "").splitlines():
        parts = line.split("#")[0].split()
        if len(parts) >= 2 and parts[0] in _TOOL_NAMES:
            out.add((_TOOL_NAMES[parts[0]], version_of(parts[1])))
    return out


def stored(entries: Iterable[tuple[str, str]]) -> list[list[str]]:
    """The snapshot form: sorted `[name, version]`, closed names only, bounded."""
    clean = {(n, v) for n, v in entries if n in PRODUCT_NAMES and len(v) <= 20}
    return [[n, v] for n, v in sorted(clean)][:MAX_PRODUCTS]


def names_of(snapshot: Mapping[str, object]) -> set[str]:
    out: set[str] = set()
    for entry in snapshot.get("products") or []:  # type: ignore[attr-defined]
        if isinstance(entry, list) and entry and isinstance(entry[0], str):
            out.add(entry[0])
    return out
