"""Which locked packages may be asked about on a public registry (AD-229).

A package name goes to a public registry only when the lockfile POSITIVELY shows it comes from
there. A private or internal package must not leak its name, and a public package of the same name
(dependency confusion) must not be allowed to make it look recent or deprecated. Unknown is not
public: such a package is not queried and the ledger counts it.

* npm: `resolved` on a public registry host (set by the parser). An entry with no `resolved`
  (yarn, pnpm, some npm entries) is public only while the repository configures no registry in
  `.npmrc`, `.yarnrc` or `.yarnrc.yml` for it (read-only, bounded).
* RubyGems, PyPI: the parser set `public_registry` (the `remote:` is rubygems.org; no private
  index, source or VCS; see `parsers/`).
* Go: a module path whose first element has a dot, no go.mod `replace` (parser), and no match in
  the operator's `dependency_policy.private_modules` or in `GOPRIVATE` / `GONOPROXY`.
Pure except for the bounded read of the registry config files."""

from __future__ import annotations

import fnmatch
import os
import re
from collections.abc import Iterable
from pathlib import Path
from urllib.parse import urlsplit

from assay.supply_chain.model import GO, NPM, Dependency

MAX_CONFIG_BYTES = 64 * 1024
CONFIG_FILES = (".npmrc", ".yarnrc", ".yarnrc.yml")
PRIVATE_NOTE = "private or unknown source"
_NPM_PUBLIC_HOSTS = ("registry.npmjs.org", "registry.yarnpkg.com")


def _read(path: Path) -> str:
    try:
        if path.is_symlink() or not path.is_file():
            return ""
        with path.open("rb") as handle:
            return handle.read(MAX_CONFIG_BYTES).decode("utf-8", "replace")
    except OSError:
        return ""


def _public_url(url: str) -> bool:
    """An https URL whose host is exactly a public npm registry host (a look-alike such as
    `registry.npmjs.org.evil.example` is a private registry)."""
    parts = urlsplit(url.strip().strip("\"'"))
    return parts.scheme == "https" and (parts.hostname or "") in _NPM_PUBLIC_HOSTS


def npm_overrides(text: str) -> tuple[bool, set[str]]:
    """(a registry other than the public one for every package, the scopes that have one) from
    the text of an `.npmrc`, `.yarnrc` or `.yarnrc.yml`."""
    everything = False
    scopes: set[str] = set()
    in_scopes = False
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].rstrip()
        if not line.strip():
            continue
        scope = re.match(
            r"""^\s*["']?(@[^:"'\s]+):registry["']?\s*[=:\s]\s*["']?(\S+?)["']?\s*$""", line
        )
        if scope:
            if not _public_url(scope.group(2)):
                scopes.add(scope.group(1))
            continue
        plain = re.match(
            r"""^\s*(?:registry|npmRegistryServer)["']?\s*[=:\s]\s*["']?(\S+?)["']?\s*$""", line
        )
        if plain:
            if not _public_url(plain.group(1)):
                everything = True
            continue
        if re.match(r"^npmScopes\s*:", line):
            in_scopes = True
            continue
        if in_scopes:
            name = re.match(r"^ {2}([\w.-]+)\s*:\s*$", line)
            if name:
                scopes.add("@" + name.group(1))
            elif not line.startswith(" "):
                in_scopes = False
        if re.match(r"^\s*npmAuthToken\s*:", line) or re.match(r"^\s*_auth", line):
            everything = True  # a configured credential means a registry that needs one
    return everything, scopes


class NpmConfig:
    """The registry overrides the repository configures, per lockfile directory (cached)."""

    def __init__(self, target: Path | None) -> None:
        self.target = target
        self.cache: dict[str, tuple[bool, set[str]]] = {}

    def of(self, lockfile: str) -> tuple[bool, set[str]]:
        directory = str(Path(lockfile).parent)
        if directory not in self.cache:
            everything, scopes = False, set()
            if self.target is not None:
                dirs = {self.target, self.target / directory}
                for folder in sorted(dirs):
                    for name in CONFIG_FILES:
                        e, s = npm_overrides(_read(folder / name))
                        everything, scopes = everything or e, scopes | s
            self.cache[directory] = (everything, scopes)
        return self.cache[directory]

    def known(self) -> bool:
        return self.target is not None


def go_patterns(configured: Iterable[str]) -> list[str]:
    patterns = [p for p in configured if p]
    for var in ("GOPRIVATE", "GONOPROXY"):
        patterns += [p.strip() for p in os.environ.get(var, "").split(",") if p.strip()]
    return patterns


def go_private(module: str, patterns: Iterable[str]) -> bool:
    """GOPRIVATE semantics: a pattern is a glob matched against the module path's prefix with the
    same number of elements."""
    parts = module.split("/")
    for pattern in patterns:
        n = pattern.count("/") + 1
        prefix = "/".join(parts[:n])
        if fnmatch.fnmatchcase(prefix, pattern):
            return True
    return False


def queryable(dep: Dependency, npm: NpmConfig, patterns: list[str]) -> bool:
    """May this dependency's name go to its ecosystem's public registry?"""
    if not dep.public or dep.local:
        return False
    if dep.ecosystem == GO:
        return (
            dep.public_registry is True
            and "." in dep.name.split("/")[0]
            and not go_private(dep.name, patterns)
        )
    if dep.ecosystem != NPM:
        return dep.public_registry is True
    if dep.public_registry is True:
        return True
    # no `resolved`: the lockfile does not say; public only when the repository sets no registry
    if not npm.known():
        return False
    everything, scopes = npm.of(dep.path)
    if everything:
        return False
    return not (dep.name.startswith("@") and dep.name.split("/")[0] in scopes)


__all__ = ["PRIVATE_NOTE", "NpmConfig", "go_patterns", "go_private", "queryable"]
