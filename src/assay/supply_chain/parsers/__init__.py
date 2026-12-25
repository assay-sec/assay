"""Lockfile parsers, one pure function per format: `parse(rel, text, sibling) -> ParsedLockfile`.

`sibling(name)` returns the text of a file in the same directory (a `package.json`, `go.mod`,
`Gemfile`...) or None; parsers use it only to learn scope and `direct`. A parser raises
`Unreadable` when the file is not in the format its name promises. To support a new lockfile,
add a parser module function and one line in `match`."""

from __future__ import annotations

import fnmatch
from collections.abc import Callable

from assay.supply_chain.model import ParsedLockfile
from assay.supply_chain.parsers import mobile, native, npm, python

Parser = Callable[[str, str, Callable[[str], str | None]], ParsedLockfile]

BY_NAME: dict[str, Parser] = {
    "package-lock.json": npm.parse_package_lock,
    "npm-shrinkwrap.json": npm.parse_package_lock,
    "yarn.lock": npm.parse_yarn_lock,
    "pnpm-lock.yaml": npm.parse_pnpm_lock,
    "bun.lock": npm.parse_bun_lock,
    "poetry.lock": python.parse_poetry_lock,
    "uv.lock": python.parse_uv_lock,
    "Pipfile.lock": python.parse_pipfile_lock,
    "go.sum": native.parse_go_sum,
    "Gemfile.lock": native.parse_gemfile_lock,
    "gradle.lockfile": mobile.parse_gradle_lockfile,
    "libs.versions.toml": mobile.parse_libs_versions_toml,
    "pom.xml": mobile.parse_pom,
    "Package.resolved": mobile.parse_package_resolved,
    "Podfile.lock": mobile.parse_podfile_lock,
    "pubspec.lock": mobile.parse_pubspec_lock,
    "Cargo.lock": native.parse_cargo_lock,
    "composer.lock": native.parse_composer_lock,
    "packages.lock.json": mobile.parse_nuget_lock,
}

# Lockfiles the OSV extractors know that Assay does not read yet: found, listed, never guessed.
KNOWN_UNREADABLE: dict[str, str] = {
    "bun.lockb": "binary bun lockfile; run `bun install --save-text-lockfile` for bun.lock",
    "conan.lock": "Conan (C/C++) is not supported yet",
    "mix.lock": "Hex (Elixir) is not supported yet",
    "renv.lock": "renv (R) is not supported yet",
    "pdm.lock": "PDM is not supported yet",
    "pylock.toml": "PEP 751 pylock is not supported yet",
    "stack.yaml.lock": "Stack (Haskell) is not supported yet",
    "cabal.project.freeze": "Cabal (Haskell) is not supported yet",
}


def match(filename: str, rel: str) -> tuple[Parser | None, str | None]:
    """(parser, None) for a lockfile Assay reads, (None, reason) for one it knows and cannot,
    (None, None) for any other file."""
    if filename in BY_NAME:
        return BY_NAME[filename], None
    if fnmatch.fnmatch(filename, "*.lockfile") and filename != "yarn.lock":
        return mobile.parse_gradle_lockfile, None
    if fnmatch.fnmatch(filename, "requirements*.txt") or (
        filename.endswith(".txt") and "/requirements/" in f"/{rel}"
    ):
        return python.parse_requirements, None
    if filename in KNOWN_UNREADABLE:
        return None, KNOWN_UNREADABLE[filename]
    return None, None
