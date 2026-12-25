"""Fetchers for npm, PyPI, Go, RubyGems and crates.io (door 7: the official source only).

Each downloads the exact locked version over HTTPS through the seam and verifies the lockfile's
hash against the downloaded bytes. Nothing here calls a package manager."""

from __future__ import annotations

import base64
import hashlib
import io
import re
import zipfile
from urllib.parse import quote

from assay.jsonguard import loads
from assay.supply_chain.code.api import (
    MATCH,
    MISMATCH,
    UNVERIFIED,
    Download,
    Fetcher,
    FetchError,
    Skip,
    Verification,
    fetch_url,
    register_fetcher,
)
from assay.supply_chain.http import Http
from assay.supply_chain.model import CARGO, GO, NPM, PYPI, RUBYGEMS, Dependency


def _hex_equal(a: str, b: str) -> bool:
    return a.strip().lower() == b.strip().lower()


# ---- npm: registry tarball; `integrity` is sha512-/sha384-/sha256-/sha1- of the tarball

NPM_HOSTS = frozenset({"registry.npmjs.org"})
_SRI = re.compile(r"^(sha512|sha384|sha256|sha1)-([A-Za-z0-9+/=]+)$")
_SRI_ALGO = {"sha512": "sha512", "sha384": "sha384", "sha256": "sha256", "sha1": "sha1"}


def npm_download(dep: Dependency, http: Http) -> Download:
    base = dep.name.rsplit("/", 1)[-1]
    name = quote(dep.name, safe="@/")
    url = f"https://registry.npmjs.org/{name}/-/{quote(base)}-{quote(dep.version)}.tgz"
    return Download(fetch_url(http, url, NPM_HOSTS), "tar", f"{base}-{dep.version}.tgz")


def npm_verify(dep: Dependency, dl: Download) -> Verification:
    if not dep.hash:
        return Verification(UNVERIFIED, "no integrity in the lockfile")
    entries = [m for m in (_SRI.match(x) for x in dep.hash.split()) if m]
    if not entries:
        return Verification(UNVERIFIED, "lockfile hash is not an SRI integrity string")
    best = sorted(entries, key=lambda m: ["sha1", "sha256", "sha384", "sha512"].index(m.group(1)))
    algo, expected = best[-1].group(1), best[-1].group(2)
    actual = base64.b64encode(hashlib.new(_SRI_ALGO[algo], dl.data).digest()).decode()
    return Verification(MATCH if actual == expected else MISMATCH, f"{algo} integrity")


# ---- PyPI: JSON API lists the files; the locked hash is `sha256:<hex>` of one of them

PYPI_API = frozenset({"pypi.org"})
PYPI_FILES = frozenset({"files.pythonhosted.org"})


def _py_sha256(dep: Dependency) -> str | None:
    if dep.hash and dep.hash.lower().startswith("sha256:"):
        return dep.hash.split(":", 1)[1].strip().lower()
    return None


def pypi_download(dep: Dependency, http: Http) -> Download:
    url = f"https://pypi.org/pypi/{quote(dep.name)}/{quote(dep.version)}/json"
    try:
        doc = loads(fetch_url(http, url, PYPI_API))
        files = [f for f in doc["urls"] if isinstance(f, dict) and f.get("url")]
    except (ValueError, KeyError, TypeError) as exc:
        raise FetchError(f"PyPI answered something that is not release metadata: {exc}") from exc
    if not files:
        raise FetchError("PyPI lists no files for this version")
    locked = _py_sha256(dep)
    pick = None
    if locked:
        pick = next(
            (f for f in files if _hex_equal(f.get("digests", {}).get("sha256", ""), locked)), None
        )
    if pick is None:  # no hash, or the registry no longer lists the locked file: take the sdist
        sdists = [f for f in files if f.get("packagetype") == "sdist"]
        pick = (sdists or files)[0]
    filename = pick.get("filename") or pick["url"].rsplit("/", 1)[-1]
    data = fetch_url(http, pick["url"], PYPI_FILES)
    is_zip = filename.endswith((".whl", ".zip", ".egg"))
    return Download(data, "zip" if is_zip else "tar", filename, wheel=filename.endswith(".whl"))


def pypi_verify(dep: Dependency, dl: Download) -> Verification:
    locked = _py_sha256(dep)
    if not locked:
        return Verification(UNVERIFIED, "no sha256 in the lockfile")
    actual = hashlib.sha256(dl.data).hexdigest()
    return Verification(MATCH if actual == locked else MISMATCH, "sha256")


# ---- Go: proxy.golang.org zip; go.sum `h1:` is the dirhash (x/mod sumdb/dirhash Hash1)

GO_HOSTS = frozenset({"proxy.golang.org"})


def go_escape(text: str) -> str:
    """The proxy's case-encoding (x/mod module.EscapePath): `A` becomes `!a`."""
    return "".join("!" + c.lower() if c.isupper() else c for c in text)


def go_download(dep: Dependency, http: Http) -> Download:
    version = dep.version if dep.version.startswith("v") else "v" + dep.version
    url = f"https://proxy.golang.org/{go_escape(dep.name)}/@v/{go_escape(version)}.zip"
    return Download(fetch_url(http, url, GO_HOSTS), "zip", f"{dep.name.rsplit('/', 1)[-1]}.zip")


def dirhash1(files: list[tuple[str, bytes]]) -> str:
    """`h1:` + base64(sha256(summary)); one summary line per file sorted by name:
    `<hex sha256 of the content>  <name>\\n` (golang.org/x/mod/sumdb/dirhash, Hash1)."""
    summary = hashlib.sha256()
    for name, content in sorted(files, key=lambda f: f[0]):
        if "\n" in name:
            raise FetchError("zip entry name contains a newline")
        summary.update(f"{hashlib.sha256(content).hexdigest()}  {name}\n".encode())
    return "h1:" + base64.b64encode(summary.digest()).decode()


def go_verify(dep: Dependency, dl: Download) -> Verification:
    if not dep.hash or not dep.hash.startswith("h1:"):
        return Verification(UNVERIFIED, "no h1: hash in go.sum")
    try:
        with zipfile.ZipFile(io.BytesIO(dl.data)) as zf:
            entries = [(i.filename, zf.read(i)) for i in zf.infolist() if not i.is_dir()]
    except (zipfile.BadZipFile, OSError) as exc:
        raise FetchError(f"the proxy answered a bad zip: {exc}") from exc
    if dirhash1(entries) == dep.hash:
        return Verification(MATCH, "h1 dirhash of the module zip")
    return Verification(MISMATCH, "h1 dirhash of the module zip")


# ---- RubyGems: the .gem; Gemfile.lock CHECKSUMS is the sha256 of the .gem file

RUBYGEMS_HOSTS = frozenset({"rubygems.org", "index.rubygems.org"})
_HEX64 = re.compile(r"^[0-9a-fA-F]{64}$")


def gem_download(dep: Dependency, http: Http) -> Download:
    if dep.hash and re.fullmatch(r"[0-9a-fA-F]{40}", dep.hash):
        raise Skip("gem comes from a git source, not rubygems.org")
    url = f"https://rubygems.org/downloads/{quote(dep.name)}-{quote(dep.version)}.gem"
    return Download(fetch_url(http, url, RUBYGEMS_HOSTS), "gem", f"{dep.name}-{dep.version}.gem")


def gem_verify(dep: Dependency, dl: Download) -> Verification:
    if not dep.hash or not _HEX64.match(dep.hash):
        return Verification(UNVERIFIED, "no CHECKSUMS entry in Gemfile.lock")
    actual = hashlib.sha256(dl.data).hexdigest()
    return Verification(MATCH if _hex_equal(actual, dep.hash) else MISMATCH, "sha256")


# ---- crates.io: the .crate (tar.gz); Cargo.lock `checksum` is its sha256

CRATES_HOSTS = frozenset({"crates.io", "static.crates.io"})


def crate_download(dep: Dependency, http: Http) -> Download:
    url = f"https://crates.io/api/v1/crates/{quote(dep.name)}/{quote(dep.version)}/download"
    return Download(fetch_url(http, url, CRATES_HOSTS), "tar", f"{dep.name}-{dep.version}.crate")


def crate_verify(dep: Dependency, dl: Download) -> Verification:
    if not dep.hash or not _HEX64.match(dep.hash):
        return Verification(UNVERIFIED, "no checksum in Cargo.lock")
    actual = hashlib.sha256(dl.data).hexdigest()
    return Verification(MATCH if _hex_equal(actual, dep.hash) else MISMATCH, "sha256")


for _fetcher in (
    Fetcher(NPM, npm_download, npm_verify),
    Fetcher(PYPI, pypi_download, pypi_verify),
    Fetcher(GO, go_download, go_verify),
    Fetcher(RUBYGEMS, gem_download, gem_verify),
    Fetcher(CARGO, crate_download, crate_verify),
):
    register_fetcher(_fetcher)
