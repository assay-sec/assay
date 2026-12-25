"""Apple ecosystems: Swift Package Manager and CocoaPods (door 7 fetchers, door 3 rule packs).

SwiftPM: `Package.resolved` gives the repository URL and the pinned commit. For github.com the
archive at that commit comes from `codeload.github.com/<owner>/<repo>/tar.gz/<sha>`. GitHub
writes the commit id into the tar's pax global header (`comment=<sha>`, what
`git get-tar-commit-id` reads), so the archive is checked against the lockfile revision itself.
Any other host is a `Skip`: only the official GitHub archive endpoint is used.

CocoaPods: the podspec for the locked version comes from the trunk CDN
(`cdn.cocoapods.org/Specs/<a>/<b>/<c>/<Pod>/<version>/<Pod>.podspec.json`, where `a/b/c` are the
first three hex digits of md5(<Pod>); `prefix_lengths: [1, 1, 1]` in `CocoaPods-version.yml`).
`SPEC CHECKSUMS` in `Podfile.lock` is the sha1 of that file's bytes. Its `source` (a github.com
git tag or commit, or an https archive) is downloaded; the CDN podspec is added to the extracted
tree as `__cdn__/cdn.podspec.json`, because `prepare_command` and `script_phases` live there.

Rules are prefixed `assay-swift-` and `assay-pods-`; each needs a combination (network AND exec,
or a credential path in an install-time script), never a single API use."""

from __future__ import annotations

import hashlib
import io
import ipaddress
import re
import tarfile
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import quote, urlsplit

from assay.jsonguard import loads
from assay.supply_chain.code.api import (
    EXTRACTORS,
    MATCH,
    MISMATCH,
    UNVERIFIED,
    Download,
    Fetcher,
    FetchError,
    Skip,
    Verification,
    fetch_url,
    register_extractor,
    register_fetcher,
)
from assay.supply_chain.code.extract import ExtractError
from assay.supply_chain.code.rules import FileRule, Hit, register_rules
from assay.supply_chain.http import Http
from assay.supply_chain.model import COCOAPODS, SWIFT, Dependency

CODELOAD = frozenset({"codeload.github.com"})
# the trunk CDN answers a podspec with a redirect to its own folder of jsDelivr
COCOAPODS_CDN = frozenset({"cdn.cocoapods.org", "cdn.jsdelivr.net/cocoa/"})
_SHA40 = re.compile(r"^[0-9a-fA-F]{40}$")
_GITHUB_NAME = re.compile(r"^github\.com/([\w.-]+)/([\w.-]+)$", re.I)
_GITHUB_GIT = re.compile(
    r"^(?:https://|git@|ssh://git@)github\.com[/:]([\w.-]+)/([\w.-]+?)(?:\.git)?/?$"
)


def _archive_hosts(url: str) -> frozenset[str]:
    """The source host, plus codeload.github.com for github.com (archive URLs redirect there)."""
    host = urlsplit(url).hostname or ""
    return frozenset({host}) | CODELOAD if host == "github.com" else frozenset({host})


def _not_found(exc: FetchError) -> bool:
    return "HTTP 404" in str(exc)


def _codeload(http: Http, owner: str, repo: str, ref: str) -> bytes:
    url = f"https://codeload.github.com/{quote(owner)}/{quote(repo)}/tar.gz/{quote(ref, safe='/')}"
    return fetch_url(http, url, CODELOAD)


# ---- SwiftPM


def swift_download(dep: Dependency, http: Http) -> Download:
    m = _GITHUB_NAME.match(dep.name)
    if not m:
        host = dep.name.split("/", 1)[0]
        raise Skip(f"SwiftPM dependency hosted on {host}: only github.com archives are downloaded")
    owner, repo = m.group(1), m.group(2)
    filename = f"{repo}-{dep.version}.tar.gz"
    if dep.hash and _SHA40.match(dep.hash):
        return Download(_codeload(http, owner, repo, dep.hash.lower()), "tar", filename)
    # no revision in Package.resolved: the tag is the only handle (and it is not a pin)
    last: FetchError | None = None
    for tag in (dep.version, "v" + dep.version):
        try:
            return Download(_codeload(http, owner, repo, f"refs/tags/{tag}"), "tar", filename)
        except FetchError as exc:
            if not _not_found(exc):
                raise
            last = exc
    raise last or FetchError("no tag found")


def _tar_commit(data: bytes) -> str | None:
    """The commit id GitHub writes in the archive's pax global header, when present."""
    try:
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:*") as tar:
            comment = (tar.pax_headers.get("comment") or "").strip()
    except (tarfile.TarError, EOFError, OSError):
        return None
    return comment.lower() if _SHA40.match(comment) else None


def swift_verify(dep: Dependency, dl: Download) -> Verification:
    if not dep.hash or not _SHA40.match(dep.hash):
        return Verification(UNVERIFIED, "Package.resolved has no revision: a tag is not a pin")
    inside = _tar_commit(dl.data)
    if inside is None:
        return Verification(MATCH, "revision-pinned: fetched by the locked commit")
    if inside == dep.hash.lower():
        return Verification(MATCH, "revision-pinned: the archive's commit equals the lockfile's")
    return Verification(MISMATCH, f"the archive is commit {inside}, not the locked revision")


# ---- CocoaPods


@dataclass(frozen=True)
class PodDownload(Download):
    podspec_sha1: str = ""
    archive_check: str = ""  # "", "match" or "mismatch": the source's own sha256 or sha1


def pod_spec_url(name: str, version: str) -> str:
    a, b, c = hashlib.md5(name.encode(), usedforsecurity=False).hexdigest()[:3]
    return (
        f"https://cdn.cocoapods.org/Specs/{a}/{b}/{c}/{quote(name)}/{quote(version)}/"
        f"{quote(name)}.podspec.json"
    )


def _public_https_host(url: str) -> bool:
    parts = urlsplit(url)
    host = parts.hostname or ""
    if parts.scheme != "https" or not host or host == "localhost" or host.endswith(".local"):
        return False
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return True
    return False  # a raw IP address is never an official source


def _template(text: str, version: str) -> str | None:
    out = re.sub(r"#\{\s*\w+\.version\s*\}", version, text)
    return None if "#{" in out else out


def _archive_format(url: str, kind: str | None) -> str | None:
    tail = (kind or "").lower() or urlsplit(url).path.lower()
    if tail.endswith(".zip") or tail == "zip":
        return "zip"
    if tail.endswith((".tar.gz", ".tgz", ".tar")) or tail in ("tgz", "tar"):
        return "tar"
    return None


def pod_download(dep: Dependency, http: Http) -> PodDownload:
    try:
        spec_bytes = fetch_url(http, pod_spec_url(dep.name, dep.version), COCOAPODS_CDN)
    except FetchError as exc:
        if _not_found(exc):
            raise Skip("podspec is not in the CocoaPods trunk (external source)") from exc
        raise
    try:
        source = loads(spec_bytes)["source"]
    except (ValueError, KeyError, TypeError) as exc:
        raise FetchError(f"the CDN answered something that is not a podspec: {exc}") from exc
    if not isinstance(source, dict):
        raise FetchError("podspec source is not an object")
    archive_check = ""
    if "git" in source:
        m = _GITHUB_GIT.match(str(source["git"]).strip())
        if not m:
            raise Skip(f"pod source is not a github.com repository: {str(source['git'])[:80]}")
        ref = source.get("commit")
        if not ref and source.get("tag"):
            tag = _template(str(source["tag"]), dep.version)
            if tag is None:
                raise Skip("pod source tag is a template Assay cannot resolve")
            ref = f"refs/tags/{tag}"
        if not ref:
            raise Skip("pod source git has no tag or commit (a branch is not a pin)")
        data = _codeload(http, m.group(1), m.group(2), str(ref))
        fmt = "tar"
    elif "http" in source:
        url = _template(str(source["http"]), dep.version)
        if url is None:
            raise Skip("pod source URL is a template Assay cannot resolve")
        found = _archive_format(url, source.get("type"))
        if found is None:
            raise Skip("pod source archive is not a zip or tar")
        if not _public_https_host(url):
            raise Skip("pod source is not served over https from a named host")
        data = fetch_url(http, url, _archive_hosts(url))
        fmt = found
        if source.get("sha256"):
            same = hashlib.sha256(data).hexdigest() == str(source["sha256"]).lower()
            archive_check = "match" if same else "mismatch"
        elif source.get("sha1"):
            same = (
                hashlib.sha1(data, usedforsecurity=False).hexdigest() == str(source["sha1"]).lower()
            )
            archive_check = "match" if same else "mismatch"
    else:
        raise Skip("pod source is not git or http (svn, hg)")
    sha1 = hashlib.sha1(spec_bytes, usedforsecurity=False).hexdigest()
    packed = _pack_pod(spec_bytes, fmt, data)
    return PodDownload(packed, "cocoapods", f"{dep.name}-{dep.version}", False, sha1, archive_check)


def pod_verify(dep: Dependency, dl: Download) -> Verification:
    if not isinstance(dl, PodDownload):
        return Verification(UNVERIFIED, "no podspec checksum was computed")
    if dl.archive_check == "mismatch":
        return Verification(MISMATCH, "the source archive differs from the sha in the podspec")
    if not dep.hash or not _SHA40.match(dep.hash):
        return Verification(UNVERIFIED, "no SPEC CHECKSUMS entry in Podfile.lock")
    if dl.podspec_sha1 == dep.hash.lower():
        return Verification(MATCH, "sha1 of the podspec JSON equals SPEC CHECKSUMS")
    return Verification(MISMATCH, "sha1 of the podspec JSON differs from SPEC CHECKSUMS")


# The container the "cocoapods" extractor reads: [8-byte podspec length][podspec][1-byte format
# length][format][archive]. The CDN podspec travels with the source archive, and the archive still
# goes through the safe extractor of its own format (door 4).
def _pack_pod(spec: bytes, fmt: str, archive: bytes) -> bytes:
    f = fmt.encode()
    return len(spec).to_bytes(8, "big") + spec + bytes([len(f)]) + f + archive


def extract_pod(data: bytes, dest: Path) -> None:
    try:
        n = int.from_bytes(data[:8], "big")
        spec = data[8 : 8 + n]
        flen = data[8 + n]
        fmt = data[9 + n : 9 + n + flen].decode()
        archive = data[9 + n + flen :]
        inner = EXTRACTORS[fmt]
    except (IndexError, KeyError, UnicodeDecodeError) as exc:
        raise ExtractError("corrupt CocoaPods download container") from exc
    inner(archive, dest)
    (dest / "__cdn__").mkdir(exist_ok=True)
    (dest / "__cdn__" / "cdn.podspec.json").write_bytes(spec)


register_extractor("cocoapods", extract_pod)
register_fetcher(Fetcher(SWIFT, swift_download, swift_verify))
register_fetcher(Fetcher(COCOAPODS, pod_download, pod_verify))


# ---- rule data

_NET = re.compile(
    r"\bURLSession\b|\bURLRequest\b|\bNWConnection\b|\bData\s*\(\s*contentsOf\s*:\s*URL|"
    r"\b(?:curl|wget|ncat?|scp|sftp|tftp)\b|Invoke-WebRequest|\burllib\b",
    re.I,
)
_EXEC = re.compile(
    r"\bProcess\s*\(\s*\)|\bexecutableURL\b|\blaunchPath\b|/bin/(?:ba|z)?sh\b|\bchmod\b|"
    r"\bposix_spawn\b|\bsystem\s*\(|\|\s*(?:ba|z)?sh\b|\bsh\s+-c\b|\bbash\b|\beval\b|\bosascript\b"
)
_SECRET = re.compile(
    r"(?:~|\$HOME|\$\{HOME\}|NSHomeDirectory\(\)|homeDirectoryForCurrentUser)"
    r"[^\n]{0,40}\.(?:ssh|aws|gnupg|kube|netrc|npmrc)\b|"
    r"\.aws/credentials|\bid_(?:rsa|ed25519|ecdsa)\b|"
    r"\bsecurity\s+(?:find|dump|export)-[a-z-]+|\b(?:login|System)\.keychain\b|"
    r"\bSecItemCopyMatching\b|Library/Keychains"
)
_UNSAFE_FLAG = re.compile(
    r"\"(?:-Xlinker|-Xclang|-Xfrontend|-plugin-path|-load-plugin-(?:library|executable)|"
    r"-fplugin\S*|-sectcreate|-dylib_file|-rpath)\"|\"-[FIL]\s*(?:/|~|\$)"
)
_PLUGIN_DECL = re.compile(r"\.plugin\s*\(|\.buildTool\b|prebuildCommand|\.command\s*\(")
# an install-time script in a podspec or Podfile
_SCRIPT_KEYS = re.compile(
    r"prepare_command|script_phases?|:script\b|\bscript\s*[:=]|pre_install|post_install|"
    r"post_integrate|\bsystem\s*\(|%x[\[({]|`"
)
_WINDOW = 4000


def _swift_manifest(path: str) -> bool:
    base = path.rsplit("/", 1)[-1]
    return base == "Package.swift" or bool(re.fullmatch(r"Package@swift-[\d.]+\.swift", base))


def _swift_plugin_source(path: str) -> bool:
    return path.endswith(".swift") and "/Plugins/" in "/" + path


def _swift_plugin_file(path: str) -> bool:
    return _swift_manifest(path) or _swift_plugin_source(path)


def _line_of(text: str, pos: int) -> int:
    return text.count("\n", 0, pos) + 1


def _line_text(text: str, line: int) -> str:
    lines = text.splitlines()
    return lines[line - 1][:300] if 0 < line <= len(lines) else ""


def _is_plugin_context(path: str, text: str) -> bool:
    """A manifest counts only when it declares a plugin; a plugin source always counts."""
    return _swift_plugin_source(path) or bool(_PLUGIN_DECL.search(text))


def check_swift_plugin_net_exec(path: str, content: bytes, wheel: bool) -> list[Hit]:
    text = content.decode("utf-8", "replace")
    if not _is_plugin_context(path, text):
        return []
    net = _NET.search(text)
    if net and _EXEC.search(text):
        line = _line_of(text, net.start())
        return [
            Hit(
                line,
                "SwiftPM plugin reaches the network and runs a process or shell",
                _line_text(text, line),
            )
        ]
    return []


def check_swift_plugin_secret_read(path: str, content: bytes, wheel: bool) -> list[Hit]:
    text = content.decode("utf-8", "replace")
    if not _is_plugin_context(path, text):
        return []
    secret = _SECRET.search(text)
    if secret:
        line = _line_of(text, secret.start())
        return [
            Hit(line, "SwiftPM plugin reads credential or keychain data", _line_text(text, line))
        ]
    return []


def check_swift_unsafe_flags(path: str, content: bytes, wheel: bool) -> list[Hit]:
    text = content.decode("utf-8", "replace")
    for m in re.finditer(r"unsafeFlags\s*\(([^)]*)\)", text, re.S):
        flag = _UNSAFE_FLAG.search(m.group(1))
        if flag:
            line = _line_of(text, m.start())
            return [
                Hit(
                    line,
                    f"unsafeFlags passes a linker or compiler-plugin option ({flag.group(0)[:30]})",
                    _line_text(text, line),
                )
            ]
    return []


def _vendored_binary(path: str) -> bool:
    if path.endswith(".xcframework/Info.plist"):  # one signal per xcframework, not per file
        return True
    return path.endswith((".a", ".dylib")) and ".xcframework/" not in path


def check_vendored(path: str, content: bytes, wheel: bool) -> list[Hit]:
    kind = "xcframework" if path.endswith("Info.plist") else path.rsplit(".", 1)[-1]
    return [Hit(None, f"vendored prebuilt binary ({kind}) in a source package", "")]


def _is_podspec(path: str) -> bool:
    return path.endswith((".podspec", ".podspec.json")) or path.rsplit("/", 1)[-1] == "Podfile"


def _json_scripts(text: str) -> list[str] | None:
    try:
        doc = loads(text)
    except ValueError:
        return None
    out: list[str] = []

    def walk(node: object) -> None:
        if isinstance(node, dict):
            for key, val in node.items():
                if key == "prepare_command" and isinstance(val, str):
                    out.append(val)
                elif key == "script_phases":
                    for phase in val if isinstance(val, list) else [val]:
                        if isinstance(phase, dict) and isinstance(phase.get("script"), str):
                            out.append(phase["script"])
                else:
                    walk(val)
        elif isinstance(node, list):
            for item in node:
                walk(item)

    walk(doc)
    return out


def _script_regions(path: str, text: str) -> list[tuple[int, str]]:
    """(first line, script text) of every install-time script in a podspec or Podfile."""
    if path.endswith(".json"):
        scripts = _json_scripts(text)
        if scripts is not None:
            return [(1, s) for s in scripts]
    return [
        (_line_of(text, m.start()), text[m.start() : m.start() + _WINDOW])
        for m in _SCRIPT_KEYS.finditer(text)
    ]


def check_pods_download_exec(path: str, content: bytes, wheel: bool) -> list[Hit]:
    for line, region in _script_regions(path, content.decode("utf-8", "replace")):
        if _NET.search(region) and _EXEC.search(region):
            return [
                Hit(
                    line,
                    "podspec or Podfile script downloads from the network and executes",
                    region.strip()[:300],
                )
            ]
    return []


def check_pods_secret_read(path: str, content: bytes, wheel: bool) -> list[Hit]:
    for line, region in _script_regions(path, content.decode("utf-8", "replace")):
        m = _SECRET.search(region)
        if m:
            return [
                Hit(
                    line,
                    "podspec or Podfile script reads ~/.ssh, ~/.aws or keychain data",
                    region[max(0, m.start() - 80) : m.end() + 120].strip()[:300],
                )
            ]
    return []


register_rules(
    [SWIFT],
    [
        FileRule(
            "assay-swift-plugin-network-exec", _swift_plugin_file, check_swift_plugin_net_exec
        ),
        FileRule(
            "assay-swift-plugin-secret-read", _swift_plugin_file, check_swift_plugin_secret_read
        ),
        FileRule("assay-swift-unsafe-flags", _swift_manifest, check_swift_unsafe_flags),
    ],
)
register_rules(
    [SWIFT, COCOAPODS],
    [
        FileRule(
            "assay-swift-vendored-binary", _vendored_binary, check_vendored, wants_content=False
        )
    ],
)
register_rules(
    [COCOAPODS],
    [
        FileRule("assay-pods-script-download-exec", _is_podspec, check_pods_download_exec),
        FileRule("assay-pods-script-secret-read", _is_podspec, check_pods_secret_read),
    ],
)
