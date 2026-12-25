"""Dart and Flutter (pub): the pub.dev fetcher (door 7) and the `assay-pub-` rule pack (door 3).

`GET https://pub.dev/api/packages/<name>` lists every version with `archive_url` and
`archive_sha256`; the archive is a tar.gz. `pubspec.lock` records the same sha256 for hosted
packages, so the download is checked against it. A git dependency (the lockfile holds a 40-hex
`resolved-ref`, not a sha256) is not on pub.dev and is a `Skip`."""

from __future__ import annotations

import hashlib
import re
from urllib.parse import quote, urlsplit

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
from assay.supply_chain.code.rules import FileRule, Hit, register_rules
from assay.supply_chain.http import Http
from assay.supply_chain.model import PUB, Dependency

PUB_API = frozenset({"pub.dev"})
PUB_ARCHIVES = frozenset({"pub.dev", "storage.googleapis.com"})
_SHA256 = re.compile(r"^[0-9a-fA-F]{64}$")
_SHA40 = re.compile(r"^[0-9a-fA-F]{40}$")


def pub_download(dep: Dependency, http: Http) -> Download:
    if dep.hash and _SHA40.match(dep.hash):
        raise Skip("pub git dependency: not hosted on pub.dev")
    url = f"https://pub.dev/api/packages/{quote(dep.name)}"
    try:
        versions = loads(fetch_url(http, url, PUB_API))["versions"]
        entry = next(v for v in versions if isinstance(v, dict) and v.get("version") == dep.version)
        archive = str(entry["archive_url"])
    except StopIteration as exc:
        raise FetchError(f"pub.dev does not list version {dep.version}") from exc
    except (ValueError, KeyError, TypeError) as exc:
        raise FetchError(f"pub.dev answered something that is not package metadata: {exc}") from exc
    if urlsplit(archive).hostname == "storage.googleapis.com" and not urlsplit(
        archive
    ).path.startswith("/pub-packages/"):
        raise FetchError("archive_url is not in the pub-packages bucket")
    data = fetch_url(http, archive, PUB_ARCHIVES)
    return Download(data, "tar", f"{dep.name}-{dep.version}.tar.gz")


def pub_verify(dep: Dependency, dl: Download) -> Verification:
    if not dep.hash or not _SHA256.match(dep.hash):
        return Verification(UNVERIFIED, "no sha256 in pubspec.lock")
    actual = hashlib.sha256(dl.data).hexdigest()
    return Verification(MATCH if actual == dep.hash.lower() else MISMATCH, "sha256")


register_fetcher(Fetcher(PUB, pub_download, pub_verify))


# ---- rule data

_DART_IO = re.compile(r"""import\s+['"]dart:io['"]""")
_PROCESS = re.compile(r"\bProcess\.(?:run|start|runSync)\s*\(")
_NET = re.compile(
    r"\bHttpClient\s*\(|package:http/|package:dio/|\bSocket\.connect\b|\bWebSocket\.connect\b|"
    r"\bcurl\b|\bwget\b|\bhttpClient\.(?:get|post|getUrl|postUrl)\b"
)
_SHELL_EXEC = re.compile(
    r"""Process\.(?:run|start|runSync)\s*\(\s*['"](?:sh|bash|zsh|cmd|powershell|pwsh|curl|wget)['"]|"""
    r"""\bchmod\b|\|\s*(?:ba)?sh\b"""
)
_SECRET = re.compile(
    r"\.ssh\b|\.aws\b|\.gnupg\b|\.netrc\b|\.npmrc\b|\bid_(?:rsa|ed25519)\b|"
    r"\bsecurity\s+(?:find|dump)-|Library/Keychains|\.config/gcloud|\.kube/config"
)
_ENV_HOME = re.compile(
    r"Platform\.environment\[\s*['\"](?:HOME|USERPROFILE)['\"]|\bhomeDirectory\b"
)


def _hook(path: str) -> bool:
    return path.endswith(".dart") and ("/" + path).find("/hook/") >= 0


def _dart_code(path: str) -> bool:
    return path.endswith(".dart") and not path.startswith(("test/", "example/"))


def _line_of(text: str, pos: int) -> int:
    return text.count("\n", 0, pos) + 1


def _hit(text: str, m: re.Match[str], message: str) -> Hit:
    line = _line_of(text, m.start())
    return Hit(line, message, text.splitlines()[line - 1][:300])


def check_pub_hook(path: str, content: bytes, wheel: bool) -> list[Hit]:
    text = content.decode("utf-8", "replace")
    proc, net = _PROCESS.search(text), _NET.search(text)
    if proc and net:
        return [_hit(text, proc, "build hook reaches the network and starts a process")]
    return []


def check_pub_process_network(path: str, content: bytes, wheel: bool) -> list[Hit]:
    text = content.decode("utf-8", "replace")
    if not _DART_IO.search(text):
        return []
    proc, net, run = _PROCESS.search(text), _NET.search(text), _SHELL_EXEC.search(text)
    if proc and net and run:
        return [_hit(text, proc, "Process.run with network access and a shell or chmod")]
    return []


def check_pub_secret_read(path: str, content: bytes, wheel: bool) -> list[Hit]:
    text = content.decode("utf-8", "replace")
    if not _DART_IO.search(text):
        return []
    secret, net = _SECRET.search(text), _NET.search(text)
    if secret and net and _ENV_HOME.search(text):
        return [
            _hit(text, secret, "reads credential files from the home directory and uses network")
        ]
    return []


register_rules(
    [PUB],
    [
        FileRule("assay-pub-build-hook-network-exec", _hook, check_pub_hook),
        FileRule("assay-pub-process-network-exec", _dart_code, check_pub_process_network),
        FileRule("assay-pub-secret-read-network", _dart_code, check_pub_secret_read),
    ],
)
