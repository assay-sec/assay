"""NuGet: the `.nupkg` fetcher and the NuGet rule pack (doors 3, 4 and 7).

Fetcher. The v3 flat container (`PackageBaseAddress/3.0.0` in the service index
`https://api.nuget.org/v3/index.json`) serves
`https://api.nuget.org/v3-flatcontainer/<id-lower>/<version-lower>/<id-lower>.<version-lower>.nupkg`.
`packages.lock.json` `contentHash` is the base64 of the SHA-512 of that file's bytes (the value
nuget.org publishes as `packageHash` in the catalog and NuGet stores in `.nupkg.sha512`). A
`.nupkg` is a zip. It is a binary distribution, so `Download.wheel` is set: compiled assemblies
are expected and the generic binary rule stays quiet.

Rules (`assay-nuget-*`), on MSBuild files in `build/`, `buildTransitive/` and
`buildMultiTargeting/` (imported automatically by every project that references the package) and
on `tools/*.ps1`: network AND execution, credentials AND network, encoded PowerShell. And a note
for a native executable where a NuGet package should not carry one. Signals are medium like all
code signals (criterion 17); the "note" ones say so in the message."""

from __future__ import annotations

import base64
import hashlib
import re
from urllib.parse import quote

from assay.supply_chain.code.api import (
    MATCH,
    MISMATCH,
    UNVERIFIED,
    Download,
    Fetcher,
    Verification,
    fetch_url,
    register_fetcher,
)
from assay.supply_chain.code.rules import (
    EXCERPT_CHARS,
    FileRule,
    Hit,
    binary_kind,
    register_rules,
)
from assay.supply_chain.http import Http
from assay.supply_chain.model import NUGET, Dependency

NUGET_HOSTS = frozenset({"api.nuget.org"})


def nuget_download(dep: Dependency, http: Http) -> Download:
    ident = quote(dep.name.lower(), safe="")
    version = quote(dep.version.split("+", 1)[0].lower(), safe="")
    base = "https://api.nuget.org/v3-flatcontainer"
    url = f"{base}/{ident}/{version}/{ident}.{version}.nupkg"
    return Download(
        fetch_url(http, url, NUGET_HOSTS), "zip", f"{ident}.{version}.nupkg", wheel=True
    )


def nuget_verify(dep: Dependency, dl: Download) -> Verification:
    if not dep.hash:
        return Verification(UNVERIFIED, "no contentHash in packages.lock.json")
    actual = base64.b64encode(hashlib.sha512(dl.data).digest()).decode()
    return Verification(MATCH if actual == dep.hash.strip() else MISMATCH, "sha512 contentHash")


register_fetcher(Fetcher(NUGET, nuget_download, nuget_verify))


# ---- rule data

NET = re.compile(
    r"<DownloadFile\b|\b(?:curl|wget|Invoke-WebRequest|Invoke-RestMethod|iwr|bitsadmin)\b"
    r"|\b(?:DownloadString|DownloadFile|DownloadData)\b|\bcertutil\b[^\n]*-urlcache"
    r"|\bNet\.WebClient\b|\bHttpClient\b",
    re.I,
)
EXEC = re.compile(
    r"<Exec\b|<UsingTask\b[^>]*TaskFactory\s*=\s*[\"'](?:Roslyn)?CodeTaskFactory"
    r"|\bInvoke-Expression\b|\biex\b|\bStart-Process\b|\bProcess\.Start\b|\bInvoke-Command\b",
    re.I,
)
SECRET = re.compile(
    r"\.ssh\b|\.aws\b|\.npmrc|\.git-credentials|id_rsa|NuGet\.Config|\bGITHUB_TOKEN\b"
    r"|\bNUGET_API_KEY\b|GetEnvironmentVariables\s*\(|\bprintenv\b|\bGet-ChildItem\s+env:"
    r"|\$env:\w*(?:TOKEN|SECRET|KEY|PASSWORD)|\b[A-Z_]*(?:_TOKEN|_SECRET|_PASSWORD)\b",
)
ENCODED = re.compile(
    r"-(?:EncodedCommand|enc|ec)\s+[\"']?[A-Za-z0-9+/=]{16,}"
    r"|FromBase64String\s*\([^)]*\)[^\n]{0,200}\b(?:iex|Invoke-Expression)\b"
    r"|\b(?:iex|Invoke-Expression)\b[^\n]{0,200}FromBase64String",
    re.I,
)
BUILD_DIRS = frozenset({"build", "buildtransitive", "buildmultitargeting"})


def _parts(path: str) -> list[str]:
    return path.lower().split("/")


def is_msbuild_file(path: str) -> bool:
    p = _parts(path)
    return p[-1].endswith((".targets", ".props")) and len(p) > 1 and p[0] in BUILD_DIRS


def is_install_script(path: str) -> bool:
    p = _parts(path)
    return len(p) > 1 and p[0] == "tools" and p[-1].endswith((".ps1", ".psm1"))


def is_scripted(path: str) -> bool:
    return is_msbuild_file(path) or is_install_script(path)


def _line_of(lines: list[str], pattern: re.Pattern[str]) -> tuple[int, str]:
    for i, line in enumerate(lines):
        if pattern.search(line):
            return i + 1, line.strip()[:EXCERPT_CHARS]
    return 1, ""


def check_download_exec(path: str, content: bytes, wheel: bool) -> list[Hit]:
    text = content.decode("utf-8", errors="replace")
    if NET.search(text) and EXEC.search(text):
        line, ex = _line_of(text.splitlines(), EXEC)
        return [Hit(line, "build or install script downloads and executes code", ex)]
    return []


def check_secret_read(path: str, content: bytes, wheel: bool) -> list[Hit]:
    text = content.decode("utf-8", errors="replace")
    if NET.search(text) and SECRET.search(text):
        line, ex = _line_of(text.splitlines(), SECRET)
        return [Hit(line, "build or install script reads credentials and has network access", ex)]
    return []


def check_encoded(path: str, content: bytes, wheel: bool) -> list[Hit]:
    for i, line in enumerate(content.decode("utf-8", errors="replace").splitlines()):
        if ENCODED.search(line):
            message = "PowerShell encoded command or base64 payload run as code"
            return [Hit(i + 1, message, line.strip()[:EXCERPT_CHARS])]
    return []


BINARY_EXTENSIONS = frozenset({"dll", "exe", "so", "dylib", "node", "winmd"})
MANAGED_DIRS = frozenset({"lib", "ref", "content", "contentfiles", "analyzers"})
NATIVE_DIRS = frozenset({"runtimes", "tools", "build", "buildtransitive", "buildmultitargeting"})


def check_unexpected_binary(path: str, content: bytes, wheel: bool) -> list[Hit]:
    kind = binary_kind(content[:4096])
    if kind is None:
        return []
    parts = _parts(path)
    ext = parts[-1].rsplit(".", 1)[-1] if "." in parts[-1] else ""
    top = parts[0]
    if ext not in BINARY_EXTENSIONS:
        return [Hit(None, f"note: {kind} executable disguised with the extension .{ext or 'none'}")]
    if kind != "PE" and top not in NATIVE_DIRS:
        return [Hit(None, f"note: {kind} native binary outside runtimes/ in a NuGet package")]
    if ext == "exe" and top in MANAGED_DIRS:
        return [Hit(None, f"note: executable in {top}/, where NuGet expects libraries only")]
    return []


register_rules(
    [NUGET],
    [
        FileRule("assay-nuget-script-download-exec", is_scripted, check_download_exec),
        FileRule("assay-nuget-script-secret-read", is_scripted, check_secret_read),
        FileRule("assay-nuget-powershell-encoded", is_scripted, check_encoded),
        FileRule("assay-nuget-unexpected-binary", lambda p: True, check_unexpected_binary),
    ],
)
