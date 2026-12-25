"""Android and JVM packages (Gradle and Maven): the sources jar fetcher and the `assay-jvm-` rules.

URL layouts (checked with HEAD requests on 2026-11-19, HTTP 200):

* Maven Central: `https://repo1.maven.org/maven2/<group, dots as slashes>/<artifact>/<version>/
  <artifact>-<version>-sources.jar` (e.g. `junit/junit/4.13.2/junit-4.13.2-sources.jar`).
* Google Maven: `https://dl.google.com/dl/android/maven2/<same path>` (e.g.
  `androidx/core/core/1.12.0/core-1.12.0-sources.jar`).

Maven Central is tried first, Google Maven on a 404. No sources jar on either: `Skip`
(criterion 15a). The lockfile hash, when `gradle/verification-metadata.xml` records one, is the
sha256 of the sources jar."""

from __future__ import annotations

import hashlib
import re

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
from assay.supply_chain.model import MAVEN, Dependency

CENTRAL = "https://repo1.maven.org/maven2"
GOOGLE = "https://dl.google.com/dl/android/maven2"
HOSTS = frozenset({"repo1.maven.org", "dl.google.com"})
_SAFE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.+-]*$")
_HEX64 = re.compile(r"^[0-9a-fA-F]{64}$")
NO_SOURCES = "compiled: source not available"


def sources_path(dep: Dependency) -> tuple[str, str]:
    group, _, artifact = dep.name.partition(":")
    if not artifact or not all(_SAFE.match(p) for p in (*group.split("."), artifact, dep.version)):
        raise FetchError(f"not a Maven coordinate: {dep.name}:{dep.version}"[:120])
    filename = f"{artifact}-{dep.version}-sources.jar"
    return f"{group.replace('.', '/')}/{artifact}/{dep.version}/{filename}", filename


def maven_download(dep: Dependency, http: Http) -> Download:
    path, filename = sources_path(dep)
    for base in (CENTRAL, GOOGLE):
        try:
            return Download(fetch_url(http, f"{base}/{path}", HOSTS), "zip", filename)
        except FetchError as exc:
            if "HTTP 404" not in str(exc):
                raise
    raise Skip(NO_SOURCES)


def maven_verify(dep: Dependency, dl: Download) -> Verification:
    if not dep.hash or not _HEX64.match(dep.hash):
        return Verification(UNVERIFIED, "no sources-jar sha256 in gradle/verification-metadata.xml")
    ok = hashlib.sha256(dl.data).hexdigest() == dep.hash.lower()
    return Verification(MATCH if ok else MISMATCH, "sha256 of the sources jar")


register_fetcher(Fetcher(MAVEN, maven_download, maven_verify))


# ---- rules (door 3): combinations only, never a single API use

_SOURCE = (".java", ".kt", ".kts", ".groovy", ".scala", ".gradle")
_GRADLE_SCRIPT = (".gradle", ".gradle.kts")

NETWORK = re.compile(
    r"\bnew\s+URL\s*\(|\.openStream\s*\(|\bHttpURLConnection\b|\bHttpsURLConnection\b"
    r"|\bjava\.net\.http\b|\bHttpClient\b|\bOkHttpClient\b|\.openConnection\s*\(|\bURI\.create\s*\("
)
EXEC = re.compile(
    r"\bRuntime\s*\.\s*getRuntime\s*\(\s*\)\s*\.\s*exec\s*\(|\bnew\s+ProcessBuilder\b"
)
REMOTE_URL = re.compile(r"""["']https?://""")
REMOTE_LOADER = re.compile(r"\bURLClassLoader\b")
DEFINE_CLASS = re.compile(r"\bdefineClass\s*\(")
B64 = re.compile(
    r"\bBase64\s*\.\s*(?:getDecoder|getMimeDecoder|getUrlDecoder|decode)\b"
    r"|\bparseBase64Binary\b|\bdecodeBase64\b|\bBase64\.decode\s*\("
)
SCRIPT_NETWORK = re.compile(
    r"\bURL\s*\(|\.toURL\s*\(|\.openStream\s*\(|\bdownload\w*\s*\(|\bHttpURLConnection\b"
    r"|\bcurl\b|\bwget\b|\bResources\.text\b|\buri\s*\(\s*[\"']https?://"
)
SCRIPT_EXEC = re.compile(
    r"\bexec\s*[{(]|\bcommandLine\b|\.execute\s*\(|\bRuntime\s*\.\s*getRuntime\b"
    r"|\bProcessBuilder\b|\bproject\.exec\b|\btype\s*[:=]\s*Exec\b|\bregister<Exec>"
)


def _is_source(path: str) -> bool:
    return path.endswith(_SOURCE)


def _strip(text: str) -> list[str]:
    """Lines without block comments and whole-line `//` comments (a `//` inside a URL stays)."""
    text = re.sub(r"/\*.*?\*/", lambda m: "\n" * m.group(0).count("\n"), text, flags=re.S)
    return [("" if ln.lstrip().startswith("//") else ln) for ln in text.splitlines()]


def _first(pattern: re.Pattern[str], lines: list[str]) -> int | None:
    for i, ln in enumerate(lines):
        if pattern.search(ln):
            return i
    return None


def _combo(
    lines: list[str],
    anchor: re.Pattern[str],
    needs: tuple[re.Pattern[str], ...],
    message: str,
) -> list[Hit]:
    at = _first(anchor, lines)
    if at is None or any(_first(n, lines) is None for n in needs):
        return []
    return [Hit(at + 1, message, lines[at].strip()[:300])]


def check_download_exec(path: str, content: bytes, wheel: bool) -> list[Hit]:
    lines = _strip(content.decode("utf-8", errors="replace"))
    return _combo(
        lines, EXEC, (NETWORK,), "network access and process execution in the same source file"
    )


def check_remote_classloader(path: str, content: bytes, wheel: bool) -> list[Hit]:
    lines = _strip(content.decode("utf-8", errors="replace"))
    if _first(NETWORK, lines) is None and _first(REMOTE_URL, lines) is None:
        return []
    return _combo(lines, REMOTE_LOADER, (), "URLClassLoader in a file that reaches the network")


def check_define_class(path: str, content: bytes, wheel: bool) -> list[Hit]:
    lines = _strip(content.decode("utf-8", errors="replace"))
    return _combo(lines, DEFINE_CLASS, (B64,), "base64-decoded bytes and defineClass in one file")


def check_gradle_script(path: str, content: bytes, wheel: bool) -> list[Hit]:
    lines = _strip(content.decode("utf-8", errors="replace"))
    return _combo(
        lines,
        SCRIPT_EXEC,
        (SCRIPT_NETWORK,),
        "Gradle script that uses the network and runs a command",
    )


register_rules(
    [MAVEN],
    [
        FileRule("assay-jvm-download-exec", _is_source, check_download_exec),
        FileRule("assay-jvm-remote-classloader", _is_source, check_remote_classloader),
        FileRule("assay-jvm-define-class-decoded", _is_source, check_define_class),
        FileRule(
            "assay-jvm-gradle-script-download-exec",
            lambda p: p.endswith(_GRADLE_SCRIPT),
            check_gradle_script,
        ),
    ],
)
