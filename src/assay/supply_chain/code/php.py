"""PHP (Composer): the package `dist` fetcher and the Composer rule pack (doors 3, 4 and 7).

Fetcher. `composer.lock` records `dist.url`, but the inventory keeps only name, version and one
`hash`. The fetcher therefore asks the official Packagist metadata (`repo.packagist.org/p2/`,
the same document Composer reads) for the locked version and downloads its `dist` (almost always
a GitHub zipball at a commit: `https://api.github.com/repos/<o>/<r>/zipball/<commit>`, which
redirects to `codeload.github.com`). Only https and the hosts in `COMPOSER_HOSTS`; a dist on any
other host, a `dev-*` version or a package without a dist raises `Skip`.

`dep.hash` is `dist.shasum` when the lockfile has one, else `source.reference` (a commit). The
registry document says which it is:

* lockfile hash is the registry's `dist.shasum`: sha1 of the downloaded file (`match` or
  `mismatch`);
* lockfile hash is the registry's reference (`shasum` empty, the usual GitHub case): the commit
  is the pin, so the result is `unverified` with the note `revision-pinned`. A GitHub zipball
  names its top directory `<owner>-<repo>-<first 7 of the commit>`; when that does not agree with
  the pinned commit the result is `mismatch`;
* lockfile hash is neither: the registry no longer serves what the lockfile pinned. A sha1 of the
  download equal to it is a `match`, anything else a `mismatch`;
* no hash: `unverified`.

Rules (`assay-composer-*`): `scripts` of the package's own `composer.json` that download AND
execute or read secrets, obfuscated PHP, and (analyzer) a `composer-plugin` whose plugin class
downloads AND executes or reads secrets. Composer runs only the root project's scripts, but a
package that ships such a script is worth a look; a plugin runs on every `composer install`."""

from __future__ import annotations

import hashlib
import io
import re
import zipfile
from dataclasses import dataclass
from urllib.parse import quote, urlsplit

from assay.jsonguard import TooDeep, loads
from assay.runner import Runner
from assay.supply_chain.code.api import (
    MATCH,
    MISMATCH,
    UNVERIFIED,
    AnalyzerResult,
    Download,
    Fetcher,
    FetchError,
    Job,
    Signal,
    Skip,
    Verification,
    fetch_url,
    register_analyzer,
    register_fetcher,
)
from assay.supply_chain.code.rules import (
    EXCERPT_CHARS,
    MAX_SCAN_BYTES,
    FileRule,
    Hit,
    register_rules,
)
from assay.supply_chain.http import Http
from assay.supply_chain.model import PACKAGIST, Dependency

COMPOSER_HOSTS = frozenset(
    {"repo.packagist.org", "api.github.com", "github.com", "codeload.github.com"}
)
_HEX40 = re.compile(r"^[0-9a-fA-F]{40}$")
_GITHUB_ROOT = re.compile(r"-([0-9a-f]{7})$")


@dataclass(frozen=True)
class ComposerDownload(Download):
    shasum: str = ""  # the registry's dist.shasum ("" when empty)
    reference: str = ""  # the registry's commit for this version


def expand_p2(versions: list[dict]) -> list[dict]:
    """Packagist p2 documents are minified: a version lists only the keys that changed from the
    previous one (`"__unset"` removes a key)."""
    out: list[dict] = []
    cur: dict = {}
    for v in versions:
        cur = dict(cur)
        for k, val in v.items():
            if val == "__unset":
                cur.pop(k, None)
            else:
                cur[k] = val
        out.append(dict(cur))
    return out


def composer_download(dep: Dependency, http: Http) -> Download:
    if dep.version.startswith("dev-") or dep.version.endswith("-dev"):
        raise Skip("a development branch has no fixed release to download")
    name = dep.name.lower()
    url = f"https://repo.packagist.org/p2/{quote(name, safe='/')}.json"
    try:
        doc = loads(fetch_url(http, url, COMPOSER_HOSTS))
        versions = expand_p2(doc["packages"][name])
    except (ValueError, KeyError, TypeError, AttributeError) as exc:
        raise FetchError(
            f"Packagist answered something that is not package metadata: {exc}"
        ) from exc
    entry = next(
        (
            v
            for v in versions
            if isinstance(v, dict) and str(v.get("version", "")).removeprefix("v") == dep.version
        ),
        None,
    )
    if entry is None:
        raise FetchError("Packagist does not list this version")
    dist = entry.get("dist")
    if not isinstance(dist, dict) or not dist.get("url"):
        raise Skip("the version has no dist archive (source only)")
    dist_url = str(dist["url"])
    parts = urlsplit(dist_url)
    if parts.scheme == "https" and (parts.hostname or "") not in COMPOSER_HOSTS:
        raise Skip(f"dist is hosted on {parts.hostname}, which is not an allow-listed source")
    kind = str(dist.get("type", "zip"))
    if kind == "zip":
        fmt = "zip"
    elif kind in ("tar", "gzip", "tar.gz"):
        fmt = "tar"
    else:
        raise Skip(f"dist type {kind} is not supported")
    source = entry.get("source") if isinstance(entry.get("source"), dict) else {}
    reference = str(dist.get("reference") or source.get("reference") or "")
    data = fetch_url(http, dist_url, COMPOSER_HOSTS)
    return ComposerDownload(
        data,
        fmt,
        f"{name.replace('/', '-')}-{dep.version}.{fmt}",
        shasum=str(dist.get("shasum") or ""),
        reference=reference,
    )


def _zip_root(data: bytes) -> str:
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as zf:
            first = next((n for n in zf.namelist() if n.strip("/")), "")
    except (zipfile.BadZipFile, OSError):
        return ""
    return first.split("/", 1)[0]


def composer_verify(dep: Dependency, dl: Download) -> Verification:
    lock = (dep.hash or "").strip().lower()
    if not lock:
        return Verification(UNVERIFIED, "no dist.shasum or reference in composer.lock")
    shasum = getattr(dl, "shasum", "").lower()
    reference = getattr(dl, "reference", "").lower()
    actual = hashlib.sha1(dl.data).hexdigest()  # noqa: S324 (the format composer.lock records)
    if shasum and lock == shasum:
        return Verification(MATCH if actual == lock else MISMATCH, "sha1 dist.shasum")
    if reference and lock == reference:
        m = _GITHUB_ROOT.search(_zip_root(dl.data)) if dl.format == "zip" else None
        if m and not reference.startswith(m.group(1)):
            return Verification(
                MISMATCH,
                f"the zipball is commit {m.group(1)}, the lockfile pins {reference[:7]}",
            )
        return Verification(UNVERIFIED, f"revision-pinned at commit {reference[:12]}")
    if _HEX40.match(lock) and actual == lock:
        return Verification(MATCH, "sha1 of the dist")
    return Verification(MISMATCH, "the registry no longer serves what the lockfile pins")


register_fetcher(Fetcher(PACKAGIST, composer_download, composer_verify))


# ---- rule data (shell commands in composer.json `scripts`)

SCRIPT_EVENTS = (
    "pre-install-cmd",
    "post-install-cmd",
    "pre-update-cmd",
    "post-update-cmd",
    "pre-autoload-dump",
    "post-autoload-dump",
    "post-package-install",
    "post-package-update",
)
SHELL_NET = re.compile(
    r"\b(?:curl|wget|Invoke-WebRequest|Invoke-RestMethod|iwr|certutil|bitsadmin)\b"
    r"|file_get_contents\s*\(\s*['\"]?https?:|\bfsockopen\b|\bnc\s+\S+\s+\d+",
    re.I,
)
SHELL_EXEC = re.compile(
    r"\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b|\|\s*php\b|\bphp\s+-r\b|\b(?:ba)?sh\s+-c\b"
    r"|\bpython3?\s+-c\b|\bnode\s+-e\b|\bchmod\s+\+x\b|\beval\b|\bInvoke-Expression\b|\biex\b"
    r"|-(?:EncodedCommand|enc)\b",
    re.I,
)
SHELL_SECRET = re.compile(
    r"\.ssh\b|\.aws\b|\.npmrc|\.netrc|\.git-credentials|id_rsa|\bauth\.json|\.env\b|/etc/passwd"
    r"|\bgetenv\b|\$_ENV\b|\bprintenv\b|\benv\s*\||\b[A-Z_]*(?:TOKEN|SECRET|PASSWORD)\b",
)

# ---- rule data (PHP source)

PHP_NET = re.compile(
    r"\bcurl_(?:exec|init)\s*\(|file_get_contents\s*\(\s*['\"]https?://|\bfsockopen\s*\("
    r"|\bstream_socket_client\s*\(|\bcopy\s*\(\s*['\"]https?://|\bfopen\s*\(\s*['\"]https?://"
    r"|\bHttpDownloader\b|\bRemoteFilesystem\b"
)
PHP_EXEC = re.compile(
    r"(?<![\w>:$])(?:shell_exec|system|passthru|exec|proc_open|popen|pcntl_exec)\s*\("
    r"|(?<![\w>:$])eval\s*\("
)
PHP_SECRET = re.compile(
    r"\.ssh\b|\.aws\b|\.npmrc|\.netrc|\.git-credentials|id_rsa|\bauth\.json|COMPOSER_AUTH"
    r"|/etc/passwd|\$_ENV\b|getenv\s*\(\s*\)|getenv\s*\(\s*['\"][^'\"]*(?:TOKEN|SECRET|KEY|PASS)",
    re.I,
)
PHP_OBFUSCATION: tuple[tuple[re.Pattern[str], str], ...] = (
    (
        re.compile(
            r"\beval\s*\(\s*(?:\w+\s*\(\s*)*(?:base64_decode|gzinflate|gzuncompress|gzdecode"
            r"|str_rot13|strrev|hex2bin)\s*\(",
            re.I,
        ),
        "eval of decoded data (eval(base64_decode(...)) and similar)",
    ),
    (
        re.compile(r"\b(?:gzinflate|gzuncompress|gzdecode)\s*\(\s*base64_decode\s*\(", re.I),
        "gzinflate(base64_decode(...)) payload unpacking",
    ),
    (
        re.compile(
            r"(?<![\w>:$])assert\s*\(\s*(?:\$_(?:GET|POST|REQUEST|COOKIE)\b"
            r"|base64_decode\s*\()",
            re.I,
        ),
        "assert() run on request input or decoded data",
    ),
    (
        re.compile(
            r"\bpreg_replace\s*\(\s*(['\"])(?P<d>[/#~|!%@])(?:.*?)(?P=d)"
            r"[imsuxADSUXJ]*e[imsuxADSUXJ]*\1\s*,"
        ),
        "preg_replace with the /e modifier (evaluates the replacement as PHP)",
    ),
)

_ROOT_COMPOSER_JSON = re.compile(r"(?:[^/]+/)?composer\.json")


def _is_root_composer_json(path: str) -> bool:
    return bool(_ROOT_COMPOSER_JSON.fullmatch(path))


def _is_php(path: str) -> bool:
    return path.lower().endswith((".php", ".phtml", ".inc"))


def _commands(value: object) -> list[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, list):
        return [c for c in value if isinstance(c, str)]
    return []


def _script_check(kind: str):
    def check(path: str, content: bytes, wheel: bool) -> list[Hit]:
        text = content.decode("utf-8", errors="replace")
        try:
            data = loads(text)
        except TooDeep:
            # composer reads JSON up to 512 levels deep: a manifest this deep is not a safe
            # reason to skip its scripts (a hostile package could hide them behind it)
            if kind == "secret-read":
                return []
            return [
                Hit(None, "composer.json nests too deeply to read: its scripts were not analysed")
            ]
        except ValueError:
            return []
        scripts = data.get("scripts") if isinstance(data, dict) else None
        if not isinstance(scripts, dict):
            return []
        lines = text.splitlines()
        events: list[str] = []
        first: tuple[int | None, str] | None = None
        for event in SCRIPT_EVENTS:
            for cmd in _commands(scripts.get(event)):
                net = bool(SHELL_NET.search(cmd))
                other = SHELL_EXEC if kind == "download-exec" else SHELL_SECRET
                if net and other.search(cmd):
                    events.append(event)
                    if first is None:
                        line = next(
                            (i + 1 for i, ln in enumerate(lines) if f'"{event}"' in ln), None
                        )
                        first = (line, cmd[:EXCERPT_CHARS])
                    break
        if first is None:
            return []
        what = (
            "downloads and executes code"
            if kind == "download-exec"
            else "reads credentials and has network access"
        )
        return [Hit(first[0], f"Composer script {what} ({', '.join(events)})", first[1])]

    return check


def _obfuscated_check(path: str, content: bytes, wheel: bool) -> list[Hit]:
    lines = content.decode("utf-8", errors="replace").splitlines()
    for i, line in enumerate(lines):
        for pattern, message in PHP_OBFUSCATION:
            if pattern.search(line):
                return [Hit(i + 1, f"obfuscated PHP: {message}", line[:EXCERPT_CHARS])]
    return []


register_rules(
    [PACKAGIST],
    [
        FileRule(
            "assay-composer-script-download-exec",
            _is_root_composer_json,
            _script_check("download-exec"),
        ),
        FileRule(
            "assay-composer-script-secret-read",
            _is_root_composer_json,
            _script_check("secret-read"),
        ),
        FileRule("assay-composer-obfuscated-php", _is_php, _obfuscated_check),
    ],
)


# ---- the plugin analyzer: needs composer.json (type) and the plugin's PHP source together


def _first_line(lines: list[str], pattern: re.Pattern[str]) -> tuple[int, str]:
    for i, line in enumerate(lines):
        if pattern.search(line):
            return i + 1, line.strip()[:EXCERPT_CHARS]
    return 1, ""


class ComposerPluginAnalyzer:
    """A package of `type: composer-plugin` runs its plugin class on every `composer install`
    and `update` of the project that requires it. The plugin class (the file that implements
    `PluginInterface`) is flagged when it downloads AND executes, or reads secrets AND has network
    access. One signal per file and rule."""

    name = "assay-composer-plugin"

    def applies(self, ecosystem: str) -> bool:
        return ecosystem == PACKAGIST

    def version(self, runner: Runner) -> str:
        return "1"

    def analyze(self, job: Job) -> AnalyzerResult:
        manifests = sorted(
            (f for f in job.files if _is_root_composer_json(f)), key=lambda f: f.count("/")
        )
        if not manifests:
            return AnalyzerResult()
        try:
            raw = (job.root / manifests[0]).read_text(encoding="utf-8", errors="replace")
            data = loads(raw)
        except TooDeep:
            data = {"type": "composer-plugin"}  # unreadable: look at the plugin classes anyway
        except (OSError, ValueError):
            return AnalyzerResult()
        if not isinstance(data, dict) or data.get("type") != "composer-plugin":
            return AnalyzerResult()
        prefix = manifests[0].rsplit("/", 1)[0] + "/" if "/" in manifests[0] else ""
        signals: list[Signal] = []
        for rel in job.files:
            if not rel.startswith(prefix) or not _is_php(rel):
                continue
            try:
                with open(job.root / rel, "rb") as fh:
                    text = fh.read(MAX_SCAN_BYTES).decode("utf-8", errors="replace")
            except OSError:
                continue
            if "PluginInterface" not in text:
                continue
            lines = text.splitlines()
            net = PHP_NET.search(text)
            if net and PHP_EXEC.search(text):
                line, ex = _first_line(lines, PHP_EXEC)
                signals.append(
                    Signal(
                        "assay-composer-plugin-download-exec",
                        rel,
                        line,
                        "Composer plugin class downloads and executes code",
                        ex,
                    )
                )
            if net and PHP_SECRET.search(text):
                line, ex = _first_line(lines, PHP_SECRET)
                signals.append(
                    Signal(
                        "assay-composer-plugin-secret-read",
                        rel,
                        line,
                        "Composer plugin class reads credentials and has network access",
                        ex,
                    )
                )
        return AnalyzerResult(signals)


register_analyzer(ComposerPluginAnalyzer())
