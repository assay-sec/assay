"""`assay install` (global-config door 5): the tools Assay depends on, at the versions and hashes
in `assay/tools/manifest.json`, into `~/.assay/tools/`.

Rules that matter are plain functions: which asset fits this machine, the sha256 check, and the
safe extraction (no absolute path, no `..`, no link that leaves the folder). Network and
processes go through injected seams (`Downloader`, the `Runner`, `DockerOps`), so tests use fakes.

Layout: `tools/<tool>/<version>/` holds the extracted release (or the virtualenv), and
`tools/bin/<binary>` is a symlink to its executable."""

from __future__ import annotations

import contextlib
import hashlib
import json
import os
import platform
import shutil
import subprocess
import sys
import tarfile
import urllib.request
import uuid
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from assay import rules
from assay.config import UsageError
from assay.dynamic import docker as images
from assay.dynamic.docker import DockerOps
from assay.home import assay_home, ensure_home
from assay.hunt.box_image import BOX_DOCKERFILE_REL, BOX_IMAGE, BoxResult, box_image
from assay.runner import Runner, run_binary
from assay.tools.locate import bin_dir, tools_dir

MANIFEST_PATH = Path(__file__).parent / "tools" / "manifest.json"
MARKER = ".assay-installed"
MIN_FREE_IMAGES_BYTES = 15 * 1024**3
DOWNLOAD_TIMEOUT_S = 300
MAX_DOWNLOAD_BYTES = 2 * 1024**3  # the CodeQL bundle is about 1 GB
MAX_UNPACKED_BYTES = 8 * 1024**3  # all files of one archive, as declared in the headers
MAX_FILE_BYTES = 4 * 1024**3  # one file of an archive
EXIT_FAILED = 3
EXIT_USAGE = 2

Downloader = Callable[[str, Path], None]


class InstallError(Exception):
    """One tool failed to install; the message says why and is printed with the tool's name."""


# -- the manifest ------------------------------------------------------------------------------


@dataclass(frozen=True)
class Manifest:
    data: dict[str, Any]
    root: Path = MANIFEST_PATH.parent  # where `requirements` paths resolve

    @property
    def tools(self) -> dict[str, dict[str, Any]]:
        return self.data["tools"]

    def default_names(self) -> list[str]:
        """What a plain `assay install` installs: every tool that is not optional."""
        return [n for n, t in self.tools.items() if not t.get("optional")]


def load_manifest(path: Path = MANIFEST_PATH) -> Manifest:
    return Manifest(json.loads(path.read_text(encoding="utf-8")), path.parent)


def platform_key(system: str | None = None, machine: str | None = None) -> str:
    """`darwin-arm64`, `linux-amd64`, ...: the manifest's key for this machine."""
    system = (system or platform.system()).lower()
    machine = (machine or platform.machine()).lower()
    arch = {"arm64": "arm64", "aarch64": "arm64", "x86_64": "amd64", "amd64": "amd64"}.get(machine)
    if system not in ("darwin", "linux") or arch is None:
        raise InstallError(f"unsupported platform {system}/{machine} (macOS and Linux only)")
    return f"{system}-{arch}"


# -- download, hash, safe extraction -----------------------------------------------------------


class _HttpsOnly(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[no-untyped-def]
        if not newurl.lower().startswith("https://"):
            raise InstallError(f"refused a redirect to a non-https URL ({code})")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def download_https(url: str, dest: Path, max_bytes: int = MAX_DOWNLOAD_BYTES) -> None:
    """Stream `url` to `dest`, at most `max_bytes`. https only, also across redirects."""
    if not url.lower().startswith("https://"):
        raise InstallError(f"refused a non-https download URL: {url}")
    opener = urllib.request.build_opener(_HttpsOnly)
    request = urllib.request.Request(url, headers={"User-Agent": "assay-install"})  # noqa: S310
    try:
        with opener.open(request, timeout=DOWNLOAD_TIMEOUT_S) as reply, dest.open("wb") as out:
            done = 0
            while chunk := reply.read(1024 * 1024):
                done += len(chunk)
                if done > max_bytes:
                    raise InstallError(
                        f"download is larger than {max_bytes // 1024**2} MB: refused"
                    )
                out.write(chunk)
    except InstallError:
        raise
    except Exception as exc:  # network, TLS, HTTP status: one reason line
        raise InstallError(f"download failed: {exc}") from exc


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while chunk := handle.read(1024 * 1024):
            digest.update(chunk)
    return digest.hexdigest()


def _inside(root: Path, candidate: Path) -> bool:
    return candidate == root or root in candidate.parents


def member_problem(member: tarfile.TarInfo, root: Path) -> str | None:
    """Pure: why a tar member must not be extracted into `root`, or None. Absolute names, `..`,
    device files and links that would leave `root` are refused."""
    name = member.name
    if name.startswith("/") or ".." in Path(name).parts:
        return f"unsafe path {name!r}"
    dest = (root / name).resolve()
    if not _inside(root, dest):
        return f"{name!r} would leave the install folder"
    if member.issym() or member.islnk():
        base = dest.parent if member.issym() else root
        target = (base / member.linkname).resolve()
        if member.linkname.startswith("/") or not _inside(root, target):
            return f"link {name!r} points outside the install folder"
    elif not (member.isfile() or member.isdir()):
        return f"special file {name!r}"
    return None


def safe_extract(tar: tarfile.TarFile, dest: Path) -> None:
    """Extract every member into `dest` (created), or raise `InstallError` before writing the
    unsafe one. Regular files, folders and links that stay inside only; modes are kept minus
    setuid/setgid. The unpacked size is capped (`MAX_FILE_BYTES` per file, `MAX_UNPACKED_BYTES`
    in total, from the headers): over a cap, extraction stops and `dest` is removed."""
    dest.mkdir(parents=True, exist_ok=True)
    root = dest.resolve()
    total = 0
    try:
        for member in tar:
            problem = member_problem(member, root)
            if problem:
                raise InstallError(f"unsafe archive: {problem}")
            if member.isfile():
                total += member.size
                if member.size > MAX_FILE_BYTES or total > MAX_UNPACKED_BYTES:
                    raise InstallError(
                        f"unsafe archive: {member.name!r} exceeds the unpacked size limit "
                        f"({MAX_FILE_BYTES // 1024**3} GB per file, "
                        f"{MAX_UNPACKED_BYTES // 1024**3} GB in total)"
                    )
            _extract_member(tar, member, root)
    except InstallError as exc:
        if "size limit" in str(exc):
            shutil.rmtree(dest, ignore_errors=True)
        raise


def _extract_member(tar: tarfile.TarFile, member: tarfile.TarInfo, root: Path) -> None:
    target = root / member.name
    if member.isdir():
        target.mkdir(parents=True, exist_ok=True)
    elif member.isfile():
        target.parent.mkdir(parents=True, exist_ok=True)
        source = tar.extractfile(member)
        if source is None:
            raise InstallError(f"unreadable archive member {member.name!r}")
        with source, target.open("wb") as out:
            shutil.copyfileobj(source, out)
        target.chmod(member.mode & 0o777)
    else:  # a link that stays inside
        target.parent.mkdir(parents=True, exist_ok=True)
        if member.issym():
            os.symlink(member.linkname, target)
        else:
            os.link(root / member.linkname, target)


def extract_archive(archive: Path, fmt: str, dest: Path) -> None:
    if fmt == "tar.gz":
        with tarfile.open(archive, "r:gz") as tar:
            safe_extract(tar, dest)
    elif fmt == "tar.zst":
        zstd = shutil.which("zstd")
        if zstd is None:
            raise InstallError("zstd is needed to unpack this archive (brew/apt install zstd)")
        with subprocess.Popen(
            [zstd, "-dc", str(archive)], stdout=subprocess.PIPE, stderr=subprocess.PIPE
        ) as proc:
            assert proc.stdout is not None
            with tarfile.open(fileobj=proc.stdout, mode="r|") as tar:
                safe_extract(tar, dest)
            proc.wait()
            if proc.returncode != 0:
                raise InstallError("zstd could not decompress the archive")
    else:
        raise InstallError(f"unknown archive format {fmt!r}")


# -- one tool ----------------------------------------------------------------------------------


@dataclass
class InstallDeps:
    manifest: Manifest = field(default_factory=load_manifest)
    downloader: Downloader = download_https
    runner: Runner = run_binary
    which: Callable[[str], str | None] = shutil.which
    docker: Callable[[Runner], DockerOps] = DockerOps
    free_bytes: Callable[[Path], int] = lambda p: shutil.disk_usage(p).free
    machine: Callable[[], str] = platform_key
    attack_box_dir: Path = Path(__file__).resolve().parents[2]  # the repository root
    rules_downloader: Downloader = rules.download_ruleset  # the Semgrep registry (S1)
    rules_names: Callable[[], list[str]] = lambda: effective_rulesets()


def default_deps() -> InstallDeps:
    return InstallDeps()


@dataclass
class Result:
    name: str
    status: str  # installed | skipped | failed
    detail: str = ""

    def line(self) -> str:
        mark = {"installed": "ok", "skipped": "skip", "failed": "FAILED"}[self.status]
        return f"{mark:<7}{self.name:<12}{self.detail}"


def _link(tool_dir: Path, binary: str) -> Path:
    bin_dir().mkdir(parents=True, exist_ok=True)
    link = bin_dir() / Path(binary).name
    if link.is_symlink() or link.exists():
        link.unlink()
    link.symlink_to(tool_dir / binary)
    return link


def _current(name: str, spec: dict[str, Any]) -> bool:
    """Criterion 28: installed at the manifest version, and linked."""
    tool_dir = tools_dir() / name / spec["version"]
    link = bin_dir() / Path(spec["binary"]).name
    return (tool_dir / MARKER).is_file() and link.is_symlink() and link.exists()


def install_one(name: str, deps: InstallDeps, *, force: bool, say: Callable[[str], None]) -> Result:
    spec = deps.manifest.tools[name]
    version = spec["version"]
    if not force and _current(name, spec):
        return Result(name, "skipped", f"{version} already installed")
    tool_dir = tools_dir() / name / version
    stage = tools_dir() / f".tmp-{name}-{uuid.uuid4().hex[:8]}"
    try:
        if spec.get("notice"):
            say(f"notice: {spec['notice']}")
        stage.mkdir(parents=True)
        if spec["kind"] == "archive":
            _install_archive(name, spec, deps, stage, tool_dir, say)
        elif spec["kind"] == "venv":
            _install_venv(name, spec, deps, tool_dir, say)
        elif spec["kind"] == "binary":
            _install_binary(name, spec, deps, stage, tool_dir, say)
        else:
            raise InstallError(f"unknown tool kind {spec['kind']!r} in the manifest")
        if not (tool_dir / spec["binary"]).is_file():
            raise InstallError(f"{spec['binary']} is not in the installed files")
        (tool_dir / MARKER).write_text(version + "\n", encoding="utf-8")
        _link(tool_dir, spec["binary"])
    except (InstallError, OSError, tarfile.TarError) as exc:
        if not (tool_dir / MARKER).is_file():  # a failed new install leaves nothing behind
            shutil.rmtree(tool_dir, ignore_errors=True)
        return Result(name, "failed", str(exc))
    finally:
        shutil.rmtree(stage, ignore_errors=True)
    return Result(name, "installed", version)


def _install_archive(
    name: str,
    spec: dict[str, Any],
    deps: InstallDeps,
    stage: Path,
    tool_dir: Path,
    say: Callable[[str], None],
) -> None:
    key = deps.machine()
    asset = spec["assets"].get(key)
    if asset is None:
        raise InstallError(f"{name} {spec['version']} has no release for {key}")
    if not asset["url"].startswith("https://"):
        raise InstallError("the manifest has a non-https URL")
    archive = stage / "download"
    say(f"downloading {name} {spec['version']} ({key})")
    deps.downloader(asset["url"], archive)
    got = sha256_file(archive)
    if got != asset["sha256"]:
        raise InstallError(f"sha256 mismatch: expected {asset['sha256']}, got {got}")
    unpacked = stage / "unpacked"
    extract_archive(archive, asset.get("format", "tar.gz"), unpacked)
    shutil.rmtree(tool_dir, ignore_errors=True)
    tool_dir.parent.mkdir(parents=True, exist_ok=True)
    unpacked.rename(tool_dir)
    inner = asset.get("binary_in_archive")  # a release archive with its own top folder (dalfox)
    if inner:
        member = tool_dir / inner
        if not _inside(tool_dir, member.resolve()) or not member.is_file():
            raise InstallError(f"{inner} is not in the {name} archive")
        member.replace(tool_dir / spec["binary"])
    binary = tool_dir / spec["binary"]
    if binary.is_file():
        binary.chmod(binary.stat().st_mode | 0o111)


def _fetch_verified(
    url: str, sha256: str, dest: Path, deps: InstallDeps, say: Callable[[str], None], what: str
) -> None:
    """Download `url` over https into `dest` and refuse it unless its sha256 is `sha256`."""
    if not url.startswith("https://"):
        raise InstallError("the manifest has a non-https URL")
    say(f"downloading {what}")
    deps.downloader(url, dest)
    got = sha256_file(dest)
    if got != sha256:
        raise InstallError(f"sha256 mismatch: expected {sha256}, got {got}")


def _install_binary(
    name: str,
    spec: dict[str, Any],
    deps: InstallDeps,
    stage: Path,
    tool_dir: Path,
    say: Callable[[str], None],
) -> None:
    """A release that is one executable file (Opengrep), and optionally a rule set (`rules`: an
    https tarball with its sha256) that lands in `rules/` next to it. Both hashes are checked
    before anything is put in place."""
    key = deps.machine()
    asset = spec["assets"].get(key)
    if asset is None:
        raise InstallError(f"{name} {spec['version']} has no release for {key}")
    built = stage / "built"
    built.mkdir()
    binary = built / spec["binary"]
    _fetch_verified(
        asset["url"], asset["sha256"], binary, deps, say, f"{name} {spec['version']} ({key})"
    )
    binary.chmod(0o755)
    rules = spec.get("rules")
    if rules:
        archive = stage / "rules.download"
        _fetch_verified(rules["url"], rules["sha256"], archive, deps, say, f"{name} rules")
        extract_archive(archive, rules.get("format", "tar.gz"), built / "rules")
        if not (built / "rules" / rules["dir"]).is_dir():
            raise InstallError(f"the rule archive has no {rules['dir']} folder")
    shutil.rmtree(tool_dir, ignore_errors=True)
    tool_dir.parent.mkdir(parents=True, exist_ok=True)
    built.rename(tool_dir)


def _install_venv(
    name: str,
    spec: dict[str, Any],
    deps: InstallDeps,
    tool_dir: Path,
    say: Callable[[str], None],
) -> None:
    uv = deps.which("uv")
    if uv is None:
        raise InstallError(
            "uv is not on PATH (it installs the Python tools; see docs.astral.sh/uv)"
        )
    requirements = deps.manifest.root / spec["requirements"]
    if not requirements.is_file():
        raise InstallError(f"requirements file {spec['requirements']} is missing")
    say(f"installing {name} {spec['version']} with uv (hashes required)")
    shutil.rmtree(tool_dir, ignore_errors=True)
    tool_dir.parent.mkdir(parents=True, exist_ok=True)
    # the interpreter running Assay, never a Python that uv would download (and the manifest
    # cannot hash)
    argv = [uv, "venv", "--no-python-downloads", "--python", sys.executable, str(tool_dir)]
    made = deps.runner(argv, timeout=600)
    if made.rc != 0:
        raise InstallError("uv venv failed: " + _tail(made.stderr or made.stdout))
    python = tool_dir / "bin" / "python"
    argv = [uv, "pip", "install", "--python", str(python), "--require-hashes"]
    got = deps.runner([*argv, "-r", str(requirements)], timeout=1800)
    if got.rc != 0:
        raise InstallError("uv pip install failed: " + _tail(got.stderr or got.stdout))


def _tail(text: str) -> str:
    lines = [x.strip() for x in text.splitlines() if x.strip()]
    return (lines[-1] if lines else "no output")[:300]


# -- the Semgrep rulesets (app-controls S1) ------------------------------------------------------


def effective_rulesets() -> list[str]:
    """What `assay install` pins: the global config's `semgrep.rulesets`, else the defaults. The
    repository to be scanned has no say here (it can only add, at scan time)."""
    from assay.globalconfig import load_global

    block = load_global().semgrep
    if block is not None and block.rulesets:
        return list(block.rulesets)
    return list(rules.DEFAULT_RULESETS)


def install_rules(
    deps: InstallDeps, *, refresh: bool, say: Callable[[str], None], allow_shrink: bool = False
) -> Result:
    """Download the effective rulesets and record them in `semgrep-rules.lock` (AD-297). A plain
    install never moves a pin: a name that has one is left as it is, and when its file no longer
    matches (or is gone) that is an error, not a download. Only names without a pin are
    downloaded and added. `refresh` (`--refresh-rules`) is the one way to move a pin: every
    effective name is downloaded again, the other pins stay. A failure writes nothing and leaves
    the previous lock as it was."""
    name = "rules"  # the output line: `ok     rules       p/default@...`
    try:
        with rules.locked():
            wanted = deps.rules_names()
            lock = rules.read_lock() or {}
            if refresh:
                fetch, broken = list(wanted), []
            else:
                fetch = [n for n in wanted if n not in lock]
                broken = [n for n in wanted if n in lock and not _file_matches(lock[n])]
            if not fetch and not broken:
                return Result(name, "skipped", f"{len(wanted)} ruleset(s) already pinned")
            got = lock
            if fetch:
                keep = {n: e for n, e in lock.items() if n not in fetch}
                got = rules.fetch_all(
                    fetch, deps.rules_downloader, say=say, keep=keep, allow_shrink=allow_shrink
                )
    except (rules.RulesError, UsageError, OSError) as exc:
        return Result(name, "failed", f"{exc} (no rule file was written; check the network)")
    if broken:
        why = "; ".join(
            f"ruleset {n} pinned file changed or missing; run assay install --refresh-rules "
            "to re-pin"
            for n in broken
        )
        return Result(name, "failed", why)
    pinned = ", ".join(f"{n}@{rules.short(got[n]['sha256'])}" for n in wanted if n in got)
    return Result(name, "installed", pinned)


def _file_matches(entry: dict[str, Any]) -> bool:
    try:
        return sha256_file(tools_dir() / entry["file"]) == entry["sha256"]
    except OSError:
        return False


# -- images ------------------------------------------------------------------------------------


def install_images(deps: InstallDeps, *, force: bool, say: Callable[[str], None]) -> list[Result]:
    """Criterion 25: check the disk, pull the pinned images, build the attack box."""
    free = deps.free_bytes(assay_home() if assay_home().exists() else Path.home())
    if free < MIN_FREE_IMAGES_BYTES:
        gb = free / 1024**3
        return [
            Result(
                "images",
                "failed",
                f"only {gb:.1f} GB free; the images and the attack box need at least 15 GB "
                "(free some space and run assay install --images again)",
            )
        ]
    ops = deps.docker(deps.runner)
    if not ops.daemon_ok():
        return [Result("images", "failed", "docker daemon not reachable")]
    results: list[Result] = []
    for label, image in (("zap", images.ZAP_IMAGE), ("nuclei", images.NUCLEI_IMAGE),
                         ("curl", images.CURL_IMAGE)):  # fmt: skip
        if not force and ops.image_exists(image):
            results.append(Result(f"image:{label}", "skipped", "already present"))
            continue
        say(f"pulling {image}")
        out = ops.pull(image)
        results.append(
            Result(f"image:{label}", "installed", image.split("@")[0])
            if out.rc == 0
            else Result(f"image:{label}", "failed", _tail(out.stderr or out.stdout))
        )
    root = deps.attack_box_dir
    present = ops.image_exists(BOX_IMAGE)
    if not present and not (root / BOX_DOCKERFILE_REL).is_file():
        results.append(
            Result(
                "image:attack-box",
                "failed",
                f"{root / BOX_DOCKERFILE_REL} not found "
                "(the attack box builds from a source checkout)",
            )
        )
        return results
    if not present or force:
        say(f"building {BOX_IMAGE}")
    try:
        made = box_image(ops, root, force=force, present=present, say=say)
    except OSError as exc:
        results.append(Result("image:attack-box", "failed", f"recipe source missing: {exc}"))
        return results
    results.append(_box_result(made))
    return results


def _box_result(made: BoxResult) -> Result:
    name = "image:attack-box"
    if made.state == "current":
        return Result(name, "skipped", f"{BOX_IMAGE} present and current")
    if made.state == "unknown":
        return Result(name, "skipped", f"{BOX_IMAGE} present; recipe unknown, used as is")
    if made.state == "uninspected":
        return Result(name, "skipped", f"{BOX_IMAGE} present; not inspected: {made.reason}")
    if made.outcome is not None and made.outcome.rc != 0:
        why = _tail(made.outcome.stderr or made.outcome.stdout)
        if made.state == "stale_used":
            why = f"stale attack box kept: rebuild failed: {why}"
        return Result(name, "failed", why)
    detail = (
        f"{BOX_IMAGE}, rebuilt: older than its recipe" if made.state == "rebuilt" else BOX_IMAGE
    )
    return Result(name, "installed", detail)


# -- the version stamp (audit U3) --------------------------------------------------------------


def version_stamp() -> Path:
    return tools_dir() / ".assay-version"


def record_install_version() -> None:
    from assay import __version__
    from assay.home import write_private

    write_private(version_stamp(), __version__ + "\n")


def installed_version() -> str | None:
    try:
        return version_stamp().read_text(encoding="utf-8").strip() or None
    except OSError:
        return None


def stale_install_warning() -> str | None:
    """One line when the tools were installed by another assay version; None with no stamp."""
    from assay import __version__

    was = installed_version()
    if was is None or was == __version__:
        return None
    return (
        f"assay is {__version__} but the tools were installed by {was}; "
        "run `assay install` (a new default tool may be missing)"
    )


# -- the command -------------------------------------------------------------------------------


def run_install(
    tools: list[str] | None,
    *,
    with_images: bool,
    force: bool,
    deps: InstallDeps | None = None,
    say: Callable[[str], None] = print,
    refresh_rules: bool = False,
    allow_shrink: bool = False,
) -> int:
    """Exit 0 all good, 2 an unknown tool, 3 something failed (named; the rest still installed)."""
    deps = deps or default_deps()
    # `--refresh-rules` alone refreshes only the Semgrep rulesets, not every tool
    names = tools if tools else [] if refresh_rules else deps.manifest.default_names()
    unknown = [n for n in names if n not in deps.manifest.tools]
    if unknown:
        from assay.container_tools import IMAGE_ONLY, install_note

        if unknown[0] in IMAGE_ONLY:
            print(f"assay: error: {install_note(unknown[0])}", file=sys.stderr)
            return EXIT_USAGE
        known = ", ".join(deps.manifest.tools)
        print(f"assay: error: unknown tool {unknown[0]!r}; valid tools: {known}", file=sys.stderr)
        return EXIT_USAGE
    ensure_home()
    tools_dir().mkdir(parents=True, exist_ok=True)
    results = []
    for name in names:
        result = install_one(name, deps, force=force, say=say)
        results.append(result)
        say(result.line())
    if "semgrep" in names or refresh_rules:
        result = install_rules(deps, refresh=refresh_rules, say=say, allow_shrink=allow_shrink)
        results.append(result)
        say(result.line())
    if with_images:
        for result in install_images(deps, force=force, say=say):
            results.append(result)
            say(result.line())
    failed = [r.name for r in results if r.status == "failed"]
    if failed:
        say(f"failed: {', '.join(failed)}")
        return EXIT_FAILED
    with contextlib.suppress(OSError):
        record_install_version()
    return 0
