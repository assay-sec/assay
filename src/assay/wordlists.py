"""Wordlists for the attack box (AD-097): where they live, how they are installed, which one the
box mounts.

They live in `<assay home>/wordlists/`, never in the image. The hunter's attack box gets that
directory (or the user's own one, from `~/.assay/config.yaml`) as a read-only bind mount at
`/usr/share/wordlists`. The choice is made by `assay install --wordlists` or the `assay config`
wizard; a scanned repository's `assay.yaml` never takes part in it.

Sources: `curated` (a pinned SecLists subset, sha256 per file), `full` (the whole SecLists at the
pinned commit, one archive sha256), `dir` (the user's directory, mounted as is, never copied) and
`urls` (https only, size caps, the sha256 of what arrived recorded in the manifest)."""

from __future__ import annotations

import json
import os
import shutil
import sys
import tarfile
import uuid
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from assay.config import UsageError, WordlistsConfig
from assay.home import assay_home, ensure_home, write_private
from assay.installer import InstallError, download_https, extract_archive, sha256_file

SECLISTS_REPO = "https://github.com/danielmiessler/SecLists"
SECLISTS_COMMIT = "1a89b46c204032247592a1626e29f841cb0fe2a5"
RAW_BASE = f"https://raw.githubusercontent.com/danielmiessler/SecLists/{SECLISTS_COMMIT}"
FULL_URL = f"https://codeload.github.com/danielmiessler/SecLists/tar.gz/{SECLISTS_COMMIT}"
FULL_SHA256 = "9410beaa60f32489a961e29019f56f1cfdb2e5c4e00a057d54c5d5e2492b3405"
CURATED_SUMS = Path(__file__).parent / "tools" / "seclists-curated.sha256"
MANIFEST_NAME = "MANIFEST.json"
MOUNT_POINT = "/usr/share/wordlists"
CHOICES = ("none", "curated", "full")
MIN_FREE_FULL_BYTES = 15 * 1024**3  # AD-089 era rule: stop below 15 GB free
MAX_CURATED_FILE_BYTES = 8 * 1024**2
MAX_URL_FILE_BYTES = 50 * 1024**2
MAX_URL_TOTAL_BYTES = 200 * 1024**2
MAX_FULL_ARCHIVE_BYTES = 2 * 1024**3
README_TEXT = (
    "Wordlists mounted read-only in the Assay attack box at /usr/share/wordlists.\n"
    "Source: {source}\n"
    "See MANIFEST.json for the sha256 of every file.\n"
)
SECLISTS_NOTE = (
    "SecLists, https://github.com/danielmiessler/SecLists, commit "
    f"{SECLISTS_COMMIT}, MIT licence (Daniel Miessler and the SecLists contributors). "
)

Downloader = Callable[[str, Path, int], None]


def wordlists_dir() -> Path:
    return assay_home() / "wordlists"


@dataclass
class WordlistDeps:
    downloader: Downloader = download_https
    free_bytes: Callable[[Path], int] = lambda p: shutil.disk_usage(p).free
    confirm: Callable[[str], bool] = lambda _q: False
    say: Callable[[str], None] = print
    env: dict[str, str] = field(default_factory=dict)


# -- the manifest --------------------------------------------------------------------------------


def curated_entries() -> list[tuple[str, str]]:
    """`(sha256, relative path)` for every curated file, from the committed checksums file."""
    rows = []
    for line in CURATED_SUMS.read_text(encoding="utf-8").splitlines():
        if line.strip():
            digest, path = line.split("  ", 1)
            rows.append((digest, path))
    return rows


def read_manifest(directory: Path | None = None) -> dict[str, Any] | None:
    path = (directory or wordlists_dir()) / MANIFEST_NAME
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return data if isinstance(data, dict) else None


def tree_stats(directory: Path) -> tuple[int, int]:
    """`(files, bytes)` of regular files under `directory`, not following symlinks."""
    own = {MANIFEST_NAME, "README.txt"} if directory == wordlists_dir() else set()
    files = size = 0
    for root, _dirs, names in os.walk(directory):
        for name in names:
            path = Path(root) / name
            if path.is_symlink() or name in own:
                continue
            try:
                size += path.stat().st_size
            except OSError:
                continue
            files += 1
    return files, size


# -- what the box mounts -------------------------------------------------------------------------


def configured() -> WordlistsConfig | None:
    from assay.globalconfig import load_global

    try:
        return load_global().wordlists
    except UsageError:
        return None


def resolve(cfg: WordlistsConfig | None) -> tuple[str, Path] | None:
    """`(source, directory)` the attack box mounts, or None. Pure over `cfg` and the disk."""
    source = cfg.source if cfg else None
    if source == "none":
        return None
    if source == "dir" and cfg and cfg.dir:
        path = Path(cfg.dir).expanduser()
        return ("dir", path) if path.is_dir() else None
    manifest = read_manifest()
    if manifest is None:
        return None
    return str(manifest.get("source", "unknown")), wordlists_dir()


def mount_dir() -> Path | None:
    """The host directory for the box's read-only `/usr/share/wordlists`, or None. Reads only
    the global config (AD-097)."""
    found = resolve(configured())
    return found[1] if found else None


def describe() -> dict[str, Any]:
    """The `assay doctor` view: whether wordlists are present, from where, how big."""
    found = resolve(configured())
    if found is None:
        return {"present": False, "source": None, "path": None, "files": 0, "bytes": 0}
    source, path = found
    files, size = tree_stats(path)
    return {
        "present": files > 0,
        "source": source,
        "path": str(path),
        "files": files,
        "bytes": size,
    }


def box_exec_note() -> str:
    """The sentence the `box_exec` description gains when wordlists are mounted; '' otherwise."""
    if mount_dir() is None:
        return ""
    return (
        f" Wordlists are mounted read-only at {MOUNT_POINT} (list it; a README or MANIFEST.json "
        "names the files)."
    )


# -- the config block ----------------------------------------------------------------------------


def set_config(block: dict[str, Any] | None) -> None:
    """Write `wordlists:` into `~/.assay/config.yaml`, keeping every other key."""
    import yaml

    from assay.globalconfig import global_config_path, parse_global

    path = global_config_path()
    existing: dict[str, Any] = {}
    if path.is_file():
        loaded = yaml.safe_load(path.read_text(encoding="utf-8"))
        existing = loaded if isinstance(loaded, dict) else {}
    if block is None:
        existing.pop("wordlists", None)
    else:
        existing["wordlists"] = block
    parse_global(existing, path)
    ensure_home()
    write_private(path, yaml.safe_dump(existing, sort_keys=False))


# -- installing ----------------------------------------------------------------------------------


def _swap_in(staging: Path, manifest: dict[str, Any]) -> None:
    """Make `staging` the wordlists directory: manifest inside, the old directory removed."""
    (staging / MANIFEST_NAME).write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    (staging / "README.txt").write_text(
        README_TEXT.format(source=manifest["note"]), encoding="utf-8"
    )
    target = wordlists_dir()
    old = target.with_name(f"wordlists.old-{uuid.uuid4().hex[:6]}")
    if target.exists():
        target.rename(old)
    staging.rename(target)
    target.chmod(0o755)  # the box's user (uid 1000) must be able to read the mounted tree
    shutil.rmtree(old, ignore_errors=True)


def _staging() -> Path:
    ensure_home()
    staging = assay_home() / f".wordlists-{uuid.uuid4().hex[:8]}"
    staging.mkdir(mode=0o700)
    return staging


def install_curated(deps: WordlistDeps) -> dict[str, Any]:
    staging = _staging()
    files = []
    try:
        for digest, rel in curated_entries():
            dest = staging / rel
            dest.parent.mkdir(parents=True, exist_ok=True)
            deps.downloader(f"{RAW_BASE}/{rel}", dest, MAX_CURATED_FILE_BYTES)
            got = sha256_file(dest)
            if got != digest:
                raise InstallError(f"{rel}: sha256 {got} is not the pinned {digest}")
            files.append({"path": rel, "sha256": digest, "bytes": dest.stat().st_size})
        manifest = {
            "source": "curated",
            "note": SECLISTS_NOTE + "A curated subset.",
            "commit": SECLISTS_COMMIT,
            "files": files,
            "bytes": sum(f["bytes"] for f in files),
        }
        _swap_in(staging, manifest)
    except BaseException:
        shutil.rmtree(staging, ignore_errors=True)
        raise
    return manifest


def install_full(deps: WordlistDeps, *, confirmed: bool) -> dict[str, Any]:
    if not confirmed and not deps.confirm(
        "Install the whole SecLists (about 2 GB unpacked; the archive is downloaded first)?"
    ):
        raise UsageError("the full SecLists needs confirmation: answer yes, or pass --yes")
    ensure_home()
    free = deps.free_bytes(assay_home())
    if free < MIN_FREE_FULL_BYTES:
        raise InstallError(
            f"only {free / 1024**3:.1f} GB free; the full SecLists needs at least 15 GB free "
            "(free some space and run assay install --wordlists full again)"
        )
    staging = _staging()
    archive = staging.with_suffix(".tar.gz")
    try:
        deps.say(f"downloading {FULL_URL}")
        deps.downloader(FULL_URL, archive, MAX_FULL_ARCHIVE_BYTES)
        got = sha256_file(archive)
        if got != FULL_SHA256:
            raise InstallError(f"SecLists archive sha256 {got} is not the pinned {FULL_SHA256}")
        unpack = staging / "unpack"
        extract_archive(archive, "tar.gz", unpack)
        roots = [p for p in unpack.iterdir() if p.is_dir()]
        if len(roots) != 1:
            raise InstallError("the SecLists archive has an unexpected layout")
        final = staging.with_name(staging.name + "-tree")
        roots[0].rename(final)
        shutil.rmtree(staging)
        archive.unlink()
        staging = final
        files, size = tree_stats(staging)
        manifest = {
            "source": "full",
            "note": SECLISTS_NOTE + "The whole repository.",
            "commit": SECLISTS_COMMIT,
            "archive_sha256": got,
            "files": files,
            "bytes": size,
        }
        _swap_in(staging, manifest)
    except BaseException:
        shutil.rmtree(staging, ignore_errors=True)
        archive.unlink(missing_ok=True)
        raise
    return manifest


def install_urls(urls: list[str], deps: WordlistDeps) -> dict[str, Any]:
    for url in urls:
        if urlsplit(url).scheme != "https":
            raise UsageError(f"--wordlists-url takes https URLs only: {url}")
    staging = _staging()
    files: list[dict[str, Any]] = []
    total = 0
    try:
        for url in urls:
            name = Path(urlsplit(url).path).name or "wordlist.txt"
            while any(f["path"] == name for f in files):
                name = f"{len(files)}-{name}"
            dest = staging / name
            deps.downloader(url, dest, MAX_URL_FILE_BYTES)
            size = dest.stat().st_size
            total += size
            if total > MAX_URL_TOTAL_BYTES:
                raise InstallError(
                    f"the files add up to more than {MAX_URL_TOTAL_BYTES // 1024**2} MB: refused"
                )
            files.append({"path": name, "url": url, "sha256": sha256_file(dest), "bytes": size})
        manifest = {
            "source": "urls",
            "note": "Files fetched from the URLs in this manifest, each over https.",
            "files": files,
            "bytes": total,
        }
        _swap_in(staging, manifest)
    except BaseException:
        shutil.rmtree(staging, ignore_errors=True)
        raise
    return manifest


def use_dir(path: str) -> Path:
    resolved = Path(path).expanduser().resolve()
    if not resolved.is_dir():
        raise UsageError(f"--wordlists-dir {path}: not a directory")
    return resolved


def remove_installed() -> None:
    shutil.rmtree(wordlists_dir(), ignore_errors=True)


def run_wordlists_install(
    choice: str | None,
    directory: str | None,
    urls: list[str],
    *,
    yes: bool,
    deps: WordlistDeps | None = None,
) -> int:
    """Exit 0 done, 2 a usage error, 3 a download or hash failed (nothing partial stays)."""
    deps = deps or WordlistDeps()
    given = [x for x in (choice, directory, urls or None) if x]
    if len(given) != 1:
        print(
            "assay: error: give exactly one of --wordlists, --wordlists-dir, --wordlists-url",
            file=sys.stderr,
        )
        return 2
    try:
        if directory:
            path = use_dir(directory)
            set_config({"source": "dir", "dir": str(path)})
            files, _size = tree_stats(path)
            deps.say(f"wordlists: {path} mounted read-only at {MOUNT_POINT} ({files} files)")
            return 0
        if urls:
            manifest = install_urls(urls, deps)
            set_config({"source": "urls"})
        elif choice == "none":
            remove_installed()
            set_config({"source": "none"})
            deps.say("wordlists: none (the attack box mounts nothing)")
            return 0
        elif choice == "curated":
            manifest = install_curated(deps)
            set_config({"source": "curated"})
        elif choice == "full":
            manifest = install_full(deps, confirmed=yes)
            set_config({"source": "full"})
        else:
            raise UsageError(f"--wordlists takes one of {', '.join(CHOICES)}")
    except UsageError as exc:
        print(f"assay: error: {exc}", file=sys.stderr)
        return 2
    except (InstallError, OSError, tarfile.TarError) as exc:
        print(f"assay: error: wordlists: {exc}", file=sys.stderr)
        return 3
    deps.say(
        f"wordlists: {manifest['source']} installed in {wordlists_dir()} "
        f"({manifest['bytes'] / 1024**2:.1f} MB)"
    )
    return 0
