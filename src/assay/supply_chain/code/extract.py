"""Safe extraction (door 4). Archives come from the internet and are untrusted.

Refused, with `ExtractError(<reason>)`: an absolute path, a `..` segment, a link that points
outside the target, more than 20 000 files, more than 500 MB uncompressed (counted while
streaming, so a lying header cannot hide a bomb). Files are written by this module (never
`tar.extract`), without permission bits (no execute bit), and links are never created: a link
that stays inside is skipped and counted, one that leaves is refused."""

from __future__ import annotations

import gzip
import io
import os
import posixpath
import stat
import tarfile
import zipfile
from pathlib import Path
from zlib import error as zlib_error

from assay.supply_chain.code.api import EXTRACTORS, Download, register_extractor

MAX_FILES = 20_000
MAX_BYTES = 500 * 1024 * 1024
CHUNK = 1024 * 1024


class ExtractError(Exception):
    """The archive is unsafe or too large; the message is the `analysis failed` reason."""


class _Budget:
    def __init__(self) -> None:
        self.files = 0
        self.bytes = 0
        self.real_root: str | None = None  # realpath of the extraction root, resolved once
        self.checked_dirs: set[Path] = set()  # parent folders already proven inside the root

    def file(self) -> None:
        self.files += 1
        if self.files > MAX_FILES:
            raise ExtractError(f"archive has more than {MAX_FILES} files")

    def add(self, n: int) -> None:
        self.bytes += n
        if self.bytes > MAX_BYTES:
            raise ExtractError("archive is more than 500 MB uncompressed")


def safe_relative(name: str) -> str:
    """The normalised relative path of an archive member, or ExtractError."""
    raw = name.replace("\\", "/")
    if raw.startswith("/") or (len(raw) > 1 and raw[1] == ":"):
        raise ExtractError(f"absolute path in archive: {name[:80]}")
    parts = [p for p in raw.split("/") if p not in ("", ".")]
    if ".." in parts:
        raise ExtractError(f"path with '..' in archive: {name[:80]}")
    if any("\x00" in p for p in parts):
        raise ExtractError("NUL byte in an archive path")
    return "/".join(parts)


def _link_ok(member_rel: str, target: str, hard: bool) -> bool:
    """True when the link stays inside the extraction root."""
    if target.startswith("/") or (len(target) > 1 and target[1] == ":"):
        return False
    base = "" if hard else posixpath.dirname(member_rel)
    joined = posixpath.normpath(posixpath.join(base, target.replace("\\", "/")))
    return not (joined == ".." or joined.startswith("../"))


def _write(dest_root: Path, rel: str, reader, budget: _Budget) -> None:
    dest = dest_root / rel
    if budget.real_root is None:
        budget.real_root = os.path.realpath(dest_root)
    # The check runs once per folder, not once per file (S6: a package of thousands of files made
    # three `realpath` walks each, and under threads every syscall waited for the interpreter).
    # No link is ever created here, so a folder proven inside the root stays inside it.
    if dest.parent not in budget.checked_dirs:
        if not os.path.realpath(dest.parent).startswith(budget.real_root):
            raise ExtractError(f"path escapes the extraction directory: {rel[:80]}")
        dest.parent.mkdir(parents=True, exist_ok=True)
        if not os.path.realpath(dest.parent).startswith(budget.real_root):
            raise ExtractError(f"path escapes the extraction directory: {rel[:80]}")
        budget.checked_dirs.add(dest.parent)
    with open(dest, "wb") as out:
        while chunk := reader.read(CHUNK):
            budget.add(len(chunk))
            out.write(chunk)
    os.chmod(dest, 0o644)


def extract_tar(data: bytes, dest: Path) -> None:
    budget = _Budget()
    try:
        tar = tarfile.open(fileobj=io.BytesIO(data), mode="r:*")  # noqa: SIM115
    except (tarfile.TarError, EOFError, OSError) as exc:
        raise ExtractError(f"not a readable tar archive: {exc}") from exc
    try:
        with tar:
            for member in tar:
                rel = safe_relative(member.name)
                if member.isdir():
                    continue
                if member.issym() or member.islnk():
                    if not _link_ok(rel, member.linkname, member.islnk()):
                        raise ExtractError(f"link points outside the package: {rel[:80]}")
                    continue  # an inside link is never created
                if not member.isreg():
                    continue  # device, fifo: not extracted
                if not rel:
                    continue
                budget.file()
                if member.size > MAX_BYTES:
                    raise ExtractError("archive is more than 500 MB uncompressed")
                reader = tar.extractfile(member)
                if reader is not None:
                    _write(dest, rel, reader, budget)
    except (tarfile.TarError, EOFError, OSError, zlib_error) as exc:
        if isinstance(exc, ExtractError):
            raise
        raise ExtractError(f"corrupt tar archive: {exc}") from exc


def extract_zip(data: bytes, dest: Path) -> None:
    budget = _Budget()
    try:
        zf = zipfile.ZipFile(io.BytesIO(data))
    except (zipfile.BadZipFile, OSError) as exc:
        raise ExtractError(f"not a readable zip archive: {exc}") from exc
    with zf:
        infos = zf.infolist()
        if len(infos) > MAX_FILES:
            raise ExtractError(f"archive has more than {MAX_FILES} files")
        if sum(i.file_size for i in infos) > MAX_BYTES:
            raise ExtractError("archive is more than 500 MB uncompressed")
        for info in infos:
            rel = safe_relative(info.filename)
            if info.is_dir() or not rel:
                continue
            mode = info.external_attr >> 16
            if stat.S_ISLNK(mode):
                target = zf.read(info).decode("utf-8", "replace")
                if not _link_ok(rel, target, False):
                    raise ExtractError(f"link points outside the package: {rel[:80]}")
                continue
            budget.file()
            try:
                with zf.open(info) as reader:
                    _write(dest, rel, reader, budget)
            except (zipfile.BadZipFile, RuntimeError, OSError, zlib_error) as exc:
                if isinstance(exc, ExtractError):
                    raise
                raise ExtractError(f"corrupt zip entry {rel[:80]}: {exc}") from exc


def extract_gem(data: bytes, dest: Path) -> None:
    """A `.gem` is an (uncompressed) tar holding `data.tar.gz` (the files) and `metadata.gz`
    (the gemspec, written as `metadata.yaml`, which lists `extensions`)."""
    outer: dict[str, bytes] = {}
    try:
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as tar:
            for member in tar:
                if member.isreg() and member.name in ("data.tar.gz", "metadata.gz"):
                    if member.size > MAX_BYTES:
                        raise ExtractError("archive is more than 500 MB uncompressed")
                    f = tar.extractfile(member)
                    outer[member.name] = f.read() if f else b""
    except (tarfile.TarError, EOFError, OSError) as exc:
        raise ExtractError(f"not a readable gem: {exc}") from exc
    if "data.tar.gz" not in outer:
        raise ExtractError("gem has no data.tar.gz")
    extract_tar(outer["data.tar.gz"], dest)
    meta = outer.get("metadata.gz")
    if meta:
        try:
            with gzip.GzipFile(fileobj=io.BytesIO(meta)) as gz:
                text = gz.read(1024 * 1024)
        except (OSError, EOFError, zlib_error) as exc:
            raise ExtractError(f"corrupt gem metadata: {exc}") from exc
        (dest / "metadata.yaml").write_bytes(text)


register_extractor("tar", extract_tar)
register_extractor("zip", extract_zip)
register_extractor("gem", extract_gem)


def extract(download: Download, dest: Path) -> None:
    fn = EXTRACTORS.get(download.format)
    if fn is None:
        raise ExtractError(f"no extractor for format {download.format}")
    dest.mkdir(parents=True, exist_ok=True)
    fn(download.data, dest)


def list_files(root: Path) -> tuple[str, ...]:
    out: list[str] = []
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames.sort()
        for name in sorted(filenames):
            full = Path(dirpath, name)
            if not full.is_symlink():
                out.append(full.relative_to(root).as_posix())
    return tuple(sorted(out))
