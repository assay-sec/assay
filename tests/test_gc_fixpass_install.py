# ruff: noqa: F811
"""global-config fix pass (review P5, P10): venv-failure cleanup, setuid/setgid stripping, hardlink
targets resolved against the extraction base, the unpacked-size cap, and the venv interpreter."""

from __future__ import annotations

import io
import os
import stat
import sys
import tarfile
from pathlib import Path

import pytest

from assay import installer
from assay.installer import InstallError, member_problem, safe_extract
from assay.runner import Outcome
from assay.tools.locate import bin_dir, tools_dir
from tests.test_gc_s5 import World, info, invoke, world  # noqa: F401


def archive(members: list[tuple[tarfile.TarInfo, bytes | None]]) -> tarfile.TarFile:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tar:
        for member, data in members:
            tar.addfile(member, io.BytesIO(data) if data is not None else None)
    buf.seek(0)
    return tarfile.open(fileobj=buf, mode="r")


def regular(name: str, data: bytes = b"x", mode: int = 0o644) -> tuple[tarfile.TarInfo, bytes]:
    member = tarfile.TarInfo(name)
    member.size, member.mode = len(data), mode
    return member, data


# -- P5: the venv is removed when pip fails ---------------------------------------------------


def test_failed_venv_install_leaves_nothing_behind(world: World) -> None:
    def failing(argv, *, cwd=None, timeout=0, extra_env=None) -> Outcome:
        world.run(argv, cwd=cwd, timeout=timeout, extra_env=extra_env)
        if argv[1:3] == ["pip", "install"]:
            return Outcome(1, "", "boom: no matching distribution")
        return Outcome(0)

    original_deps = world.deps
    world.deps = lambda **kw: original_deps(runner=failing, **kw)  # type: ignore[method-assign]
    result = invoke("--tools", "semgrep")
    assert result.exit_code == 3 and "uv pip install failed" in result.output
    assert not (tools_dir() / "semgrep" / "1.176.0").exists()  # `uv venv` made it, cleanup removed
    assert not (bin_dir() / "semgrep").exists()
    assert not list(tools_dir().glob(".tmp-*"))


def test_venv_is_built_on_the_running_interpreter_without_python_downloads(world: World) -> None:
    assert invoke("--tools", "semgrep").exit_code == 0
    venv = next(c for c in world.uv_calls if c[1] == "venv")
    assert venv[venv.index("--python") + 1] == sys.executable
    assert "--no-python-downloads" in venv
    assert "3.12" not in venv


# -- P5: setuid and setgid never survive extraction -------------------------------------------


@pytest.mark.parametrize("mode", [0o4755, 0o2755, 0o6755, 0o1777])
def test_setuid_setgid_and_sticky_bits_are_stripped(tmp_path: Path, mode: int) -> None:
    with archive([regular("bin/tool", mode=mode)]) as tar:
        safe_extract(tar, tmp_path / "out")
    got = stat.S_IMODE((tmp_path / "out" / "bin" / "tool").stat().st_mode)
    assert got & (stat.S_ISUID | stat.S_ISGID | stat.S_ISVTX) == 0
    assert got == mode & 0o777


# -- P5: a hardlink target is resolved against the extraction base ----------------------------


def test_hardlink_targets_are_relative_to_the_extraction_root(tmp_path: Path) -> None:
    root = tmp_path.resolve()
    # inside a subfolder, `../outside` climbs out of the root's tree of names: refused
    assert member_problem(info("sub/h", tarfile.LNKTYPE, "../outside"), root) is not None
    assert member_problem(info("sub/h", tarfile.LNKTYPE, "a/../../outside"), root) is not None
    # a hardlink names its target from the archive root, not from its own folder
    assert member_problem(info("sub/h", tarfile.LNKTYPE, "real/file"), root) is None
    link = tarfile.TarInfo("sub/h")
    link.type, link.linkname = tarfile.LNKTYPE, "real/file"
    with archive([regular("real/file", b"data"), (link, None)]) as tar:
        safe_extract(tar, tmp_path / "out")
    same = (tmp_path / "out" / "sub" / "h").stat().st_ino == (
        tmp_path / "out" / "real" / "file"
    ).stat().st_ino
    assert same and (tmp_path / "out" / "sub" / "h").read_bytes() == b"data"
    # from a subfolder `../escape` would resolve inside the root if the link's own folder were
    # the base: it must still be refused, and nothing is written
    bad = tarfile.TarInfo("sub/deeper/h")
    bad.type, bad.linkname = tarfile.LNKTYPE, "../escape"
    with (
        archive([regular("sub/escape", b"s"), (bad, None)]) as tar,
        pytest.raises(InstallError, match="outside the install folder"),
    ):
        safe_extract(tar, tmp_path / "out2")
    assert not (tmp_path / "out2" / "sub" / "deeper" / "h").exists()


# -- P5: the unpacked-size cap ----------------------------------------------------------------


def header_only(name: str, size: int) -> tarfile.TarFile:
    """A tar whose header declares `size` bytes that the archive does not hold."""
    member = tarfile.TarInfo(name)
    member.size = size
    return tarfile.open(fileobj=io.BytesIO(member.tobuf()), mode="r")


def test_caps_are_the_agreed_ones() -> None:
    assert installer.MAX_FILE_BYTES == 4 * 1024**3
    assert installer.MAX_UNPACKED_BYTES == 8 * 1024**3


def test_one_file_over_the_cap_aborts_and_cleans_up(tmp_path: Path) -> None:
    dest = tmp_path / "out"
    with (
        header_only("big.bin", 4 * 1024**3 + 1) as tar,
        pytest.raises(InstallError, match="size limit"),
    ):
        safe_extract(tar, dest)
    assert not dest.exists()


def test_total_over_the_cap_aborts_and_cleans_up(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr(installer, "MAX_UNPACKED_BYTES", 10)
    monkeypatch.setattr(installer, "MAX_FILE_BYTES", 8)
    dest = tmp_path / "out"
    with (
        archive([regular("a", b"x" * 6), regular("b", b"y" * 6)]) as tar,
        pytest.raises(InstallError, match="size limit"),
    ):
        safe_extract(tar, dest)
    assert not dest.exists()
    with archive([regular("a", b"x" * 6), regular("b", b"y" * 4)]) as tar:
        safe_extract(tar, tmp_path / "fits")  # exactly at the total: allowed
    assert (tmp_path / "fits" / "b").read_bytes() == b"y" * 4


def test_install_with_an_oversized_archive_fails_and_leaves_nothing(
    world: World, monkeypatch
) -> None:
    monkeypatch.setattr(installer, "MAX_FILE_BYTES", 1)
    result = invoke("--tools", "gitleaks")  # the fake archive has a file larger than 1 byte
    assert result.exit_code == 3 and "size limit" in result.output
    assert not (tools_dir() / "gitleaks").exists() and not (bin_dir() / "gitleaks").exists()
    assert not list(tools_dir().glob(".tmp-*")) and os.path.isdir(tools_dir())
