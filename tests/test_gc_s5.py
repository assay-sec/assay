"""global-config S5 (criteria 22-28, doctor half of 31): `assay install` and `assay doctor`.
Downloads and processes are fakes: bytes served from a dict, a `uv` that writes the venv's
scripts, a Docker that records calls. `ASSAY_HOME` is a tmp dir (conftest)."""

from __future__ import annotations

import hashlib
import io
import json
import os
import re
import stat
import tarfile
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from assay.cli import app
from assay.config import ScanOptions
from assay.doctor import DoctorDeps, collect
from assay.dynamic import docker as images
from assay.hunt.box_image import recipe_digest
from assay.hunt.session import BOX_IMAGE
from assay.installer import (
    InstallDeps,
    InstallError,
    Manifest,
    extract_archive,
    load_manifest,
    member_problem,
    platform_key,
    safe_extract,
)
from assay.runner import Outcome, run_binary
from assay.tools.locate import bin_dir, tools_dir
from tests.conftest import FakeRunner, default_handlers, run_cli
from tests.test_s5_dynamic import FakeDocker

runner = CliRunner()
GB = 1024**3
URL = "https://example.invalid/dl/"


def tarball(files: dict[str, bytes], mode: int = 0o755) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        for name, data in files.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            info.mode = mode
            tar.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def script(name: str, version: str) -> bytes:
    return f'#!/bin/sh\necho "{name} {version}"\n'.encode()


class World:
    """A fake release server, a fake `uv` and the manifest that points at them."""

    def __init__(self) -> None:
        self.blobs: dict[str, bytes] = {}
        self.downloads: list[str] = []
        self.uv_calls: list[list[str]] = []
        tools: dict[str, Any] = {}
        for name, version in (
            ("trivy", "0.74.0"),
            ("gitleaks", "8.30.1"),
            ("trufflehog", "3.97.5"),
        ):
            tools[name] = self.archive(name, version, {name: script(name, version)})
        tools["codeql"] = self.archive(
            "codeql", "2.27.4", {"codeql/codeql": script("codeql", "2.27.4")}, optional=True
        )
        tools["codeql"]["notice"] = "CodeQL is free only for open source and research."
        for name, version in (("semgrep", "1.176.0"), ("guarddog", "3.2.0")):
            tools[name] = {
                "version": version,
                "kind": "venv",
                "binary": f"bin/{name}",
                "requirements": f"requirements/{name}-{version}.txt",
                "python": "3.12",
            }
        self.tools = tools
        self.root = Path(__file__).parents[1] / "src" / "assay" / "tools"

    def archive(self, name: str, version: str, files: dict[str, bytes], optional: bool = False):
        blob = tarball(files)
        url = f"{URL}{name}-{version}.tar.gz"
        self.blobs[url] = blob
        binary = next(iter(files))
        spec: dict[str, Any] = {
            "version": version,
            "kind": "archive",
            "binary": binary,
            "assets": {
                key: {"url": url, "sha256": hashlib.sha256(blob).hexdigest(), "format": "tar.gz"}
                for key in ("darwin-arm64", "darwin-amd64", "linux-arm64", "linux-amd64")
            },
        }
        if optional:
            spec["optional"] = True
        return spec

    def download(self, url: str, dest: Path) -> None:
        self.downloads.append(url)
        if url not in self.blobs:
            raise InstallError("download failed: HTTP 404")
        dest.write_bytes(self.blobs[url])

    def run(self, argv, *, cwd=None, timeout=0, extra_env=None) -> Outcome:
        argv = list(argv)
        self.uv_calls.append(argv)
        if argv[1] == "venv":
            (Path(argv[-1]) / "bin").mkdir(parents=True)
            (Path(argv[-1]) / "bin" / "python").write_text("#!/bin/sh\n")
        elif argv[1:3] == ["pip", "install"]:
            venv = Path(argv[argv.index("--python") + 1]).parent
            for name in ("semgrep", "guarddog"):
                if name in argv[-1]:
                    version = self.tools[name]["version"]
                    exe = venv / name
                    exe.write_bytes(script(name, version))
                    exe.chmod(0o755)
        return Outcome(0)

    def deps(self, **kw: Any) -> InstallDeps:
        defaults: dict[str, Any] = {
            "manifest": Manifest({"schema": 1, "tools": self.tools}, self.root),
            "downloader": self.download,
            "runner": self.run,
            "which": lambda n: "/usr/bin/uv" if n == "uv" else None,
            "machine": lambda: "darwin-arm64",
        }
        defaults.update(kw)
        return InstallDeps(**defaults)


@pytest.fixture
def world(monkeypatch: pytest.MonkeyPatch) -> World:
    w = World()
    monkeypatch.setattr("assay.installer.default_deps", lambda: w.deps())
    return w


def invoke(*args: str):
    return runner.invoke(app, ["install", *args])


# -- C22 ---------------------------------------------------------------------------------------


def test_install_downloads_verifies_links(world: World) -> None:
    result = invoke()
    assert result.exit_code == 0, result.output
    assert world.downloads == [
        f"{URL}trivy-0.74.0.tar.gz",
        f"{URL}gitleaks-8.30.1.tar.gz",
        f"{URL}trufflehog-3.97.5.tar.gz",
    ]  # codeql is not here
    for name, version in (("trivy", "0.74.0"), ("gitleaks", "8.30.1"), ("trufflehog", "3.97.5")):
        link = bin_dir() / name
        assert (
            link.is_symlink() and link.resolve() == (tools_dir() / name / version / name).resolve()
        )
        assert os.access(link, os.X_OK)
    # semgrep and guarddog: a venv, then pip with hashes from the shipped requirements file
    uv = [c for c in world.uv_calls if c[1:3] == ["pip", "install"]]
    assert [c[-1].rsplit("/", 1)[-1] for c in uv] == ["semgrep-1.176.0.txt", "guarddog-3.2.0.txt"]
    assert all("--require-hashes" in c and "-r" in c for c in uv)
    assert (bin_dir() / "semgrep").resolve() == (
        tools_dir() / "semgrep" / "1.176.0" / "bin" / "semgrep"
    ).resolve()
    assert (bin_dir() / "guarddog").exists()
    assert not list(tools_dir().glob(".tmp-*"))


def test_install_hash_checked_before_extracting(world: World, monkeypatch) -> None:
    seen: list[str] = []
    monkeypatch.setattr("assay.installer.extract_archive", lambda *a: seen.append("extracted"))
    world.tools["gitleaks"]["assets"]["darwin-arm64"]["sha256"] = "0" * 64
    result = invoke("--tools", "gitleaks")
    assert result.exit_code == 3 and "sha256 mismatch" in result.output
    assert seen == []  # the bad download was never unpacked


# -- C23 ---------------------------------------------------------------------------------------


def test_install_hash_mismatch_exit_3(world: World) -> None:
    world.tools["gitleaks"]["assets"]["darwin-arm64"]["sha256"] = "f" * 64
    del world.blobs[f"{URL}trufflehog-3.97.5.tar.gz"]  # and one download that fails
    result = invoke("--tools", "trivy,gitleaks,trufflehog")
    assert result.exit_code == 3, result.output
    assert "FAILED" in result.output and "gitleaks" in result.output
    assert "failed: gitleaks, trufflehog" in result.output
    assert not (tools_dir() / "gitleaks").exists() and not (bin_dir() / "gitleaks").exists()
    assert not (tools_dir() / "trufflehog").exists()
    assert (bin_dir() / "trivy").exists()  # the others went on
    assert not list(tools_dir().glob(".tmp-*"))  # nothing downloaded stays


def test_install_unknown_tool_exit_2(world: World) -> None:
    result = invoke("--tools", "nope")
    assert result.exit_code == 2 and "unknown tool 'nope'" in result.output
    assert world.downloads == []


def test_install_unsupported_platform_for_a_tool(world: World, monkeypatch) -> None:
    monkeypatch.setattr(
        "assay.installer.default_deps", lambda: world.deps(machine=lambda: "linux-s390x")
    )
    result = invoke("--tools", "trivy")
    assert result.exit_code == 3 and "no release for linux-s390x" in result.output


# -- C24 ---------------------------------------------------------------------------------------


def test_install_codeql_only_when_asked(world: World) -> None:
    assert invoke().exit_code == 0
    assert not any("codeql" in u for u in world.downloads)
    assert not (bin_dir() / "codeql").exists()
    result = invoke("--tools", "codeql")
    assert result.exit_code == 0, result.output
    out = result.output
    assert "free only for open source and research" in out
    assert out.index("free only for open source") < out.index("downloading codeql")
    assert (bin_dir() / "codeql").is_symlink()


# -- C25 ---------------------------------------------------------------------------------------


class BoxDocker(FakeDocker):
    def __init__(self, *a: Any, **kw: Any) -> None:
        super().__init__(*a, **kw)
        self.built: list[tuple[str, str, str]] = []
        self.box_label: str | None = None  # the `io.assay.box.recipe` label of the local box

    def inspect_images(self, refs: list[str], timeout: float = 10.0) -> dict[str, dict] | None:
        labels = {"io.assay.box.recipe": self.box_label} if self.box_label else {}
        return {r: {"labels": labels} for r in refs if r in self.local_images}

    def build(
        self, tag: str, dockerfile: Path, context: Path, build_args: dict[str, str] | None = None
    ) -> Outcome:
        self.calls.append(("build", tag))
        self.built.append((tag, str(dockerfile), str(context)))
        return Outcome(0)


def test_install_images_disk_check(world: World, monkeypatch, tmp_path: Path) -> None:
    box = tmp_path / "root"
    (box / "docker" / "attack-box").mkdir(parents=True)
    (box / "docker" / "attack-box" / "Dockerfile").write_text("FROM scratch\n")
    real = Path(__file__).resolve().parents[1] / "src" / "assay" / "tools"
    (box / "src" / "assay" / "tools" / "requirements").mkdir(parents=True)
    for rel in ("manifest.json", *(f"requirements/{n}" for n in (
        "semgrep-1.176.0.txt", "sqlmap-1.10.11.txt"))):  # fmt: skip
        (box / "src" / "assay" / "tools" / rel).write_bytes((real / rel).read_bytes())
    docker = BoxDocker()

    def deps(free: int) -> InstallDeps:
        return world.deps(free_bytes=lambda _p: free, docker=docker, attack_box_dir=box)

    monkeypatch.setattr("assay.installer.default_deps", lambda: deps(10 * GB))
    result = invoke("--images", "--tools", "gitleaks")
    assert result.exit_code == 3
    assert "only 10.0 GB free" in result.output and "at least 15 GB" in result.output
    assert docker.calls == []  # refused before any pull

    monkeypatch.setattr("assay.installer.default_deps", lambda: deps(20 * GB))
    result = invoke("--images", "--tools", "gitleaks")
    assert result.exit_code == 0, result.output
    pulled = [c[1] for c in docker.calls if c[0] == "pull"]
    assert pulled == [images.ZAP_IMAGE, images.NUCLEI_IMAGE, images.CURL_IMAGE]
    assert all("@sha256:" in image for image in pulled)  # by pinned digest
    assert docker.built == [(BOX_IMAGE, str(box / "docker/attack-box/Dockerfile"), str(box))]

    # already there: not pulled or built again (and never removed)
    docker2 = BoxDocker(
        local_images=(images.ZAP_IMAGE, images.NUCLEI_IMAGE, images.CURL_IMAGE, BOX_IMAGE)
    )
    docker2.box_label = recipe_digest(box)  # criterion 20: present and current
    monkeypatch.setattr(
        "assay.installer.default_deps",
        lambda: world.deps(free_bytes=lambda _p: 20 * GB, docker=docker2, attack_box_dir=box),
    )
    result = invoke("--images", "--tools", "gitleaks")
    assert result.exit_code == 0
    assert not [c for c in docker2.calls if c[0] in ("pull", "build", "rm", "rmi")]


# -- C26 ---------------------------------------------------------------------------------------


def test_adapter_binary_lookup_and_ledger(git_repo: Path, tmp_path: Path) -> None:
    # the real runner resolves a bare name to ~/.assay/tools/bin first
    bin_dir().mkdir(parents=True)
    exe = bin_dir() / "gitleaks"
    exe.write_text('#!/bin/sh\necho "from the assay folder"\n')
    exe.chmod(0o755)
    out = run_binary(["gitleaks", "version"])
    assert out.stdout.strip() == "from the assay folder"

    # the ledger says which path the tool used, and where it came from
    findings = tmp_path / "f.json"
    opts = ScanOptions(target=str(git_repo), out=findings, tools=["gitleaks"])
    run_cli(opts, FakeRunner(default_handlers()))
    notes = next(c for c in json.loads(findings.read_text())["coverage"] if c["tool"] == "gitleaks")
    assert f"binary: {exe} (from assay)" in notes["notes"]

    exe.unlink()
    run_cli(opts, FakeRunner(default_handlers()), locate=lambda n: (f"/usr/bin/{n}", "PATH"))
    notes = next(c for c in json.loads(findings.read_text())["coverage"] if c["tool"] == "gitleaks")
    assert "binary: /usr/bin/gitleaks (from PATH)" in notes["notes"]


# -- C27 ---------------------------------------------------------------------------------------


def fake_which(present: set[str]) -> Callable[[str], str | None]:
    return lambda name: f"/usr/bin/{name}" if name in present else None


def version_runner(argv, *, cwd=None, timeout=0, extra_env=None) -> Outcome:
    name = Path(argv[0]).name
    if name == "docker":
        return Outcome(0, "27.0\n")
    return Outcome(0, f"{name} 9.8.7\n")


def doctor_deps(world: World, present: set[str]) -> DoctorDeps:
    return DoctorDeps(
        manifest=Manifest({"schema": 1, "tools": world.tools}, world.root),
        runner=version_runner,
        which=fake_which(present),
        docker=lambda r: type(
            "D",
            (),
            {"daemon_ok": lambda self: True, "inspect_images": lambda self, refs: {}},
        )(),
    )


ALL = {"trivy", "gitleaks", "trufflehog", "semgrep", "guarddog", "codeql", "docker"}


def test_doctor_report_and_exit_codes(world: World, monkeypatch) -> None:
    monkeypatch.setattr("assay.doctor.default_deps", lambda: doctor_deps(world, ALL))
    result = runner.invoke(app, ["doctor"])
    assert result.exit_code == 0, result.output
    assert re.search(r"trivy\s+9\.8\.7\s+PATH\s+/usr/bin/trivy", result.output)
    assert "docker" in result.output and "daemon running" in result.output
    assert "ready" in result.output

    # one required tool missing: exit 1, named; an installed copy shows origin `assay`
    monkeypatch.setattr(
        "assay.doctor.default_deps", lambda: doctor_deps(world, ALL - {"gitleaks", "codeql"})
    )
    result = runner.invoke(app, ["doctor"])
    assert result.exit_code == 1, result.output
    assert (
        re.search(r"gitleaks\s+missing", result.output)
        and "not ready: missing gitleaks" in result.output
    )
    assert re.search(r"codeql\s+missing\s+-\s+\(optional", result.output)  # optional: no failure

    only_codeql_missing = ALL - {"codeql"}
    monkeypatch.setattr(
        "assay.doctor.default_deps", lambda: doctor_deps(world, only_codeql_missing)
    )
    assert runner.invoke(app, ["doctor"]).exit_code == 0

    exe = bin_dir() / "gitleaks"
    bin_dir().mkdir(parents=True)
    exe.write_text("#!/bin/sh\n")
    exe.chmod(0o755)
    monkeypatch.setattr("assay.doctor.default_deps", lambda: doctor_deps(world, ALL - {"gitleaks"}))
    result = runner.invoke(app, ["doctor"])
    assert result.exit_code == 0 and re.search(r"gitleaks\s+9\.8\.7\s+assay", result.output)


def test_doctor_json_same_data(world: World, monkeypatch) -> None:
    deps = doctor_deps(world, ALL - {"trufflehog"})
    monkeypatch.setattr("assay.doctor.default_deps", lambda: deps)
    result = runner.invoke(app, ["doctor", "--json"])
    assert result.exit_code == 1
    data = json.loads(result.output)
    assert data == collect(deps)
    by_name = {t["name"]: t for t in data["tools"]}
    assert by_name["trufflehog"]["status"] == "missing" and by_name["trufflehog"]["origin"] is None
    assert by_name["trivy"]["origin"] == "PATH" and by_name["trivy"]["version"] == "9.8.7"
    assert by_name["codeql"]["required"] is False
    assert data["ready"] is False and data["missing"] == ["trufflehog"]
    assert data["docker"]["daemon"] is True and data["home"]["path"]


# -- C31 (doctor half) -------------------------------------------------------------------------


def test_doctor_warns_loose_home_permissions(world: World, monkeypatch, _assay_home: Path) -> None:
    monkeypatch.setattr("assay.doctor.default_deps", lambda: doctor_deps(world, ALL))
    # through the CLI the start-up repair runs first: doctor still says what it found
    _assay_home.mkdir(parents=True)
    _assay_home.chmod(0o755)
    result = runner.invoke(app, ["doctor"])
    assert result.exit_code == 0  # a warning, not a failure
    assert "warning:" in result.output and "had mode 0755" in result.output
    assert stat.S_IMODE(_assay_home.stat().st_mode) == 0o700
    data = json.loads(runner.invoke(app, ["doctor", "--json"]).output)
    assert any("0755" in w for w in data["warnings"])

    # a folder that is still loose when doctor looks (the repair could not run): the same warning
    _assay_home.chmod(0o750)
    report = collect(doctor_deps(world, ALL))
    assert report["home"]["mode"] == "0750"
    assert any("group or others can read it" in w and "chmod 700" in w for w in report["warnings"])


# -- C28 ---------------------------------------------------------------------------------------


def test_install_skips_current_unless_force(world: World) -> None:
    assert invoke("--tools", "trivy,semgrep").exit_code == 0
    first = (len(world.downloads), len(world.uv_calls))
    result = invoke("--tools", "trivy,semgrep")
    assert result.exit_code == 0 and "already installed" in result.output
    assert (len(world.downloads), len(world.uv_calls)) == first  # nothing fetched again
    result = invoke("--tools", "trivy,semgrep", "--force")
    assert result.exit_code == 0
    assert len(world.downloads) == first[0] + 1 and len(world.uv_calls) > first[1]


def test_failed_forced_reinstall_keeps_the_working_copy(world: World) -> None:
    assert invoke("--tools", "trivy").exit_code == 0
    world.tools["trivy"]["assets"]["darwin-arm64"]["sha256"] = "a" * 64
    assert invoke("--tools", "trivy", "--force").exit_code == 3
    assert (bin_dir() / "trivy").exists() and (tools_dir() / "trivy" / "0.74.0" / "trivy").is_file()


# -- safe extraction ---------------------------------------------------------------------------


def info(name: str, kind: bytes = tarfile.REGTYPE, link: str = "") -> tarfile.TarInfo:
    member = tarfile.TarInfo(name)
    member.type = kind
    member.linkname = link
    return member


@pytest.mark.parametrize(
    ("member", "unsafe"),
    [
        (info("bin/tool"), False),
        (info("dir/", tarfile.DIRTYPE), False),
        (info("bin/alias", tarfile.SYMTYPE, "tool"), False),
        (info("/etc/passwd"), True),
        (info("../evil"), True),
        (info("a/../../evil"), True),
        (info("l", tarfile.SYMTYPE, "../../outside"), True),
        (info("l", tarfile.SYMTYPE, "/etc/passwd"), True),
        (info("h", tarfile.LNKTYPE, "../outside"), True),
        (info("dev", tarfile.CHRTYPE), True),
        (info("fifo", tarfile.FIFOTYPE), True),
    ],
)
def test_member_problem_table(tmp_path: Path, member: tarfile.TarInfo, unsafe: bool) -> None:
    assert (member_problem(member, tmp_path.resolve()) is not None) is unsafe


def test_unsafe_archive_writes_nothing_outside(tmp_path: Path) -> None:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        ok = tarfile.TarInfo("ok.txt")
        ok.size = 2
        tar.addfile(ok, io.BytesIO(b"ok"))
        bad = tarfile.TarInfo("../escaped.txt")
        bad.size = 3
        tar.addfile(bad, io.BytesIO(b"bad"))
    archive = tmp_path / "a.tar.gz"
    archive.write_bytes(buf.getvalue())
    dest = tmp_path / "out" / "unpacked"
    with pytest.raises(InstallError, match="unsafe archive"):
        extract_archive(archive, "tar.gz", dest)
    assert not (tmp_path / "out" / "escaped.txt").exists()
    # a link that points inside is fine and stays inside
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        data = tarfile.TarInfo("real")
        data.size = 1
        tar.addfile(data, io.BytesIO(b"x"))
        link = tarfile.TarInfo("alias")
        link.type, link.linkname = tarfile.SYMTYPE, "real"
        tar.addfile(link)
    buf.seek(0)
    with tarfile.open(fileobj=buf, mode="r:gz") as tar:
        safe_extract(tar, tmp_path / "ok")
    assert (tmp_path / "ok" / "alias").read_text() == "x"


def test_download_refuses_http() -> None:
    from assay.installer import download_https

    with pytest.raises(InstallError, match="non-https"):
        download_https("http://example.invalid/x", Path("/nonexistent"))


# -- the shipped manifest ----------------------------------------------------------------------


def test_shipped_manifest_is_complete_and_pinned() -> None:
    manifest = load_manifest()
    tools = manifest.tools
    wanted = {"trivy", "gitleaks", "trufflehog", "semgrep", "guarddog", "zizmor"}
    # opengrep (AD-255) and kube-linter (AD-299): optional, kind binary; checkov: optional venv
    wanted |= {"codeql", "sqlmap", "opengrep", "checkov", "kube-linter"}
    wanted |= {"dalfox"}  # param-xss (AD-363): optional, kind archive
    assert set(tools) == wanted  # sqlmap-dast (AD-188) added the optional sqlmap
    assert tools["codeql"]["optional"] is True and tools["codeql"]["version"] == "2.27.4"
    for name, spec in tools.items():
        assert re.fullmatch(r"\d+\.\d+\.\d+", spec["version"]), name
        if spec["kind"] == "archive":
            expected = 3 if name == "codeql" else 4  # codeql ships no linux-arm64 bundle
            assert len(spec["assets"]) == expected, name
            for key, asset in spec["assets"].items():
                assert key.split("-")[0] in ("darwin", "linux")
                assert asset["url"].startswith("https://github.com/"), (name, key)
                assert spec["version"] in asset["url"], (name, key)
                assert re.fullmatch(r"[0-9a-f]{64}", asset["sha256"]), (name, key)
        elif spec["kind"] == "binary":  # opengrep: one raw executable per platform
            assert spec["optional"] is True and len(spec["assets"]) == 4, name
            for key, asset in spec["assets"].items():
                assert asset["url"].startswith("https://github.com/"), (name, key)
                assert spec["version"] in asset["url"], (name, key)
                assert re.fullmatch(r"[0-9a-f]{64}", asset["sha256"]), (name, key)
        else:
            text = (manifest.root / spec["requirements"]).read_text()
            pins = re.findall(r"^([A-Za-z0-9_.\-\[\]]+)==\S+ \\$", text, re.M)
            hashes = text.count("--hash=sha256:")
            # sqlmap (AD-188) and zizmor (AD-252) have no dependencies: one pinned package
            assert f"{name}=={spec['version']} \\" in text and len(pins) > (
                0 if name in ("sqlmap", "zizmor") else 20
            )
            assert hashes >= len(pins)  # every pinned package carries at least one hash
    assert platform_key("Darwin", "arm64") == "darwin-arm64"
    assert platform_key("Linux", "x86_64") == "linux-amd64"
    assert platform_key("Linux", "aarch64") == "linux-arm64"
    with pytest.raises(InstallError):
        platform_key("Windows", "AMD64")


# -- -m real: one real install -----------------------------------------------------------------


@pytest.mark.real
def test_real_install_of_gitleaks(_assay_home: Path) -> None:
    from assay.installer import run_install

    lines: list[str] = []
    assert run_install(["gitleaks"], with_images=False, force=False, say=lines.append) == 0, lines
    out = run_binary(["gitleaks", "version"])
    assert out.rc == 0 and "8.30.1" in out.stdout
    assert (bin_dir() / "gitleaks").resolve().is_relative_to(_assay_home.resolve())
    again: list[str] = []
    assert run_install(["gitleaks"], with_images=False, force=False, say=again.append) == 0
    assert "already installed" in "\n".join(again)
