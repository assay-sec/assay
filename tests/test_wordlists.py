"""Attack box wordlists (AD-097): they live in `~/.assay/wordlists/` (or a directory the user
names in `~/.assay/config.yaml`), install by choice, and the box mounts them read-only. A scanned
repository's `assay.yaml` never takes part. Needs no network and no Docker."""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path

import pytest
import yaml

from assay import wordlists as wl
from assay.config import UsageError, load_config
from assay.doctor import DoctorDeps, collect
from assay.globalconfig import global_config_path, load_global
from assay.hunt.tools import DESCRIPTIONS, box_exec_description
from assay.installer import InstallError, load_manifest
from assay.wordlists import WordlistDeps
from tests.test_h1_hunt_session import HuntDocker, deps_for, hunt
from tests.test_h2_hunt_replay import scan as scan


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class Net:
    """A downloader that serves `files` (url -> bytes) and records what was asked."""

    def __init__(self, files: dict[str, bytes]) -> None:
        self.files = files
        self.asked: list[str] = []

    def __call__(self, url: str, dest: Path, max_bytes: int) -> None:
        self.asked.append(url)
        if not url.startswith("https://"):
            raise InstallError("refused a non-https URL")
        data = self.files[url]
        if len(data) > max_bytes:
            raise InstallError("too large")
        dest.write_bytes(data)


@pytest.fixture
def curated(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> dict[str, bytes]:
    """Two curated files with their own pinned checksums file."""
    blobs = {
        "Discovery/Web-Content/common.txt": b"admin\napi\nlogin\n",
        "Fuzzing/XSS/robot-friendly/XSS-Jhaddix.txt": b"<script>alert(1)</script>\n",
    }
    sums = tmp_path / "sums.sha256"
    sums.write_text("".join(f"{digest(b)}  {p}\n" for p, b in blobs.items()))
    monkeypatch.setattr(wl, "CURATED_SUMS", sums)
    return blobs


def served(blobs: dict[str, bytes]) -> Net:
    return Net({f"{wl.RAW_BASE}/{p}": b for p, b in blobs.items()})


def quiet(net: Net, **kw: object) -> WordlistDeps:
    return WordlistDeps(downloader=net, say=lambda _m: None, **kw)  # type: ignore[arg-type]


# -- the committed checksums ---------------------------------------------------------------


def test_curated_list_is_pinned_by_commit_and_sha256() -> None:
    assert re.fullmatch(r"[0-9a-f]{40}", wl.SECLISTS_COMMIT)
    assert wl.SECLISTS_COMMIT in wl.RAW_BASE and "master" not in wl.RAW_BASE
    assert wl.SECLISTS_COMMIT in wl.FULL_URL
    assert re.fullmatch(r"[0-9a-f]{64}", wl.FULL_SHA256)
    entries = wl.curated_entries()
    assert len(entries) >= 40
    assert all(re.fullmatch(r"[0-9a-f]{64}", d) for d, _ in entries)
    paths = {p for _, p in entries}
    for must in (
        "Discovery/Web-Content/common.txt",
        "Discovery/Web-Content/raft-medium-directories.txt",
        "Discovery/Web-Content/burp-parameter-names.txt",
        "Discovery/Web-Content/api/api-endpoints.txt",
        "Fuzzing/Databases/SQLi/Generic-SQLi.txt",
        "Passwords/Common-Credentials/10k-most-common.txt",
    ):
        assert must in paths


# -- install: curated ----------------------------------------------------------------------


def test_curated_install_verifies_every_file_and_writes_a_manifest(
    curated: dict[str, bytes],
) -> None:
    net = served(curated)
    assert wl.run_wordlists_install("curated", None, [], yes=False, deps=quiet(net)) == 0
    root = wl.wordlists_dir()
    for path, data in curated.items():
        assert (root / path).read_bytes() == data
    manifest = json.loads((root / "MANIFEST.json").read_text())
    assert manifest["source"] == "curated" and manifest["commit"] == wl.SECLISTS_COMMIT
    assert {f["path"]: f["sha256"] for f in manifest["files"]} == {
        p: digest(b) for p, b in curated.items()
    }
    assert "MIT" in (root / "README.txt").read_text()
    assert load_global().wordlists.source == "curated"  # type: ignore[union-attr]


def test_a_changed_file_fails_the_install_and_leaves_nothing(
    curated: dict[str, bytes], capsys: pytest.CaptureFixture[str]
) -> None:
    tampered = dict(curated)
    tampered["Discovery/Web-Content/common.txt"] = b"admin\nEVIL\n"
    code = wl.run_wordlists_install("curated", None, [], yes=False, deps=quiet(served(tampered)))
    assert code == 3
    assert "sha256" in capsys.readouterr().err
    assert not wl.wordlists_dir().exists()
    assert not list(wl.assay_home().glob(".wordlists-*"))
    assert wl.mount_dir() is None


def test_a_failed_reinstall_keeps_the_previous_wordlists(curated: dict[str, bytes]) -> None:
    assert (
        wl.run_wordlists_install("curated", None, [], yes=False, deps=quiet(served(curated))) == 0
    )
    bad = dict(curated)
    bad["Discovery/Web-Content/common.txt"] = b"x"
    assert wl.run_wordlists_install("curated", None, [], yes=False, deps=quiet(served(bad))) == 3
    assert (wl.wordlists_dir() / "Discovery/Web-Content/common.txt").read_bytes() == curated[
        "Discovery/Web-Content/common.txt"
    ]


# -- install: full -------------------------------------------------------------------------


def test_full_needs_confirmation_and_free_disk(capsys: pytest.CaptureFixture[str]) -> None:
    net = Net({})
    deps = quiet(net, confirm=lambda _q: False)
    assert wl.run_wordlists_install("full", None, [], yes=False, deps=deps) == 2
    assert net.asked == []  # nothing downloaded without a yes
    low = quiet(net, free_bytes=lambda _p: 14 * 1024**3)
    assert wl.run_wordlists_install("full", None, [], yes=True, deps=low) == 3
    assert "15 GB" in capsys.readouterr().err
    assert net.asked == []


def test_full_refuses_an_archive_whose_sha256_is_not_the_pinned_one() -> None:
    net = Net({wl.FULL_URL: b"not the archive"})
    deps = quiet(net, free_bytes=lambda _p: 100 * 1024**3)
    assert wl.run_wordlists_install("full", None, [], yes=True, deps=deps) == 3
    assert not wl.wordlists_dir().exists()


def test_full_unpacks_the_pinned_archive_without_its_top_directory(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import io
    import tarfile

    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        data = b"admin\n"
        info = tarfile.TarInfo(f"SecLists-{wl.SECLISTS_COMMIT}/Discovery/Web-Content/common.txt")
        info.size = len(data)
        tar.addfile(info, io.BytesIO(data))
    archive = buf.getvalue()
    monkeypatch.setattr(wl, "FULL_SHA256", digest(archive))
    deps = quiet(Net({wl.FULL_URL: archive}), free_bytes=lambda _p: 100 * 1024**3)
    assert wl.run_wordlists_install("full", None, [], yes=True, deps=deps) == 0
    assert (wl.wordlists_dir() / "Discovery/Web-Content/common.txt").read_bytes() == b"admin\n"
    assert json.loads((wl.wordlists_dir() / "MANIFEST.json").read_text())["source"] == "full"


# -- install: urls, dir, none --------------------------------------------------------------


def test_urls_are_https_only_and_their_sha256_is_recorded() -> None:
    body = b"one\ntwo\n"
    net = Net({"https://example.test/lists/mine.txt": body})
    deps = quiet(net)
    assert (
        wl.run_wordlists_install(None, None, ["http://example.test/x.txt"], yes=False, deps=deps)
        == 2
    )
    assert net.asked == []
    assert (
        wl.run_wordlists_install(
            None, None, ["https://example.test/lists/mine.txt"], yes=False, deps=deps
        )
        == 0
    )
    manifest = json.loads((wl.wordlists_dir() / "MANIFEST.json").read_text())
    assert manifest["source"] == "urls"
    assert manifest["files"] == [
        {
            "path": "mine.txt",
            "url": "https://example.test/lists/mine.txt",
            "sha256": digest(body),
            "bytes": len(body),
        }
    ]


def test_urls_have_a_size_cap_per_file_and_in_total(monkeypatch: pytest.MonkeyPatch) -> None:
    big = b"a" * 64
    monkeypatch.setattr(wl, "MAX_URL_FILE_BYTES", 50)
    net = Net({"https://example.test/big.txt": big})
    assert (
        wl.run_wordlists_install(
            None, None, ["https://example.test/big.txt"], yes=False, deps=quiet(net)
        )
        == 3
    )
    monkeypatch.setattr(wl, "MAX_URL_FILE_BYTES", 1000)
    monkeypatch.setattr(wl, "MAX_URL_TOTAL_BYTES", 100)
    net = Net({"https://example.test/a.txt": big, "https://example.test/b.txt": big})
    urls = ["https://example.test/a.txt", "https://example.test/b.txt"]
    assert wl.run_wordlists_install(None, None, urls, yes=False, deps=quiet(net)) == 3
    assert not wl.wordlists_dir().exists()


def test_own_directory_is_recorded_not_copied(tmp_path: Path) -> None:
    mine = tmp_path / "mine"
    mine.mkdir()
    (mine / "words.txt").write_text("x\n")
    assert wl.run_wordlists_install(None, str(mine), [], yes=False, deps=quiet(Net({}))) == 0
    cfg = yaml.safe_load(global_config_path().read_text())
    assert cfg["wordlists"] == {"source": "dir", "dir": str(mine.resolve())}
    assert not wl.wordlists_dir().exists()
    assert wl.mount_dir() == mine.resolve()
    missing = str(tmp_path / "nope")
    assert wl.run_wordlists_install(None, missing, [], yes=False, deps=quiet(Net({}))) == 2


def test_none_removes_the_installed_wordlists(curated: dict[str, bytes]) -> None:
    wl.run_wordlists_install("curated", None, [], yes=False, deps=quiet(served(curated)))
    assert wl.mount_dir() is not None
    assert wl.run_wordlists_install("none", None, [], yes=False, deps=quiet(Net({}))) == 0
    assert wl.mount_dir() is None and not wl.wordlists_dir().exists()


def test_exactly_one_source_is_required() -> None:
    both = wl.run_wordlists_install("curated", "/tmp", [], yes=False, deps=quiet(Net({})))
    assert both == 2


# -- AD-097: a scanned repository never chooses a host path --------------------------------


def test_repo_assay_yaml_cannot_set_wordlists(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    evil = tmp_path / "evil"
    evil.mkdir()
    repo_file = tmp_path / "assay.yaml"
    repo_file.write_text(f"fail_on: high\nwordlists:\n  source: dir\n  dir: {evil}\n")
    cfg = load_config(repo_file)
    assert cfg.fail_on == "high"  # the rest of the file still applies
    assert not hasattr(cfg, "wordlists")
    err = capsys.readouterr().err
    assert "ignoring wordlists" in err and str(repo_file) in err and "AD-097" in err
    assert wl.mount_dir() is None  # nothing was mounted because of it


def test_global_config_validates_the_wordlists_block(tmp_path: Path) -> None:
    path = global_config_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("wordlists:\n  source: dir\n")
    with pytest.raises(UsageError, match="dir"):
        load_global()
    path.write_text("wordlists:\n  source: dir\n  dir: relative/path\n")
    with pytest.raises(UsageError, match="absolute"):
        load_global()
    path.write_text("wordlists:\n  source: dir\n  dir: /data/a:b\n")
    with pytest.raises(UsageError, match="colon"):
        load_global()
    path.write_text("wordlists:\n  source: curated\n")
    assert load_global().wordlists.source == "curated"  # type: ignore[union-attr]


# -- the box and the tool description ------------------------------------------------------


def test_box_exec_description_names_the_mount_only_when_mounted(
    curated: dict[str, bytes],
) -> None:
    assert "/usr/share/wordlists" not in box_exec_description()
    assert box_exec_description() == DESCRIPTIONS["box_exec"]
    wl.run_wordlists_install("curated", None, [], yes=False, deps=quiet(served(curated)))
    text = box_exec_description()
    assert "/usr/share/wordlists" in text and "read-only" in text
    wl.run_wordlists_install("none", None, [], yes=False, deps=quiet(Net({})))
    assert "wordlists" not in box_exec_description()


def test_attack_box_gets_a_read_only_mount_only_when_wordlists_exist(
    scan: Path,
    curated: dict[str, bytes],
) -> None:
    docker = HuntDocker()
    deps, _ = deps_for(docker)
    hunt(scan, deps)
    assert not any("/usr/share/wordlists" in a for a in docker.box_run())
    wl.run_wordlists_install("curated", None, [], yes=False, deps=quiet(served(curated)))
    docker = HuntDocker()
    deps, _ = deps_for(docker)
    hunt(scan, deps)
    run = docker.box_run()
    assert f"{wl.wordlists_dir()}:/usr/share/wordlists:ro" in run


# -- doctor --------------------------------------------------------------------------------


def test_doctor_reports_the_wordlists(curated: dict[str, bytes]) -> None:
    deps = DoctorDeps(manifest=load_manifest(), which=lambda _n: None)
    assert collect(deps)["wordlists"]["present"] is False
    wl.run_wordlists_install("curated", None, [], yes=False, deps=quiet(served(curated)))
    got = collect(deps)["wordlists"]
    expected = sum(len(b) for b in curated.values())
    assert got == {
        "present": True,
        "source": "curated",
        "path": str(wl.wordlists_dir()),
        "files": 2,
        "bytes": expected,
    }


# -- the commands --------------------------------------------------------------------------


def test_assay_install_wordlists_dir_flag_records_the_directory(tmp_path: Path) -> None:
    from typer.testing import CliRunner

    from assay.cli import app

    mine = tmp_path / "mine"
    mine.mkdir()
    result = CliRunner().invoke(app, ["install", "--wordlists-dir", str(mine)])
    assert result.exit_code == 0, result.output
    assert wl.mount_dir() == mine.resolve()
    bad = CliRunner().invoke(app, ["install", "--wordlists", "huge"])
    assert bad.exit_code == 2


def test_config_wizard_asks_for_wordlists_and_installs_the_answer(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from assay import wizard

    calls: list[tuple[object, ...]] = []

    def fake_install(choice, directory, urls, *, yes, deps=None):  # type: ignore[no-untyped-def]
        calls.append((choice, directory, urls, yes))
        return 0

    monkeypatch.setattr(wl, "run_wordlists_install", fake_install)
    asked: list[str] = []

    def fake_ask(question: str, default: object, **_kw: object) -> str:
        asked.append(f"{question}|{default}")
        return "full"

    monkeypatch.setattr(wizard, "_ask", fake_ask)
    assert wizard._wordlists_step(wizard.ConfigFlags(), tty=True) == 0
    assert asked == ["Wordlists for the attack box (none, curated, full)|curated"]
    assert calls == [("full", None, [], False)]
    calls.clear()
    assert wizard._wordlists_step(wizard.ConfigFlags(wordlists="none", yes=True), tty=False) == 0
    assert calls == [("none", None, [], True)]
    calls.clear()
    assert wizard._wordlists_step(wizard.ConfigFlags(), tty=False) == 0  # no terminal, no flag
    assert calls == []
    assert wizard._wordlists_step(wizard.ConfigFlags(wordlists="huge"), tty=False) == 2
