"""sqlmap-dast S3 (criteria 27-30): the pinned, hash-checked install and `assay doctor`."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from assay.doctor import DoctorDeps, collect, render_text
from assay.dynamic.sqlmap_stage import find_tree
from assay.installer import MARKER, InstallDeps, load_manifest, run_install
from assay.runner import Outcome
from assay.tools import sqlmap as sm
from assay.tools.locate import bin_dir, tools_dir

WHEEL_SHA = "223a0dda06eadb8eb8a06d2e9ef90281919fdc2203d9cf5979da3311d6af440a"


class FakeUv:
    """A fake `uv`: records argv; `venv` makes the directory, `pip install` lays down the layout of
    the real sqlmap wheel (`lib/python3.12/site-packages/sqlmap/sqlmap.py` and `bin/sqlmap`)."""

    def __init__(self, fail_pip: bool = False) -> None:
        self.calls: list[list[str]] = []
        self.fail_pip = fail_pip

    def __call__(self, argv, *, cwd=None, timeout=0, extra_env=None) -> Outcome:
        argv = list(argv)
        self.calls.append(argv)
        if argv[1] == "venv":
            (Path(argv[-1]) / "bin").mkdir(parents=True)
            (Path(argv[-1]) / "bin" / "python").write_text("#!/bin/sh\n")
        elif argv[1:3] == ["pip", "install"]:
            if self.fail_pip:
                return Outcome(1, "", "error: hash mismatch for sqlmap")
            venv = Path(argv[argv.index("--python") + 1]).parent.parent
            pkg = venv / "lib" / "python3.12" / "site-packages" / "sqlmap"
            pkg.mkdir(parents=True)
            (pkg / "sqlmap.py").write_text("# fake\n")
            exe = venv / "bin" / "sqlmap"
            exe.write_text('#!/bin/sh\necho "1.10.11#pip"\n')
            exe.chmod(0o755)
        return Outcome(0)


def _install(uv: FakeUv, tools: list[str] | None = None):
    said: list[str] = []
    deps = InstallDeps(runner=uv, which=lambda n: "/usr/bin/uv" if n == "uv" else None)
    code = run_install(tools, with_images=False, force=False, deps=deps, say=said.append)
    return code, said


def test_c27_the_manifest_and_requirements_pin_the_same_hashed_version() -> None:
    spec = load_manifest().tools["sqlmap"]
    assert spec["version"] == sm.PINNED_VERSION == "1.10.11"
    assert spec["kind"] == "venv" and spec["optional"] is True and spec["binary"] == "bin/sqlmap"
    text = (load_manifest().root / spec["requirements"]).read_text()
    assert "sqlmap==1.10.11" in text and f"--hash=sha256:{WHEEL_SHA}" in text
    assert text.count("--hash=sha256:") == 2  # the wheel and the sdist
    assert "GPL-2.0" in spec["notice"] and "never copies or imports" in spec["notice"]


def test_c27_install_runs_uv_with_require_hashes_links_and_says_the_notice() -> None:
    uv = FakeUv()
    code, said = _install(uv, ["sqlmap"])
    assert code == 0
    pip = next(c for c in uv.calls if c[1:3] == ["pip", "install"])
    assert "--require-hashes" in pip and pip[-1].endswith("requirements/sqlmap-1.10.11.txt")
    assert (tools_dir() / "sqlmap" / "1.10.11" / MARKER).is_file()
    assert (bin_dir() / "sqlmap").is_symlink()
    assert any(line.startswith("notice: sqlmap is GPL-2.0") for line in said)
    assert find_tree("1.10.11") is not None


def test_c27_a_plain_install_does_not_install_sqlmap() -> None:
    assert "sqlmap" not in load_manifest().default_names()
    uv = FakeUv()
    _install(uv, None)
    assert not any("sqlmap" in " ".join(c) for c in uv.calls)


def test_c28_a_hash_failure_fails_named_with_exit_3_and_leaves_nothing() -> None:
    code, said = _install(FakeUv(fail_pip=True), ["sqlmap"])
    assert code == 3
    assert any("sqlmap" in line and "FAILED" in line for line in said)
    assert "failed: sqlmap" in said
    assert not (tools_dir() / "sqlmap" / "1.10.11").exists()
    assert not (bin_dir() / "sqlmap").exists()
    assert find_tree("1.10.11") is None


def _doctor(present: set[str], with_installed: bool = False) -> DoctorDeps:
    def which(name: str) -> str | None:
        return f"/usr/bin/{name}" if name in present else None

    def runner(argv, *, cwd=None, timeout=0, extra_env=None) -> Outcome:
        return Outcome(0, "9.9.9")

    docker = type(
        "D", (), {"daemon_ok": lambda self: True, "inspect_images": lambda self, refs: {}}
    )
    return DoctorDeps(
        manifest=load_manifest(), runner=runner, which=which, docker=lambda r: docker()
    )


ALL_REQUIRED = {"trivy", "gitleaks", "trufflehog", "semgrep", "guarddog", "zizmor", "docker"}


def test_c29_doctor_lists_sqlmap_as_optional_and_ready_does_not_change() -> None:
    report = collect(_doctor(ALL_REQUIRED))
    row = next(t for t in report["tools"] if t["name"] == "sqlmap")
    assert row["required"] is False and row["manifest_version"] == "1.10.11"
    assert row["status"] == "missing" and report["ready"] is True
    text = render_text(report)
    assert "(optional, run: assay install --tools sqlmap" in text
    assert json.loads(json.dumps(report))["missing"] == []


def test_c29_a_sqlmap_only_the_path_has_is_not_reported_as_usable() -> None:
    report = collect(_doctor(ALL_REQUIRED | {"sqlmap"}))
    row = next(t for t in report["tools"] if t["name"] == "sqlmap")
    assert row["status"] == "missing"
    assert "only the copy from assay install is used" in render_text(report)


def test_c29_an_installed_sqlmap_is_ok() -> None:
    _install(FakeUv(), ["sqlmap"])
    report = collect(_doctor(ALL_REQUIRED | {"sqlmap"}))
    row = next(t for t in report["tools"] if t["name"] == "sqlmap")
    assert row["status"] == "ok" and row["origin"] == "assay"


def test_c30_find_tree_returns_only_the_pinned_installed_tree(tmp_path: Path) -> None:
    assert find_tree("1.10.11") is None
    _install(FakeUv(), ["sqlmap"])
    tree = find_tree("1.10.11")
    assert tree is not None and tree.name == "sqlmap" and (tree / "sqlmap.py").is_file()
    assert find_tree("1.9.0") is None
    (tree / "sqlmap.py").unlink()
    assert find_tree("1.10.11") is None


@pytest.mark.parametrize("name", ["semgrep", "guarddog"])
def test_the_other_venv_tools_are_untouched(name: str) -> None:
    assert load_manifest().tools[name]["kind"] == "venv"
