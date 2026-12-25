"""Regression tests for Wave 1 security and reliability hardening fixes."""

from __future__ import annotations

import json
import socket
from pathlib import Path

import pytest

from assay import doctor, globalconfig, mcp_roots
from assay.config import HuntConfig, UsageError
from assay.dynamic import recipe
from assay.hunt import runtime_box
from assay.hunt import secrets as hunt_secrets
from assay.mcp_server import McpError, ScanManager, build_options
from assay.redact import Redactor
from assay.runner import Outcome
from assay.tools import locate
from assay.triggers import spawn


def test_mcp_roots_rejects_unsafe_remote_urls(tmp_path: Path) -> None:
    roots = [tmp_path]
    for bad in (
        "http://example.com/org/repo.git",
        "ssh://git@github.com/org/repo.git",
        "git://github.com/org/repo.git",
        "git@github.com:org/repo.git",
        "https://localhost/org/repo.git",
        "https://127.0.0.1/org/repo.git",
        "https://169.254.169.254/latest/meta-data/",
        "https://10.0.0.5/internal/repo.git",
        "https://[::1]/repo.git",
    ):
        with pytest.raises(UsageError):
            mcp_roots.check_target(bad, roots)
    assert mcp_roots.check_target("https://github.com/org/repo.git", roots) == (
        "https://github.com/org/repo.git"
    )


def test_mcp_build_options_forces_untrusted_repo_config_and_rejects_negative_cursor(
    tmp_path: Path,
) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    opts, _ = build_options(str(repo), None, None, roots=[tmp_path])
    assert opts.untrusted_repo_config is True

    mgr = ScanManager(roots=[tmp_path])
    with pytest.raises(McpError, match="bad cursor"):
        mgr.findings("run-1", cursor="-5")


def test_validate_compose_blocks_extra_hosts_interpolation_and_custom_security_opt(
    tmp_path: Path,
) -> None:
    def check(svc: dict) -> None:
        compose = recipe.Compose(
            path=tmp_path / "compose.yaml",
            project_dir=tmp_path,
            data={"services": {"app": svc}},
        )
        recipe.validate_compose(compose, tmp_path)

    with pytest.raises(UsageError, match="extra_hosts"):
        check({"image": "nginx", "extra_hosts": ["h:${X:-host-gateway}"]})
    for bad_opt in (
        "seccomp:./allow-all.json",
        "apparmor:custom",
        "no-new-privileges:false",
        "seccomp=unconfined",
    ):
        with pytest.raises(UsageError, match="security_opt"):
            check({"image": "nginx", "security_opt": [bad_opt]})
    check({"image": "nginx", "security_opt": ["no-new-privileges:true"]})


def test_runtime_box_read_output_rejects_symlinks_and_caps_size(tmp_path: Path) -> None:
    secret = tmp_path / "host-secret.txt"
    secret.write_text("TOP_SECRET", encoding="utf-8")
    link = tmp_path / "out.json"
    link.symlink_to(secret)
    assert runtime_box._read_box_output(link) == ""

    regular = tmp_path / "real.json"
    regular.write_text("x" * 100, encoding="utf-8")
    assert runtime_box._read_box_output(regular) == "x" * 100


def test_globalconfig_blocks_repo_loopback_base_url_when_key_present() -> None:
    warnings: list[str] = []
    merged = globalconfig.merge_hunt(
        HuntConfig(base_url="http://127.0.0.1:9999/v1"),
        HuntConfig(driver="openai", api_key_env="OPENAI_API_KEY"),
        warn=warnings.append,
    )
    assert merged.base_url is None
    assert any("hunt.base_url" in w for w in warnings)

    warnings.clear()
    merged_ant = globalconfig.merge_hunt(
        HuntConfig(base_url="http://localhost:8888"),
        HuntConfig(driver="anthropic"),
        warn=warnings.append,
    )
    assert merged_ant.base_url is None
    assert any("hunt.base_url" in w for w in warnings)


def test_hunt_secrets_hardens_gitleaks_dir_invocation(tmp_path: Path) -> None:
    seen: list[list[str]] = []

    def runner(argv, **_kw):
        seen.append(list(argv))
        report = Path(argv[argv.index("--report-path") + 1])
        report.write_text("[]", encoding="utf-8")
        return Outcome(0, "", "")

    note = hunt_secrets.register_from(runner, tmp_path, Redactor())
    assert note is None
    assert seen
    argv = seen[0]
    assert "--config" in argv
    assert "--gitleaks-ignore-path" in argv
    assert "--ignore-gitleaks-allow" in argv


def test_triggers_spawn_reads_logs_live_json(tmp_path: Path) -> None:
    folder = tmp_path / "2026-01-01T00-00-00Z"
    logs = folder / "findings.run" / "logs"
    logs.mkdir(parents=True)
    (logs / "live.json").write_text(
        json.dumps({"pid": 4242, "host": socket.gethostname()}), encoding="utf-8"
    )
    assert spawn._live_pid(folder) == 4242


def test_locate_and_doctor_handle_permission_error(monkeypatch: pytest.MonkeyPatch) -> None:
    def boom(self: Path) -> bool:
        raise PermissionError(1, "Operation not permitted")

    monkeypatch.setattr(Path, "is_file", boom)
    assert locate.locate("trivy", which=lambda _n: "/usr/bin/trivy") == ("/usr/bin/trivy", "PATH")

    def boom_exists(self: Path) -> bool:
        raise PermissionError(1, "Operation not permitted")

    monkeypatch.setattr(Path, "exists", boom_exists)
    deps = doctor.DoctorDeps(
        runner=lambda *_a, **_k: Outcome(1, "", ""),
        which=lambda _n: None,
        alerts_schedule=lambda: {"installed": False},
    )
    report = doctor.collect(deps)
    assert any("not accessible" in w for w in report["warnings"])
