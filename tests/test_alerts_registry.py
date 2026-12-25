"""alert-panel S1 (criteria 1-12): the project registry in `~/.assay/projects/`. Every test runs
under a temporary ASSAY_HOME (conftest); OSV is a fake `Http` that finds nothing."""

from __future__ import annotations

import json
import stat
import threading
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from assay.alerts import capture, registry, snapshot
from assay.cli import app
from assay.config import AlertsConfig, ScanOptions
from assay.globalconfig import GlobalConfig
from assay.home import assay_home
from assay.scan import Environment
from assay.supply_chain.http import Response
from assay.tools.base import ToolRun
from tests.conftest import FakeRunner, git, run_cli

CLI = CliRunner()
KEY = "k-0123456789ab"


def osv_none(method: str, url: str, body: bytes | None, headers: Any) -> Response:
    queries = json.loads(body or b"{}").get("queries", [])
    return Response(200, json.dumps({"results": [{} for _ in queries]}).encode())


PUBLIC = "https://registry.npmjs.org/{n}/-/{n}-1.0.0.tgz"
PRIVATE = "https://npm.corp-registry.example/{n}/-/{n}-1.0.0.tgz"


def npm_lock(public: list[str], private: list[str] | None = None) -> str:
    private = private or []
    pkgs: dict[str, Any] = {"": {"dependencies": {n: "1.0.0" for n in public + private}}}
    for n in public:
        pkgs[f"node_modules/{n}"] = {"version": "1.0.0", "resolved": PUBLIC.format(n=n)}
    for n in private:
        pkgs[f"node_modules/{n}"] = {"version": "1.0.0", "resolved": PRIVATE.format(n=n)}
    return json.dumps({"name": "app", "lockfileVersion": 3, "packages": pkgs})


def project(tmp_path: Path, files: dict[str, str], name: str = "shop") -> Path:
    repo = tmp_path / name
    repo.mkdir()
    for rel, text in files.items():
        (repo / rel).parent.mkdir(parents=True, exist_ok=True)
        (repo / rel).write_text(text)
    return repo


def scan(repo: Path, deps: dict[str, Any] | None = None, **opts: Any):
    options = ScanOptions(target=str(repo), tools=["supply-chain"], **opts)
    return run_cli(options, FakeRunner({}), **{"http": osv_none, **(deps or {})})


def projects_root() -> Path:
    return assay_home() / "projects"


def the_snapshot() -> dict[str, Any]:
    (row,) = registry.read_index()
    return json.loads((projects_root() / row["key"] / "snapshot.json").read_text())


def files_under(root: Path) -> list[Path]:
    return [p for p in root.rglob("*") if p.is_file()]


def build(inventory: dict[str, Any], document: dict[str, Any] | None = None) -> dict[str, Any]:
    return snapshot.build(inventory, document or {}, key=KEY, label="k", path="/p", run_id=None)


REQ = {"requirements.txt": "requests==2.19.1\n"}

# criterion 1, 2 ------------------------------------------------------------------------------


def test_c1_a_full_scan_writes_the_snapshot_and_the_index_row(tmp_path: Path) -> None:
    repo = project(tmp_path, REQ)
    assert scan(repo).code == 0
    (row,) = registry.read_index()
    folder = projects_root() / row["key"]
    assert row["key"].startswith("shop-") and len(row["key"].rsplit("-", 1)[1]) == 12
    for f in (folder / "snapshot.json", projects_root() / "index.json"):
        assert stat.S_IMODE(f.stat().st_mode) == 0o600
    assert stat.S_IMODE(folder.stat().st_mode) == 0o700
    assert stat.S_IMODE(projects_root().stat().st_mode) == 0o700
    snap = the_snapshot()
    assert snap["schema"] == 1
    assert snap["project"]["label"] == "shop"
    assert snap["project"]["path"] == str(repo.resolve())
    assert snap["project"]["run_id"]


def test_c2_a_dependency_is_five_values(tmp_path: Path) -> None:
    scan(project(tmp_path, REQ))
    assert the_snapshot()["deps"] == [["PyPI", "requests", "2.19.1", "p", "d"]]


# criterion 3 ---------------------------------------------------------------------------------


def test_c3_three_public_and_two_private_packages(tmp_path: Path) -> None:
    lock = npm_lock(["alpha", "beta", "gamma"], ["billing-core", "billing-ui"])
    scan(project(tmp_path, {"package-lock.json": lock}))
    snap = the_snapshot()
    assert [d[1] for d in snap["deps"]] == ["alpha", "beta", "gamma"]
    assert snap["private_count"] == 2
    text = "".join(p.read_text() for p in files_under(projects_root()))
    assert "billing-core" not in text and "corp-registry" not in text


# criterion 4 ---------------------------------------------------------------------------------


def test_c4_no_remote_no_lockfile_path_nothing_private(tmp_path: Path) -> None:
    lock = npm_lock(["alpha"], ["secretpkg"])
    repo = project(tmp_path, {"services/internal-billing/package-lock.json": lock}, name="leakrepo")
    git(repo, "init", "-q")
    git(repo, "remote", "add", "origin", "https://x:tok@host/r.git?token=abc")
    git(repo, "add", "-A")
    git(repo, "commit", "-qm", "first")
    assert scan(repo).code == 0
    snap = the_snapshot()
    text = "".join(p.read_text() for p in files_under(projects_root()))
    # the key, the commit hash and the path are hex or random: they may hold "abc" by chance
    for allowed in (snap["project"]["key"], snap["project"]["commit"], snap["project"]["path"]):
        text = text.replace(allowed, "")
    for needle in ("tok", "abc", "internal-billing", "secretpkg", "host/r.git"):
        assert needle not in text, needle


def test_c4_the_builder_reads_fields_not_documents() -> None:
    inventory = {
        "dependencies": [
            {
                "ecosystem": "npm",
                "name": "a",
                "version": "1.0.0",
                "scope": "production",
                "direct": True,
                "chain": ["a"],
                "path": "services/internal-billing/package-lock.json",
                "hash": "sha512-zzz",
            }
        ]
    }
    snap = build(inventory)
    assert snap["deps"] == [["npm", "a", "1.0.0", "p", "d"]]
    assert "internal-billing" not in json.dumps(snap) and "zzz" not in json.dumps(snap)


# criterion 5 ---------------------------------------------------------------------------------


def test_c5_images_only_from_public_registries() -> None:
    public = [
        "node",
        "bitnami/redis",
        "ghcr.io/o/app",
        "quay.io/o/app",
        "mcr.microsoft.com/dotnet/sdk",
        "gcr.io/p/i",
        "registry.k8s.io/pause",
    ]
    private = ["registry.corp:5000/img", "harbor.internal/team/app", "localhost/app"]
    inventory = {
        "dependencies": [
            {"ecosystem": "Docker", "name": n, "version": "1", "pinned": False}
            for n in public + private
        ]
    }
    snap = build(inventory)
    assert [i[0] for i in snap["images"]] == sorted(public)
    assert "corp" not in json.dumps(snap) and "harbor" not in json.dumps(snap)


def test_actions_and_known_ids() -> None:
    inventory = {
        "dependencies": [
            {"ecosystem": "GitHub Actions", "name": "tj/setup/sub", "version": "v3"},
            {"ecosystem": "GitHub Actions", "name": "a/b", "version": "v4", "pinned": True},
            {"ecosystem": "GitHub Actions", "name": "./local", "version": "local", "local": True},
        ]
    }
    document = {
        "findings": [
            {
                "kind": "sca",
                "rule_id": "CVE-2018-18074",
                "intel": {"aliases": ["ghsa-x84v-xcm2-53pg"]},
            },
            {"kind": "supply-chain", "references": {"advisory": "MAL-2026-5348"}},
            {"kind": "secret", "rule_id": "CVE-2000-0001"},
        ]
    }
    snap = build(inventory, document)
    assert snap["actions"] == [["a/b", "v4", 1], ["tj/setup", "v3", 0]]
    assert snap["deps"] == []
    assert snap["known_ids"] == ["CVE-2018-18074", "GHSA-x84v-xcm2-53pg", "MAL-2026-5348"]


# criterion 6 ---------------------------------------------------------------------------------


def test_c6_no_registry_flag(tmp_path: Path) -> None:
    scan(project(tmp_path, REQ), no_registry=True)
    assert not projects_root().exists()


def test_c6_global_config_off(tmp_path: Path) -> None:
    cfg = GlobalConfig(alerts=AlertsConfig(registry=False))
    scan(project(tmp_path, REQ), {"global_config": cfg})
    assert not projects_root().exists()


def test_c6_untrusted_repo_config(tmp_path: Path) -> None:
    scan(project(tmp_path, REQ), untrusted_repo_config=True)
    assert not projects_root().exists()


def test_c6_inside_a_container(tmp_path: Path) -> None:
    scan(project(tmp_path, REQ), {"environment": Environment(in_container=True)})
    assert not projects_root().exists()


def test_c6_a_trigger_scan_limited_to_changed_files(tmp_path: Path) -> None:
    scan(project(tmp_path, REQ), trigger="hook-post-commit")
    assert not projects_root().exists()


def test_c6_the_pure_rule() -> None:
    def reason(on: bool = True, box: bool = False, **kw: Any) -> str | None:
        opts = ScanOptions(target="x", **kw)
        return capture.skip_reason(opts, registry_on=on, in_container=box)

    assert reason() is None
    assert reason(baseline=object()) == "--baseline"
    assert reason(trigger="hook-pre-push") is not None
    assert reason(trigger="schedule") is None  # a schedule is a full static scan
    assert reason(no_registry=True) and reason(on=False) and reason(box=True)
    assert reason(untrusted_repo_config=True)


# criterion 7 ---------------------------------------------------------------------------------


def test_c7_a_failed_supply_chain_keeps_the_snapshot_and_says_so(tmp_path: Path) -> None:
    repo = project(tmp_path, REQ)
    scan(repo)
    first = registry.read_index()[0]["key"]
    before = (projects_root() / first / "snapshot.json").read_text()

    def broken(_ctx: Any) -> ToolRun:
        return ToolRun("supply-chain", ["supply-chain"]).fail("registry exploded")

    result = scan(repo, {"static_tools": [("supply-chain", ["supply-chain"], broken)]})
    (row,) = registry.read_index()
    assert (projects_root() / row["key"] / "snapshot.json").read_text() == before
    assert row["last_attempt"]
    lines = [x for x in result.err.splitlines() if "snapshot not refreshed" in x]
    assert len(lines) == 1 and "registry exploded" in lines[0]


# the registry never fails a scan -------------------------------------------------------------


def test_a_registry_error_is_one_stderr_line_and_the_exit_code_is_unchanged(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = project(tmp_path, REQ)
    normal = scan(repo)

    def boom(_snapshot: Any) -> None:
        raise OSError("disk full")

    monkeypatch.setattr(registry, "write_snapshot", boom)
    broken = scan(repo)
    assert broken.code == normal.code == 0
    lines = [x for x in broken.err.splitlines() if "project registry not updated" in x]
    assert len(lines) == 1 and "disk full" in lines[0]


# criterion 8 ---------------------------------------------------------------------------------


def test_c8_a_repository_alerts_block_is_ignored_and_reported(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    repo = project(tmp_path, {**REQ, "assay.yaml": "alerts:\n  registry: false\n"})
    scan(repo)
    assert "ignored: alerts in the repository config" in capsys.readouterr().err
    assert len(registry.read_index()) == 1


def test_c8_only_the_global_file_sets_it() -> None:
    from assay.globalconfig import parse_global

    cfg = parse_global({"alerts": {"registry": False}}, Path("config.yaml"))
    assert cfg.alerts is not None and cfg.alerts.registry is False
    assert GlobalConfig().alerts is None


# criteria 9, 10, 11 --------------------------------------------------------------------------


def test_c9_list_json(tmp_path: Path) -> None:
    scan(project(tmp_path, REQ))
    out = CLI.invoke(app, ["projects", "list", "--json"])
    assert out.exit_code == 0
    payload = json.loads(out.output)
    assert payload["v"] == 1
    (row,) = payload["projects"]
    assert set(row) == {"key", "label", "path", "last_scan", "deps", "private_count", "alerts_new"}
    assert row["deps"] == 1 and row["alerts_new"] == 0 and row["label"] == "shop"
    assert CLI.invoke(app, ["projects", "list"]).exit_code == 0


def test_c9_list_with_no_projects() -> None:
    out = CLI.invoke(app, ["projects", "list", "--json"])
    assert out.exit_code == 0 and json.loads(out.output) == {"v": 1, "projects": []}


def test_show_counts_by_ecosystem_and_unknown_key_is_2(tmp_path: Path) -> None:
    scan(project(tmp_path, {"package-lock.json": npm_lock(["a", "b"], ["p"])}))
    key = registry.read_index()[0]["key"]
    out = CLI.invoke(app, ["projects", "show", key, "--json"])
    assert out.exit_code == 0
    body = json.loads(out.output)
    assert body["ecosystems"] == {"npm": 2} and body["private_count"] == 1
    assert CLI.invoke(app, ["projects", "show", "nope-000000000000"]).exit_code == 2
    assert CLI.invoke(app, ["projects", "show", "../../etc"]).exit_code == 2


def test_c10_forget_dry_run_then_yes(tmp_path: Path) -> None:
    scan(project(tmp_path, REQ))
    key = registry.read_index()[0]["key"]
    dry = CLI.invoke(app, ["projects", "forget", key])
    assert dry.exit_code == 0 and "would delete" in dry.output
    assert (projects_root() / key / "snapshot.json").exists() and registry.known(key)
    done = CLI.invoke(app, ["projects", "forget", key, "--yes"])
    assert done.exit_code == 0
    assert not (projects_root() / key).exists() and registry.read_index() == []
    assert CLI.invoke(app, ["projects", "forget", key, "--yes"]).exit_code == 2


def test_c11_add_builds_from_the_latest_run_without_scanning(tmp_path: Path) -> None:
    repo = project(tmp_path, REQ)
    scan(repo, no_registry=True)
    assert not projects_root().exists()
    out = CLI.invoke(app, ["projects", "add", str(repo), "--json"])
    assert out.exit_code == 0
    assert json.loads(out.output)["project"]["deps"] == 1
    assert the_snapshot()["deps"] == [["PyPI", "requests", "2.19.1", "p", "d"]]


def test_c11_add_without_a_run_is_2_and_names_the_command(tmp_path: Path) -> None:
    out = CLI.invoke(app, ["projects", "add", str(project(tmp_path, REQ))])
    assert out.exit_code == 2
    assert "assay scan" in out.output
    assert not projects_root().exists()


# criterion 12 --------------------------------------------------------------------------------


def test_c12_1500_dependencies_under_100_kb() -> None:
    inventory = {
        "dependencies": [
            {
                "ecosystem": "npm",
                "name": f"@scope-{i % 40}/package-name-{i:05d}",
                "version": f"{i % 20}.{i % 13}.{i % 7}",
                "scope": "production" if i % 3 else "development",
                "direct": bool(i % 2),
            }
            for i in range(1500)
        ]
    }
    snap = snapshot.build(inventory, {}, key="big-0123456789ab", label="big", path="/p", run_id="r")
    assert len(snap["deps"]) == 1500
    registry.write_snapshot(snap)
    assert (projects_root() / "big-0123456789ab" / "snapshot.json").stat().st_size < 100 * 1024


# concurrency, key ----------------------------------------------------------------------------


def test_concurrent_writers_do_not_corrupt_the_index() -> None:
    def write(i: int) -> None:
        inv = {"dependencies": [{"ecosystem": "npm", "name": f"p{i}", "version": "1.0.0"}]}
        key = f"proj{i}-{i:012x}"
        registry.write_snapshot(
            snapshot.build(inv, {}, key=key, label=f"proj{i}", path=f"/p/{i}", run_id=None)
        )

    threads = [threading.Thread(target=write, args=(i,)) for i in range(24)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    rows = json.loads((projects_root() / "index.json").read_text())["projects"]
    assert sorted(r["key"] for r in rows) == sorted(f"proj{i}-{i:012x}" for i in range(24))
    for f in files_under(projects_root()):
        if f.suffix == ".json":
            assert stat.S_IMODE(f.stat().st_mode) == 0o600


def test_the_key_is_the_suppression_key(tmp_path: Path) -> None:
    from assay.suppress import default_file

    repo = tmp_path / "My Repo"
    repo.mkdir()
    assert registry.project_key(repo) == default_file(repo).stem
