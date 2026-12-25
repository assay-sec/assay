"""hunt-target-reuse S2: the hunt reuses the image the scan built, and every built image is
removed (criteria 8-17). Fake Docker with a memory of its images; no daemon."""

from __future__ import annotations

import io
import re
from pathlib import Path
from typing import Any

import pytest
import yaml
from typer.testing import CliRunner

from assay import cli
from assay.config import ScanOptions
from assay.dynamic import images
from assay.dynamic import stage as stage_mod
from assay.dynamic.images import build_digest
from assay.dynamic.recipe import Compose
from assay.hunt.run import HuntFlags
from assay.runner import Outcome
from tests.conftest import FakeRunner
from tests.htr_support import BUILD_COMPOSE, ImageDocker, docker_records, make_scan
from tests.test_h1_hunt_session import deps_for, hunt, ledger
from tests.test_s5_dynamic import ASSAY_YAML, FakeClock
from tests.test_s5_dynamic import scan as dynamic_scan

MIXED = """services:
  web:
    build: .
  api:
    build: ./api
    image: acme/api:dev
  db:
    image: postgres:16
"""


def digest_of(text: str, root: Path) -> str:
    return build_digest(Compose(root / "compose.yaml", root, yaml.safe_load(text)))


def stage_run(tmp_path: Path, compose: str, **opts: Any) -> tuple[ImageDocker, Any]:
    """A scan whose dynamic stage runs on `compose`; returns the fake and the stage's result."""
    target = tmp_path / "app"
    (target / "api").mkdir(parents=True)
    (target / "init").mkdir()
    (target / "compose.yaml").write_text(compose)
    (target / "assay.yaml").write_text(ASSAY_YAML)
    clock = FakeClock()
    docker = ImageDocker(clock=clock)
    seen: list[Any] = []
    real = stage_mod.run_stage

    def spy(*a: Any, **k: Any) -> Any:
        seen.append(real(*a, **k))
        return seen[-1]

    import assay.scan as scan_mod

    orig = scan_mod.run_stage
    scan_mod.run_stage = spy
    try:
        dynamic_scan(target, tmp_path, docker, clock=clock, **opts)
    finally:
        scan_mod.run_stage = orig
    return docker, seen[0]


def test_c8_every_built_service_is_tagged_and_the_recipes_name_is_not(tmp_path: Path) -> None:
    kept: list[str] = []
    docker, result = stage_run(tmp_path, MIXED, keep_target_images=True, kept_images=kept)
    assert set(result.target_images) == {"web", "api"} and len(docker.tags) == 2
    for (source, tag), name in zip(docker.tags, ("web", "api"), strict=True):
        assert re.fullmatch(rf"assay-[0-9a-f]{{10}}-{name}", source)
        assert re.fullmatch(rf"assay-target:[0-9a-f]{{10}}-{name}", tag)
        assert result.target_images[name] == tag
    assert result.build_digest == digest_of(MIXED, tmp_path / "app")
    assert not any("acme" in t for pair in docker.tags for t in pair)


def test_c14_without_hunt_both_names_of_each_build_go_and_the_recipes_image_stays(
    tmp_path: Path,
) -> None:
    docker, _result = stage_run(tmp_path, MIXED)
    assert sorted(docker.removed) == sorted(n for pair in docker.tags for n in pair)
    assert len(docker.removed) == 4
    assert "acme/api:dev" not in docker.removed and "postgres:16" not in docker.removed
    names = docker.names()
    assert names.index("image-rm") > max(i for i, n in enumerate(names) if n == "compose")


def test_c9_with_hunt_the_stage_keeps_the_images_and_names_them(tmp_path: Path) -> None:
    kept: list[str] = []
    docker, result = stage_run(tmp_path, MIXED, keep_target_images=True, kept_images=kept)
    assert docker.removed == []
    assert sorted(kept) == sorted(n for pair in docker.tags for n in pair)
    assert result.target_images


def test_c11_a_stage_that_built_nothing_has_no_images_to_hand_over(tmp_path: Path) -> None:
    kept: list[str] = []
    docker, result = stage_run(
        tmp_path, "services:\n  web:\n    image: nginx:1.27-alpine\n",
        keep_target_images=True, kept_images=kept,
    )  # fmt: skip
    assert result.target_images == {} and kept == [] and docker.tags == []


# -- the hunt side -------------------------------------------------------------------------


def hunt_with(
    tmp_path: Path, docker: ImageDocker, reuse: bool = True, digest: str | None = None, **kw: Any
) -> tuple[int, Path, dict[str, str]]:
    scan = make_scan(tmp_path, **kw)
    root = tmp_path / "target"
    tags = {"web": "assay-target:abc-web", "api": "assay-target:abc-api"}
    flags: dict[str, Any] = {}
    if reuse:
        flags = {"reuse_images": tags, "reuse_digest": digest or digest_of(BUILD_COMPOSE, root)}
    deps, _made = deps_for(docker)
    code, _out, _err = hunt(scan, deps, **flags)
    return code, scan, tags


def own_names(docker: ImageDocker) -> list[str]:
    return [i for _, i in docker.tags]


def test_c10_both_images_present_retag_twice_and_never_build(tmp_path: Path) -> None:
    docker = ImageDocker(local_images=("assay-target:abc-web", "assay-target:abc-api"))
    docker.images |= {"assay-target:abc-web", "assay-target:abc-api"}
    _code, scan, _tags = hunt_with(tmp_path, docker)
    assert [s for s, _ in docker.tags] == ["assay-target:abc-web", "assay-target:abc-api"]
    assert [t.rsplit("-", 1)[1] for _, t in docker.tags] == ["web", "api"]
    assert docker.builds_of() == 0
    assert any(c[:2] == ("compose", "up") and "--no-build" in c for c in docker.calls)
    assert "reusing images built by the dynamic stage" in "".join(
        r["line"] for r in docker_records(scan)
    )


def test_c11_without_reuse_images_it_builds_and_logs_no_line(tmp_path: Path) -> None:
    docker = ImageDocker()
    _code, scan, _ = hunt_with(tmp_path, docker, reuse=False)
    assert docker.builds_of() == 1 and docker.tags == []
    assert "not reusable" not in str(ledger(scan))


@pytest.mark.parametrize(
    ("setup", "reason", "tags_made"),
    [
        ("missing", "tag missing", 0),
        ("tagfail", "docker tag failed", 2),
        ("digest", "build sections differ", 0),
    ],
)
def test_c12_any_doubt_builds_all_with_the_ledger_line(
    tmp_path: Path, setup: str, reason: str, tags_made: int
) -> None:
    docker = ImageDocker(tag_rc={2: 1} if setup == "tagfail" else None)
    docker.images.add("assay-target:abc-web")
    if setup != "missing":
        docker.images.add("assay-target:abc-api")
    _code, scan, _ = hunt_with(tmp_path, docker, digest="0" * 64 if setup == "digest" else None)
    assert docker.builds_of() == 1 and len(docker.tags) == tags_made
    line = f"images of the dynamic stage not reusable: {reason}; building"
    assert line in str(ledger(scan))


def test_c12_a_built_service_that_names_an_image_is_reused_under_the_runs_name(
    tmp_path: Path,
) -> None:
    docker = ImageDocker()
    docker.images |= {"assay-target:abc-web", "assay-target:abc-api"}
    _code, scan, _ = hunt_with(tmp_path, docker, compose=MIXED)
    assert docker.builds_of() == 0 and len(docker.tags) == 2
    assert not any("acme" in t for pair in docker.tags for t in pair)
    assert "acme/api:dev" not in docker.removed
    assert "not reusable" not in str(ledger(scan))


def test_c13_reuse_keeps_the_isolation_of_the_session(tmp_path: Path) -> None:
    docker = ImageDocker()
    docker.images |= {"assay-target:abc-web", "assay-target:abc-api"}
    hunt_with(tmp_path, docker)
    assert "ports" not in docker.compose_file
    assert ("compose", "down", "-v", "--remove-orphans", "--timeout", "10") in docker.calls


def test_c16_a_reused_session_removes_its_own_tags_and_leaves_the_assay_target_ones(
    tmp_path: Path,
) -> None:
    docker = ImageDocker()
    docker.images |= {"assay-target:abc-web", "assay-target:abc-api"}
    hunt_with(tmp_path, docker)
    assert sorted(docker.removed) == sorted(own_names(docker))
    assert "assay-target:abc-web" in docker.images


def test_c16_a_standalone_or_fallback_build_is_removed_at_close(tmp_path: Path) -> None:
    docker = ImageDocker()
    hunt_with(tmp_path, docker, reuse=False)
    assert len(docker.removed) == 2 and all(r.endswith(("-web", "-api")) for r in docker.removed)
    assert not any(r in docker.removed for r in ("postgres:16",))


def test_c16_the_image_name_of_the_recipe_is_not_removed_by_the_session(tmp_path: Path) -> None:
    docker = ImageDocker()
    hunt_with(tmp_path, docker, reuse=False, compose=MIXED)
    assert "acme/api:dev" not in docker.removed and len(docker.removed) == 2


def test_c17_a_failed_removal_is_a_warning_and_the_exit_code_is_the_same(tmp_path: Path) -> None:
    good = ImageDocker()
    code_ok, _, _ = hunt_with(tmp_path / "a", good, reuse=False)
    bad = ImageDocker(rm_rc=1)
    code, scan, _ = hunt_with(tmp_path / "b", bad, reuse=False)
    assert code == code_ok
    warns = [
        r for r in docker_records(scan) if r["level"] == "warn" and "could not remove" in r["line"]
    ]
    assert len(warns) == 2


# -- the scan's side -------------------------------------------------------------------------


def run_scan_command(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, fake: Any, extra: list[str]):
    docker = ImageDocker()
    monkeypatch.setattr(images, "DockerOps", lambda runner: docker)
    monkeypatch.setattr(cli, "run_scan", fake)
    target = tmp_path / "t"
    target.mkdir()
    result = CliRunner().invoke(cli.app, ["scan", str(target), *extra])
    return docker, result


def test_c15_the_images_are_removed_when_the_scan_raises_after_the_stage(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def fake(opts: ScanOptions, *a: Any, **k: Any) -> int:
        assert opts.keep_target_images
        opts.kept_images.extend(["assay-target:x-web", "assay-x-web"])
        raise RuntimeError("boom")

    docker, result = run_scan_command(tmp_path, monkeypatch, fake, ["--hunt"])
    assert isinstance(result.exception, RuntimeError)
    assert docker.removed == ["assay-target:x-web", "assay-x-web"]


def test_c15_the_exit_code_is_the_scans_own_and_the_images_go_once(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def fake(opts: ScanOptions, *a: Any, **k: Any) -> int:
        opts.kept_images.append("assay-target:x-web")
        return 2

    docker, result = run_scan_command(tmp_path, monkeypatch, fake, ["--hunt"])
    assert result.exit_code == 2 and docker.removed == ["assay-target:x-web"]


def test_c15_without_hunt_nothing_is_kept(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    seen: list[bool] = []

    def fake(opts: ScanOptions, *a: Any, **k: Any) -> int:
        seen.append(opts.keep_target_images)
        return 0

    _docker, _result = run_scan_command(tmp_path, monkeypatch, fake, [])
    assert seen == [False]


def test_c15_bench_hunt_never_keeps_images(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import assay.bench as bench_mod
    import assay.hunt.settings as settings_mod

    seen: list[bool] = []

    def fake_scan(opts: ScanOptions, *a: Any, **k: Any) -> int:
        seen.append(opts.keep_target_images)
        return 0

    def fake_bench(cases_dir, out, scan, *a, **k):  # type: ignore[no-untyped-def]
        scan(ScanOptions(target="x"))
        return 0

    cfg = tmp_path / "assay.yaml"
    cfg.write_text("hunt:\n  driver: claude-code\n  model: sonnet\n")
    monkeypatch.setattr(cli, "run_scan", fake_scan)
    monkeypatch.setattr(bench_mod, "run_bench", fake_bench)
    monkeypatch.setattr(settings_mod, "resolve_hunt", lambda *a, **k: None)
    CliRunner().invoke(cli.app, ["bench", "--hunt", "--config", str(cfg), "--yes"])
    assert seen == [False]


def test_c9_scan_hunt_hands_the_stage_images_to_the_hunt_before_removing_anything(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import assay.hunt.run as hunt_run

    target = tmp_path / "app"
    (target / "api").mkdir(parents=True)
    (target / "init").mkdir()
    (target / "compose.yaml").write_text(MIXED)
    (target / "assay.yaml").write_text(ASSAY_YAML)
    docker = ImageDocker(clock=FakeClock())
    got: dict[str, Any] = {}

    def fake_hunt(out: Path, flags: HuntFlags, *a: Any, **k: Any) -> int:
        got["flags"], got["removed"] = flags, list(docker.removed)
        return 0

    monkeypatch.setattr(hunt_run, "run_hunt", fake_hunt)
    monkeypatch.setattr(hunt_run, "precheck_scan_hunt", lambda *a, **k: None)
    from tests.test_s5_dynamic import trivy_with_image

    opts = ScanOptions(
        target=str(target), out=tmp_path / "f.json", tools=["trivy", "zap", "nuclei"],
        keep_target_images=True, trust_repo_recipe=True,
    )  # fmt: skip
    from assay.scan import Deps

    code = cli.run_scan(
        opts, set(),
        Deps(runner=trivy_with_image(), docker=docker, clock=docker.clock,
             code_analysis=False, dependency_policy=False),
        stdout=io.StringIO(), stderr=io.StringIO(), hunt=HuntFlags(),
    )  # fmt: skip
    assert code in (0, 1, 3)
    flags = got["flags"]
    assert list(flags.reuse_images) == ["web", "api"] and flags.reuse_digest
    assert got["removed"] == [] and opts.kept_images


def test_c15_the_kept_images_removal_is_written_to_docker_jsonl(tmp_path: Path) -> None:
    out = make_scan(tmp_path)
    seen: list[list[str]] = []

    def docker(argv: list[str]) -> Outcome:
        seen.append(list(argv))
        stuck = argv[-1] == "assay-x-web"
        return Outcome(1, "", "image is in use") if stuck else Outcome(0, f"Untagged: {argv[-1]}\n")

    opts = ScanOptions(target="x", out=out, kept_images=["assay-target:x-web", "assay-x-web"])
    images.remove_kept(opts, FakeRunner({"docker": docker}))
    lines = [(r["level"], r["line"]) for r in docker_records(out)]
    assert opts.kept_images == [] and len(seen) == 2
    assert ("info", "$ " + " ".join(seen[0])) in lines
    assert ("warn", "could not remove image assay-x-web: image is in use") in lines


def test_f7_the_digest_does_not_depend_on_the_absolute_project_dir(tmp_path: Path) -> None:
    for name in ("one", "two"):
        (tmp_path / name / "api").mkdir(parents=True)
    one = digest_of(BUILD_COMPOSE, tmp_path / "one")
    assert one == digest_of(BUILD_COMPOSE, tmp_path / "two")
    other = BUILD_COMPOSE.replace("build: ./api", "build: ./web")
    assert one != digest_of(other, tmp_path / "one")


def test_c16_a_raising_compose_down_still_removes_the_sessions_images(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from assay.dynamic import target

    def broken_down(self: Any) -> None:
        raise RuntimeError("compose down crashed")

    monkeypatch.setattr(target.TargetStack, "down", broken_down)
    docker = ImageDocker()
    hunt_with(tmp_path, docker, reuse=False)
    assert len(docker.removed) == 2
