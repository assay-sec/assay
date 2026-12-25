"""sqlmap-dast S2 (criteria 17-26): the stage against a fake Docker. The sqlmap output is the REAL
one recorded in tests/fixtures/sqlmap; every other answer is the fake's."""

from __future__ import annotations

import json
import tempfile
from pathlib import Path

import pytest

from assay.config import RunRecipe
from assay.dynamic import docker as images
from assay.dynamic import sqlmap_stage
from assay.dynamic.login import Session
from assay.redact import Redactor
from assay.runner import Outcome
from assay.tools import sqlmap as sm
from assay.tools.base import ToolRun
from tests.conftest import fixture
from tests.test_s5_dynamic import FakeClock, FakeDocker, entry, scan

INJECTABLE = fixture("sqlmap", "juice-shop-search-injectable.txt")
CLEAN = fixture("sqlmap", "juice-shop-search-clean.txt")
URLS = "http://web:80/\nhttp://web:80/a?x=1\nhttp://web:80/b?y=2\nhttp://web:80/search?q=apple\n"
TOOLS = ("zap", "nuclei", "sqlmap")
SQLMAP_NAMES = ("sqlmap", "dast")


class SqlmapDocker(FakeDocker):
    """A FakeDocker whose ZAP exports `urls` and whose sqlmap containers answer by URL path."""

    def __init__(self, *args, urls: str = URLS, answers: dict | None = None, **kw) -> None:
        super().__init__(*args, **kw)
        self.urls = urls
        self.answers = answers or {}  # path -> output text | ("timeout", seconds) | Outcome
        self.sqlmap: dict[str, tuple[str, ...]] = {}  # the sqlmap containers, by name
        self.loaders: dict[str, tuple[str, ...]] = {}  # the never started ones that fill the volume
        self.started: list[tuple[str, float]] = []
        self.request_files: dict[str, str] = {}
        self.request_modes: dict[str, int] = {}
        self.request_dirs: dict[str, Path] = {}
        self.request_dir_modes: dict[str, int] = {}
        self.removed: list[str] = []
        self.fail_create = False

    def container(self, *args: str, timeout: float = 0.0) -> Outcome:
        if args[0] == "cp" and args[1].endswith(":/zap/wrk/urls.txt"):
            Path(args[2]).write_text(self.urls)
            return Outcome(0)
        if args[0] == "create" and images.SQLMAP_IMAGE in args:
            self.calls.append(("container", *args))
            if self.fail_create:
                return Outcome(125, "", "docker: no space left on device")
            name = args[args.index("--name") + 1]
            (self.loaders if name.endswith("-load") else self.sqlmap)[name] = args
            return Outcome(0)
        if args[0] == "cp" and args[2].split(":")[0] in self.loaders:
            self.calls.append(("container", *args))
            name = args[2].split(":")[0].removesuffix("-load")
            if args[1].endswith("/."):
                folder = Path(args[1][:-1])
                self.request_dirs[name] = folder
                self.request_dir_modes[name] = folder.stat().st_mode & 0o777
                for path in folder.iterdir():
                    self.request_files[name] = path.read_text()
                    self.request_modes[name] = path.stat().st_mode & 0o777
            return Outcome(0)
        if args[0] == "start" and args[-1] in self.sqlmap:
            self.calls.append(("container", *args))
            create = self.sqlmap[args[-1]]
            url = create[create.index("-u") + 1] if "-u" in create else self.request_url(args[-1])
            path = url.split("?")[0].replace("http://web:80", "") or "/"
            self.started.append((path, timeout))
            answer = self.answers.get(path, CLEAN)
            if isinstance(answer, tuple):
                if self.clock:
                    self.clock.t += answer[1]
                return Outcome(124, "", "docker: timed out", timed_out=True)
            if isinstance(answer, Outcome):
                return answer
            if self.clock:
                self.clock.t += 10
            return Outcome(0, answer)
        if args[0] == "rm" and (args[-1] in self.sqlmap or args[-1] in self.loaders):
            self.removed.append(args[-1])
        return super().container(*args, timeout=timeout)

    def request_url(self, name: str) -> str:
        first = self.request_files[name].splitlines()[0].split(" ")[1]
        return "http://web:80" + first


def _scan(sq_recipe: Path, tmp_path: Path, docker: SqlmapDocker, tools=TOOLS, **kw):
    return scan(sq_recipe, tmp_path, docker, tools=tools, clock=docker.clock, **kw)


# -- criterion 17: opt-in -----------------------------------------------------------------------


def test_c17_a_default_scan_has_no_sqlmap_anywhere(
    sq_recipe: Path, tmp_path: Path, sq_tree
) -> None:
    docker = SqlmapDocker()
    doc, _ = _scan(sq_recipe, tmp_path, docker, tools=("zap", "nuclei"))
    assert not [c for c in doc["coverage"] if c["tool"] == "sqlmap"]
    assert "sqlmap" not in [t["name"] for t in doc["tools"]]
    assert "sqlmap" not in json.dumps(doc["run"]["options"]["tools"])
    assert not docker.sqlmap and ("pull", images.SQLMAP_IMAGE) not in docker.calls


# -- criterion 18: the containers ---------------------------------------------------------------


def test_c18_pull_before_the_network_then_a_locked_down_container_per_target(
    sq_recipe: Path, tmp_path: Path, sq_tree: Path
) -> None:
    docker = SqlmapDocker()
    doc, _ = _scan(sq_recipe, tmp_path, docker)
    names = docker.names()
    assert ("pull", images.SQLMAP_IMAGE) in docker.calls
    assert docker.calls.index(("pull", images.SQLMAP_IMAGE)) < names.index("network-create")
    assert len(docker.sqlmap) == 3  # /a, /b, /search
    for name, args in docker.sqlmap.items():
        assert args[args.index("--network") + 1] == docker.network
        assert args[args.index("--user") + 1] == "65534:65534"
        assert args[args.index("--cap-drop") + 1] == "ALL"
        assert "no-new-privileges" in args and "--pids-limit" in args
        assert args[args.index("--memory") + 1] == "1g"  # P7: pinned
        assert args[args.index("--cpus") + 1] == "1"
        assert args[args.index("--pids-limit") + 1] == "256"
        assert "--read-only" in args  # P6: the root file system is read-only
        assert args[args.index("--tmpfs") + 1].startswith("/tmp:rw,")  # its only writable place
        head = args[: args.index(images.SQLMAP_IMAGE)]
        for banned in ("-p", "--publish", "--privileged", "--volume", "--mount"):
            assert banned not in head
        mounts = [head[i + 1] for i, a in enumerate(head) if a == "-v"]
        assert mounts == [f"{name}:/opt:ro"]  # one named volume, read-only, never a host path
        loader = f"{name}-load"
        assert ("container", "cp", str(sq_tree), f"{loader}:/opt/") in docker.calls
        assert ("container", "start", "-a", name) in docker.calls
        assert ("container", "start", "-a", loader) not in docker.calls  # the loader never runs
        assert name in docker.removed and loader in docker.removed
        assert ("volume-create", name) in docker.calls and ("volume-rm", name) in docker.calls
    assert entry(doc, "sqlmap", "dast")["status"] == "ran"


# -- criterion 19: the session -----------------------------------------------------------------


def test_c19_the_session_goes_in_a_request_file_never_in_argv_or_output(
    tmp_path: Path, sq_tree: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    scratch = tmp_path / "host-tmp"  # where the host request file would be made
    scratch.mkdir()
    monkeypatch.setattr(tempfile, "tempdir", str(scratch))
    docker = SqlmapDocker(urls="")
    run = ToolRun("sqlmap", ["dast"])
    recipe = RunRecipe(compose="c.yaml", base_url="http://web:80")
    session = Session("user", "Authorization: Bearer SECRETTOKEN12345", "SECRETTOKEN12345")
    sqlmap_stage.run_targets(
        docker, run, recipe, "net", "r1", "http://web:80/search?q=apple\n", session, sq_tree,
        lambda: 0.0, Redactor(["SECRETTOKEN12345"]).text,
    )  # fmt: skip
    (name,) = docker.sqlmap
    create = docker.sqlmap[name]
    assert "-r" in create and "/tmp/assay-request.txt" in create
    assert not any("SECRETTOKEN" in a for call in docker.calls for a in call)
    assert "Authorization: Bearer SECRETTOKEN12345" in docker.request_files[name]
    assert docker.request_files[name].startswith("GET /search?q=apple HTTP/1.1\nHost: web:80\n")
    assert docker.request_modes[name] == 0o644  # in a private 0700 directory, removed after the cp
    assert docker.request_dir_modes[name] == 0o700  # P7: the directory is private (not 0755)
    folder = docker.request_dirs[name]
    assert folder.parent == scratch and not folder.exists()  # P7: the host credential file is gone
    assert list(scratch.iterdir()) == []
    assert "SECRETTOKEN" not in run.raw_out
    assert all("SECRETTOKEN" not in f.evidence for f in run.findings)


# -- criteria 20-22: the ledger ----------------------------------------------------------------


def test_c20_everything_tested_is_ran_with_notes(
    sq_recipe: Path, tmp_path: Path, sq_tree: Path
) -> None:
    docker = SqlmapDocker()
    doc, _ = _scan(sq_recipe, tmp_path, docker)
    row = entry(doc, "sqlmap", "dast")
    assert row["status"] == "ran" and row["reason"] is None
    assert "sqlmap: tested 3 of 3 targets (/a (x), /b (y), /search (q))" in row["notes"]
    assert "sqlmap: GET query parameters only; request bodies are not tested" in row["notes"]
    assert "sqlmap: level 2 risk 1, detection only" in row["notes"]  # AD-194: the default
    assert not any("level 1 is shallow" in n for n in row["notes"])
    assert any(t["name"] == "sqlmap" and t["version"] == "1.10.11" for t in doc["tools"])


def test_c21_a_timeout_a_cap_and_an_unreadable_output_are_incomplete_never_ran(
    sq_recipe: Path, tmp_path: Path, sq_tree: Path
) -> None:
    (sq_recipe / "assay.yaml").write_text(
        (sq_recipe / "assay.yaml").read_text() + "  sqlmap: {max_targets: 3}\n"
    )
    many = URLS + "http://web:80/c?z=3\n"
    clock = FakeClock()
    docker = SqlmapDocker(
        urls=many, clock=clock, answers={"/a": ("timeout", 300), "/b": "garbage, not sqlmap"}
    )
    doc, result = _scan(sq_recipe, tmp_path, docker)
    row = entry(doc, "sqlmap", "dast")
    assert row["status"] == "failed"
    assert row["reason"] == (
        "incomplete: tested 1 of 4 targets; timed out: /a (x) (no verdict in 300 s); "
        "unreadable output: /b (y) (unrecognised sqlmap output: no banner with a version); "
        "skipped by the cap of 3 targets: /search (q)"
    )
    assert result.code == 3


def test_c21_findings_of_the_tested_targets_are_kept_and_exit_1_wins_when_the_gate_fails(
    sq_recipe: Path, tmp_path: Path, sq_tree: Path
) -> None:
    docker = SqlmapDocker(answers={"/search": INJECTABLE, "/a": ("timeout", 1)}, clock=FakeClock())
    doc, result = _scan(sq_recipe, tmp_path, docker)
    assert entry(doc, "sqlmap", "dast")["status"] == "failed"
    (f,) = [f for f in doc["findings"] if f["sources"][0]["tool"] == "sqlmap"]
    assert f["kind"] == "dast" and f["references"]["cwe"] == ["CWE-89"] and f["severity"] == "high"
    assert f["state"] == "confirmed" and f["poc"] == {
        "path": f"f.run/dast/sqlmap/poc-{f['id']}.sh",
        "replayed": False,
    }
    assert result.code == 1  # a high finding fails the gate before `incomplete`
    poc = (tmp_path / f["poc"]["path"]).read_text()  # the file is in the run directory
    assert poc.startswith("#!/bin/sh") and "sqlmap -u 'http://web:80/search?q=apple'" in poc


def test_c22_no_zap_list_no_targets_and_no_tree(
    sq_recipe: Path, tmp_path: Path, sq_tree: Path
) -> None:
    run = ToolRun("sqlmap", ["dast"])
    recipe = RunRecipe(compose="c.yaml", base_url="http://web:80")

    def now() -> float:
        return 0.0

    sqlmap_stage.run_targets(SqlmapDocker(), run, recipe, "n", "r", None, None, sq_tree, now)
    assert (run.status, run.reason) == ("failed", "no endpoints: zap produced no URL list")
    run = ToolRun("sqlmap", ["dast"])
    sqlmap_stage.run_targets(
        SqlmapDocker(), run, recipe, "n", "r", "http://web:80/x\n", None, sq_tree, now
    )
    assert run.status == "skipped"
    assert run.reason == "no URL with a query parameter in the ZAP list (0 targets)"
    run = ToolRun("sqlmap", ["dast"])
    sqlmap_stage.prepare(SqlmapDocker(), run, None)
    assert run.status == "failed" and "assay install --tools sqlmap" in run.reason


def test_c22_missing_tree_docker_down_and_pull_failure(
    sq_recipe: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("ASSAY_HOME", str(tmp_path / "empty-home"))
    doc, _ = _scan(sq_recipe, tmp_path, SqlmapDocker())
    row = entry(doc, "sqlmap", "dast")
    assert row["status"] == "failed" and "assay install --tools sqlmap" in row["reason"]
    doc, _ = _scan(sq_recipe, tmp_path, SqlmapDocker(daemon=False))
    assert entry(doc, "sqlmap", "dast")["reason"] == "docker daemon not reachable"


def test_c22_pull_failure_fails_only_sqlmap(sq_recipe: Path, tmp_path: Path, sq_tree: Path) -> None:
    docker = SqlmapDocker(fail_pull="python")
    doc, _ = _scan(sq_recipe, tmp_path, docker)
    row = entry(doc, "sqlmap", "dast")
    assert row["status"] == "failed" and row["reason"].startswith("cannot pull python:3.12")
    assert entry(doc, "zap", "dast")["status"] == "ran"


# -- criterion 23: the total time --------------------------------------------------------------


def test_c23_total_time_gives_each_target_what_is_left_and_names_the_rest(sq_tree: Path) -> None:
    clock = FakeClock()
    docker = SqlmapDocker(clock=clock, answers={"/a": ("timeout", 80), "/b": ("timeout", 20)})
    run = ToolRun("sqlmap", ["dast"])
    recipe = RunRecipe.model_construct(
        compose="c", base_url="http://web:80", sqlmap=_cfg(total_seconds=100, target_seconds=80)
    )
    sqlmap_stage.run_targets(docker, run, recipe, "n", "r", URLS, None, sq_tree, lambda: clock.t)
    assert docker.started == [("/a", 80.0), ("/b", 20.0)]
    assert run.status == "failed"
    assert "skipped by the total time cap: /search (q)" in run.reason
    assert run.reason.startswith("incomplete: tested 0 of 3 targets; timed out: /a (x)")


def _cfg(**kw):
    from assay.config import SqlmapConfig

    values = {"total_seconds": 60, "target_seconds": 30, **kw}
    return SqlmapConfig.model_construct(level=1, risk=1, max_targets=10, **values)


# -- criterion 24: cleanup ---------------------------------------------------------------------


def test_c24_every_container_is_removed_also_when_it_fails_to_start(
    sq_recipe: Path, tmp_path: Path, sq_tree: Path
) -> None:
    docker = SqlmapDocker()
    docker.fail_create = True
    doc, _ = _scan(sq_recipe, tmp_path, docker)
    assert entry(doc, "sqlmap", "dast")["status"] == "failed"
    assert "cannot create the container" in entry(doc, "sqlmap", "dast")["reason"]
    rm = [c for c in docker.calls if c[:2] == ("container", "rm")]
    assert len(rm) >= 3 and all("sqlmap" in c[-1] for c in rm if "sqlmap" in c[-1])


def test_p7_the_host_request_file_is_removed_even_when_the_copy_fails(
    tmp_path: Path, sq_tree: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    scratch = tmp_path / "host-tmp"
    scratch.mkdir()
    monkeypatch.setattr(tempfile, "tempdir", str(scratch))

    class Refuse(SqlmapDocker):
        def container(self, *args, timeout=0.0):
            if args[0] == "cp" and args[1].endswith("/."):
                self.request_dirs["seen"] = Path(args[1][:-1])
                return Outcome(1, "", "no space left")
            return super().container(*args, timeout=timeout)

    docker = Refuse(urls="")
    run = ToolRun("sqlmap", ["dast"])
    recipe = RunRecipe(compose="c.yaml", base_url="http://web:80")
    session = Session("user", "Authorization: Bearer SECRETTOKEN12345", "SECRETTOKEN12345")
    sqlmap_stage.run_targets(
        docker, run, recipe, "n", "r", "http://web:80/a?x=1\n", session, sq_tree, lambda: 0.0
    )
    assert run.status == "failed" and "cannot copy the request in" in run.reason
    assert not docker.request_dirs["seen"].exists() and list(scratch.iterdir()) == []


def test_c24_an_exception_still_removes_the_container(sq_tree: Path) -> None:
    class Boom(SqlmapDocker):
        def container(self, *args, timeout=0.0):
            if args[0] == "start" and args[-1] in self.sqlmap:
                raise RuntimeError("daemon went away")
            return super().container(*args, timeout=timeout)

    docker = Boom(urls="")
    run = ToolRun("sqlmap", ["dast"])
    recipe = RunRecipe(compose="c.yaml", base_url="http://web:80")
    with pytest.raises(RuntimeError):
        sqlmap_stage.run_targets(
            docker, run, recipe, "n", "r", "http://web:80/a?x=1\n", None, sq_tree, lambda: 0.0
        )
    assert "assay-r-sqlmap-0" in docker.removed  # the container that was running
    assert "assay-r-sqlmap-0-load" in docker.removed  # and the loader
    assert ("volume-rm", "assay-r-sqlmap-0") in docker.calls  # and the volume


# -- criteria 25-26: masking and stable ids ----------------------------------------------------


def test_c25_a_registered_value_is_masked_in_the_run_output(sq_tree: Path) -> None:
    leaky = CLEAN.replace("[*] ending", "[INFO] cookie was SECRETVALUE99999\n[*] ending")
    docker = SqlmapDocker(urls="", answers={"/a": leaky})
    run = ToolRun("sqlmap", ["dast"])
    recipe = RunRecipe(compose="c.yaml", base_url="http://web:80")
    sqlmap_stage.run_targets(
        docker, run, recipe, "n", "r", "http://web:80/a?x=1\n", None, sq_tree,
        lambda: 0.0, Redactor(["SECRETVALUE99999"]).text,
    )  # fmt: skip
    assert "SECRETVALUE99999" not in run.raw_out and run.status == "ran"


def test_c26_the_same_app_twice_gives_the_same_finding_id(
    sq_recipe: Path, tmp_path: Path, sq_tree: Path
) -> None:
    ids = []
    for n in (1, 2):
        docker = SqlmapDocker(answers={"/search": INJECTABLE}, clock=FakeClock())
        doc, _ = _scan(sq_recipe, tmp_path / f"r{n}", docker)
        ids.append(sorted(f["id"] for f in doc["findings"] if f["sources"][0]["tool"] == "sqlmap"))
    assert ids[0] == ids[1] and len(ids[0]) == 1


def test_an_opt_in_tool_with_dast_disabled_by_only_is_skipped(
    sq_recipe: Path, tmp_path: Path, sq_tree: Path
) -> None:
    docker = SqlmapDocker()
    doc, _ = _scan(sq_recipe, tmp_path, docker, only=["sca"])
    assert entry(doc, "sqlmap", "dast")["status"] == "skipped"
    assert not docker.sqlmap


def test_find_tree_ignores_a_sqlmap_that_only_the_path_has(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("ASSAY_HOME", str(tmp_path / "none"))
    assert sqlmap_stage.find_tree(sm.PINNED_VERSION) is None


# -- review fix pass: P1, P3, P4, P7, level default ----------------------------------------------


def _run(docker: SqlmapDocker, tree: Path, urls: str = URLS, cfg=None, now=None, level=None):
    run = ToolRun("sqlmap", ["dast"])
    recipe = RunRecipe(compose="c.yaml", base_url="http://web:80")
    if cfg is not None:
        recipe = RunRecipe.model_construct(compose="c", base_url="http://web:80", sqlmap=cfg)
    sqlmap_stage.run_targets(docker, run, recipe, "n", "r", urls, None, tree, now or (lambda: 0.0))
    return run


def _cfg2(**kw):
    from assay.config import SqlmapConfig

    values = {"level": 2, "risk": 1, "max_targets": 10, "target_seconds": 30, "total_seconds": 60}
    return SqlmapConfig.model_construct(**{**values, **kw})


def test_p7_a_cap_alone_is_failed_never_ran(sq_tree: Path) -> None:
    run = _run(SqlmapDocker(), sq_tree, cfg=_cfg2(max_targets=1))  # all tested targets are clean
    assert run.status == "failed" and run.keep_findings
    assert run.reason == (
        "incomplete: tested 1 of 3 targets; skipped by the cap of 1 targets: /b (y), /search (q)"
    )


def test_p7_the_total_time_alone_is_failed_never_ran(sq_tree: Path) -> None:
    ticks = iter([0.0, 0.0, 100.0, 100.0, 100.0])  # target 1 starts at 0, then no time is left
    run = _run(SqlmapDocker(), sq_tree, cfg=_cfg2(), now=lambda: next(ticks))
    assert run.status == "failed" and run.keep_findings
    assert run.reason == (
        "incomplete: tested 1 of 3 targets; skipped by the total time cap: /b (y), /search (q)"
    )


def test_p1_a_clean_verdict_after_connection_errors_is_failed_incomplete(sq_tree: Path) -> None:
    starved = CLEAN.replace(
        "[13:15:14] [WARNING] GET parameter 'q'",
        "[13:15:13] [CRITICAL] connection timed out to the target URL\n\n"
        "[13:15:14] [WARNING] GET parameter 'q'",
    )
    docker = SqlmapDocker(answers={"/b": starved})
    run = _run(docker, sq_tree)
    assert run.status == "failed" and run.keep_findings
    assert run.reason == (
        "incomplete: tested 2 of 3 targets; incomplete (connection errors, throttling or a WAF "
        "during the run): /b (y) (connection timed out to the target URL)"
    )


def test_p1_a_found_injection_stays_reported_and_the_ledger_names_the_timeouts(
    sq_tree: Path,
) -> None:
    docker = SqlmapDocker(urls="", answers={"/search": INJECTABLE})
    run = _run(docker, sq_tree, urls="http://web:80/search?q=apple\n")
    assert run.status == "ran" and len(run.findings) == 1  # the real run had timeouts
    expected = (
        "sqlmap: /search (q) reported an injection although the run saw connection problems: "
        "target or WAF/IPS dropping requests; connection timed out to the target URL (x2)"
    )
    assert expected in run.notes


def test_p3_every_parameter_gets_its_own_container_and_its_own_p(sq_tree: Path) -> None:
    docker = SqlmapDocker(urls="")
    run = _run(docker, sq_tree, urls="http://web:80/m?a=1&b=2&c=3\n")
    ps = []
    for args in docker.sqlmap.values():
        tail = args[args.index(images.SQLMAP_IMAGE) :]
        ps.append(tail[tail.index("-p") + 1])
    assert ps == ["a", "b", "c"]
    assert "sqlmap: tested 3 of 3 targets (/m (a), /m (b), /m (c))" in run.notes


def test_p3_the_cap_names_the_untested_parameters(sq_tree: Path) -> None:
    run = _run(SqlmapDocker(urls=""), sq_tree, urls="http://web:80/m?a=1&b=2&c=3\n",
               cfg=_cfg2(max_targets=2))  # fmt: skip
    assert run.status == "failed"
    assert run.reason.endswith("skipped by the cap of 2 targets: /m (c)")


def test_p4_an_unsafe_parameter_name_is_a_note_and_the_others_are_tested(sq_tree: Path) -> None:
    docker = SqlmapDocker(urls="")
    run = _run(docker, sq_tree, urls="http://web:80/a?--dump=1&q=2\n")
    assert run.status == "ran" and len(docker.sqlmap) == 1
    assert "sqlmap: parameters skipped, the name is not a plain parameter name: /a (--dump)" in (
        run.notes
    )


def test_the_default_is_level_2_and_a_level_1_recipe_says_it_is_shallow(sq_tree: Path) -> None:
    docker = SqlmapDocker(urls="")
    run = _run(docker, sq_tree, urls="http://web:80/a?x=1\n")
    (args,) = docker.sqlmap.values()
    tail = args[args.index(images.SQLMAP_IMAGE) :]
    assert tail[tail.index("--level") + 1] == "2" and tail[tail.index("--risk") + 1] == "1"
    assert not any("shallow" in n for n in run.notes)
    docker = SqlmapDocker(urls="")
    run = _run(docker, sq_tree, urls="http://web:80/a?x=1\n", cfg=_cfg2(level=1))
    assert any("level 1 is shallow" in n and "level 2 (the default)" in n for n in run.notes)


def test_p6_a_loader_failure_or_a_volume_failure_is_a_failed_target_and_cleans_up(
    sq_tree: Path,
) -> None:
    class NoVolume(SqlmapDocker):
        def volume_create(self, name):
            super().volume_create(name)
            return Outcome(1, "", "volume driver error")

    docker = NoVolume(urls="")
    run = _run(docker, sq_tree, urls="http://web:80/a?x=1\n")
    assert run.status == "failed" and "cannot create the volume" in run.reason
    assert ("volume-rm", "assay-r-sqlmap-0") in docker.calls
