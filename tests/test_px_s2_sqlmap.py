"""param-xss S2, criteria 18-23: discovered parameters feed sqlmap after the ZAP-found ones."""

from __future__ import annotations

import json
from pathlib import Path

from assay import params as rules
from assay.config import RunRecipe
from assay.dynamic import sqlmap_stage
from assay.runner import Outcome
from assay.tools import sqlmap as sm
from assay.tools.base import ToolRun
from tests.test_px_s1_stage import ParamsDocker
from tests.test_s5_dynamic import entry
from tests.test_sq_s2 import SqlmapDocker, _scan

BASE = "http://web:80"


def zap(n: int) -> str:
    return "\n".join(f"{BASE}/z{i}?a=1" for i in range(n))


def test_c18_zap_first_then_discovered_one_cap_named() -> None:
    found = [(f"/d{i}", "debug") for i in range(8)]
    sel = sm.select_targets(zap(6), BASE, 10, extra=found)
    assert [t.path for t in sel.targets[:6]] == [f"/z{i}" for i in range(6)]
    assert [t.path for t in sel.targets[6:]] == ["/d0", "/d1", "/d2", "/d3"]
    assert [t.label() for t in sel.skipped] == [f"/d{i} (debug) discovered" for i in range(4, 8)]


def test_c18_without_discovered_names_the_result_equals_todays() -> None:
    assert sm.select_targets(zap(3), BASE, 10, extra=[]) == sm.select_targets(zap(3), BASE, 10)
    assert sm.select_targets(zap(3), BASE, 10, extra=None) == sm.select_targets(zap(3), BASE, 10)


def test_c19_a_discovered_pair_equal_to_a_zap_one_is_one_target() -> None:
    sel = sm.select_targets(f"{BASE}/search?q=1", BASE, 10, extra=[("/search", "q")])
    assert len(sel.targets) == 1 and sel.duplicates == 1 and not sel.targets[0].discovered


def test_c20_discovered_url_and_closed_argv() -> None:
    sel = sm.select_targets("", "http://juice-shop:3000", 10, extra=[("/search", "debug")])
    (t,) = sel.targets
    assert t.url == "http://juice-shop:3000/search?debug=1"
    argv = sm.build_argv(t, sm.Limits(2, 1))
    sm.check_argv(argv, "http://juice-shop:3000")
    assert argv == sm.build_argv(sm.Target(t.url, ("debug",)), sm.Limits(2, 1))  # no new flag
    out = sm.select_targets("", BASE, 10, extra=[("@evil.example/x", "a"), ("/ok", "-bad")])
    assert out.targets == []


def test_c21_c22_stage_cut_is_incomplete_and_note(sq_tree: Path) -> None:
    docker = SqlmapDocker(urls="")
    run = ToolRun("sqlmap", ["dast"])
    recipe = RunRecipe(compose="c.yaml", base_url=BASE, sqlmap={"max_targets": 2})
    found = [("/a", "debug"), ("/b", "debug"), ("/c", "debug")]
    sqlmap_stage.run_targets(
        docker, run, recipe, "net", "r1", f"{BASE}/z?a=1\n", None, sq_tree, lambda: 0.0,
        discovered=found,
    )  # fmt: skip
    assert run.status == "failed"
    assert run.reason.startswith("incomplete: ")
    assert (
        "skipped by the cap of 2 targets: /b (debug) discovered, /c (debug) discovered"
        in run.reason
    )
    assert run.keep_findings
    assert "sqlmap: 3 targets from discovery" in run.notes


def test_c22_params_with_zero_names_equals_a_run_without_params(sq_tree: Path) -> None:
    def go(discovered):
        docker = SqlmapDocker(urls="")
        run = ToolRun("sqlmap", ["dast"])
        sqlmap_stage.run_targets(
            docker, run, RunRecipe(compose="c.yaml", base_url=BASE), "net", "r1",
            f"{BASE}/z?a=1\n", None, sq_tree, lambda: 0.0, discovered=discovered,
        )  # fmt: skip
        return run.status, run.reason, run.notes, sorted(docker.sqlmap)

    assert go([]) == go(None)
    assert not any("from discovery" in n for n in go([])[2])


class Both(SqlmapDocker, ParamsDocker):
    """sqlmap and params containers on one fake: the params program runs in-process."""

    def __init__(self, *a, **kw) -> None:
        ParamsDocker.__init__(self, *a, **kw)
        self.sqlmap = {}
        self.loaders = {}
        self.started = []
        self.request_files = {}
        self.request_modes = {}
        self.request_dirs = {}
        self.request_dir_modes = {}
        self.removed = []
        self.fail_create = False
        self.answers = {}
        self.pfiles: dict[str, dict[str, str]] = {}
        self.pbox: set[str] = set()

    def container(self, *args: str, timeout: float = 0.0) -> Outcome:
        if args[0] == "create" and "--name" in args:
            name = args[args.index("--name") + 1]
            if "-params-" in name and "/opt/params.py" in args:
                self.pbox.add(name)
                self.calls.append(("container", *args))
                return Outcome(0)
            if "-params-" in name and name.endswith("-load"):
                self.calls.append(("container", *args))
                self.loaders[name] = args
                return Outcome(0)
        if args[0] == "cp" and "-params-" in args[2]:
            self.calls.append(("container", *args))
            name = args[2].split(":")[0].removesuffix("-load")
            self.pfiles[name] = {p.name: p.read_text() for p in Path(args[1][:-1]).iterdir()}
            return Outcome(0)
        if args[0] == "start" and args[-1] in self.pbox:
            self.calls.append(("container", *args))
            plan = json.loads(self.pfiles[args[-1]]["plan.json"])
            return Outcome(0, json.dumps(rules.run_path(plan, self.app(None))))
        return SqlmapDocker.container(self, *args, timeout=timeout)


def test_c23_params_without_sqlmap_still_writes_discovered_json(
    sq_recipe: Path, tmp_path: Path, sq_tree: Path
) -> None:
    docker = Both(urls=f"{BASE}/\n{BASE}/search?q=apple\n")
    doc, _ = _scan(sq_recipe, tmp_path, docker, tools=("zap", "nuclei", "params"))
    assert entry(doc, "params", "dast")["status"] == "ran"
    assert not [c for c in doc["coverage"] if c["tool"] == "sqlmap"]
    found = list(tmp_path.rglob("discovered.json"))
    assert found and json.loads(found[0].read_text())["paths"][0]["path"] == "/search"
    assert list(tmp_path.rglob("requests.jsonl"))


def test_scan_params_then_sqlmap_tests_the_discovered_target(
    sq_recipe: Path, tmp_path: Path, sq_tree: Path
) -> None:
    docker = Both(urls=f"{BASE}/search?q=apple\n")
    doc, _ = _scan(sq_recipe, tmp_path, docker, tools=("zap", "nuclei", "params", "sqlmap"))
    row = entry(doc, "sqlmap", "dast")
    assert row["status"] == "ran"
    assert "sqlmap: 1 targets from discovery" in row["notes"]
    assert any(n.startswith("sqlmap: tested 2 of 2 targets") for n in row["notes"])
    urls = [a for args in docker.sqlmap.values() for a in args if a.startswith(BASE)]
    assert f"{BASE}/search?debug=1" in urls
