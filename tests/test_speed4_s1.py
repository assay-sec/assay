"""scan-speed-4 S1: per-file result reuse for Semgrep and Opengrep (criteria 1 to 8; AD-547)."""

from __future__ import annotations

import hashlib
import json
import shutil
import subprocess
from pathlib import Path

import pytest

from assay.redact import Redactor
from assay.runner import Outcome
from assay.scope import Scope
from assay.speed import perfile
from assay.speed.cache import CachingRunner, ToolCache
from assay.speed.key import content_digest, file_manifest, manifest_digest
from assay.speed.store import Store
from assay.tools import semgrep

FILES = {
    "a.py": "x = 1\nBAD one\n",
    "b.py": "y = 2\n",
    "c.py": "BAD two\nBAD three\n",
    "d.py": "z = 3\n",
}


class FakeEngine:
    """Per-file like Semgrep OSS: one result per line holding BAD, in the files it is told to read
    (`--include /x`), or in every `.py` file under the cwd."""

    def __init__(self, timeout_when_narrowed: bool = False) -> None:
        self.calls: list[list[str]] = []
        self.timeout_when_narrowed = timeout_when_narrowed

    def __call__(self, argv, *, cwd=None, timeout=0, extra_env=None) -> Outcome:
        self.calls.append(list(argv))
        if list(argv[1:]) == ["--version"]:
            return Outcome(0, "semgrep 1.0\n")
        root = Path(cwd)
        named = perfile.includes_of(argv)
        files = (
            sorted(n.removeprefix("/") for n in named)
            if named
            else sorted(p.relative_to(root).as_posix() for p in root.rglob("*.py"))
        )
        results = []
        for rel in files:
            for no, line in enumerate((root / rel).read_text().splitlines(), 1):
                if "BAD" in line:
                    results.append(
                        {"check_id": "r.bad", "path": rel, "start": {"line": no, "col": 1}}
                    )
        errors = (
            [{"type": ["Timeout", []], "path": files[0]}]
            if named and self.timeout_when_narrowed
            else []
        )
        doc = {
            "version": "1.0",
            "results": results,
            "errors": errors,
            "paths": {"scanned": files, "skipped": []},
        }
        return Outcome(0, json.dumps(doc), "")

    def scans(self) -> list[list[str]]:
        return [c for c in self.calls if c[1:] != ["--version"]]


def tree(tmp_path: Path, files: dict[str, str]) -> Path:
    target = tmp_path / "target"
    shutil.rmtree(target, ignore_errors=True)
    for rel, text in files.items():
        (target / rel).parent.mkdir(parents=True, exist_ok=True)
        (target / rel).write_text(text)
    return target


def cache_for(tmp_path: Path, target: Path, per_file: bool = True) -> ToolCache:
    work = tmp_path / "work"
    work.mkdir(parents=True, exist_ok=True)
    return ToolCache(
        Store(tmp_path / "tools"), target, Scope(), Redactor(), False, work, per_file=per_file
    )


def rules_file(tmp_path: Path) -> str:
    path = tmp_path / "rules.yaml"
    path.write_text("rules: []\n")
    return str(path)


def scan(
    tmp_path: Path, target: Path, engine, flush: bool = True, **kw
) -> tuple[Outcome, ToolCache]:
    cache = cache_for(tmp_path, target, **kw)
    argv = semgrep.argv(configs=[rules_file(tmp_path)])
    out = CachingRunner(engine, cache, "semgrep")(argv, cwd=target)
    if flush:
        cache.flush(True)
    return out, cache


def canonical(out: Outcome) -> dict:
    doc = json.loads(out.stdout)
    doc["results"] = sorted(doc["results"], key=lambda r: (r["path"], r["start"]["line"]))
    doc["paths"] = {
        "scanned": sorted(doc["paths"]["scanned"]),
        "skipped": doc["paths"]["skipped"],
    }
    return doc


def edit(target: Path) -> None:
    (target / "a.py").write_text("x = 1\nBAD one\nBAD new\n")  # edited
    (target / "e.py").write_text("BAD added\n")  # added
    (target / "c.py").unlink()  # deleted


def test_c1_a_changed_added_and_deleted_file_give_the_full_runs_document(tmp_path: Path):
    target = tree(tmp_path, FILES)
    first = FakeEngine()
    scan(tmp_path, target, first)
    edit(target)
    engine = FakeEngine()
    reused, cache = scan(tmp_path, target, engine)
    assert len(engine.scans()) == 1
    argv = engine.scans()[0]
    assert perfile.includes_of(argv) == ["/a.py", "/e.py"]  # nothing else was read
    full, _ = scan(tmp_path / "other", target, FakeEngine(), per_file=False)
    assert canonical(reused) == canonical(full)
    assert {r["path"] for r in json.loads(reused.stdout)["results"]} == {"a.py", "e.py"}
    assert cache.summary("semgrep")["reason"] == "per-file reuse (2 changed of 4)"  # criterion 6


def test_c1_the_reused_entry_is_a_base_again(tmp_path: Path):
    target = tree(tmp_path, FILES)
    scan(tmp_path, target, FakeEngine())
    edit(target)
    scan(tmp_path, target, FakeEngine())
    (target / "b.py").write_text("BAD b\n")
    engine = FakeEngine()
    out, cache = scan(tmp_path, target, engine)
    assert perfile.includes_of(engine.scans()[0]) == ["/b.py"]
    assert cache.summary("semgrep")["reason"] == "per-file reuse (1 changed of 4)"
    assert {r["path"] for r in json.loads(out.stdout)["results"]} == {"a.py", "b.py", "e.py"}


def test_c2_only_deleted_files_start_no_engine_and_leave_nothing_of_them(tmp_path: Path):
    target = tree(tmp_path, FILES)
    scan(tmp_path, target, FakeEngine())
    (target / "c.py").unlink()
    engine = FakeEngine()
    out, cache = scan(tmp_path, target, engine)
    assert engine.scans() == []
    doc = json.loads(out.stdout)
    assert all(r["path"] != "c.py" for r in doc["results"])
    assert "c.py" not in doc["paths"]["scanned"]
    assert cache.summary("semgrep")["reason"] == "per-file reuse (0 changed of 3)"


@pytest.mark.parametrize(
    "change",
    [
        lambda t: (t / ".semgrepignore").write_text("d.py\n"),
        lambda t: (t / ".gitignore").write_text("*.log\n"),
        lambda t: (t / "a[1].py").write_text("BAD\n"),
        lambda t: (t / "-x.py").write_text("BAD\n"),
        lambda t: [(t / n).write_text("BAD\n") for n in ("a.py", "b.py", "c.py")],  # most files
    ],
    ids=["semgrepignore", "gitignore", "glob", "dash", "most"],
)
def test_c3_doubt_is_a_full_run_with_the_reason(tmp_path: Path, change):
    target = tree(tmp_path, FILES)
    scan(tmp_path, target, FakeEngine())
    change(target)
    engine = FakeEngine()
    _, cache = scan(tmp_path, target, engine)
    assert perfile.includes_of(engine.scans()[0]) == []  # the whole tree
    reasons = [e["reason"] for e in cache.events["semgrep"]]
    assert any(r.startswith("per-file reuse not used: ") for r in reasons)


def test_c3_a_pro_or_interfile_flag_is_never_reused(tmp_path: Path):
    for flag in ("--pro", "--pro-intrafile", "--x-interfile"):
        assert perfile.unsafe_flags(["semgrep", "scan", flag, "."]) is not None
    assert perfile.unsafe_flags(semgrep.argv()) is None
    assert perfile.unsafe_flags(["semgrep", "scan", "a.py"]) is not None


def test_c4_a_base_with_a_rule_timeout_or_a_pathless_error_is_not_used(tmp_path: Path):
    ok = {"results": [], "errors": [], "paths": {"scanned": [], "skipped": []}}
    assert perfile.base_unclean(json.dumps(ok)) is None
    timed = {**ok, "errors": [{"type": ["Timeout", []], "path": "a.py"}]}
    assert "timeout" in str(perfile.base_unclean(json.dumps(timed)))
    pathless = {**ok, "errors": [{"type": "SemgrepError"}]}
    assert perfile.base_unclean(json.dumps(pathless)) is not None
    assert perfile.base_unclean("not json") is not None
    assert perfile.base_unclean(json.dumps({"results": []})) is not None


def test_c4_a_narrowed_run_that_lost_a_rule_is_discarded_for_a_full_run(tmp_path: Path):
    target = tree(tmp_path, FILES)
    scan(tmp_path, target, FakeEngine())
    edit(target)
    engine = FakeEngine(timeout_when_narrowed=True)
    out, cache = scan(tmp_path, target, engine)
    assert [perfile.includes_of(c) for c in engine.scans()] == [["/a.py", "/e.py"], []]
    assert json.loads(out.stdout)["errors"] == []  # the full run's document
    reasons = " ".join(e["reason"] for e in cache.events["semgrep"])
    assert "the narrowed run is unusable" in reasons


def test_c4_a_narrowed_run_that_reads_another_file_is_discarded(tmp_path: Path):
    fresh = json.dumps(
        {"results": [], "errors": [], "paths": {"scanned": ["a.py", "zz.py"], "skipped": []}}
    )
    assert not perfile.covers(fresh, ["a.py"])
    assert perfile.covers(fresh, ["a.py", "zz.py"])


def test_c4_an_entry_without_a_manifest_is_never_a_base(tmp_path: Path):
    target = tree(tmp_path, FILES)
    cache = cache_for(tmp_path, target)
    key, _ = cache.get("semgrep", {"tool_version": "semgrep 1.0"})  # any key: no manifest
    doc = {
        "rc": 0,
        "stdout": json.dumps(canonical(FakeEngine()(["semgrep"], cwd=target))),
        "stderr": "",
    }
    cache.put("semgrep", key, doc, "semgrep 1.0", [], family=None)
    cache.flush(True)
    (target / "b.py").write_text("BAD\n")
    engine = FakeEngine()
    scan(tmp_path, target, engine)
    assert perfile.includes_of(engine.scans()[0]) == []


def test_c5_nothing_is_stored_or_linked_before_the_flush_and_never_when_incomplete(
    tmp_path: Path,
):
    target = tree(tmp_path, FILES)
    cache = cache_for(tmp_path, target)
    CachingRunner(FakeEngine(), cache, "semgrep")(
        semgrep.argv(configs=[rules_file(tmp_path)]), cwd=target
    )
    folder = tmp_path / "tools" / "semgrep"
    assert not folder.exists()  # AD-538: queued only
    cache.flush(False)
    assert (
        not any(p.name.startswith(".family-") for p in folder.glob("*"))
        if folder.exists()
        else True
    )
    assert cache.events["semgrep"][-1]["reason"] == "cache_skipped: secret scan incomplete"
    cache.flush(True)  # nothing is pending any more
    assert not folder.exists()


def test_c5_the_merged_entry_is_stored_masked_and_replay_checked(tmp_path: Path):
    target = tree(tmp_path, FILES)
    scan(tmp_path, target, FakeEngine())
    edit(target)
    redactor = Redactor(["hunter2hunter2"])
    (target / "a.py").write_text("BAD hunter2hunter2\n")
    cache = ToolCache(Store(tmp_path / "tools"), target, Scope(), redactor, False, tmp_path / "w")
    (tmp_path / "w").mkdir(exist_ok=True)
    engine = FakeEngine()

    def leaky(argv, **kw):
        out = engine(argv, **kw)
        if list(argv[1:]) == ["--version"]:
            return out
        doc = json.loads(out.stdout)
        for r in doc.get("results", []):
            r["extra"] = {"lines": "key = hunter2hunter2"}
        return Outcome(out.rc, json.dumps(doc), out.stderr)

    CachingRunner(leaky, cache, "semgrep")(semgrep.argv(configs=[rules_file(tmp_path)]), cwd=target)
    cache.flush(True)
    stored = [p for p in (tmp_path / "tools" / "semgrep").glob("*/raw.out")]
    assert stored
    assert all("hunter2hunter2" not in p.read_text() for p in stored)  # AD-536


def test_c7_per_file_off_is_a_full_run(tmp_path: Path):
    target = tree(tmp_path, FILES)
    scan(tmp_path, target, FakeEngine())
    (target / "b.py").write_text("BAD\n")
    engine = FakeEngine()
    scan(tmp_path, target, engine, per_file=False)
    assert perfile.includes_of(engine.scans()[0]) == []


def test_c8_the_content_digest_is_the_digest_of_the_manifest_and_unchanged(tmp_path: Path):
    target = tree(tmp_path, {**FILES, ".gitignore": "*.log\n"})
    files = sorted(FILES)
    manifest = file_manifest(target, files)
    assert manifest is not None and set(manifest) == {*files, ".gitignore"}
    lines = [
        f"{rel}\0{hashlib.sha256((target / rel).read_bytes()).hexdigest()}"
        for rel in sorted([*files, ".gitignore"])
    ]
    old = hashlib.sha256("\n".join(lines).encode("utf-8", "surrogateescape")).hexdigest()
    assert content_digest(target, files) == manifest_digest(manifest) == old


def test_merge_orders_results_by_path_and_keeps_the_order_inside_a_file():
    def doc(results, scanned):
        return json.dumps(
            {"results": results, "errors": [], "paths": {"scanned": scanned, "skipped": []}}
        )

    r = lambda p, rule: {"path": p, "check_id": rule}  # noqa: E731
    base = doc([r("z.py", "1"), r("b.py", "2"), r("b.py", "1")], ["z.py", "b.py", "gone.py"])
    fresh = doc([r("a.py", "x")], ["a.py"])
    merged = json.loads(perfile.merge(base, fresh, {"gone.py", "a.py"}) or "{}")
    assert [(x["path"], x["check_id"]) for x in merged["results"]] == [
        ("a.py", "x"),
        ("b.py", "2"),
        ("b.py", "1"),
        ("z.py", "1"),
    ]
    assert merged["paths"]["scanned"] == ["a.py", "b.py", "z.py"]


@pytest.mark.real
def test_c1_real_semgrep_full_and_per_file_runs_give_the_same_findings(tmp_path: Path):
    """Real Semgrep 1.176.0 on a fixture repository: edit one file, add one, delete one."""
    from assay.runner import run_binary

    exe = shutil.which("semgrep")
    if exe is None:
        pytest.skip("semgrep is not installed")
    rule = tmp_path / "rules.yaml"
    rule.write_text(
        "rules:\n- id: no-eval\n  languages: [python]\n  severity: ERROR\n"
        "  message: eval is dangerous\n  pattern: eval(...)\n"
    )
    target = tree(
        tmp_path,
        {
            "a.py": "x = 1\neval(x)\n",
            "b.py": "y = 2\n",
            "c.py": "eval(y)\n",
            "d.py": "z = 3\n",
            "e.py": "w = 4\n",
        },
    )
    subprocess.run(["git", "init", "-q"], cwd=target, check=True)
    runner = run_binary

    def real_scan(base: Path, per_file: bool):
        cache = cache_for(base, target, per_file=per_file)
        argv = [*semgrep.argv(configs=[str(rule)])]
        out = CachingRunner(runner, cache, "semgrep")(argv, cwd=target)
        cache.flush(True)
        return out, cache

    real_scan(tmp_path / "s1", True)
    (target / "a.py").write_text("x = 1\neval(x)\neval(x + 1)\n")
    (target / "f.py").write_text("eval(q)\n")
    (target / "c.py").unlink()
    reused, cache = real_scan(tmp_path / "s1", True)
    full, _ = real_scan(tmp_path / "s2", False)
    assert cache.summary("semgrep")["reason"] == "per-file reuse (2 changed of 5)"

    def findings(out: Outcome):
        data = json.loads(out.stdout)
        keep = ("check_id", "path", "start", "end", "extra")
        rows = [{k: r[k] for k in keep} for r in data["results"]]
        return sorted(rows, key=lambda r: json.dumps(r, sort_keys=True)), data["errors"]

    assert findings(reused) == findings(full)
    assert len(findings(full)[0]) == 3


def test_merge_leaves_out_the_files_the_narrowed_run_did_not_read():
    base = json.dumps({"results": [], "errors": [], "paths": {"scanned": ["b.py"], "skipped": []}})
    skipped = [{"path": "b.py", "reason": "cli_include_flags_do_not_match"}]
    fresh = json.dumps(
        {"results": [], "errors": [], "paths": {"scanned": ["a.py"], "skipped": skipped}}
    )
    assert perfile.covers(fresh, ["a.py"])
    merged = json.loads(perfile.merge(base, fresh, {"a.py"}) or "{}")
    assert merged["paths"]["skipped"] == [] and merged["paths"]["scanned"] == ["a.py", "b.py"]


def test_c4_a_pointer_whose_key_is_not_a_sha256_digest_is_ignored(tmp_path: Path):
    target = tree(tmp_path, FILES)
    scan(tmp_path, target, FakeEngine())
    pointers = list((tmp_path / "tools" / "semgrep").glob(".family-*"))
    assert len(pointers) == 1
    pointers[0].write_text(
        json.dumps({"v": json.loads(pointers[0].read_text())["v"], "key": "../x"})
    )
    store = Store(tmp_path / "tools")
    assert store.linked("semgrep", pointers[0].name.removeprefix(".family-")) is None
    assert store.linked("semgrep", "../escape") is None
    (target / "b.py").write_text("BAD\n")
    engine = FakeEngine()
    scan(tmp_path, target, engine)
    assert perfile.includes_of(engine.scans()[0]) == []  # no base: a full run


def test_c4_a_corrupted_base_entry_gives_a_full_run(tmp_path: Path):
    target = tree(tmp_path, FILES)
    scan(tmp_path, target, FakeEngine())
    raws = list((tmp_path / "tools" / "semgrep").glob("*/raw.out"))
    assert len(raws) == 1
    raws[0].write_bytes(raws[0].read_bytes() + b" ")  # the stored hash no longer matches
    (target / "b.py").write_text("BAD\n")
    engine = FakeEngine()
    out, _ = scan(tmp_path, target, engine)
    assert perfile.includes_of(engine.scans()[0]) == []  # full run, not a merge
    full, _ = scan(tmp_path / "other", target, FakeEngine(), per_file=False)
    assert canonical(out) == canonical(full)


@pytest.mark.parametrize("name", ["a.py ", "a\tb.py", "a\nb.py", "my file.py", "#a.py"])
def test_c3_a_changed_path_that_is_not_a_plain_name_is_a_full_run(name: str):
    diff = perfile.Diff(changed=(name,), deleted=(), total=10)
    assert perfile.unsafe_change(diff) is not None


def test_c4_a_changed_file_the_narrowed_run_did_not_read_again_is_a_full_run():
    base = json.dumps(
        {"results": [], "errors": [], "paths": {"scanned": ["a.py", "b.py"], "skipped": []}}
    )
    missed = json.dumps({"results": [], "errors": [], "paths": {"scanned": [], "skipped": []}})
    read = json.dumps({"results": [], "errors": [], "paths": {"scanned": ["a.py"], "skipped": []}})
    assert not perfile.covers(missed, ["a.py"], base)  # its stored findings would be lost
    assert perfile.covers(read, ["a.py"], base)
    assert perfile.covers(missed, ["new.md"], base)  # never scanned before: nothing to lose
