"""scan-speed-5: CodeQL per-language cache keys (S1) and concurrent languages (S2)."""

from __future__ import annotations

import json
import threading
from pathlib import Path

import pytest

from assay.redact import Redactor
from assay.runner import Outcome
from assay.scope import Scope
from assay.speed.cache import ToolCache
from assay.speed.store import Store
from assay.tools import codeql
from assay.tools.base import ToolContext
from tests.conftest import FakeRunner, fixture
from tests.test_s3_sast import codeql_handler

# the file types of the 2.27.4 extractors (their codeql-extractor.yml), the ones these tests need
TYPES = {
    "javascript": ".js .jsx .es .es6 .mjs .ts .tsx .html .htm .xhtml .vue .json .yml .yaml .raml",
    "python": ".py",
    "ruby": ".rb .erb",
    "java": ".java .kt",
    "go": ".go",
    "rust": ".rs",
    "cpp": ".c .h .cc .cpp .hpp",
    "csharp": ".cs",
    "swift": ".swift",
    "actions": ".yml .yaml",
}
BUILD = {"javascript": ["none"], "python": ["none"], "java": ["none"], "rust": ["none"]}
BUILD.update({"go": ["manual"], "swift": ["manual"], "cpp": ["none"], "csharp": ["none"]})


def meta_of(types: dict[str, str]) -> dict[str, dict]:
    return {
        lang: {"file_types": [{"name": lang, "extensions": exts.split()}]}
        for lang, exts in types.items()
    }


META = meta_of(TYPES)


@pytest.fixture
def extractors(tmp_path: Path) -> Path:
    """Fake extractor packs: build modes and file types, as the real yml has them."""
    root = tmp_path / "extractors"
    for lang, modes in BUILD.items():
        (root / lang).mkdir(parents=True)
        body = {"name": lang, "build_modes": modes}
        body["file_types"] = [{"name": lang, "extensions": TYPES[lang].split()}]
        (root / lang / "codeql-extractor.yml").write_text(json.dumps(body))  # json is yaml
    return root


def covered(lang: str, rel: str, meta: dict | None = None, langs: list[str] | None = None) -> bool:
    """Is `rel` in the key of `lang`?"""
    keep = codeql.file_filter(
        codeql.foreign_extensions(lang, langs or ["javascript", "python"], meta or META)
    )
    return keep is None or keep(rel)


def tree(root: Path, files: dict[str, str]) -> Path:
    for rel, text in files.items():
        (root / rel).parent.mkdir(parents=True, exist_ok=True)
        (root / rel).write_text(text)
    return root


def make_ctx(tmp: Path, target: Path, runner: FakeRunner, threads: int | None = 4) -> ToolContext:
    work = tmp / "work"
    work.mkdir(parents=True, exist_ok=True)
    cache = ToolCache(Store(tmp.parent / "tools"), target, Scope(), Redactor(), False, work)
    ctx = ToolContext(target, False, False, False, False, runner, Redactor(), work, cache=cache)
    ctx.threads = threads
    return ctx


# -- S1: the files of a language ---------------------------------------------------------------


def test_a_key_leaves_out_only_other_languages_sources():  # criterion 1
    assert not covered("javascript", "src/x.py") and not covered("python", "web/app.js")
    assert not covered("python", "a/b.ts") and not covered("javascript", "lib/m.rb")
    assert covered("javascript", "a/b.ts") and covered("python", "a.py")
    # config and data are never left out, whoever declares them
    for rel in ("package.json", "x/a.yml", "pyproject.toml", "setup.cfg", "README.md", "a.html"):
        assert covered("python", rel), rel
    for rel in ("pyproject.toml", "requirements-dev.txt", "setup.cfg", "tsconfig.base.json"):
        assert covered("javascript", rel), rel


@pytest.mark.parametrize(
    ("lang", "rel"),
    [
        ("javascript", "bin/tool"),  # node shebang, no suffix
        ("python", "pytool"),  # python shebang, no suffix
        ("javascript", "d.mts"),
        ("javascript", "e.cts"),
        ("python", "r.pyw"),
        ("python", "sub/other.yaml"),
        ("python", ".github/workflows/ci.yml"),
        ("python", ".gitignore"),
        ("javascript", ".github/codeql/queries/x.ql"),
        ("javascript", "lib/types.d.ts"),
    ],
)
def test_files_an_extractor_really_reads_are_in_its_key(lang: str, rel: str):  # review must-fix 1,2
    assert covered(lang, rel)


def test_compound_suffix_is_left_out_only_when_every_part_is_foreign():
    # judge F1 on #165 (AD-554): a path leaves a key only when all its suffixes are foreign, so a
    # compound name with an unknown part stays in (a rerun, never a stale result)
    assert covered("python", "lib/types.d.ts")
    assert not covered("python", "lib/types.ts")


def test_languages_without_a_proven_narrowing_key_everything():  # review must-fix 3
    langs = ["javascript", "cpp", "csharp", "rust", "swift"]
    for lang in ("cpp", "csharp", "swift"):
        assert codeql.foreign_extensions(lang, langs, META) is None
        assert covered(lang, "h.inc", META, langs) and covered(lang, "a.py", META, langs)
    assert covered("cpp", "x.cshtml", META, langs)
    # rust reads Cargo files, `.cargo/config.toml` and `rust-project.json`: config types are kept
    for rel in (".cargo/config.toml", "rust-project.json", "Cargo.toml", "Cargo.lock", "a.rs"):
        assert covered("rust", rel, META, [*langs, "python"]), rel
    assert not covered("rust", "a.py", META, [*langs, "python"])


def test_an_unreadable_extractor_yml_turns_narrowing_off_everywhere():  # criterion 3
    langs = ["javascript", "python"]
    broken = {k: v for k, v in META.items() if k != "python"}  # python's yml unreadable
    for lang in langs:
        assert codeql.foreign_extensions(lang, langs, broken) is None
        assert covered(lang, "a.py", broken) and covered(lang, "web/app.js", broken)
        assert covered(lang, "app.vue", broken) and covered(lang, "x.html", broken)
    assert codeql.foreign_extensions("python", langs, None) is None
    no_types = {"javascript": {}, "python": META["python"]}  # yml without file_types
    assert codeql.foreign_extensions("python", langs, no_types) is None


def test_extractor_meta_reads_file_types_from_the_yml(tmp_path: Path):  # criterion 1
    root = tmp_path / "ex"
    (root / "python").mkdir(parents=True)
    (root / "python" / "codeql-extractor.yml").write_text(
        "name: x\nfile_types:\n  - name: python\n    extensions:\n      - .py\n      - .PYX\n"
    )
    runner = FakeRunner(
        {
            "codeql": lambda argv: Outcome(
                0, json.dumps({"python": [str(root / "python")], "go": [str(root / "go")]})
            )
        }
    )
    meta = codeql.extractor_meta(runner)
    assert meta is not None and list(meta) == ["python"]  # go has no readable yml
    assert codeql._declared(meta, "python") == frozenset({".py", ".pyx"})
    assert codeql.extractor_meta(FakeRunner({"codeql": lambda a: Outcome(1, "", "x")})) is None


def keys_of(target: Path, cache: ToolCache, langs: list[str], meta=None) -> dict[str, str | None]:
    cache._digest_done = False
    out = {}
    for lang in langs:
        excluded = codeql.foreign_extensions(lang, langs, meta or META)
        out[lang] = cache.get(
            "codeql",
            {"lang": lang, "files": codeql.fileset_id(lang, excluded)},
            include=codeql.file_filter(excluded),
        )[0]
    return out


def test_key_of_a_language_ignores_other_languages_files(tmp_path: Path):  # criterion 1
    target = tree(tmp_path / "t", {"a.py": "x = 1\n", "b.js": "var a;\n", "c.md": "hi\n"})
    cache = ToolCache(Store(tmp_path / "s"), target, Scope(), Redactor(), False, tmp_path)
    langs = ["javascript", "python"]
    k0 = keys_of(target, cache, langs)
    (target / "a.py").write_text("x = 2\n")
    k1 = keys_of(target, cache, langs)
    assert k1["javascript"] == k0["javascript"] and k1["python"] != k0["python"]
    (target / "b.js").write_text("var b;\n")
    k2 = keys_of(target, cache, langs)
    assert k2["javascript"] != k1["javascript"] and k2["python"] == k1["python"]
    (target / "c.md").write_text("changed\n")  # a file of no extractor is in every key
    k3 = keys_of(target, cache, langs)
    assert k3["javascript"] != k2["javascript"] and k3["python"] != k2["python"]


@pytest.mark.parametrize(
    ("lang", "langs", "rel"),
    [
        ("javascript", ["javascript", "python"], "bin/tool"),
        ("python", ["javascript", "python"], "pytool"),
        ("javascript", ["javascript", "python"], "d.mts"),
        ("javascript", ["javascript", "python"], "e.cts"),
        ("python", ["javascript", "python"], "r.pyw"),
        ("python", ["javascript", "python"], "sub/other.yml"),
        ("cpp", ["cpp", "python"], "h.inc"),
        ("rust", ["rust", "python"], ".cargo/config.toml"),
        ("rust", ["rust", "python"], "rust-project.json"),
    ],
)
def test_editing_such_a_file_changes_the_key(tmp_path, lang, langs, rel):  # must-fix 1-3
    target = tree(tmp_path / "t", {rel: "v1\n", "a.py": "x\n", "b.js": "y\n", "c.rs": "z\n"})
    cache = ToolCache(Store(tmp_path / "s"), target, Scope(), Redactor(), False, tmp_path)
    before = keys_of(target, cache, langs)
    (target / rel).write_text("v2\n")
    after = keys_of(target, cache, langs)
    assert after[lang] != before[lang]


# -- S1: through the adapter -------------------------------------------------------------------


def two_languages(tmp_path: Path) -> Path:
    return tree(tmp_path / "t", {"a.py": "x = 1\n", "b.js": "var a;\n", "notes.md": "n\n"})


def creates(runner: FakeRunner) -> list[str]:
    return sorted(
        c[3].rsplit("codeql-db-", 1)[1] for c in runner.calls if c[1:3] == ["database", "create"]
    )


def run_codeql(tmp_path: Path, target: Path, extractors: Path, n: int, threads: int | None = 4):
    sarif = {"javascript": fixture("codeql", "javascript.sarif")}
    runner = FakeRunner({"codeql": codeql_handler(sarif, extractor_root=extractors)})
    ctx = make_ctx(tmp_path / f"run{n}", target, runner, threads)
    return codeql.run(ctx), runner, ctx


def test_editing_a_python_file_reruns_python_only(tmp_path: Path, extractors: Path):  # criterion 4
    target = two_languages(tmp_path)
    cold, r1, c1 = run_codeql(tmp_path, target, extractors, 1)
    c1.cache.flush(True)
    assert creates(r1) == ["javascript", "python"]
    (target / "a.py").write_text("x = 2\n")
    warm, r2, c2 = run_codeql(tmp_path, target, extractors, 2)
    c2.cache.flush(True)
    assert creates(r2) == ["python"]  # javascript is a hit
    assert sorted(f.id for f in warm.findings) == sorted(f.id for f in cold.findings)
    (target / "m.go").write_text("package m\n")  # a source of another extractor: in no key
    _, r3, _ = run_codeql(tmp_path, target, extractors, 3)
    assert creates(r3) == []
    (target / "notes.md").write_text("changed\n")  # not a source: in every key
    _, r5, c5 = run_codeql(tmp_path, target, extractors, 5)
    c5.cache.flush(True)
    assert creates(r5) == ["javascript", "python"]
    (target / "b.js").write_text("var changed;\n")
    _, r4, _ = run_codeql(tmp_path, target, extractors, 4)
    assert creates(r4) == ["javascript"]


# -- S2: concurrent languages ------------------------------------------------------------------


def test_thread_split_adds_up_to_the_share():  # criterion 5
    assert codeql.split_threads(4, 3) == [2, 1, 1]
    assert codeql.split_threads(4, 2) == [2, 2]
    assert codeql.split_threads(8, 3) == [3, 3, 2]
    assert codeql.split_threads(2, 3) == [1, 1, 1]  # the caller runs 2 of them at once


class Probe:
    """A codeql fake that records how many `database create` run at once and the threads."""

    def __init__(self, extractors: Path, fail: str | None = None, wait: bool = True):
        self.inner = codeql_handler(
            {"javascript": fixture("codeql", "javascript.sarif")}, extractor_root=extractors
        )
        self.fail, self.wait = fail, wait
        self.lock = threading.Lock()
        self.active = self.peak = 0
        self.barrier = threading.Barrier(2, timeout=5)
        self.threads: dict[str, str] = {}

    def __call__(self, argv: list[str]) -> Outcome:
        if argv[1:3] != ["database", "create"]:
            return self.inner(argv)
        lang = argv[3].rsplit("codeql-db-", 1)[1]
        self.threads[lang] = next(a for a in argv if a.startswith("--threads="))
        with self.lock:
            self.active += 1
            self.peak = max(self.peak, self.active)
        try:
            if self.wait:
                self.barrier.wait()  # both creates must be running at the same time
            if lang == self.fail:
                return Outcome(2, "", "extractor crashed")
            return self.inner(argv)
        finally:
            with self.lock:
                self.active -= 1


def test_languages_run_concurrently_with_a_split_share(tmp_path: Path, extractors: Path):  # 5
    target = two_languages(tmp_path)
    probe = Probe(extractors)
    ctx = make_ctx(tmp_path / "r", target, FakeRunner({"codeql": probe}), threads=4)
    result = codeql.run(ctx)
    assert probe.peak == 2
    assert probe.threads == {"javascript": "--threads=2", "python": "--threads=2"}
    assert result.status == "ran"
    assert [n for n in result.notes if n.startswith("analyzed")] == [
        "analyzed: javascript",
        "analyzed: python",
    ]


def test_a_failed_language_keeps_the_others_and_the_order(tmp_path: Path, extractors: Path):  # 6
    target = two_languages(tmp_path)
    probe = Probe(extractors, fail="javascript")
    ctx = make_ctx(tmp_path / "r", target, FakeRunner({"codeql": probe}), threads=2)
    result = codeql.run(ctx)
    assert result.notes[-2].startswith("javascript: failed (codeql database create")
    assert result.notes[-1] == "analyzed: python"
    assert [f.rule_id for f in result.findings] == ["codeql-incomplete-analysis"]
    assert "javascript:" in result.findings[0].evidence


def test_a_stop_signal_ends_every_concurrent_language(tmp_path: Path, extractors: Path):  # 7
    import time

    from assay import runner as runner_mod

    target = two_languages(tmp_path)
    inner = codeql_handler(
        {"javascript": fixture("codeql", "javascript.sarif")}, extractor_root=extractors
    )
    started = threading.Barrier(3, timeout=10)  # two builds and this test
    outcomes: dict[str, Outcome] = {}

    def handler(argv: list[str]) -> Outcome:
        if argv[1:3] != ["database", "create"]:
            return inner(argv)
        started.wait()
        out = runner_mod.run_binary(["sleep", "60"])  # a real child process per language
        outcomes[argv[3].rsplit("codeql-db-", 1)[1]] = out
        return out

    ctx = make_ctx(tmp_path / "r", target, FakeRunner({"codeql": handler}), threads=4)
    box: list[object] = []
    worker = threading.Thread(target=lambda: box.append(codeql.run(ctx)))
    began = time.monotonic()
    worker.start()
    try:
        started.wait()
        time.sleep(0.5)  # both sleeps are running
        with runner_mod._LIVE_LOCK:
            assert len(runner_mod._LIVE) == 2
        runner_mod.terminate_children()
        worker.join(15)
        assert not worker.is_alive() and time.monotonic() - began < 20
    finally:
        runner_mod.terminate_children()
        worker.join(15)
        runner_mod.resume_children()
    assert set(outcomes) == {"javascript", "python"}
    assert all(o.rc != 0 for o in outcomes.values())
    assert not runner_mod._LIVE
    result = box[0]
    assert result.status == "failed" or not result.findings


def test_a_share_of_one_runs_one_language_at_a_time(
    tmp_path: Path, extractors: Path
):  # criterion 5
    target = two_languages(tmp_path)
    probe = Probe(extractors, wait=False)
    ctx = make_ctx(tmp_path / "r", target, FakeRunner({"codeql": probe}), threads=1)
    codeql.run(ctx)
    assert probe.peak == 1 and set(probe.threads.values()) == {"--threads=1"}


def test_a_lone_language_keeps_the_tools_own_default(tmp_path: Path, extractors: Path):
    target = tree(tmp_path / "t", {"b.js": "var a;\n"})
    probe = Probe(extractors, wait=False)
    codeql.run(make_ctx(tmp_path / "r", target, FakeRunner({"codeql": probe}), threads=None))
    assert probe.threads == {"javascript": "--threads=0"}


def test_the_experimental_flags_are_never_used(tmp_path: Path, extractors: Path):  # criterion 8
    target = two_languages(tmp_path)
    runner = FakeRunner({"codeql": Probe(extractors, wait=False)})
    codeql.run(make_ctx(tmp_path / "r", target, runner, threads=4))
    assert not [a for call in runner.calls for a in call if a.startswith("--overlay")]


# -- real binary -------------------------------------------------------------------------------


@pytest.mark.real
def test_real_codeql_per_language_equivalence(tmp_path: Path):  # criterion 4
    import shutil

    from assay.runner import run_binary

    if shutil.which("codeql") is None:
        pytest.skip("codeql not on PATH")
    target = tree(
        tmp_path / "t",
        {
            "app.py": "from flask import Flask, request\nimport os\napp = Flask(__name__)\n"
            "@app.route('/')\ndef f():\n    os.system(request.args['c'])\n",
            "web.js": "const cp = require('child_process');\nconst app = require('express')();\n"
            "app.get('/', (req, res) => { cp.exec(req.query.cmd); });\n",
            "bin/tool": "#!/usr/bin/env node\nconsole.log(1)\n",
            "pytool": "#!/usr/bin/env python\nprint(1)\n",
            "notes.md": "a\n",
        },
    )

    def go(n: int, cache: bool = True):
        work = tmp_path / f"w{n}"
        work.mkdir()
        c = ToolCache(
            Store(tmp_path / "s", off=not cache), target, Scope(), Redactor(), False, work
        )
        ctx = ToolContext(target, False, False, False, False, run_binary, Redactor(), work, cache=c)
        ctx.threads = 4
        res = codeql.run(ctx)
        c.flush(True)
        return res, c

    def triples(res):
        return sorted((f.id, f.severity, f.state) for f in res.findings)

    def events(c: ToolCache, status: str) -> list[str | None]:
        return [e.get("key") for e in c.events.get("codeql", []) if e["cache"] == status]

    cold, c1 = go(1)
    assert cold.status == "ran" and cold.findings, cold.reason
    assert {f.location["path"] for f in cold.findings} == {"app.py", "web.js"}
    assert events(c1, "hit") == []
    stored = set(events(c1, "miss"))
    assert len(stored) == 2  # javascript and python, each its own key
    (target / "app.py").write_text("x = 1\n" + (target / "app.py").read_text())  # python only
    warm, c2 = go(2)
    js_key = next(iter(events(c2, "hit")))  # exactly one language is a hit: javascript
    assert len(events(c2, "hit")) == 1 and js_key in stored
    assert len(events(c2, "miss")) == 1
    fresh, _ = go(3, cache=False)
    assert "analyzed: javascript" in warm.notes
    assert [f for f in warm.findings if f.location["path"] == "web.js"] == [
        f for f in cold.findings if f.location["path"] == "web.js"
    ]
    assert triples(warm) == triples(fresh)
    # a shebang script is read by its language's extractor: editing it must rerun that language
    (target / "bin" / "tool").write_text("#!/usr/bin/env node\nconsole.log(2)\n")
    _, c4 = go(4)
    assert events(c4, "hit") == []  # extensionless: in every key, so both languages rerun


@pytest.mark.parametrize(
    "rel", ["app/views/x.html.erb", "app/views/X.HTML.ERB", "a/b.json.rb", "c.yml.py"]
)
def test_a_file_with_one_own_or_never_excluded_suffix_stays_in_the_key(rel: str):
    # judge F1 on #165: the javascript extractor reads x.html.erb, so editing it reruns javascript
    langs = ["javascript", "python", "ruby"]
    assert covered("javascript", rel, langs=langs)


def test_a_file_whose_every_suffix_is_foreign_is_left_out():
    langs = ["javascript", "python", "ruby"]
    assert not covered("javascript", "app/models/user.rb", langs=langs)
    assert not covered("python", "src/app.ts", langs=langs)
    assert covered("python", "src/app.py", langs=langs)


def test_java_is_never_narrowed():
    assert codeql.foreign_extensions("java", ["java", "python"], META) is None
