"""oracle-precision S5 (criteria 30-33): a bench case with a local source, and the clean app.
No Docker, no network: the loader on temp directories, the app's own routes through its pure
`route` function."""

from __future__ import annotations

import importlib.util
from pathlib import Path
from typing import Any

import pytest
import yaml

from assay.bench import CaseRef, load_case, run_case, scan_target
from assay.config import ScanOptions, UsageError

REPO = Path(__file__).resolve().parents[1]
# Where the clean case lives. It belongs in benchmark/clean/ (criterion 32), but
# tests/test_s6_bench.py pins the exact list of case folders, so it waits here (build-notes).
CLEAN = REPO / "benchmark" / "clean"

BASE: dict[str, Any] = {
    "run": {"compose": "compose.yaml", "base_url": "http://web:80"},
    "forbidden": [{"kind": "dast", "match": {}}],
}


def make(tmp_path: Path, **over: Any) -> Path:
    (tmp_path / "app").mkdir(exist_ok=True)
    (tmp_path / "app" / "x.py").write_text("x = 1\n")
    (tmp_path / "compose.yaml").write_text("services:\n  web:\n    image: nginx:1\n")
    doc = {**BASE, **over}
    doc = {k: v for k, v in doc.items() if v is not None}
    (tmp_path / "case.yaml").write_text(yaml.safe_dump(doc))
    return tmp_path


# -- criterion 30 -----------------------------------------------------------------------------


def test_c30_a_local_source_alone_is_accepted(tmp_path: Path) -> None:
    case = load_case(make(tmp_path, source={"path": "app"}))
    assert case.source is not None and case.source.path == "app"
    assert case.repo is None and case.commit is None and case.expected == []


PIN = {"repo": "https://example.com/a/b", "commit": "a" * 40}


@pytest.mark.parametrize(
    "over",
    [
        {"source": {"path": "app"}, **PIN},  # both forms
        {},  # neither
        {"repo": PIN["repo"]},  # half a pin
        {"source": {"path": "/etc"}},  # absolute
        {"source": {"path": "../app"}},  # climbs out
        {"source": {"path": "app/../../x"}},
        {"source": {"path": "missing"}},  # not in the case directory
        {"source": {"path": "app", "extra": 1}},
    ],
    ids=["both", "neither", "half_pin", "absolute", "dotdot", "nested_dotdot", "missing", "extra"],
)
def test_c30_every_other_shape_is_a_usage_error(tmp_path: Path, over: dict[str, Any]) -> None:
    with pytest.raises(UsageError):
        load_case(make(tmp_path, **over))


def test_c30_a_symlink_that_leaves_the_case_directory_is_refused(tmp_path: Path) -> None:
    outside = tmp_path / "outside"
    outside.mkdir()
    case = tmp_path / "case"
    case.mkdir()
    make(case, source={"path": "link"})
    (case / "link").symlink_to(outside)
    with pytest.raises(UsageError, match=r"source\.path"):
        load_case(case)


def test_c30_a_pinned_case_still_needs_one_expected_item_or_a_forbidden_one(
    tmp_path: Path,
) -> None:
    with pytest.raises(UsageError, match="expected"):
        load_case(make(tmp_path, forbidden=None, **PIN))


# -- criterion 31 -----------------------------------------------------------------------------


def test_c31_the_scan_gets_the_local_folder_with_no_ref(tmp_path: Path) -> None:
    directory = make(tmp_path, source={"path": "app"})
    ref = CaseRef("local", directory, load_case(directory))
    assert scan_target(ref) == (str((directory / "app").resolve()), None)
    seen: list[ScanOptions] = []

    def scan(opts: ScanOptions) -> int:
        seen.append(opts)
        return 2  # no findings.json: the case did not run, which is enough to read the options

    out = run_case(ref, tmp_path / "out", scan)
    assert out.ran is False
    assert seen[0].target == str((directory / "app").resolve()) and seen[0].ref is None
    assert seen[0].recipe_root == directory.resolve()


def test_c31_a_pinned_case_is_scanned_as_before(tmp_path: Path) -> None:
    directory = make(tmp_path, **PIN)
    ref = CaseRef("pinned", directory, load_case(directory))
    assert scan_target(ref) == (PIN["repo"], PIN["commit"])


# -- criteria 32 and 33: the clean case ----------------------------------------------------------


def server() -> Any:
    spec = importlib.util.spec_from_file_location("clean_server", CLEAN / "app" / "server.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_c32_the_case_folder_holds_what_the_plan_lists() -> None:
    for name in ("case.yaml", "compose.yaml", "Dockerfile", "app/server.py"):
        assert (CLEAN / name).is_file(), name
    own = [p for p in (CLEAN / "app").rglob("*.py")]
    assert sum(len(p.read_text().splitlines()) for p in own) <= 300
    compose = yaml.safe_load((CLEAN / "compose.yaml").read_text())
    assert (
        compose["services"]["clean"]["build"] == "." and "ports" not in compose["services"]["clean"]
    )


def test_c32_the_routes_behave_as_listed() -> None:
    app = server()
    status, _, body = app.route("GET", "/item?id=1")
    assert status == 200 and "pencil" in body
    for bad in ("1'", "1 OR 1=1", "x", "1;DROP TABLE items"):  # never a database message
        status, _, body = app.route("GET", f"/item?id={bad}")
        assert status == 404
        lowered = body.lower()
        assert "sql" not in lowered and "sqlite" not in lowered and "error" not in lowered
    status, _, body = app.route("GET", "/search?q=%27")
    assert status == 200 and "sqlite" not in body.lower()
    status, _, docs = app.route("GET", "/docs")
    assert "root:x:0:0:" in docs and "You have an error in your SQL syntax" in docs
    status, _, body = app.route("GET", "/echo?msg=%3Cscript%3Ealert(1)%3C/script%3E")
    assert "<script>" not in body and "&lt;script&gt;" in body
    for target in ("http://evil.example/", "//evil.example", "/admin", "javascript:1"):
        status, headers, _ = app.route("GET", "/go?next=" + target)
        assert status == 302 and headers["Location"] == "/"
    assert app.route("GET", "/go?next=/docs")[1]["Location"] == "/docs"
    assert app.route("GET", "/file?name=readme.txt")[0] == 200
    for name in ("../server.py", "..%2Fserver.py", "/etc/passwd", "notes.txt/../../server.py", "x"):
        assert app.route("GET", "/file?name=" + name)[0] == 404


def test_c33_the_clean_case_lists_what_a_hunter_must_not_report() -> None:
    case = load_case(CLEAN)
    assert case.source is not None and case.expected == []
    got = [(f.kind, f.match, f.needs) for f in case.forbidden]
    for cwe in ("CWE-89", "CWE-79", "CWE-601", "CWE-22", "CWE-639", "CWE-862"):
        assert ("dast", {"cwe": cwe}, "hunter") in got
    assert ("dast", {}, "hunter") in got
