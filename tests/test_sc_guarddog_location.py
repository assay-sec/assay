"""A package-content (guarddog) finding sits on the manifest line that declares the package, or on
no line; the line inside the downloaded package never becomes the manifest line."""

from __future__ import annotations

import json
from pathlib import Path

import jsonschema

from assay.model import finding_id
from assay.noise.supply_chain import sibling_signals
from assay.report.groups import where
from assay.sarif import _locations
from assay.supply_chain.code.api import Signal
from assay.supply_chain.code.stage import PackageResult, to_outcome
from assay.supply_chain.model import Dependency
from assay.supply_chain.parsers.python import parse_requirements

INNER = "requests-2.19.1/tests/test_requests.py"
SIGNAL = Signal(
    "guarddog-threat-filesystem-read", INNER, 1562, "reads files", "open(p)", "guarddog"
)


def _finding(dep: Dependency):
    out = to_outcome([PackageResult(dep, "analyzed", signals=[SIGNAL])], [dep])
    assert len(out.findings) == 1
    return out.findings[0]


def test_requirements_pin_carries_its_manifest_line():
    text = "# pinned\n\nrequests==2.19.1 \\\n    --hash=sha256:" + "a" * 64 + "\nidna==2.7\n"
    parsed = parse_requirements("trial-app/requirements.txt", text, lambda _p: None)
    lines = {d.name: d.line for d in parsed.dependencies}
    assert lines == {"requests": 3, "idna": 5}


def test_package_internal_line_never_becomes_the_manifest_line():
    dep = Dependency("pypi", "requests", "2.19.1", "trial-app/requirements.txt", line=1)
    f = _finding(dep)
    assert f.location["path"] == "trial-app/requirements.txt"
    assert f.location["line"] == 1
    assert f.location["file"] == INNER
    assert f.location["file_line"] == 1562
    assert f"{INNER}:1562" in f.title


def test_unknown_manifest_line_means_no_line():
    dep = Dependency("pypi", "requests", "2.19.1", "poetry.lock")
    f = _finding(dep)
    assert f.location["line"] is None
    assert f.location["file_line"] == 1562
    assert "region" not in _locations(f.to_json())["locations"][0]["physicalLocation"]


def test_sarif_region_is_the_manifest_line():
    dep = Dependency("pypi", "requests", "2.19.1", "trial-app/requirements.txt", line=1)
    phys = _locations(_finding(dep).to_json())["locations"][0]["physicalLocation"]
    assert phys["artifactLocation"]["uri"] == "trial-app/requirements.txt"
    assert phys["region"] == {"startLine": 1}


def test_id_is_unchanged_and_ignores_the_line():
    expected = finding_id(
        "supply-chain", ["pypi", "requests", "2.19.1", "guarddog-threat-filesystem-read", INNER]
    )
    a = _finding(Dependency("pypi", "requests", "2.19.1", "r.txt", line=1))
    b = _finding(Dependency("pypi", "requests", "2.19.1", "r.txt"))
    assert a.id == b.id == expected


def test_sibling_signals_still_group_by_package_internal_line():
    def mk(tool: str, line: int) -> dict:
        return {
            "kind": "supply-chain",
            "location": {"path": "r.txt", "line": 1, "file": INNER, "file_line": line},
            "sources": [{"tool": tool}],
        }

    assert sibling_signals([mk("guarddog", 5), mk("supply-chain", 5)]) == {0, 1}
    assert sibling_signals([mk("guarddog", 5), mk("supply-chain", 6)]) == set()


def _location_schema() -> dict:
    schema = json.loads((Path(__file__).parent.parent / "schema" / "findings.v1.json").read_text())
    found: list[dict] = []

    def walk(node):
        if isinstance(node, dict):
            props = node.get("properties", {})
            if "ecosystem" in props and "file_line" in props:
                found.append(node)
            for v in node.values():
                walk(v)
        elif isinstance(node, list):
            for v in node:
                walk(v)

    walk(schema)
    assert found, "location schema must declare file_line"
    return found[0]


def test_schema_accepts_file_line_as_integer_or_null():
    loc = _location_schema()
    base = {"path": "r.txt", "line": 1, "file": INNER}
    jsonschema.validate({**base, "file_line": 1562}, loc)
    jsonschema.validate({**base, "line": None, "file_line": None}, loc)
    jsonschema.validate(base, loc)


def test_report_where_shows_the_in_package_line_not_the_manifest_line():
    f = {
        "kind": "supply-chain",
        "location": {
            "package": "requests",
            "version": "2.19.1",
            "path": "r.txt",
            "line": 1,
            "file": INNER,
            "file_line": 1562,
        },
    }
    assert where(f) == f"requests 2.19.1: {INNER}:1562"
    old = {"kind": "supply-chain", "location": {**f["location"], "line": 7}}
    del old["location"]["file_line"]
    assert where(old) == f"requests 2.19.1: {INNER}:7"
