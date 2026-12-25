"""Fix pass on the alert-panel registry (PR 95): private indexes, strict input, clean labels."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from assay import runs
from assay.alerts import snapshot, validate
from assay.alerts.validate import Refused
from assay.cli import app
from assay.output import run_dir_for
from assay.supply_chain.parsers.python import (
    parse_pipfile_lock,
    parse_poetry_lock,
    parse_requirements,
    parse_uv_lock,
)

KEY = "shop-0123456789ab"


def req(text: str, siblings: dict[str, str] | None = None):
    files = siblings or {}
    return parse_requirements("requirements.txt", text, files.get)


@pytest.mark.parametrize(
    "option",
    [
        "--index-url https://user:pw@host.example/simple",
        "-i https://user:pw@host.example/simple",
        "--extra-index-url https://user:pw@host.example/simple",
        "--find-links https://user:pw@host.example/wheels",
        "-f https://user:pw@host.example/wheels",
        "--index-url=https://user:pw@host.example/simple",
    ],
)
def test_f1_requirements_index_option_sets_the_hint_and_keeps_the_scan(option: str) -> None:
    (dep,) = req(f"{option}\ncorp-secret-lib==3.0\n").dependencies
    assert dep.private_index and dep.source is None and dep.public and dep.queryable
    assert dep.to_json()["private_index"] is True and "source" not in dep.to_json()
    assert "pw" not in json.dumps(dep.to_json())


def test_f1_default_pypi_index_still_matches() -> None:
    text = "--index-url https://pypi.org/simple\n--extra-index-url https://pypi.org/simple\nrequests==2.31.0\n"
    (dep,) = req(text).dependencies
    assert dep.source is None and not dep.private_index and dep.queryable
    assert "private_index" not in dep.to_json()
    (plain,) = req("requests==2.31.0\n").dependencies
    assert plain.queryable and not plain.private_index


def test_f1_an_include_with_an_index_governs_the_includer_and_constraints() -> None:
    inc = {"base.txt": "--index-url https://u:p@corp.example/simple\n"}
    (dep,) = req("-r base.txt\ncorp-secret-lib==3.0\n", inc).dependencies
    assert dep.private_index and dep.queryable
    (dep2,) = req("-c base.txt\ncorp-secret-lib==3.0\n", inc).dependencies
    assert dep2.private_index and dep2.queryable


def test_f1_poetry_uv_and_pipfile_set_the_hint_for_private_packages() -> None:
    poetry = (
        '[[package]]\nname = "corp-secret-lib"\nversion = "3.0"\n'
        '[package.source]\ntype = "legacy"\nurl = "https://u:p@corp.example/simple"\n'
        '[[package]]\nname = "idna"\nversion = "3.7"\n'
    )
    deps = {
        d.name: d for d in parse_poetry_lock("poetry.lock", poetry, lambda _p: None).dependencies
    }
    assert deps["corp-secret-lib"].private_index and deps["corp-secret-lib"].queryable
    assert deps["idna"].queryable and not deps["idna"].private_index

    uv = (
        '[[package]]\nname = "corp-secret-lib"\nversion = "3.0"\n'
        'source = { registry = "https://u:p@corp.example/simple" }\n'
        '[[package]]\nname = "gitlib"\nversion = "1.0"\n'
        'source = { git = "https://github.com/corp/gitlib?rev=abc#abc" }\n'
        '[[package]]\nname = "idna"\nversion = "3.7"\n'
        'source = { registry = "https://pypi.org/simple" }\n'
    )
    deps = {d.name: d for d in parse_uv_lock("uv.lock", uv, lambda _p: None).dependencies}
    assert deps["corp-secret-lib"].private_index and deps["corp-secret-lib"].queryable
    assert deps["gitlib"].private_index and deps["gitlib"].source is None
    assert deps["idna"].queryable and not deps["idna"].private_index

    pipfile = json.dumps(
        {
            "_meta": {
                "sources": [
                    {"name": "pypi", "url": "https://pypi.org/simple"},
                    {"name": "corp", "url": "https://u:p@corp.example/simple"},
                ]
            },
            "default": {
                "corp-secret-lib": {"version": "==3.0", "index": "corp"},
                "idna": {"version": "==3.7", "index": "pypi"},
            },
        }
    )
    deps = {
        d.name: d for d in parse_pipfile_lock("Pipfile.lock", pipfile, lambda _p: None).dependencies
    }
    assert deps["corp-secret-lib"].private_index and deps["corp-secret-lib"].queryable
    assert deps["idna"].queryable and not deps["idna"].private_index


def test_f1_the_snapshot_keeps_every_name_of_such_a_file_out() -> None:
    parsed = req(
        "--extra-index-url https://corp.example/simple\ncorp-secret-lib==3.0\nrequests==2.31\n"
    )
    inventory = {"dependencies": [d.to_json() for d in parsed.dependencies]}
    snap = snapshot.build(inventory, {}, key=KEY, label="k", path="/p", run_id=None)
    assert snap["deps"] == [] and snap["private_count"] == 2
    assert "corp-secret-lib" not in json.dumps(snap) and "requests" not in json.dumps(snap)


def test_f1_the_scan_still_queries_them_and_adds_no_note() -> None:
    parsed = req("--extra-index-url https://corp.example/simple\na==1\nb==2\n")
    assert all(d.queryable and d.public for d in parsed.dependencies)
    import assay.tools.supply_chain as sc

    assert not hasattr(sc, "not_queried_summary")


# F2, F3 --------------------------------------------------------------------------------------

BIDI = "‮"


def build(inventory: dict[str, Any], document: dict[str, Any] | None = None, **kw: Any):
    args = {"key": KEY, "label": "k", "path": "/p", "run_id": None} | kw
    return snapshot.build(inventory, document or {}, **args)


def dep(**kw: Any) -> dict[str, Any]:
    return {"ecosystem": "PyPI", "name": "requests", "version": "2.31.0"} | kw


GOOD_DOC = {
    "run": {"finished_at": "2026-11-22T10:00:00Z", "assay_version": "1.2.3"},
    "target": {"commit": "a" * 40},
}


def test_f2_a_valid_document_passes_and_nulls_are_allowed() -> None:
    snap = build({"dependencies": [dep()]}, GOOD_DOC)
    assert snap["project"]["commit"] == "a" * 40
    assert snap["project"]["last_scan"] == "2026-11-22T10:00:00Z"
    assert build({"dependencies": [dep()]})["project"]["commit"] is None


@pytest.mark.parametrize(
    "document",
    [
        {"run": {"finished_at": "yesterday"}},
        {"run": {"finished_at": 20261122}},
        {"run": {"finished_at": "2026-11-22T10:00:00Z" + "0" * 100}},
        {"run": {"finished_at": "2026-11-22T10:00:00Z\n"}},
        {"target": {"commit": "xyz1234"}},
        {"target": {"commit": "abc"}},
        {"target": {"commit": ["a" * 40]}},
        {"target": {"commit": "a" * 65}},
        {"run": {"assay_version": "1.0\x1b[31m"}},
        {"run": {"assay_version": "9" * 41}},
        {"run": {"assay_version": {"x": 1}}},
    ],
)
def test_f2_bad_metadata_is_refused(document: dict[str, Any]) -> None:
    with pytest.raises(Refused):
        build({"dependencies": []}, document)


@pytest.mark.parametrize(
    "bad",
    [
        dep(ecosystem="Evil"),
        dep(ecosystem=5),
        dep(name="re" + BIDI + "quests"),
        dep(name="a\nb"),
        dep(name="x" * 301),
        dep(version="1.0\x00"),
        dep(version="1" * 129),
        dep(name=["requests"]),
        "requests",
    ],
)
def test_f2_a_bad_dependency_refuses_the_document(bad: Any) -> None:
    with pytest.raises(Refused):
        build({"dependencies": [dep(), bad]})


def test_f2_the_dependency_cap() -> None:
    many = [dep(name=f"p{i}") for i in range(20_000)]
    assert len(build({"dependencies": many})["deps"]) == 20_000
    with pytest.raises(Refused):
        build({"dependencies": [*many, dep(name="one-more")]})
    with pytest.raises(Refused):
        build({"dependencies": {"a": 1}})


def test_f2_the_snapshot_size_cap() -> None:
    ids = [{"kind": "sca", "rule_id": f"GHSA-{i:04x}-aaaa-bbbb"} for i in range(5000)]
    big = [dep(name="n" * 290 + str(i), version="1" * 120) for i in range(7000)]
    with pytest.raises(Refused, match="bytes"):
        build({"dependencies": big}, {"findings": ids})


def test_f2_unstored_entries_are_not_length_checked_but_are_typed() -> None:
    snap = build({"dependencies": [dep(version="git+https://x/y#" + "a" * 500, source="s")]})
    assert snap["private_count"] == 1


def test_f3_label_and_path_are_clean() -> None:
    snap = build({}, label="sh\x1b[2Jop\n" + BIDI + "x", path="/a/\nb" + BIDI)
    assert snap["project"]["label"] == "sh[2Jopx"
    assert snap["project"]["path"] == "/a/b"
    assert len(build({}, label="l" * 500)["project"]["label"]) == validate.MAX_LABEL


def test_f2_projects_add_refuses_a_planted_inventory(tmp_path: Path) -> None:
    from tests.test_alerts_registry import CLI, project, projects_root, scan

    repo = project(tmp_path, {"requirements.txt": "requests==2.19.1\n"})
    scan(repo, no_registry=True)
    findings = runs.resolve_run(repo, runs.default_run_id(repo))
    inv = run_dir_for(findings) / "supply-chain/inventory.json"
    data = json.loads(inv.read_text())
    data["dependencies"][0]["name"] = "evil‮name"
    inv.write_text(json.dumps(data))
    out = CLI.invoke(app, ["projects", "add", str(repo)])
    assert out.exit_code == 2
    assert len(out.output.strip().splitlines()) == 1 and "refused" in out.output
    assert not projects_root().exists()
