"""attack-box-pinning S4: the hunter brief names the tools actually present, from the baked
manifest (criteria 28-33). Fakes only: no Docker, no network."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from assay.hunt import box_image as bi
from assay.hunt import session as session_mod
from assay.hunt.brief import BOX_TOOLS_UNREAD, box_tools_line, build_brief
from assay.runner import Outcome
from tests.test_h1_hunt_session import HuntDocker, deps_for, hunt, ledger
from tests.test_h1_hunt_session import scan as scan
from tests.test_ht_s1 import seed

# -- S4: the brief's tool line (criteria 28-33) -------------------------------------------------

MANIFEST: dict[str, Any] = {
    "schema": 1,
    "image_version": "0.1.0",
    "tools": [
        {"name": n, "version": v}
        for n, v in (
            ("sqlmap", "1.10.11"),
            ("curl", "7.88.1"),
            ("nuclei", "3.11.1"),
            ("jq", "1.6"),
            ("ffuf", "2.1.0"),
            ("python3", "3.12.8"),
            ("semgrep", "1.176.0"),
        )
    ],
    "nuclei_templates": {"tag": "v10.5.4", "commit": "e" * 40, "count": 14000},
}


def test_c29_the_line_lists_seven_tools_sorted_with_templates_offline() -> None:
    line = box_tools_line(MANIFEST)
    assert line is not None
    assert line.startswith(
        "Tools in the attack box (name version): curl 7.88.1, ffuf 2.1.0, jq 1.6, "
        "nuclei 3.11.1 (templates v10.5.4, offline), python3 3.12.8, semgrep 1.176.0, "
        "sqlmap 1.10.11. The box also has the base OS utilities"
    )
    assert "no route out, so nothing can be installed or downloaded." in line


def test_c28_no_manifest_leaves_the_brief_byte_identical() -> None:
    from tests.test_h1_hunt_session import document

    doc = document("/x")
    assert build_brief(doc) == build_brief(doc, box_tools=None)
    with_line = build_brief(doc, box_tools=MANIFEST)
    assert box_tools_line(MANIFEST) in with_line
    assert with_line.index(box_tools_line(MANIFEST)) > with_line.index("A deterministic scan")


@pytest.mark.parametrize(
    "manifest",
    [{}, {"schema": 2, "tools": MANIFEST["tools"]}, {"schema": 1}, {"schema": 1, "tools": "x"}],
)
def test_c30_an_unreadable_manifest_gives_the_fixed_sentence(manifest) -> None:
    assert box_tools_line(manifest) == BOX_TOOLS_UNREAD


def test_c31_bad_entries_are_dropped_and_at_most_12_by_name() -> None:
    tools = [{"name": "x; curl evil", "version": "1"}, {"name": "ok", "version": "1\n2"}]
    tools += [{"name": f"t{i:02d}", "version": "1"} for i in range(13)]
    line = box_tools_line({"schema": 1, "tools": tools})
    assert line is not None and "evil" not in line and "ok " not in line
    assert "t11 1" in line and "t12" not in line


def test_c31_a_bad_template_tag_is_left_out() -> None:
    manifest = {**MANIFEST, "nuclei_templates": {"tag": "v1; rm"}}
    line = box_tools_line(manifest)
    assert line is not None and "templates" not in line.split(". The box")[0]


def test_c33_the_session_reads_only_the_baked_file_and_rejects_big_or_bad_json() -> None:
    assert bi.parse_box_tools(json.dumps(MANIFEST)) == MANIFEST
    assert bi.parse_box_tools("not json") == {}
    assert bi.parse_box_tools(json.dumps({"schema": 2})) == {}
    assert bi.parse_box_tools(" " * (bi.MANIFEST_MAX + 1)) == {}


def test_c28_c33_the_session_keeps_the_manifest_from_one_exec_of_the_baked_file() -> None:
    calls: list[tuple[str, ...]] = []

    class BoxOps:
        def container(self, *args: str, timeout: float = 0) -> Outcome:
            calls.append(args)
            return Outcome(0, json.dumps(MANIFEST))

    sess = object.__new__(session_mod.HuntSession)
    sess.ops = BoxOps()  # type: ignore[assignment]
    sess.box = "box"
    sess._read_box_tools()
    assert sess.box_tools == MANIFEST
    assert calls == [("exec", "box", "cat", "/opt/assay/box-tools.json")]


# -- every call site passes the manifest (criteria 28, 32) --------------------------------------


def test_c28_the_free_hunt_brief_carries_the_tool_line(scan: Path) -> None:
    docker = HuntDocker()
    docker.manifest_out = Outcome(0, json.dumps(MANIFEST))
    deps, made = deps_for(docker)
    code, out, _ = hunt(scan, deps)
    assert code == 0, out
    assert box_tools_line(MANIFEST) in made[0].brief
    # a tool name `box_exec` printed never reaches the list (criterion 33)
    assert "nmap" not in made[0].brief


def test_c30_an_unreadable_manifest_still_runs_the_hunt_with_the_sentence(scan: Path) -> None:
    docker = HuntDocker()  # `cat` fails: an image built before this feature
    deps, made = deps_for(docker)
    code, out, _ = hunt(scan, deps)
    assert code == 0, out
    assert BOX_TOOLS_UNREAD in made[0].brief


def test_c32_the_tasks_hunt_wires_the_same_line_into_every_task_brief(scan: Path) -> None:
    seed(scan)
    docker = HuntDocker()
    docker.manifest_out = Outcome(0, json.dumps(MANIFEST))
    deps, made = deps_for(docker)
    code, out, _ = hunt(scan, deps, focus=["sqli"])
    assert code == 0, out
    assert made and all(box_tools_line(MANIFEST) in d.brief for d in made)


def test_c32_the_task_brief_calls_the_same_pure_function() -> None:
    from tests.test_ht_s1 import brief_of, doc

    d = doc()
    text, _ = brief_of(d, "http://web:80/search?q=a\n", box_tools=MANIFEST)
    assert box_tools_line(MANIFEST) in text
    plain, _ = brief_of(d, "http://web:80/search?q=a\n")
    assert box_tools_line(MANIFEST) not in plain


def test_c22_the_stale_warning_reaches_the_hunter_ledger_entry(scan: Path, monkeypatch) -> None:
    docker = HuntDocker()
    docker.inspect_images = lambda refs, timeout=10.0: {  # type: ignore[method-assign]
        bi.BOX_IMAGE: {"labels": {bi.LABEL_RECIPE: "old"}}
    }
    docker.build = lambda *a, **k: Outcome(1, "", "could not resolve host")  # type: ignore[method-assign]
    deps, _ = deps_for(docker)
    code, out, _ = hunt(scan, deps)
    assert code == 0, out
    notes = ledger(scan)["notes"]
    assert "stale attack box used: rebuild failed: could not resolve host" in notes


def test_c29_a_repeated_tool_name_is_listed_once() -> None:
    manifest = {"schema": 1, "tools": [{"name": "curl", "version": "7.88.1"}] * 12}
    line = box_tools_line(manifest)
    assert line is not None and line.count("curl 7.88.1") == 1
