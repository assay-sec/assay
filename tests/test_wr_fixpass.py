"""web-redesign fix pass (review P2, P3, P4, P5): off-schema findings.json, masked notes, the
byte cap of the document cache and the faults the review's injection left alive."""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from assay.insight import build_overview, build_trends
from assay.insight.cache import DocumentCache
from assay.insight.finding import build_finding_detail
from assay.notes import load_notes, notes_path
from tests.web_support import (
    RUN_A,
    RUN_B,
    document,
    finding,
    make_client,
    make_repo,
    post_headers,
    write_run,
)

BAD_SHAPES: dict[str, Any] = {
    "non_dict": "x",
    "number": 3,
    "no_state": {k: v for k, v in finding(9).items() if k != "state"},
    "no_severity": {k: v for k, v in finding(9).items() if k != "severity"},
    "no_id": {k: v for k, v in finding(9).items() if k != "id"},
    "wrong_types": finding(9, severity=5, state=["x"], title=None),
    "unknown_severity": finding(9, severity="urgent"),
}


@pytest.mark.parametrize("shape", sorted(BAD_SHAPES))
def test_off_schema_finding_never_500s(tmp_path: Path, shape: str) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    write_run(repo, RUN_A, document([finding(1, "high")]))
    write_run(repo, RUN_B, document([finding(1, "high"), BAD_SHAPES[shape], finding(2, "low")]))
    client, _ = make_client(repo)
    listing = client.get("/api/runs")
    assert listing.status_code == 200
    runs = {r["id"]: r for r in listing.json()["runs"]}
    assert runs[RUN_B]["live_total"] == 2 and runs[RUN_B]["skipped"] == 1
    assert "skipped" not in runs[RUN_A]
    trends = client.get("/api/trends")
    assert trends.status_code == 200
    assert [p.get("skipped") for p in trends.json()["runs"]] == [None, 1]
    ov = client.get(f"/api/runs/{RUN_B}/overview")
    assert ov.status_code == 200 and ov.json()["skipped"] == 1
    assert ov.json()["counts"]["high"] == 1 and ov.json()["counts"]["low"] == 1
    for run in (RUN_A, RUN_B):
        assert client.get(f"/api/runs/{run}/findings/{finding(1)['id']}").status_code == 200
    assert client.get(f"/api/runs/{RUN_B}/findings/{finding(2)['id']}").status_code == 200


def test_findings_not_a_list_and_run_not_a_mapping(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    doc = document([])
    doc["findings"] = {"a": 1}
    doc["run"] = [1]
    doc["coverage"] = ["x", 3]
    write_run(repo, RUN_A, doc)
    client, _ = make_client(repo)
    assert client.get("/api/runs").status_code == 200
    assert client.get("/api/trends").status_code == 200
    assert client.get(f"/api/runs/{RUN_A}/overview").status_code == 200


def test_off_schema_through_the_functions(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    path = write_run(repo, RUN_A, document(["x", 3, finding(1)]))
    assert build_trends(repo)["runs"][0]["skipped"] == 2
    assert build_overview(repo, path)["skipped"] == 2
    assert build_finding_detail(repo, path, finding(1)["id"])["finding"]["id"] == finding(1)["id"]


# -- P3: notes are masked when written and when shown ----

LEAK = "password=hunter2hunter2 AKIAIOSFODNN7EXAMPLE"


def test_note_text_masked_on_write_and_on_show(tmp_path: Path) -> None:
    repo = make_repo(tmp_path)
    client, _ = make_client(repo)
    res = client.put(
        f"/api/notes/{finding(1)['id']}",
        json={"status": "accepted", "text": LEAK},
        headers=post_headers(),
    )
    assert res.status_code == 200
    stored = notes_path(repo.resolve()).read_text(encoding="utf-8")
    assert "hunter2" not in stored and "AKIAIOSFODNN7EXAMPLE" not in stored
    # an older notes.json that holds the secret is masked when it is read
    notes_path(repo.resolve()).write_text(
        json.dumps({finding(1)["id"]: {"status": "accepted", "text": LEAK, "at": "x"}}),
        encoding="utf-8",
    )
    assert "hunter2" not in json.dumps(load_notes(notes_path(repo.resolve())))
    shown = client.get("/api/notes").text + client.get(f"/api/runs/{RUN_A}").text
    assert "hunter2" not in shown and "AKIAIOSFODNN7EXAMPLE" not in shown


# -- P4: the cache is capped in bytes ----


def test_cache_evicts_least_recently_used_by_bytes(tmp_path: Path) -> None:
    paths = []
    for n in range(3):
        p = tmp_path / f"f{n}.json"
        p.write_text(json.dumps(document([finding(1)])) + " " * 1000, encoding="utf-8")
        paths.append(p)
    size = paths[0].stat().st_size
    cache = DocumentCache(max_entries=100, max_bytes=size * 2 + 10)
    cache.read(paths[0])
    cache.read(paths[1])
    cache.read(paths[0])  # 0 is now the most recent
    cache.read(paths[2])  # over the cap: 1 goes
    assert cache.bytes <= size * 2 + 10
    reads = cache.reads
    cache.read(paths[0])
    cache.read(paths[2])
    assert cache.reads == reads  # both still cached
    cache.read(paths[1])
    assert cache.reads == reads + 1  # the evicted one is read again


def test_cache_does_not_keep_a_file_over_the_cap(tmp_path: Path) -> None:
    p = tmp_path / "big.json"
    p.write_text(json.dumps(document([finding(1)])), encoding="utf-8")
    cache = DocumentCache(max_bytes=10)
    cache.read(p)
    cache.read(p)
    assert cache.reads == 2 and cache.bytes == 0


# -- P5: faults the review's injection did not kill ----


def test_cache_key_has_the_mtime(tmp_path: Path) -> None:
    p = tmp_path / "findings.json"
    first = json.dumps(document([finding(1, "high")]))
    p.write_text(first, encoding="utf-8")
    cache = DocumentCache()
    assert cache.read(p)["findings"][0]["severity"] == "high"
    before = p.stat()
    p.write_text(first.replace('"high"', '"info"'), encoding="utf-8")  # same size, new content
    os.utime(p, ns=(before.st_atime_ns, before.st_mtime_ns + 5_000_000_000))
    assert p.stat().st_size == before.st_size
    assert cache.read(p)["findings"][0]["severity"] == "info"


def test_finding_detail_masks_url_query_secrets(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    leaky = finding(1, title="see https://x.test/a?key=ZZZZtopsecret99&page=2")
    path = write_run(repo, RUN_A, document([leaky]))
    blob = json.dumps(build_finding_detail(repo, path, leaky["id"]))
    assert "ZZZZtopsecret99" not in blob and "page=2" in blob


# -- P1: every `Proof:` selector of checks.md selects at least one test ----

CHECKS = Path(__file__).parent.parent / ".specs" / "features" / "web-redesign" / "checks.md"
PROOF = re.compile(r'^Proof: `uv run pytest -q (?P<file>\S+) -k "(?P<expr>[^"]+)"`$', re.MULTILINE)


def test_every_proof_selector_matches_a_test() -> None:
    proofs = PROOF.findall(CHECKS.read_text(encoding="utf-8"))
    assert len(proofs) >= 80
    files = sorted({f for f, _ in proofs})
    root = Path(__file__).parent.parent
    done = subprocess.run(
        [sys.executable, "-m", "pytest", "--collect-only", "-q", "-p", "no:cacheprovider", *files],
        capture_output=True,
        text=True,
        cwd=root,
        timeout=300,
    )
    ids = [line.lower() for line in done.stdout.splitlines() if "::" in line]
    assert ids, done.stdout + done.stderr
    dead = []
    for file, expr in proofs:
        terms = [t.strip().lower() for t in expr.split(" or ")]
        assert all(" and " not in t and not t.startswith("not ") for t in terms), expr
        if not any(t in i for t in terms for i in ids if i.startswith(file.lower())):
            dead.append((file, expr))
    assert dead == []


# -- P7: the pt-BR table translates what is not the same word ----

SAME_IN_BOTH = {
    "console_hint",
    "console_tab_logs",
    "col_attack",
    "col_cwe",
    "sec_attackmap",
    "nav_attack",
    "attackview_title",
    "attack_filter",
    "wl_counter_malware",
    "wl_group_software",
    "wl_state_ok",
    "wl_type_epss",
    "wl_type_kev",
    "wl_type_malware",
    "brand",
    "badge_unknown",
    "commit",
    "fact_commit",
    "menu",
    "nav_dast",
    "kind_dast",
    "noun_dast",
    "gate_title",
    "tab_title",
    "sev_card_label",
    "cover_line",
    "cover_line_reason",
    "ref_cve",
    "ref_cwe",
    # live-logs: product words and tool names written the same in both languages
    "hunter_replays",
    "hunter_title",
    "level_debug",
    "level_info",
    "logs_title",
    "nav_logs",
    "stream_stderr",
    "stream_stdout",
    # cve-enrichment: the names of public scores and catalogs
    "intel_cvss",
    "intel_epss",
    "intel_kev",
    # alert-panel: names of public catalogs, a feed type and words written alike in Portuguese
    "al_counter_malware",
    "al_dev_short",
    "al_link_cve",
    "al_link_cwe",
    "al_link_endoflife",
    "al_link_ghsa",
    "al_link_nvd",
    "al_link_osv",
    "al_link_other",
    "al_links",
    "al_placeholder",
    "al_source_ok",
    "al_type_action",
    "al_type_epss",
    "al_type_kev",
    "al_type_malware",
    # finding-evidence: tool vocabulary written the same in Portuguese
    "ref_ghsa",
    "tool_commit",
    "tool_matcher",
    "tool_payload",
    "tool_plugin",
    "tool_template",
}


def test_pt_br_keys_equal_to_english_are_the_same_word() -> None:
    from assay.web.i18n import ui_strings

    en, pt = ui_strings("en"), ui_strings("pt-BR")
    same = {k for k in en if en[k] == pt[k]}
    assert same <= SAME_IN_BOTH, sorted(same - SAME_IN_BOTH)


def test_button_labels_are_sentence_case() -> None:
    from assay.web.i18n import ui_strings

    en = ui_strings("en")
    for key in ("open_assistant", "new_chat", "collapse", "close", "copy", "action_dismiss"):
        assert en[key][0].isupper(), key


# -- V5: the run compared with carries its date and short commit ----


def test_overview_previous_has_date_and_short_commit(tmp_path: Path) -> None:
    repo = make_repo(tmp_path)
    ov = build_overview(repo, repo / ".assay" / "runs" / RUN_B / "findings.json")
    assert ov["previous"]["id"] == RUN_A
    assert ov["previous"]["date"] == "2026-11-19T10:05:00+00:00"
    assert ov["previous"]["commit"] == "abc1234"


# -- V10: the empty assistant column shows the driver and ceilings of a new conversation ----


def test_assistant_route_gives_driver_and_ceilings(tmp_path: Path) -> None:
    import dataclasses

    from assay.web.deps import WebDeps
    from tests.chat_support import Scripts, chat_deps

    repo = make_repo(tmp_path)
    deps = chat_deps(Scripts())
    client, _ = make_client(repo, WebDeps(chat_deps=deps))
    body = client.get("/api/assistant").json()
    assert body["driver"] == "claude-code" and body["is_default"] is True
    assert set(body) == {"driver", "model", "max_usd", "max_minutes", "max_steps", "is_default"}
    assert body["max_usd"] > 0
    none = dataclasses.replace(deps, which=lambda b: None)
    missing, _ = make_client(repo, WebDeps(chat_deps=none))
    reason = missing.get("/api/assistant").json()
    assert reason["driver"] is None and reason["reason"]
    anonymous, _ = make_client(repo, authed=False)
    assert anonymous.get("/api/assistant").status_code == 401


# -- V1-V10: the decisions of the fix pass, in Node and in the static files ----

STATIC_DIR = Path(__file__).parent.parent / "src" / "assay" / "web" / "static"


def css(name: str) -> str:
    return (STATIC_DIR / name).read_text(encoding="utf-8")


@pytest.mark.parametrize(
    "pattern",
    [
        "location",
        "chart labels",
        "finding search",
        "chart legend",
        "opened run",
        "assistant empty state",
        "facts",
        "compared with",
    ],
)
def test_node_fixpass_rules(pattern: str) -> None:
    from tests.js_support import run_node

    run_node("fixpass.test.mjs", pattern)


def test_table_columns_and_height_are_flexible() -> None:  # V1, V2
    table = css("table.css")
    scroll = re.search(r"\.tbl-scroll \{([^}]*)\}", table)
    assert scroll is not None
    assert "max-height" not in scroll.group(1) and "570" not in table  # no fixed box
    assert "flex: 1 1 0" in scroll.group(1) and "min-height: 0" in scroll.group(1)
    assert "container-type: inline-size" in table and "@container" in table
    assert (
        "minmax(110px, 1.2fr) 68px minmax(180px, 1.3fr)" in table
    )  # title and location take the width
    assert ".loc-dir" in table and ".loc-name" in table
    app = css("app.css")
    assert (
        ".main:has(> .view-fill)" in app
        and "'view-fill'" in (STATIC_DIR / "findings.js").read_text()
    )
    row = (STATIC_DIR / "table-view.js").read_text(encoding="utf-8")
    assert "where.title = r.where" in row and "ResizeObserver" in row  # full value in a tooltip


def test_mobile_filters_collapse_and_cards_adapt() -> None:  # V9
    table, app = css("table.css"), css("app.css")
    assert ".filter-bar:not(.open) .pill-groups" in table and ".filters-toggle" in table
    findings = (STATIC_DIR / "findings.js").read_text(encoding="utf-8")
    assert "aria-expanded" in findings and "filters_toggle_n" in findings
    assert "repeat(6, minmax(0, 1fr))" in app and "nth-child(n+4)" in app  # 3 over 2
    assert "grid-column: 1 / -1" not in re.search(r"\.sev-cards[^}]*\}", app).group(0)
    assert "(pointer: coarse)" in app and ".palette-key { display: none; }" in app


def test_palette_focus_ring_is_single() -> None:  # V6
    app = css("app.css")
    assert re.search(r"\.palette-input \{[^}]*outline: none", app)
    assert (
        ".palette-head:focus-within { outline: 2px solid var(--focus); outline-offset: -2px" in app
    )


def test_icons_mean_something() -> None:  # V7
    icons = (STATIC_DIR / "icons.js").read_text(encoding="utf-8")
    runs = (STATIC_DIR / "runs-view.js").read_text(encoding="utf-8")
    page = (STATIC_DIR / "finding-page.js").read_text(encoding="utf-8")
    for name in ("sparkle", "checklist", "book"):
        assert f"{name}: [" in icons
    assert "button(t('triage'), { icon: 'checklist'" in runs
    assert "button(t('fix_guides'), { icon: 'book'" in runs
    assert "icon: 'sparkle'" in page and "icon: 'check', cls: 'btn primary'" not in page
    assert "icon: 'findings'" not in runs.split("t('triage')")[1].split("\n")[0]


def test_finding_description_does_not_repeat_the_title() -> None:  # V8
    page = (STATIC_DIR / "finding-page.js").read_text(encoding="utf-8")
    assert "lead !== f.title" in page and "h('p', 'fp-lead', f.title)" not in page
