"""finding-details-real: the details fit real data (CWE categories, IaC text, reasons by kind, the
display names of the drawer and the code lookup of a file that is not in the served folder)."""

from __future__ import annotations

import re
from pathlib import Path

from assay.web.app import STATIC, STATIC_FILES
from assay.web.i18n import UI
from tests.js_support import run_node
from tests.test_web_s5 import leak_runner
from tests.test_wux_s1 import CODE, code_client
from tests.web_support import document, fid, finding, make_client, make_repo, write_run


def test_real_data_rules_behave() -> None:  # problems 1-4
    run_node("finding_details_real.test.mjs", ".")


def test_code_route_soft_answers_without_an_error_for_a_missing_file(tmp_path: Path) -> None:
    repo = make_repo(tmp_path)
    write_run(
        repo,
        "2026-11-21T10-00-00Z",
        document([finding(1, location={"path": "lib/gone.py", "line": 3})]),
    )
    client, _ = make_client(repo)
    plain = client.get(CODE.format(fid(1)))
    assert plain.status_code == 422  # the route keeps its behaviour
    soft = client.get(CODE.format(fid(1)) + "?soft=1")
    assert soft.status_code == 200
    assert soft.json() == {"available": False, "reason": "not_found"}
    assert str(repo) not in soft.text


def test_soft_does_not_hide_other_refusals(tmp_path: Path) -> None:
    client, _ = code_client(tmp_path, leak_runner("none-registered"))
    for n in (3, 6, 7):  # credentials file, traversal, .git: still refused
        assert client.get(CODE.format(fid(n)) + "?soft=1").status_code == 422, n
    ok = client.get(CODE.format(fid(1)) + "?soft=1")
    assert ok.status_code == 200 and ok.json()["line"] == 42


def test_soft_answers_every_reason_the_route_can_show(tmp_path: Path) -> None:
    repo = make_repo(tmp_path)
    (repo / "big.py").write_text("x = 1\n" * 60000, encoding="utf-8")
    (repo / "short.py").write_text("a = 1\n", encoding="utf-8")
    write_run(
        repo,
        "2026-11-21T10-00-00Z",
        document(
            [
                finding(1, location={"path": "big.py", "line": 3}),
                finding(2, location={"path": "short.py", "line": 50}),
            ]
        ),
    )
    client, _ = make_client(repo)
    big = client.get(CODE.format(fid(1)) + "?soft=1")
    assert big.json() == {"available": False, "reason": "too_large"}
    assert client.get(CODE.format(fid(1))).status_code == 422
    short = client.get(CODE.format(fid(2)) + "?soft=1")
    assert short.json() == {"available": False, "reason": "line_past_end"}


def test_soft_scan_unavailable_is_an_answer(tmp_path: Path) -> None:
    client, _ = code_client(tmp_path, leak_runner(None))
    soft = client.get(CODE.format(fid(1)) + "?soft=1")
    assert soft.status_code == 200 and soft.json() == {
        "available": False,
        "reason": "scan_unavailable",
    }


def test_every_code_message_is_in_both_languages() -> None:
    keys = [
        "code_unavailable",
        "code_too_large",
        "code_line_past_end",
        "code_unreadable",
        "code_scan_unavailable",
        "code_refused",
    ]
    for lang in ("en", "pt-BR"):
        for key in keys:
            assert UI[lang][key].strip(), (lang, key)
    assert "arquivo" in UI["pt-BR"]["code_unavailable"]
    assert UI["en"]["code_too_large"] != UI["pt-BR"]["code_too_large"]


def test_every_script_a_page_imports_is_served() -> None:
    missing = set()
    for js in STATIC.glob("*.js"):
        for name in re.findall(r"from '(?:\./|/static/)([\w.-]+\.js)'", js.read_text("utf-8")):
            if name not in STATIC_FILES:
                missing.add(name)
    assert not missing, missing
