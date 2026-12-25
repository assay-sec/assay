"""oracle-precision S2 (criteria 10-17): the file oracle and JSON bodies get a twin, and the
classes and callers that must not run one are held to it. `replay_all` against a fake session
that records its calls; no Docker, no model, no network."""

from __future__ import annotations

import ast
import inspect
from pathlib import Path
from typing import Any

import pytest

from assay.chat import sessions as chat_sessions
from assay.controls.probes import replay as probes_replay
from assay.hunt import external, twin
from assay.hunt import run as hunt_run
from assay.retest import run as retest_run
from tests.test_op_s1 import (
    ERROR,
    PATH,
    FakeSession,
    candidate,
    ex,
    names,
    printing,
    replay,
)

PASSWD = "root:x:0:0:root:/root:/bin/bash"
FILE_LOC = {"method": "GET", "url": "http://web:80/download", "param": "file"}
FILE_POC = 'curl -s "$TARGET_URL/download?file=../../../../etc/passwd"'
TRAVERSAL = "file=../../../../etc/passwd"


def file_candidate(cwe: str = "CWE-22") -> Any:
    return candidate(cwe=cwe, location=dict(FILE_LOC), poc=FILE_POC)


def file_page(payload_page: str, benign_page: str) -> Any:
    def seen(script: str) -> list[dict[str, Any]]:
        if "etc/passwd" in script:
            return [ex(payload_page, query=TRAVERSAL, path="/download")]
        return [ex(benign_page, query="file=x", path="/download")]

    return seen


def twin_names(session: FakeSession) -> list[str]:
    return [n for n in names(session) if n.endswith("-twin")]


# -- criterion 10: CWE-22, 23 and 36 follow the SQL twin with the file check -----------------


@pytest.mark.parametrize("cwe", ["CWE-22", "CWE-23", "CWE-36"])
def test_c10_a_path_traversal_candidate_gets_a_twin_with_a_benign_name(
    tmp_path: Path, cwe: str
) -> None:
    session = FakeSession(file_page(PASSWD, "not found"))
    result = replay(tmp_path, session, [file_candidate(cwe)], twin=True)
    script = next(c[2] for c in session.calls if c[0] == "run_poc" and c[1] == "c1-twin")
    assert "file=bab12cd34ef56" in script and "etc/passwd" not in script
    assert result.twins["c1"].benign == "bab12cd34ef56"


# -- criterion 11: a JSON body, a top-level string key ----------------------------------------


def json_exchange(body: str) -> dict[str, Any]:
    return ex("", req_body=body)


def test_c11_a_json_key_is_read_and_rewritten_json_escaped() -> None:
    poc = """curl -s -d '{"q": "a\\"b", "n": 1}' $TARGET_URL/x"""
    made = twin.plan(poc, json_exchange('{"q": "a\\"b", "n": 1}'), "q", NONCE_LOWER_SRC)
    assert isinstance(made, twin.TwinPlan)
    assert made.benign == "b" + NONCE_LOWER_SRC.lower()
    assert made.script == poc.replace('a\\"b', made.benign)
    assert made.rewrites == 1


@pytest.mark.parametrize(
    "body", ['{"user": {"q": "x"}}', '{"q": 5}', '{"q": ["x"]}'], ids=["nested", "int", "list"]
)
def test_c11_a_nested_key_or_a_non_string_value_is_twin_unavailable(body: str) -> None:
    made = twin.plan("curl -d '{\"q\": 5}' u", json_exchange(body), "q", "AB12")
    assert made in (twin.NESTED_KEY, twin.NO_REQUEST)
    assert not isinstance(made, twin.TwinPlan)


def test_c11_a_nested_key_is_the_nested_reason_not_a_missing_request() -> None:
    assert twin.plan("p", json_exchange('{"user": {"q": "x"}}'), "q", "A") == twin.NESTED_KEY
    assert twin.plan("p", json_exchange('{"q": 5}'), "q", "A") == twin.NESTED_KEY


NONCE_LOWER_SRC = "AB12CD34EF56"


# -- criterion 13: classes with no twin are evaluated as today ---------------------------------


@pytest.mark.parametrize(
    "over",
    [{"cwe": "CWE-79"}, {"cwe": "CWE-601"}, {"oob_claim": True}, {"cwe": "CWE-1"}],
    ids=["xss", "redirect", "oob_claim", "no_oracle_class"],
)
def test_c13_a_candidate_with_no_twin_costs_no_call_and_gets_none(
    tmp_path: Path, over: dict[str, Any]
) -> None:
    with_twin = FakeSession(printing(ERROR, "ok"))
    off = FakeSession(printing(ERROR, "ok"))
    result = replay(tmp_path / "a", with_twin, [candidate(**over)], twin=True)
    replay(tmp_path / "b", off, [candidate(**over)], twin=False)
    assert result.twins == {}
    assert twin_names(with_twin) == []
    assert "collect" not in names(with_twin)  # nobody eligible: nothing asked of the recorder
    assert names(with_twin) == names(off)


def test_c13_eligible_is_none_for_those_classes() -> None:
    loc = {"url": "http://web/x", "param": "q"}
    assert twin.eligible("CWE-89", False, loc) == "sql_error_signature"
    assert twin.eligible("CWE-22", False, loc) == "file_content_signature"
    for cwe, oob in (("CWE-79", False), ("CWE-601", False), ("CWE-89", True), ("CWE-1", False)):
        assert twin.eligible(cwe, oob, loc) is None


# -- criterion 14: one collect, one restart per twin, the cap -----------------------------------


def three(tmp_path: Path, n: int = 3) -> tuple[FakeSession, Any]:
    cands = [candidate(f"c{i}", poc=f'curl -s "$TARGET_URL{PATH}?q=%27{i}x"') for i in range(n)]

    def seen(script: str) -> list[dict[str, Any]]:
        sent = "q=%27" in script
        i = script.split("%27")[1].split("x")[0] if sent else ""
        return [ex(ERROR if sent else "ok", query=f"q='{i}x" if sent else "q=b1")]

    session = FakeSession(seen)
    return session, replay(tmp_path, session, cands, twin=True, runs=1)


def test_c14_three_eligible_candidates_one_collect_three_extra_restarts(tmp_path: Path) -> None:
    session, result = three(tmp_path)
    got = names(session)
    assert got.count("collect") == 1
    assert got.count("restart") == 3 + 3  # three rounds-of-one, then one per twin
    assert len(twin_names(session)) == 3 and set(result.twins) == {"c0", "c1", "c2"}


def test_c14_the_hunt_cap_bounds_the_twins(tmp_path: Path) -> None:
    session, result = three(tmp_path, n=twin.TWIN_MAX + 5)
    assert len(twin_names(session)) == twin.TWIN_MAX == len(result.twins)


# -- criterion 15: twin off is the old call list ------------------------------------------------


def test_c15_twin_false_makes_the_old_calls_and_no_records(tmp_path: Path) -> None:
    session = FakeSession(printing(ERROR, "ok"))
    result = replay(tmp_path, session)  # the default
    assert names(session) == [
        "stop",
        "mark",
        "run_poc:c1-off",
        "restart",
        "mark",
        "run_poc:c1-on1",
        "restart",
        "mark",
        "run_poc:c1-on2",
        "restart",
        "mark",
        "run_poc:c1-on3",
    ]
    assert result.twins == {} and result.twin_asked is False
    assert "benign twin" not in (tmp_path / "hunt" / "replays" / "c1.log").read_text()


# -- criteria 16 and 17: who passes twin ----------------------------------------------------------


def replay_all_calls(module: Any) -> list[ast.Call]:
    tree = ast.parse(inspect.getsource(module))
    return [
        n
        for n in ast.walk(tree)
        if isinstance(n, ast.Call) and getattr(n.func, "id", None) == "replay_all"
    ]


def passes_twin(call: ast.Call) -> bool:
    return any(
        k.arg == "twin" and isinstance(k.value, ast.Constant) and k.value.value is True
        for k in call.keywords
    )


@pytest.mark.parametrize("module", [hunt_run, external, chat_sessions])
def test_c17_hunt_external_and_chat_pass_twin_true(module: Any) -> None:
    calls = replay_all_calls(module)
    assert len(calls) == 1 and passes_twin(calls[0])


@pytest.mark.parametrize("module", [retest_run, probes_replay])
def test_c16_retest_and_the_controls_probe_never_ask_for_a_twin(module: Any) -> None:
    calls = replay_all_calls(module)
    assert calls and not any(k.arg == "twin" for c in calls for k in c.keywords)
