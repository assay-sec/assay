"""oracle-precision S1 (criteria 1-9): the benign twin of a SQL finding. Pure rules on
recorder-shaped exchanges, `replay_all` against a fake session that records its calls, and one
end-to-end hunt through the recorder fake. No Docker, no model, no network."""

from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from assay.hunt import oracles, twin
from assay.hunt.candidate import Candidate
from assay.hunt.oracles import OracleRun, evaluate_with_twin
from assay.hunt.recorder import build_exchange
from assay.hunt.replay import replay_all, run_label
from assay.output import validate as schema_validate
from assay.redact import Redactor
from assay.runner import Outcome
from tests.test_h1_hunt_session import deps_for, hunt
from tests.test_h2_hunt_replay import PocDocker, args, doc, report_all
from tests.test_h2_hunt_replay import scan as scan

NONCE = "AB12CD34EF56"
PATH = "/rest/products/search"
LOC = {"method": "GET", "url": f"http://web:80{PATH}", "param": "q"}
ERROR = "You have an error in your SQL syntax"
PAYLOAD_Q = "q=1%27+OR+%271%27%3D%271"


def ex(
    body: str = "",
    query: str = "",
    path: str = PATH,
    req_body: str = "",
    label: str | None = None,
) -> dict[str, Any]:
    out = build_exchange(
        "r",
        "GET",
        path + ("?" + query if query else ""),
        200,
        [],
        body.encode(),
        [],
        req_body.encode(),
    )
    out["resp_headers"] = {"content-type": "text/html"}
    if label:
        out["label"] = label
    return out


def candidate(cid: str = "c1", poc: str | None = None, **over: Any) -> Candidate:
    fields: dict[str, Any] = {
        "id": cid,
        "title": "SQL injection",
        "kind": "dast",
        "severity": "high",
        "cwe": "CWE-89",
        "location": dict(LOC),
        "description": "q is concatenated",
        "poc": poc or f'curl -s "$TARGET_URL{PATH}?{PAYLOAD_Q}" | grep -q SQL',
    }
    fields.update(over)
    return Candidate(**fields)


# -- twin.plan: criterion 1 values ------------------------------------------------------------


@pytest.mark.parametrize(
    ("query", "poc_query", "benign"),
    [
        ("q=1%27+OR+%271%27%3D%271", "q=1%27+OR+%271%27%3D%271", "1"),
        ("q=1%27+OR+%271%27%3D%271", "q=1' OR '1'='1", "1"),
        ("q=%27+UNION+SELECT+1--", "q=%27+UNION+SELECT+1--", "bab12cd34ef56"),
    ],
)
def test_c1_benign_value_is_the_leading_digits_or_b_plus_the_nonce(
    query: str, poc_query: str, benign: str
) -> None:
    made = twin.plan(f"curl '{PATH}?{poc_query}' --fail", ex(query=query), "q", NONCE)
    assert isinstance(made, twin.TwinPlan) and made.benign == benign
    assert made.rewrites == 1 and f"q={benign}'" in made.script


def test_c12_only_the_param_pattern_changes_and_the_rest_is_byte_identical() -> None:
    poc = "curl -s -H 'X-A: it' \"$T/s?q=%27&r='\" -d 'q=\\'x' | grep -q \"it's\""
    made = twin.plan(poc, ex(query="q=%27"), "q", NONCE)
    assert isinstance(made, twin.TwinPlan)
    assert made.script == poc.replace("q=%27", "q=bab12cd34ef56")
    assert made.script.count("'") == poc.count("'")


def test_c12_a_raw_quote_payload_is_rewritten_only_after_the_param_name() -> None:
    poc = "curl \"$T/s?q='&other='\" -H 'Cookie: a=1'"
    made = twin.plan(poc, ex(query="q=%27"), "q", NONCE)
    assert isinstance(made, twin.TwinPlan)
    assert made.script == poc.replace("q='", "q=bab12cd34ef56")
    assert "other='" in made.script  # a bare quote elsewhere is untouched


def test_c12_a_longer_param_name_is_not_the_param() -> None:
    made = twin.plan("curl 'x?qq=%27'", ex(query="q=%27"), "q", NONCE)
    assert made == twin.NOT_FOUND


@pytest.mark.parametrize(
    ("poc", "exchange", "param", "why"),
    [
        ("curl x", ex(query="q=%27"), None, twin.NO_PARAM),
        ("curl x", None, "q", twin.NO_REQUEST),
        ("curl x", ex(query="q="), "q", twin.EMPTY_PAYLOAD),
        ("curl x", ex(query="z=1"), "q", twin.NO_REQUEST),
        # the literal is built at run time: not found, never guessed (criterion 5)
        ('curl "x?q=$(printf "%s" "\'")"', ex(query="q=%27"), "q", twin.NOT_FOUND),
    ],
)
def test_c5_a_twin_that_cannot_be_planned_says_why(
    poc: str, exchange: dict[str, Any] | None, param: str | None, why: str
) -> None:
    assert twin.plan(poc, exchange, param, NONCE) == why


# -- oracle verdict: criteria 3, 4, 5 ----------------------------------------------------------


def run(*exchanges: dict[str, Any]) -> OracleRun:
    return OracleRun(list(exchanges), NONCE)


def test_c3_signature_for_the_payload_only_is_corroborated() -> None:
    got = evaluate_with_twin("CWE-89", LOC, [run(ex(ERROR))], run(ex("<h1>ok</h1>")))
    assert got.json() == {"result": "corroborated", "check": "sql_error_signature", "detail": None}


def test_c4_a_page_that_always_prints_the_error_is_signature_in_twin() -> None:
    got = evaluate_with_twin("CWE-89", LOC, [run(ex(ERROR))], run(ex(ERROR)))
    assert got.json() == {
        "result": "not_corroborated",
        "check": "sql_error_signature",
        "detail": "signature_in_twin",
    }
    assert oracles.note(got.json()) == (
        "not corroborated: the page shows the signature with a harmless value too"
    )


@pytest.mark.parametrize(
    "twin_run",
    [
        None,
        OracleRun(None, NONCE),
        OracleRun([], NONCE),
        OracleRun([ex(ERROR, path="/elsewhere")], NONCE),  # no exchange at the location
    ],
)
def test_c5_no_usable_twin_is_no_oracle_twin_unavailable(twin_run: OracleRun | None) -> None:
    got = evaluate_with_twin("CWE-89", LOC, [run(ex(ERROR))], twin_run)
    assert got.json() == {
        "result": "no_oracle",
        "check": "sql_error_signature",
        "detail": "twin_unavailable",
    }
    assert oracles.note(got.json()) == (
        "no check possible: the control request could not be built or run"
    )


def test_c5_a_run_that_did_not_corroborate_never_reads_the_twin() -> None:
    got = evaluate_with_twin("CWE-89", LOC, [run(ex("fine"))], run(ex(ERROR)))
    assert (got.result, got.detail) == ("not_corroborated", "signature_absent")


def test_c6_the_old_notes_are_unchanged() -> None:
    assert oracles.note({"result": "not_corroborated", "detail": "signature_absent"}) == (
        "not corroborated"
    )
    assert oracles.note({"result": "no_oracle", "detail": "not_recorded"}) == (
        "no check possible: the traffic was not recorded"
    )


def test_door1_the_new_details_stay_out_of_the_pinned_closed_list() -> None:
    assert oracles.TWIN_SIGNATURE == "signature_in_twin"
    assert oracles.TWIN_UNAVAILABLE == "twin_unavailable"
    assert "signature_in_twin" not in oracles.DETAILS
    assert "twin_unavailable" not in oracles.DETAILS


# -- replay_all with a fake session: criteria 1, 2, 8, 9 --------------------------------------


class Recorder:
    def __init__(self, session: FakeSession) -> None:
        self.session = session
        self.url = "http://rec"

    def mark(self, label: str) -> bool:
        self.session.calls.append(("mark", label))
        return True


class FakeSession:
    """Records every call in order. `seen(script)` is what the target's page shows for a PoC
    script, written into the recording under the label current at that moment."""

    def __init__(self, seen: Callable[[str], list[dict[str, Any]]], twin_rc: int = 1) -> None:
        self.calls: list[tuple[Any, ...]] = []
        self.seen = seen
        self.twin_rc = twin_rc
        self.recording: list[dict[str, Any]] = []
        self.label = "live"
        self.recorder = Recorder(self)
        self.stopped = False

    def stop_target(self) -> None:
        self.stopped = True
        self.calls.append(("stop",))

    def restart(self) -> str:
        self.stopped = False
        self.calls.append(("restart",))
        return "ready"

    def run_poc(
        self, script: str, timeout_s: int, name: str, nonce: str | None = None
    ) -> tuple[int, str, bool]:
        self.calls.append(("run_poc", name, script))
        if name.endswith("-off"):
            return 1, "", False
        label = self._last_mark()
        for e in self.seen(script):
            self.recording.append({**e, "label": label})
        return (self.twin_rc, "twin out", False) if name.endswith("-twin") else (0, "", False)

    def _last_mark(self) -> str:
        return next(c[1] for c in reversed(self.calls) if c[0] == "mark")

    def collect_recording(self) -> list[dict[str, Any]]:
        self.calls.append(("collect",))
        return list(self.recording)


def twin_script(session: FakeSession) -> str:
    return next(c[2] for c in session.calls if c[0] == "run_poc" and c[1] == "c1-twin")


def names(session: FakeSession) -> list[str]:
    return [c[0] if c[0] != "run_poc" else f"run_poc:{c[1]}" for c in session.calls]


def printing(payload_page: str, benign_page: str) -> Callable[[str], list[dict[str, Any]]]:
    def seen(script: str) -> list[dict[str, Any]]:
        if PAYLOAD_Q in script:
            return [ex(payload_page, query="q=1' OR '1'='1")]
        return [ex(benign_page, query="q=1")]

    return seen


def replay(
    tmp_path: Path, session: FakeSession, cands: list[Candidate] | None = None, **kw: Any
) -> Any:
    kw.setdefault("runs", 3)
    return replay_all(
        session,
        cands or [candidate()],
        tmp_path / "hunt",
        "run",
        Redactor(),
        new_nonce=lambda: NONCE,
        **kw,
    )


def test_c1_one_restart_mark_and_run_follow_the_rounds(tmp_path: Path) -> None:
    session = FakeSession(printing(ERROR, "<h1>ok</h1>"))
    result = replay(tmp_path, session, twin=True)
    assert names(session) == [
        "stop",
        "mark",  # the control's label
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
        "collect",
        "restart",
        "mark",
        "run_poc:c1-twin",
    ]
    assert ("mark", "twin:c1") in session.calls
    script = twin_script(session)
    assert 'q=1"' in script and PAYLOAD_Q not in script
    rec = result.twins["c1"]
    assert (rec.benign, rec.rewrites, rec.rc, rec.marked, rec.skip) == ("1", 1, 1, True, None)
    assert result.twin_asked is True


def test_c1_a_non_numeric_payload_gets_b_plus_the_lowercased_nonce(tmp_path: Path) -> None:
    poc = f'curl -s "$TARGET_URL{PATH}?q=%27+UNION+SELECT+1--"'

    def seen(script: str) -> list[dict[str, Any]]:
        return [ex(ERROR, query="q=%27+UNION+SELECT+1--")] if "UNION" in script else [ex("ok")]

    session = FakeSession(seen)
    replay(tmp_path, session, [candidate(poc=poc)], twin=True)
    script = twin_script(session)
    assert "q=bab12cd34ef56" in script


def test_c2_no_signature_in_the_first_passing_round_means_no_twin(tmp_path: Path) -> None:
    session = FakeSession(printing("<h1>ok</h1>", "<h1>ok</h1>"))
    result = replay(tmp_path, session, twin=True)
    assert names(session).count("restart") == 3  # the rounds and nothing else
    assert not any(c[0] == "run_poc" and c[1].endswith("-twin") for c in session.calls)
    assert result.twins == {}


def test_c8_the_twin_exit_code_does_not_decide_the_replay(tmp_path: Path) -> None:
    for rc in (0, 1, 2):
        session = FakeSession(printing(ERROR, "ok"), twin_rc=rc)
        result = replay(tmp_path / str(rc), session, twin=True)
        assert [c.id for c, _ in result.reproduced] == ["c1"] and not result.discarded
        assert result.stats["c1"].reliability == "full"
        assert result.twins["c1"].rc == rc


def test_c9_the_replay_log_holds_the_benign_twin_section_masked(tmp_path: Path) -> None:
    session = FakeSession(printing(ERROR, "ok"))
    replay(tmp_path, session, twin=True)
    log = (tmp_path / "hunt" / "replays" / "c1.log").read_text()
    assert "== benign twin ==\nbenign value: 1\nrewrites: 1\ntwin exit 1\n" in log
    assert log.index("== benign twin ==") < log.index("verdict:")


def test_c5_a_spent_clock_before_the_twin_skips_it(tmp_path: Path) -> None:
    session = FakeSession(printing(ERROR, "ok"))

    def left() -> float:
        return 0.0 if ("collect",) in session.calls else 100.0

    result = replay(tmp_path, session, twin=True, remaining_s=left)
    assert result.twins["c1"].skip == twin.TIME_SPENT
    assert names(session).count("restart") == 3
    log = (tmp_path / "hunt" / "replays" / "c1.log").read_text()
    assert "== benign twin: not run (time_limit) ==" in log


def test_c5_an_unplannable_poc_is_recorded_as_a_skip_without_a_restart(tmp_path: Path) -> None:
    poc = f'curl -s "$TARGET_URL{PATH}?q=$(printf "%s" "\'")"'
    session = FakeSession(lambda s: [ex(ERROR, query="q=%27")])
    result = replay(tmp_path, session, [candidate(poc=poc)], twin=True)
    assert result.twins["c1"].skip == twin.NOT_FOUND
    assert names(session).count("restart") == 3


# -- twin as the oracle reads it ---------------------------------------------------------------


def test_the_twin_is_read_only_from_its_own_label() -> None:
    record = twin.TwinRecord("c1", "1", 1, 1, False, True)
    recording = [ex(ERROR, label="c1:1"), ex("clean", label="twin:c1"), ex(ERROR, label="live")]
    got = twin.oracle_run(record, recording)
    assert got is not None and [e["resp_body_head"] for e in got.exchanges or []] == ["clean"]
    for bad in (
        twin.TwinRecord("c1", skip="x"),
        twin.TwinRecord("c1", "1", 1, 0, True, True),  # timed out
        twin.TwinRecord("c1", "1", 1, 0, False, False),  # the recorder did not mark it
    ):
        assert twin.oracle_run(bad, recording) is None
    assert twin.oracle_run(record, None) is None
    assert twin.oracle_run(None, recording) is None


def test_run_label_is_what_the_first_round_exchanges_carry() -> None:
    assert run_label("c1", 1) == "c1:1" and twin.twin_label("c1") == "twin:c1"


# -- end to end through a hunt: criteria 3, 4, 6, 7 -------------------------------------------


class ScriptDocker(PocDocker):
    """A PocDocker whose recorder sees what `page(script)` says for each PoC run."""

    def __init__(self, page: Callable[[str], list[dict[str, Any]]], **kw: Any) -> None:
        super().__init__(lambda script, stopped: Outcome(1 if stopped else 0, ""), **kw)
        self.page = page

    def container(self, *a: str, timeout: float = 0.0) -> Outcome:
        if a[0] == "run" and "--name" in a and "-poc-" in a[a.index("--name") + 1]:
            script = a[-1]
            self.exchanges_for = lambda stopped, nonce: [] if stopped else self.page(script)
        return super().container(*a, timeout=timeout)


def e2e(scan: Path, page: Callable[[str], list[dict[str, Any]]]) -> tuple[dict[str, Any], str]:
    docker = ScriptDocker(page)
    poc = f'curl -s "$TARGET_URL{PATH}?{PAYLOAD_Q}"'
    deps, _ = deps_for(docker, report_all(args(poc=poc)))
    _, out, _ = hunt(scan, deps)
    [f] = [f for f in doc(scan)["findings"] if "poc" in f]
    schema_validate(doc(scan))
    return f, out


def test_c3_end_to_end_a_page_that_errs_only_for_the_payload_is_corroborated(scan: Path) -> None:
    f, out = e2e(scan, printing(ERROR, "<h1>ok</h1>"))
    assert f["poc"]["oracle"] == {
        "result": "corroborated",
        "check": "sql_error_signature",
        "detail": None,
    }
    assert "corroborated: database error seen in the response" in out


def test_c4_c6_c7_end_to_end_a_page_that_always_errs_keeps_its_finding(scan: Path) -> None:
    f, out = e2e(scan, printing(ERROR, ERROR))
    assert f["poc"]["oracle"] == {
        "result": "not_corroborated",
        "check": "sql_error_signature",
        "detail": "signature_in_twin",
    }
    assert f["state"] == "needs_validation" and f["poc"]["replayed"] is True
    assert "the page shows the signature with a harmless value too" in out
    report = json.dumps(
        __import__("assay.report.data", fromlist=["x"]).build_report_data(doc(scan), scan)
    )
    assert "the page shows the signature with a harmless value too" in report


def test_c5_end_to_end_a_poc_that_hides_its_payload_is_twin_unavailable(scan: Path) -> None:
    docker = ScriptDocker(printing(ERROR, "ok"))
    poc = f'curl -s "$TARGET_URL{PATH}?q=$(printf "%s" "\'")"'
    docker.page = lambda script: [ex(ERROR, query="q=%27")]
    deps, _ = deps_for(docker, report_all(args(poc=poc)))
    _, out, _ = hunt(scan, deps)
    [f] = [f for f in doc(scan)["findings"] if "poc" in f]
    assert f["poc"]["oracle"]["detail"] == "twin_unavailable"
    assert f["poc"]["oracle"]["result"] == "no_oracle"
    assert "the control request could not be built or run" in out
    schema_validate(doc(scan))


def test_c7_the_schema_rejects_an_unknown_detail(scan: Path) -> None:
    f, _ = e2e(scan, printing(ERROR, ERROR))
    document = doc(scan)
    [finding] = [x for x in document["findings"] if "poc" in x]
    finding["poc"]["oracle"]["detail"] = "made_up"
    with pytest.raises(Exception):  # noqa: B017 - jsonschema's ValidationError
        schema_validate(document)
    assert f["poc"]["oracle"]["detail"] == "signature_in_twin"
