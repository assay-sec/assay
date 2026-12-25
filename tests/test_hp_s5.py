"""hunt-proof S5 (criteria 39-49): fact oracles for four classes. Pure rules tested on exchanges
shaped like the recorder's; one end-to-end hunt through the recorder fake."""

from __future__ import annotations

import inspect
import json
from pathlib import Path
from typing import Any

import pytest

from assay.hunt import oracles
from assay.hunt.oracles import OracleRun, evaluate
from assay.hunt.recorder import build_exchange
from assay.output import run_dir_for
from assay.output import validate as schema_validate
from tests.test_h1_hunt_session import deps_for, hunt
from tests.test_h2_hunt_replay import PocDocker, args, doc, poc_when_up, report_all
from tests.test_h2_hunt_replay import scan as scan

LOC = {"method": "GET", "url": "http://web:80/search", "param": "q"}
NONCE = "AB12CD34EF56"


def ex(
    path: str = "/search",
    body: str = "",
    status: int = 200,
    headers: dict[str, str] | None = None,
    query: str = "",
    method: str = "GET",
    req_body: str = "",
) -> dict[str, Any]:
    out = build_exchange(
        "r",
        method,
        path + ("?" + query if query else ""),
        status,
        [],
        body.encode(),
        [],
        req_body.encode(),
    )
    out["resp_headers"] = {"content-type": "text/html", **(headers or {})}
    return out


def run(*exchanges: dict[str, Any], nonce: str = NONCE) -> OracleRun:
    return OracleRun(list(exchanges), nonce)


# -- criterion 39 ----------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("cwe", "check"),
    [
        ("CWE-89", "sql_error_signature"),
        ("CWE-601", "redirect_location_host"),
        ("CWE-79", "reflected_nonce_unencoded"),
        ("CWE-22", "file_content_signature"),
        ("CWE-23", "file_content_signature"),
        ("CWE-36", "file_content_signature"),
    ],
)
def test_c39_the_closed_table(cwe: str, check: str) -> None:
    assert oracles.check_for(cwe) == check


@pytest.mark.parametrize("cwe", ["CWE-639", "CWE-287", "CWE-78"])
def test_c39_other_classes_have_no_oracle(cwe: str) -> None:
    got = evaluate(cwe, LOC, [run(ex())])
    assert got.json() == {"result": "no_oracle", "check": None, "detail": "class_without_oracle"}


def test_c39_the_check_ids_and_details_are_the_closed_lists() -> None:
    assert oracles.CHECKS == (
        "sql_error_signature",
        "redirect_location_host",
        "reflected_nonce_unencoded",
        "file_content_signature",
    )
    assert oracles.DETAILS == (
        "class_without_oracle",
        "not_recorded",
        "no_exchange_at_location",
        "signature_absent",
    )


# -- criterion 40: sql ------------------------------------------------------------------------


def test_c40_sql_error_signature() -> None:
    err = ex(body="oops You have an error in your SQL syntax near '1'", query="q=%27")
    assert evaluate("CWE-89", LOC, [run(err)]).json() == {
        "result": "corroborated",
        "check": "sql_error_signature",
        "detail": None,
    }
    normal = evaluate("CWE-89", LOC, [run(ex(body="<h1>results</h1>"))])
    assert (normal.result, normal.detail) == ("not_corroborated", "signature_absent")
    elsewhere = ex(path="/other", body="You have an error in your SQL syntax")
    got = evaluate("CWE-89", LOC, [run(elsewhere)])
    assert (got.result, got.detail) == ("not_corroborated", "no_exchange_at_location")


def test_c40_the_method_must_match_too() -> None:
    post = ex(body="SQLITE_ERROR", method="POST")
    assert evaluate("CWE-89", LOC, [run(post)]).detail == "no_exchange_at_location"


# -- criterion 41: redirect -------------------------------------------------------------------

REDIR = {"method": "GET", "url": "http://web:80/go", "param": "next"}


def redirect(location: str, query: str, status: int = 302) -> dict[str, Any]:
    return ex(path="/go", status=status, headers={"location": location}, query=query)


@pytest.mark.parametrize(
    ("location", "query", "expected"),
    [
        ("http://evil.example/x", "next=http%3A%2F%2Fevil.example%2Fx", "corroborated"),
        ("/login", "next=http%3A%2F%2Fevil.example%2Fx", "not_corroborated"),
        ("//evil.example", "next=%2F%2Fevil.example", "corroborated"),
        ("http://web:80/home", "next=http%3A%2F%2Fweb%3A80%2Fhome", "not_corroborated"),
        # the parameter names evil.example but the redirect goes to an unrelated third host
        ("https://other.example/x", "next=http%3A%2F%2Fevil.example%2Fx", "not_corroborated"),
    ],
)
def test_c41_redirect_location_host(location: str, query: str, expected: str) -> None:
    got = evaluate("CWE-601", REDIR, [run(redirect(location, query))])
    assert got.result == expected and got.check == "redirect_location_host"


@pytest.mark.parametrize("status", [301, 302, 303, 307, 308])
def test_c41_every_redirect_status_counts(status: int) -> None:
    item = redirect("http://evil.example/x", "next=http%3A%2F%2Fevil.example%2Fx", status)
    assert evaluate("CWE-601", REDIR, [run(item)]).result == "corroborated"


def test_c41_a_200_with_a_location_header_is_not_a_redirect() -> None:
    item = redirect("http://evil.example/x", "next=http%3A%2F%2Fevil.example%2Fx", 200)
    assert evaluate("CWE-601", REDIR, [run(item)]).result == "not_corroborated"


# -- criterion 42: reflected xss --------------------------------------------------------------


def reflected(body: str, query: str, content_type: str = "text/html") -> dict[str, Any]:
    return ex(body=body, query=query, headers={"content-type": content_type})


def test_c42_reflected_nonce_unencoded() -> None:
    value = f"<svg onload=1>{NONCE}"
    query = "q=%3Csvg%20onload%3D1%3E" + NONCE
    hit = evaluate("CWE-79", LOC, [run(reflected(f"<p>{value}</p>", query))])
    assert hit.json() == {
        "result": "corroborated",
        "check": "reflected_nonce_unencoded",
        "detail": None,
    }
    assert oracles.LABELS["reflected_nonce_unencoded"] == "reflected, execution not proven"
    assert "reflected, execution not proven" in oracles.note(hit.json())
    encoded = evaluate("CWE-79", LOC, [run(reflected(f"&lt;svg onload=1&gt;{NONCE}", query))])
    assert encoded.result == "not_corroborated"
    as_json = evaluate(
        "CWE-79", LOC, [run(reflected(f"<p>{value}</p>", query, "application/json"))]
    )
    assert as_json.result == "not_corroborated"


def test_c42_a_nonce_that_was_never_sent_is_signature_absent() -> None:
    got = evaluate(
        "CWE-79", LOC, [run(reflected("<svg onload=1>OTHER", "q=%3Csvg%20onload%3D1%3EOTHER"))]
    )
    assert (got.result, got.detail) == ("not_corroborated", "signature_absent")


def test_c42_a_value_without_a_markup_character_does_not_count() -> None:
    got = evaluate("CWE-79", LOC, [run(reflected(f"hello {NONCE}", f"q=hello%20{NONCE}"))])
    assert got.result == "not_corroborated"


# -- criterion 43: file read ------------------------------------------------------------------


def test_c43_file_content_signature() -> None:
    loc = {"method": "GET", "url": "http://web:80/download", "param": "f"}
    passwd = ex(path="/download", body="x\nroot:x:0:0:root:/root:/bin/bash\nbin:x:1:1")
    assert evaluate("CWE-22", loc, [run(passwd)]).check == "file_content_signature"
    assert evaluate("CWE-22", loc, [run(passwd)]).result == "corroborated"
    ini = ex(path="/download", body="; for 16-bit app support\n[fonts]\n[extensions]")
    assert evaluate("CWE-23", loc, [run(ini)]).result == "corroborated"
    page = ex(path="/download", body="the root: of the problem")
    assert evaluate("CWE-36", loc, [run(page)]).result == "not_corroborated"


# -- criterion 44 -----------------------------------------------------------------------------


def test_c44_unrecorded_traffic_is_no_oracle_never_not_corroborated() -> None:
    got = evaluate("CWE-89", LOC, [OracleRun(None, NONCE)])
    assert got.json() == {
        "result": "no_oracle",
        "check": "sql_error_signature",
        "detail": "not_recorded",
    }
    assert oracles.note(got.json()).startswith("no check possible")


# -- criterion 45 -----------------------------------------------------------------------------


def test_c45_every_passing_run_must_corroborate() -> None:
    good = ex(body="SQLITE_ERROR")
    bad = ex(body="fine")
    three = evaluate("CWE-89", LOC, [run(good), run(good), run(good)])
    assert three.result == "corroborated"
    two = evaluate("CWE-89", LOC, [run(good), run(bad), run(good)])
    assert (two.result, two.detail) == ("not_corroborated", "signature_absent")
    mixed = evaluate("CWE-89", LOC, [run(bad), run(ex(path="/x"))])
    assert mixed.detail == "signature_absent"  # different failures read as absent
    assert evaluate("CWE-89", LOC, [run(ex(path="/x"))]).detail == "no_exchange_at_location"


# -- criteria 48 and 49 -----------------------------------------------------------------------


def test_c48_c49_only_recorder_evidence_and_no_model() -> None:
    source = inspect.getsource(oracles)
    for word in ("stdout", "exit code", "anthropic", "openai", "driver", "Driver"):
        assert f"import {word}" not in source and f"from assay.hunt.{word}" not in source
    sig = inspect.signature(evaluate)
    assert list(sig.parameters) == ["cwe", "location", "runs"]  # exchanges and nonces only


# -- end to end: criteria 46, 47 and 48 through a hunt ----------------------------------------


def sql_args(**over: Any) -> dict[str, Any]:
    return args(**over)


def hunt_with(scan: Path, exchanges_for, **kw: Any):  # type: ignore[no-untyped-def]
    docker = PocDocker(poc_when_up)
    docker.exchanges_for = exchanges_for
    deps, _ = deps_for(docker, report_all(kw.pop("payload", args())))
    return hunt(scan, deps, **kw)


def poc_of(scan: Path) -> dict[str, Any]:
    [f] = [f for f in doc(scan)["findings"] if "poc" in f]
    return f


def test_c40_c46_a_run_that_saw_the_error_is_corroborated(scan: Path) -> None:
    # The benign twin (oracle-precision S1, criterion 4) runs the same PoC with the payload
    # replaced: a page that errs only for the payload must not err for it, so the fake errs only
    # while the script still holds the injection.
    class Docker(PocDocker):
        def container(self, *a: str, timeout: float = 0.0):  # type: ignore[no-untyped-def]
            if a[0] == "run" and "--name" in a and "-poc-" in a[a.index("--name") + 1]:
                script = a[-1]
                injected = "q=%27" in script
                self.exchanges_for = lambda stopped, nonce: (
                    []
                    if stopped
                    else [
                        ex(
                            path="/rest/products/search",
                            body="SQLITE_ERROR" if injected else "<h1>ok</h1>",
                            query="q=%27" if injected else "q=bx",
                        )
                    ]
                )
            return super().container(*a, timeout=timeout)

    docker = Docker(poc_when_up)
    deps, _ = deps_for(docker, report_all(args()))
    _, out, _ = hunt(scan, deps)
    oracle = poc_of(scan)["poc"]["oracle"]
    assert oracle == {"result": "corroborated", "check": "sql_error_signature", "detail": None}
    assert "corroborated: database error seen in the response" in out
    schema_validate(doc(scan))


def test_c46_not_corroborated_keeps_the_finding_and_says_so(scan: Path) -> None:
    def seen(stopped: bool, nonce: str) -> list[dict[str, Any]]:
        return [] if stopped else [ex(path="/rest/products/search", body="<h1>ok</h1>")]

    code, out, _ = hunt_with(scan, seen)
    f = poc_of(scan)
    assert f["state"] == "needs_validation" and f["poc"]["replayed"] is True
    assert f["poc"]["oracle"]["result"] == "not_corroborated"
    assert "not corroborated" in out and code == 1  # the gate still counts it (criterion 38 style)
    html = json.dumps(
        __import__("assay.report.data", fromlist=["x"]).build_report_data(doc(scan), scan)
    )
    assert "not corroborated" in html


def test_c47_a_class_without_a_check_is_shown_as_such(scan: Path) -> None:
    _, out, _ = hunt_with(scan, lambda s, n: [], payload=args(cwe="CWE-639"))
    assert poc_of(scan)["poc"]["oracle"] == {
        "result": "no_oracle",
        "check": None,
        "detail": "class_without_oracle",
    }
    assert "no automatic check for this class" in out


def test_c48_a_signature_only_in_the_poc_output_corroborates_nothing(scan: Path) -> None:
    # poc_when_up prints SQLITE_ERROR on stdout; the recorder saw a normal page
    def seen(stopped: bool, nonce: str) -> list[dict[str, Any]]:
        return [] if stopped else [ex(path="/rest/products/search", body="normal page")]

    hunt_with(scan, seen)
    assert poc_of(scan)["poc"]["oracle"]["result"] == "not_corroborated"


def test_c42_the_nonce_of_each_run_is_the_one_the_oracle_reads(scan: Path) -> None:
    def seen(stopped: bool, nonce: str) -> list[dict[str, Any]]:
        if stopped:
            return []
        value = f"<svg onload=1>{nonce}"
        return [
            ex(
                path="/rest/products/search",
                body=f"<p>{value}</p>",
                query="q=" + value,
            )
        ]

    hunt_with(scan, seen, payload=args(cwe="CWE-79"))
    got = poc_of(scan)["poc"]["oracle"]
    assert got == {"result": "corroborated", "check": "reflected_nonce_unencoded", "detail": None}


def test_c44_a_run_without_a_recorder_is_no_oracle_not_recorded(scan: Path) -> None:
    src = Path(doc(scan)["target"]["source"]) / "assay.yaml"
    src.write_text(src.read_text().replace("http://web:80", "https://web:80"))
    docker = PocDocker(poc_when_up)
    deps, _ = deps_for(docker, report_all(args(location={**LOC, "url": "https://web:80/p"})))
    hunt(scan, deps)
    got = poc_of(scan)["poc"]["oracle"]
    assert (got["result"], got["detail"]) == ("no_oracle", "not_recorded")
    assert run_dir_for(scan).is_dir()


def test_the_brief_tells_the_model_about_the_nonce() -> None:
    from assay.hunt.brief import INTRO

    assert "$ASSAY_NONCE" in INTRO
