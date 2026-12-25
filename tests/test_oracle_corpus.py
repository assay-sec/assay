"""oracle-precision S3 (criteria 18-23): a corpus of harmless pages that carry an oracle's
signature (and true-positive controls) that `oracles.evaluate_with_twin` must label as written.
Our own synthetic pages, no network, no Docker, no model."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from assay.hunt import oracles
from assay.hunt.oracles import OracleRun
from assay.hunt.recorder import build_exchange

CORPUS = Path(__file__).parent / "fixtures" / "oracle_safe"
FILES = sorted(CORPUS.glob("*.json"))


def exchange(raw: dict[str, Any]) -> dict[str, Any]:
    target = raw["path"] + ("?" + raw["query"] if raw.get("query") else "")
    out = build_exchange(
        "r",
        raw.get("method", "GET"),
        target,
        raw.get("status", 200),
        [],
        raw.get("body", "").encode(),
        [],
        raw.get("req_body", "").encode(),
    )
    out["resp_headers"] = {"content-type": "text/html", **raw.get("headers", {})}
    return out


def load(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text())


def run_of(raws: list[dict[str, Any]], nonce: str) -> OracleRun:
    return OracleRun([exchange(r) for r in raws], nonce)


def verdict(fx: dict[str, Any]) -> dict[str, Any]:
    twin = run_of(fx["twin"], fx["nonce"]) if "twin" in fx else None
    runs = [run_of(fx["exchanges"], fx["nonce"])]
    return oracles.evaluate_with_twin(fx["cwe"], fx["location"], runs, twin).json()


@pytest.mark.parametrize("path", FILES, ids=lambda p: p.stem)
def test_c19_every_fixture_gets_the_verdict_it_expects(path: Path) -> None:
    fx = load(path)
    got = verdict(fx)
    assert (got["result"], got["detail"]) == (fx["expect"]["result"], fx["expect"]["detail"])


def test_c18_the_corpus_has_at_least_20_well_formed_fixtures() -> None:
    assert len(FILES) >= 20
    for path in FILES:
        fx = load(path)
        assert {"name", "cwe", "location", "nonce", "exchanges", "expect"} <= set(fx)
        assert fx["name"] == path.stem and set(fx["expect"]) == {"result", "detail"}


def bodies_with_twin_signature() -> list[str]:
    """The response bodies of fixtures whose twin shows the text too (the page prints it always)."""
    out: list[str] = []
    for path in FILES:
        fx = load(path)
        if fx["expect"]["detail"] == oracles.TWIN_SIGNATURE:
            out += [e.get("body", "") for e in fx["twin"]]
    return out


def test_c20_every_signature_pattern_has_a_safe_page_whose_twin_shows_it_too() -> None:
    bodies = bodies_with_twin_signature()
    patterns = [*oracles.SQL_SIGNATURES, oracles.PASSWD_LINE, oracles.WIN_INI]
    assert len(patterns) == 14
    missing = [p.pattern for p in patterns if not any(p.search(b) for b in bodies)]
    assert missing == [], f"no safe fixture for: {missing}"


def test_c20_the_same_safe_page_without_a_twin_is_twin_unavailable() -> None:
    for path in FILES:
        fx = load(path)
        if fx["expect"]["detail"] != oracles.TWIN_SIGNATURE:
            continue
        no_twin = {k: v for k, v in fx.items() if k != "twin"}
        got = verdict(no_twin)
        assert (got["result"], got["detail"]) == ("no_oracle", oracles.TWIN_UNAVAILABLE), path


def test_c21_the_oracles_that_need_no_twin_have_at_least_four_safe_pages() -> None:
    safe = [
        load(p)
        for p in FILES
        if load(p)["cwe"] in ("CWE-79", "CWE-601")
        and load(p)["expect"]["result"] == oracles.NOT_CORROBORATED
    ]
    assert len(safe) >= 4
    assert {f["cwe"] for f in safe} == {"CWE-79", "CWE-601"}


def test_c22_at_least_six_true_positive_controls_across_every_check() -> None:
    controls = [load(p) for p in FILES if load(p)["expect"]["result"] == oracles.CORROBORATED]
    assert len(controls) >= 6
    assert {oracles.check_for(f["cwe"]) for f in controls} == set(oracles.CHECKS)
