"""A failed control whose detail is longer than the schema allows must not break the scan: the
finding's evidence is cut to the schema's maxLength (seen on a repository with 9 unthrottled auth
routes, where the whole findings.json was refused)."""

from __future__ import annotations

import json
from pathlib import Path

from assay.controls import NAME
from assay.controls.model import ControlResult, Evidence
from assay.controls.verdict import finding_for

SCHEMA = Path(__file__).resolve().parents[1] / "schema" / "findings.v1.json"


def test_a_long_control_detail_is_cut_to_the_schema_evidence_limit() -> None:
    finding = json.loads(SCHEMA.read_text())["$defs"]["finding"]
    limit = finding["properties"]["evidence"]["maxLength"]
    routes = ", ".join(f"POST /login/{i} (src/app/login.py:{i})" for i in range(40))
    result = ControlResult(
        id="CTRL-V6.3.1-1",
        asvs="V6.3.1",
        level=1,
        title="Auth routes are rate limited",
        kind="check",
        status="failed",
        reason="no limiter on an auth route",
        evidence=[Evidence("src/app/login.py", 1, "/login", tool=NAME, rule="r")],
        rule="r",
        detail=f"40 auth route(s) without a limiter: {routes}.",
    )
    f = finding_for(result)
    assert f is not None
    assert len(routes) > limit
    assert len(f.evidence) == limit
    assert f.evidence.startswith("40 auth route(s) without a limiter: POST /login/0")
