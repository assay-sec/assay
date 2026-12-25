"""A fixed pr-comment scenario used by the pr-inline golden test: base A and B, PR A, B, C and a
suppressed D, a medium, a low, a failed tool, an intel note. Imports only what master had."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from tests.test_pf_s1 import doc, jf
from tests.test_pf_s2 import BASE_ID, RUN_ID, write_run


def make(repo: Path) -> None:
    a, b = jf("a"), jf("b", "low")
    c, d = jf("c", "critical"), jf("d", "medium")
    d["suppression"] = {
        "id": "s1", "status": "accepted", "reason": "r", "until": "2026-12-01", "state": "expiring",
    }  # fmt: skip
    e = jf("e", "high")
    e["intel"] = {
        "v": 1, "status": "found", "as_of": "2026-11-01", "canonical": "CVE-2021-23337",
        "ids": {"cve": ["CVE-2021-23337"]}, "aliases": [], "kev": {"listed": True},
        "epss": {"score": 0.94, "percentile": 0.99, "date": "2026-11-01"},
        "links": [{"id": "CVE-2021-23337", "url": "https://x.invalid/"}],
    }  # fmt: skip
    cov = [
        {"tool": "semgrep", "kind": "sast", "status": "ran", "reason": None},
        {"tool": "trivy", "kind": "sca", "status": "failed", "reason": "boom"},
    ]
    write_run(repo, BASE_ID, doc([a, b]))
    write_run(
        repo, RUN_ID, doc([a, b, c, d, e], cov), exit_code=1, exit_reason="1 high finding",
        suppressions={"count": 1},
    )  # fmt: skip
    (repo / "unused.json").write_text(json.dumps({}))


def args() -> list[Any]:
    return ["pr-comment", RUN_ID, "--baseline", BASE_ID]
