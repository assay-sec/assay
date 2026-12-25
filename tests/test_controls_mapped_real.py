"""Drift check of `assay.controls.mapped_rules` against the real packs (opt-in):
`PATH=$HOME/.assay/tools/bin:$PATH uv run pytest -m real tests/test_controls_mapped_real.py`.

Every CodeQL id must be the `@id` of a query in the installed packs, and every Semgrep id must be
(or be a dotted prefix of) an id of the downloaded `p/default` or `p/owasp-top-ten` ruleset."""

from __future__ import annotations

import re
import shutil
from pathlib import Path

import pytest
import yaml

from assay import rules
from assay.controls.mapped_rules import MAPPED

pytestmark = pytest.mark.real

_ID = re.compile(r"^\s*\*?\s*@id\s+(\S+)", re.M)


def _codeql_ids() -> set[str]:
    binary = shutil.which("codeql") or str(Path.home() / ".assay" / "tools" / "bin" / "codeql")
    path = Path(binary)
    if not path.exists():
        pytest.skip("codeql is not installed")
    packs = path.resolve().parent / "qlpacks"
    if not packs.is_dir():
        pytest.skip("the CodeQL bundle has no qlpacks folder")
    ids: set[str] = set()
    for ql in packs.rglob("*.ql"):
        m = _ID.search(ql.read_text(encoding="utf-8", errors="ignore")[:4000])
        if m:
            ids.add(m.group(1))
    return ids


def _semgrep_ids() -> set[str]:
    try:
        rules.fetch_all(list(rules.DEFAULT_RULESETS))
    except rules.RulesError as exc:
        pytest.skip(f"the Semgrep registry is not reachable: {exc}")
    from assay.tools.locate import tools_dir

    ids: set[str] = set()
    for f in (tools_dir() / "semgrep-rules").glob("*/*.yaml"):
        doc = yaml.safe_load(f.read_text(encoding="utf-8")) or {}
        ids.update(r["id"] for r in doc.get("rules", []) if isinstance(r, dict) and "id" in r)
    return ids


def test_every_mapped_id_still_exists_in_the_installed_packs_and_rulesets() -> None:
    codeql, semgrep = _codeql_ids(), _semgrep_ids()
    assert len(codeql) > 500 and len(semgrep) > 500
    missing: list[str] = []
    for control, ids in MAPPED.items():
        for i in ids:
            ok = i in codeql if "/" in i else any(s == i or s.startswith(i + ".") for s in semgrep)
            if not ok:
                missing.append(f"{control}: {i}")
    assert not missing, "mapped ids that no longer exist: " + ", ".join(missing)
