"""Trim a recorded findings.json to what the noise rules read (false-positive-reduction S1).

    python tests/fixtures/noise/build_recorded_fixture.py <findings.json> \
        > tests/fixtures/noise/recorded_trimmed.json

Kept per finding: id, kind, severity, state, rule_id, sources, `recent`, `poc`,
references.advisory.
For supply-chain findings also the location facts the rules read (scope, direct, package, version,
file, line, path, affected_versions, also_in). Every other kind keeps the keys S2 reads: `path`,
`line`, `commit` (secret), `url` (dast), `package`, `installed_version`, `fixed_version`, `image`
(sca, image) and `references.cve`. There is no entropy: findings.json never held one.
Dropped everywhere: titles, evidence, chains, cwe, raw secrets
(there are none in findings.json: AGENTS.md).

One fact is added, not copied: the recorded run predates `location.hash_locked` (the lockfile pins
the version by a hash). The 8 `malicious-version-exists` findings of the recorded run are all npm
`package-lock.json` entries, and npm records an `integrity` hash for every registry package, so the
trimmed copy sets `hash_locked: true` on them. The repository is not in this checkout, so this
cannot be re-read from the lockfile here; the plan's Problem section states the same fact.
"""

from __future__ import annotations

import json
import sys

SC_KEYS = (
    "ecosystem",
    "package",
    "version",
    "scope",
    "direct",
    "path",
    "file",
    "line",
    "affected_versions",
    "also_in",
)


OTHER_KEYS = (
    "path",
    "line",
    "commit",
    "url",
    "package",
    "installed_version",
    "fixed_version",
    "image",
)


def trim(finding: dict) -> dict:
    out = {
        "id": finding["id"],
        "kind": finding["kind"],
        "severity": finding["severity"],
        "state": finding["state"],
        "title": "",
        "rule_id": finding["rule_id"],
        "sources": finding["sources"],
        "location": {},
        "references": {"cve": (finding.get("references") or {}).get("cve"), "cwe": []},
    }
    advisory = (finding.get("references") or {}).get("advisory")
    if advisory:
        out["references"]["advisory"] = advisory
    for key in ("recent", "poc"):
        if key in finding:
            out[key] = finding[key]
    if finding["kind"] == "supply-chain":
        loc = finding["location"]
        out["location"] = {k: loc[k] for k in SC_KEYS if k in loc}
        if finding["rule_id"] == "malicious-version-exists" and loc.get("ecosystem") == "npm":
            out["location"]["hash_locked"] = True
    else:
        loc = finding["location"]
        out["location"] = {k: loc[k] for k in OTHER_KEYS if k in loc}
    return out


def main(path: str) -> None:
    with open(path, encoding="utf-8") as handle:
        doc = json.load(handle)
    trimmed = {
        "schema_version": 1,
        "run": {
            "assay_version": "trimmed",
            "started_at": "",
            "finished_at": "",
            "exit_code": 0,
            "exit_reason": "trimmed fixture",
        },
        "target": {"source": "recorded", "commit": None, "ref": None},
        "tools": [],
        "findings": [trim(f) for f in doc["findings"]],
        "coverage": [],
    }
    json.dump(trimmed, sys.stdout, indent=None, separators=(",", ":"), sort_keys=True)


if __name__ == "__main__":
    main(sys.argv[1])
