"""Regression tests for Sprint A alerts, triggers, suppressions, markdown, and Web UI bugs."""

from __future__ import annotations

import shutil
import subprocess
from datetime import UTC, date, datetime
from pathlib import Path

import pytest

from assay import suppress
from assay.alerts import digest, eol, match, products, snapshot
from assay.model import Finding, Source
from assay.report import markdown as report_md
from assay.runner import Outcome
from assay.triggers import lock, schedule, schedule_alerts
from assay.web import hunt_view


def test_alerts_digest_eol_renders_product_and_cycle_without_empty_bold() -> None:
    view = {
        "id": "eol-1",
        "type": "eol",
        "ids": [],
        "advisory": "",
        "summary": "node 18 reached end of life on 2025-04-30",
        "severity": "medium",
        "direct": True,
        "scope": "production",
        "project": "p1",
        "label": "demo",
        "name": "node",
        "version": "18.20.0",
        "ecosystem": "product",
        "links": [],
        "eol": {"product": "node", "cycle": "18", "eol_date": "2025-04-30"},
    }
    lines = digest._entry(view, {})
    assert lines[0].startswith("- **node 18** (medium):")
    assert "node cycle 18: end of life (2025-04-30)" in lines[0]


def test_alerts_eol_respects_is_eol_and_upgrades_severity_from_soon_to_past() -> None:
    today = date(2026, 6, 1)
    assert eol.status_of({"name": "16", "eol": None, "is_eol": True}, today) == ("past", today)

    now = datetime(2026, 6, 1, 12, 0, tzinfo=UTC)
    snap = {"project": {"key": "p1"}, "products": [["node", "18.20.0"]]}
    data = {"nodejs": [{"name": "18", "eol": "2026-05-01", "is_eol": True}]}
    aid = match.alert_id("p1", "product", "node", "18.20.0", "eol-18", "eol")
    existing = {
        "p1": [
            {
                "id": aid,
                "type": "eol",
                "state": "new",
                "project": "p1",
                "name": "node",
                "version": "18.20.0",
                "severity": "low",
                "summary": "node 18 reaches end of life on 2026-05-01",
                "created": "2026-04-01T00:00:00+00:00",
                "modified": "2026-04-01T00:00:00+00:00",
            }
        ]
    }
    res = eol.evaluate([snap], data, existing, now)
    assert res.alerts["p1"][0]["severity"] == "medium"


def test_alerts_match_fixed_never_recommends_downgrade() -> None:
    record = {
        "affected": [
            {
                "package": {"ecosystem": "npm", "name": "pkg"},
                "ranges": [
                    {
                        "type": "SEMVER",
                        "events": [
                            {"introduced": "1.0.0"},
                            {"fixed": "1.2.0"},
                            {"introduced": "2.0.0"},
                        ],
                    }
                ],
            }
        ]
    }
    assert match._fixed([record], "npm", "pkg", "2.1.0") is None


def test_alerts_snapshot_known_ids_includes_references_cve_and_aliases() -> None:
    doc = {
        "findings": [
            {
                "kind": "sca",
                "rule_id": "CVE-2024-12345",
                "references": {
                    "cve": "CVE-2024-12345",
                    "aliases": ["GHSA-2222-3333-4444", "CVE-2024-12345"],
                },
            }
        ]
    }
    ids = snapshot.known_ids(doc)
    assert "CVE-2024-12345" in ids and "GHSA-2222-3333-4444" in ids


def test_alerts_products_handles_comments_in_version_files_and_go_mod(tmp_path: Path) -> None:
    (tmp_path / ".python-version").write_text("# team python\n\n3.12.4\n", encoding="utf-8")
    (tmp_path / "go.mod").write_text("module x\n\ngo 1.22.5 // minimum\n", encoding="utf-8")
    found = products.from_repo(tmp_path)
    assert ("python", "3.12.4") in found
    assert ("go", "1.22.5") in found


def test_triggers_lock_rejects_nonpositive_pid_and_crlf_crontab(tmp_path: Path) -> None:
    assert lock._alive(0) is False
    assert lock._alive(-1) is False

    cron = (
        "# BEGIN assay-schedule alerts\r\n"
        "0 9 * * * /usr/local/bin/assay alerts update >> /tmp/a.log 2>&1\r\n"
        "# END assay-schedule alerts\r\n"
    )
    env = schedule.Env(
        home=lambda: tmp_path,
        which=lambda b: "/usr/bin/crontab" if b == "crontab" else None,
        tools=lambda *_a, **_k: Outcome(0, cron, ""),
        assay="/usr/local/bin/assay",
    )
    st = schedule_alerts.status(env)
    assert st.get("installed") is True or st.get("damaged") is not None


def test_suppress_critical_with_broad_and_finding_entry_not_counted_untouched() -> None:
    today = date(2026, 6, 1)
    finding = Finding(
        id="f-crit",
        kind="sast",
        severity="critical",
        state="needs_validation",
        title="SQLi",
        rule_id="sqli",
        sources=[Source("semgrep", "sqli")],
        location={"path": "vendor/a.py", "line": 1},
    )
    entries = [
        {
            "id": "sup-broad",
            "status": "accepted_risk",
            "reason": "vendor",
            "owner": "sec",
            "created": "2026-06-01",
            "until": "2026-07-01",
            "scope": {"path": "vendor/**"},
        },
        {
            "id": "sup-exact",
            "status": "accepted_risk",
            "reason": "reviewed",
            "owner": "sec",
            "created": "2026-06-01",
            "until": "2026-07-01",
            "scope": {"finding": "f-crit"},
        },
    ]
    part = suppress.partition([finding], entries, today=today)
    assert "f-crit" in part.suppressed
    assert part.untouched == 0


def test_report_markdown_preserves_snake_case_identifiers() -> None:
    tokens = report_md._inline("Set http_only_cookie to true and _really_ italic")
    assert {"t": "em", "v": "only"} not in tokens
    assert {"t": "em", "v": "really"} in tokens
    assert any(tok["t"] == "text" and "http_only_cookie" in tok["v"] for tok in tokens)


def test_web_hunt_header_does_not_freeze_when_running_with_completed_task() -> None:
    log = hunt_view.HunterLog()
    log.progress = {"steps": 25, "minutes": 3.4}
    rows = [{"spent": {"steps": 10, "seconds": 30}}]
    hdr = hunt_view._header(None, None, log, rows, "running")
    assert hdr["steps"] == 25
    assert hdr["minutes"] == 3.4


@pytest.mark.skipif(shutil.which("node") is None, reason="node not installed")
def test_web_js_fixes_rejected_filter_and_duration_rounding() -> None:
    root = Path(__file__).resolve().parent.parent / "src" / "assay" / "web" / "static"
    script = f"""
    import {{ filterFindings }} from 'file://{root / "table-model.js"}';
    import {{ durationLabel }} from 'file://{root / "hunt-model.js"}';
    const rows = [{{ id: '1', state: 'rejected', severity: 'high', kind: 'sast',
                    tools: ['semgrep'], title: 'x', where: 'a.py', ruleId: 'r', tool: 'semgrep' }}];
    const filtered = filterFindings(rows, {{ state: 'rejected' }});
    if (filtered.length !== 1) throw new Error('expected 1 rejected row, got ' + filtered.length);
    const label = durationLabel(119.6);
    if (label !== '2 min 0 s') throw new Error('expected 2 min 0 s, got ' + label);
    """
    res = subprocess.run(
        ["node", "--input-type=module", "-e", script], capture_output=True, text=True
    )
    assert res.returncode == 0, res.stderr
