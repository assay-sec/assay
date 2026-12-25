"""`assay report --fix-guide` against a real local model. Opt-in: `uv run pytest -m real`.
Skipped when no OpenAI-compatible server answers on ASSAY_LOCAL_BASE_URL (default: `llama-server` on
127.0.0.1:8080). No cost, no paid provider: the model runs on this machine. The model is the first
one the server lists; ASSAY_LOCAL_MODEL names another."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import urllib.request
from pathlib import Path

import pytest
import yaml

from tests.test_report_s1 import doc, finding

pytestmark = pytest.mark.real

BASE = os.environ.get("ASSAY_LOCAL_BASE_URL", "http://127.0.0.1:8080/v1")


def _model() -> str | None:
    try:
        with urllib.request.urlopen(f"{BASE}/models", timeout=2) as resp:
            ids = [str(m["id"]) for m in json.load(resp)["data"]]
    except (OSError, ValueError, KeyError, TypeError):
        return None
    wanted = os.environ.get("ASSAY_LOCAL_MODEL")
    return wanted if wanted in ids else (ids[0] if ids and not wanted else None)


MODEL = _model()


@pytest.mark.skipif(MODEL is None, reason=f"no local model answers on {BASE}")
def test_fix_guide_with_a_local_model(tmp_path: Path) -> None:
    f = finding(
        1,
        "sca",
        "high",
        rule_id="CVE-2024-0001",
        location={
            "package": "certifi",
            "installed_version": "2026.7.22",
            "fixed_version": "2026.10.18",
        },
    )
    findings = tmp_path / "findings.json"
    findings.write_text(json.dumps(doc([f])), encoding="utf-8")
    config = tmp_path / "assay.yaml"
    config.write_text(
        yaml.safe_dump(
            {
                "hunt": {
                    "driver": "openai",
                    "model": MODEL,
                    "base_url": BASE,
                    "max_minutes": 10,
                    "max_steps": 5,
                }
            }
        )
    )
    env = {"PATH": os.environ["PATH"], "HOME": str(tmp_path), "ASSAY_HOME": str(tmp_path / "home")}
    cmd = [sys.executable, "-m", "assay", "report", str(findings), "--fix-guide"]
    cmd += ["--config", str(config), "--out", str(tmp_path / "report.html")]
    proc = subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=900, check=False)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "1 generated" in proc.stdout
    guides = list((tmp_path / ".assay" / "fix-guides").glob("*.json")) or list(
        (tmp_path / "home").rglob("fix-guides/*.json")
    )
    assert len(guides) == 1
    text = json.loads(guides[0].read_text())["guide"]
    assert "certifi" in text.lower()
    assert (
        len([ln for ln in text.splitlines() if ln.strip()[:2] in {"1.", "2.", "3.", "4.", "5."}])
        <= 5
    )
