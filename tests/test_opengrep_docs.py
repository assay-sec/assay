"""Opengrep in the docs and not in the image (criterion 15)."""

from __future__ import annotations

from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]


def test_the_image_does_not_carry_opengrep() -> None:
    text = (ROOT / "docker/assay/Dockerfile").read_text(encoding="utf-8")
    assert "opengrep" not in text.lower()
    default = next(line for line in text.splitlines() if "ASSAY_DEFAULT_TOOLS=" in line)
    assert default.strip().rstrip("\\").strip().endswith("agent-config,zizmor")


@pytest.mark.parametrize(
    "path",
    [
        "README.md",
        "docs/architecture.md",
        "docs/getting-started.md",
        "docs/integrations/cli.md",
        "docs/integrations/github-actions.md",
        "docker/assay/NOTICE.md",
    ],
)
def test_docs_name_opengrep(path: str) -> None:
    assert "opengrep" in (ROOT / path).read_text(encoding="utf-8").lower()


def test_notice_records_the_licence_finding() -> None:
    text = (ROOT / "docker/assay/NOTICE.md").read_text(encoding="utf-8")
    assert "Commons Clause" in text and "Semgrep Rules License" in text
    assert "f1d2b562b414783763fd02a6ed2736eaed622efa" in text
