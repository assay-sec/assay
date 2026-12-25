"""zizmor in the image and the docs (criteria 18, 19)."""

from __future__ import annotations

from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]


def test_dockerfile_installs_it_hashed_and_defaults_it() -> None:
    text = (ROOT / "docker/assay/Dockerfile").read_text(encoding="utf-8")
    assert "ARG ZIZMOR_VERSION=1.32.0" in text
    assert "--require-hashes" in text and "zizmor-${ZIZMOR_VERSION}.txt" in text
    assert "/usr/local/bin/zizmor" in text
    default = next(line for line in text.splitlines() if "ASSAY_DEFAULT_TOOLS=" in line)
    assert "zizmor" in default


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
def test_docs_name_zizmor(path: str) -> None:
    assert "zizmor" in (ROOT / path).read_text(encoding="utf-8").lower()
