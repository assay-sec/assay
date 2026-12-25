"""The finding-page history panel translates the severity change ("medium → high") on the client
from the `severity_*` keys; the API keeps the raw values. Both languages carry all five."""

from __future__ import annotations

import pytest

from assay.web.i18n import ui_strings

SEVERITIES = ("critical", "high", "medium", "low", "info")


@pytest.mark.parametrize("lang", ["en", "pt-BR"])
def test_severity_keys_exist_in_each_language(lang: str) -> None:
    strings = ui_strings(lang)
    for sev in SEVERITIES:
        assert strings[f"severity_{sev}"]


def test_pt_br_severity_words_differ_from_the_raw_values() -> None:
    pt = ui_strings("pt-BR")
    assert (pt["severity_medium"], pt["severity_high"]) == ("médio", "alto")
