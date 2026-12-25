"""finding-details (S1, S2): the teaching sections, the drawer summary and the texts."""

from __future__ import annotations

import re

from assay.web.app import STATIC
from assay.web.i18n import UI
from assay.web.i18n_details import DETAILS_EN, DETAILS_PT
from tests.js_support import run_node

PREVIEW = (STATIC / "findings-preview.js").read_text(encoding="utf-8")


def test_teaching_rules_behave() -> None:  # criteria 3, 4, 8-15
    run_node("finding_details.test.mjs", ".")


def test_texts_exist_in_both_languages_and_are_not_empty() -> None:  # criterion 21
    assert DETAILS_EN.keys() == DETAILS_PT.keys()
    for table in (DETAILS_EN, DETAILS_PT):
        assert all(text.strip() for text in table.values())
    for lang in ("en", "pt-BR"):
        for key in DETAILS_EN:
            assert key in UI[lang]


def test_every_td_key_the_scripts_build_exists() -> None:  # criterion 19
    kinds = [
        "sca",
        "image",
        "sast",
        "secret",
        "dast",
        "iac",
        "supply_chain",
        "agent_config",
        "license",
        "hunter",
    ]
    for part in ("happened", "attack", "impact", "prevent"):
        for kind in kinds:
            assert f"td_{part}_{kind}" in DETAILS_EN
    for cwe in ("89", "78", "79", "22", "798"):
        assert f"td_attack_cwe_{cwe}" in DETAILS_EN and f"td_prevent_cwe_{cwe}" in DETAILS_EN
    used = set(re.findall(r"'(td_[a-z_]+)'", (STATIC / "finding-details-model.js").read_text()))
    used |= set(re.findall(r"'(td_[a-z_]+)'", (STATIC / "finding-details.js").read_text()))
    assert {k for k in used if not k.endswith("_")} <= DETAILS_EN.keys() | UI["en"].keys()


def test_assistant_layer_is_above_the_drawer() -> None:  # criterion 2
    css = (STATIC / "dashboard.css").read_text() + (STATIC / "enterprise.css").read_text()
    chat = int(re.search(r"\.col-chat \{[^}]*?z-index: (\d+)", css, re.S).group(1))
    drawer = int(re.search(r"\.preview-drawer \{[^}]*?z-index: (\d+)", css, re.S).group(1))
    assert chat > drawer
