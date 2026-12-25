"""dynamic-trust S4 (criteria 27-28): the recipe's caps are written to the run's notes (FN-10)."""

from __future__ import annotations

from assay.config import RunRecipe, SqlmapConfig
from assay.dynamic.sqlmap_stage import caps_note
from assay.dynamic.stage import zap_recipe_notes


def recipe(**auth: object) -> RunRecipe:
    return RunRecipe.model_validate(
        {
            "compose": "compose.yaml",
            "base_url": "http://web:8080",
            "auth": {"method": "header", "users": {"user": {"header_env": "T"}}, **auth},
        }
    )


def test_criterion_27_exclude_patterns_are_listed_in_order() -> None:
    notes = zap_recipe_notes(recipe(exclude=["a", ".*"], visit=["/x"]).auth)
    assert notes == ["zap: auth.exclude 2 pattern(s): a; .*", "zap: auth.visit 1 path(s)"]


def test_criterion_27_nothing_set_nothing_written() -> None:
    assert zap_recipe_notes(recipe().auth) == []
    assert zap_recipe_notes(None) == []


def test_criterion_28_sqlmap_caps() -> None:
    assert caps_note(SqlmapConfig()) == (
        "sqlmap: caps max_targets 10, target_seconds 300, total_seconds 1800"
    )
    assert "max_targets 2" in caps_note(SqlmapConfig(max_targets=2))
