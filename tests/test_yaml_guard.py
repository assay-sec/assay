"""yaml_load: brackets in quoted scalars and comments are text, aliases are bounded."""

from __future__ import annotations

import time

import pytest
import yaml

from assay import jsonguard

BOMB = "a: &a [x,x,x,x,x,x,x,x,x]\n" + "".join(
    f"{c}: &{c} [{','.join(['*' + p] * 9)}]\n" for p, c in zip("abcdefgh", "bcdefghi", strict=True)
)


def test_a_quoted_scalar_full_of_brackets_is_a_valid_file() -> None:
    assert jsonguard.yaml_load('a: "' + "[" * 200 + '"') == {"a": "[" * 200}
    assert jsonguard.yaml_load("a: '" + "{" * 200 + "'") == {"a": "{" * 200}
    assert jsonguard.yaml_load('a: "x \\" ' + "[" * 200 + '"\nb: 1') == {
        "a": 'x " ' + "[" * 200,
        "b": 1,
    }
    assert jsonguard.yaml_load("a: 1 # " + "[" * 200) == {"a": 1}
    assert jsonguard.yaml_load("a: it's " + "[x" * 3 + "\n") == {"a": "it's [x[x[x"}


def test_real_flow_nesting_is_still_refused() -> None:
    with pytest.raises(jsonguard.YamlTooDeep):
        jsonguard.yaml_load("a: " + "[" * 200 + "]" * 200)
    with pytest.raises(jsonguard.YamlTooDeep):
        jsonguard.yaml_load('a: "x"\nb: ' + "[" * 200)
    with pytest.raises(jsonguard.YamlTooDeep):
        jsonguard.yaml_load("a: don't\nb: " + "{" * 200)


def test_billion_laughs_is_refused_fast() -> None:
    start = time.perf_counter()
    with pytest.raises(jsonguard.YamlTooLarge) as caught:
        jsonguard.yaml_load(BOMB)
    assert isinstance(caught.value, yaml.YAMLError)
    assert time.perf_counter() - start < 2.0


def test_a_few_aliases_load() -> None:
    assert jsonguard.yaml_load("a: &x [1, 2]\nb: *x\nc: *x") == {
        "a": [1, 2],
        "b": [1, 2],
        "c": [1, 2],
    }


V1 = 'a@^1:\n  version "1.0.0"\n'
BERRY = '__metadata:\n  version: 6\n\n"a@npm:^1":\n  version: 1.0.0\n  resolution: "a@npm:1.0.0"\n'
DEEP_MANIFEST = '{"dependencies": {"a": "^1"}, "x": ' + "[" * 300 + "]" * 300 + "}"


@pytest.mark.parametrize("lock", [V1, BERRY])
def test_a_too_deep_package_json_is_a_note_for_yarn(lock: str) -> None:
    from assay.supply_chain.parsers.npm import MANIFEST_TOO_DEEP, parse_yarn_lock

    parsed = parse_yarn_lock("yarn.lock", lock, lambda name: DEEP_MANIFEST)
    assert MANIFEST_TOO_DEEP in parsed.notes
    assert "nests too deeply" in MANIFEST_TOO_DEEP
