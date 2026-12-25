"""A quote opens a quoted YAML scalar only where a scalar can start; inside a plain scalar it is
text, so the real brackets after it still count toward the depth limit."""

from __future__ import annotations

import contextlib
import random

import pytest
import yaml

from assay import jsonguard
from assay.jsonguard import TooDeep, yaml_load

DEEP = 400


@pytest.mark.parametrize(
    "text",
    [
        '[ x "y, ' + "[" * DEEP + "]" * DEEP + ', q" ]',
        '{ x "y, a: ' + "[" * DEEP + "]" * DEEP + ', q" : 1 }',
        "[ x 'y, " + "[" * DEEP + "]" * DEEP + ", q' ]",
        '[ a:b "y, ' + "[" * DEEP + "]" * DEEP + ' q" ]',
    ],
)
def test_a_quote_inside_a_plain_scalar_does_not_hide_brackets(text: str) -> None:
    with pytest.raises(TooDeep):
        yaml_load(text)


@pytest.mark.parametrize(
    ("text", "value"),
    [
        ("a: it's fine [x]", {"a": "it's fine [x]"}),
        ('["a [", \'b ]\', c"d]', ["a [", "b ]", 'c"d']),
        ('{"a":"b[", c: &x "d["}', {"a": "b[", "c": "d["}),
        ('- "x ["\n- !!str "y ["', ["x [", "y ["]),
        ("# [[[[\nk: v", {"k": "v"}),
    ],
)
def test_quotes_in_valid_documents_still_load(text: str, value: object) -> None:
    assert yaml_load(text) == value


def test_real_quoted_brackets_are_still_text() -> None:
    text = "[" + ", ".join(f'"{"[" * 50}"' for _ in range(10)) + "]"
    assert len(yaml_load(text)) == 10


# the fuzz uses a small limit so a few brackets are "too deep"; the reference is PyYAML's own
# parser, whose events give the real nesting depth
FUZZ_LIMIT = 4
PLAIN = ["x", 'x "y', "it's", 'a"b', "p'q", "x 'y", "x y", "1", "1.5 z"]
QUOTED = ['"a ["', "'b ]'", '"c {"', "'d }'", '"e \\" ["', "'f '' ]'", '"q"', "'z'"]
SPECIAL = ["[", "]", "{", "}", ",", " ", ":", "#", "\n", "- ", "? ", '"', "'", "&a ", "!t "]


def real_depth(text: str) -> int | None:
    """The deepest bracketed nesting by PyYAML's events, or None when it is not YAML or has a
    block collection. An implicit single pair (`[a: b]`) is a mapping to PyYAML but has no
    bracket of its own: it is not a level of the bracket limit, so it is not counted."""
    counted: list[bool] = []
    deepest = 0
    try:
        for event in yaml.parse(text, Loader=yaml.SafeLoader):
            if isinstance(event, (yaml.SequenceStartEvent, yaml.MappingStartEvent)):
                if not event.flow_style:
                    return None
                counted.append(text[event.start_mark.index] in "[{")
                deepest = max(deepest, sum(counted))
            elif isinstance(event, (yaml.SequenceEndEvent, yaml.MappingEndEvent)):
                counted.pop()
    except (yaml.YAMLError, RecursionError):
        return None
    return deepest


def flow(rng: random.Random, level: int) -> str:
    if level <= 0 or rng.random() < 0.15:
        return rng.choice(PLAIN + QUOTED)
    items = [flow(rng, level - 1) for _ in range(rng.randint(1, 2))]
    if rng.random() < 0.5:
        return "[" + ", ".join(items) + "]"
    return "{" + ", ".join(f"k{i}: {item}" for i, item in enumerate(items)) + "}"


def mutate(rng: random.Random, text: str) -> str:
    chars = list(text)
    for _ in range(rng.randint(1, 4)):
        at = rng.randint(0, len(chars))
        if chars and rng.random() < 0.3:
            del chars[min(at, len(chars) - 1)]
        else:
            chars.insert(at, rng.choice(SPECIAL + PLAIN + QUOTED))
    return "".join(chars)


def test_the_guard_never_accepts_a_document_deeper_than_pyyaml_reads_it(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(jsonguard, "MAX_JSON_DEPTH", FUZZ_LIMIT)
    rng = random.Random(97)
    accepted = refused = deep_refused = 0
    for n in range(5_000):
        text = flow(rng, rng.randint(1, 8))
        if n % 2:
            text = mutate(rng, text)
        real = real_depth(text)
        if real is None:
            continue
        try:
            yaml_load(text)
        except TooDeep:
            refused += 1
            deep_refused += real > FUZZ_LIMIT
            continue
        except yaml.YAMLError:
            continue
        accepted += 1
        assert real <= FUZZ_LIMIT, text
    assert accepted > 300 and refused > 300 and deep_refused > 100


@pytest.mark.speed
@pytest.mark.parametrize(
    "unit", ['"', "'", '[x "', "[ '", "#[", "&a ", '", ', "\\", '[ "a" ', "a: ' "]
)
def test_one_mebibyte_of_quote_shapes_is_linear(unit: str) -> None:
    from tests.cpu_time import cpu_best

    text = unit * (1_000_000 // len(unit))

    def run() -> None:
        with contextlib.suppress(yaml.YAMLError):
            yaml_load(text)

    assert cpu_best(run) < 5.0, unit
