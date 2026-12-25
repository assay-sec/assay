"""A depth limit the code enforces itself, so a nested document refuses the same way on every
Python (the parser's own recursion limit changed between releases)."""

from __future__ import annotations

import contextlib

import pytest

from assay.jsonguard import MAX_JSON_DEPTH, TooDeep, check_depth, loads
from tests.cpu_time import cpu_best


def nested(depth: int) -> str:
    return "[" * depth + "]" * depth


def test_a_document_at_the_limit_passes() -> None:
    check_depth(nested(MAX_JSON_DEPTH))
    check_depth(nested(MAX_JSON_DEPTH).encode())


def test_one_level_over_the_limit_is_refused() -> None:
    with pytest.raises(TooDeep, match="nested too deeply"):
        check_depth(nested(MAX_JSON_DEPTH + 1))


def test_mixed_brackets_with_values_between_are_counted() -> None:
    doc = '{"a":' * (MAX_JSON_DEPTH + 1) + "1" + "}" * (MAX_JSON_DEPTH + 1)
    with pytest.raises(TooDeep):
        check_depth(doc)


def test_brackets_inside_strings_do_not_count() -> None:
    check_depth('{"k": "' + "[" * 10_000 + '", "q": "\\"[[[["}')


def test_wide_is_not_deep() -> None:
    check_depth("[" + ",".join(["[1]"] * 50_000) + "]")


def test_too_deep_is_a_value_error() -> None:
    assert issubclass(TooDeep, ValueError)


def timed(blob: bytes | str) -> float:
    def run() -> None:
        with contextlib.suppress(TooDeep):
            check_depth(blob)

    return cpu_best(run)


@pytest.mark.speed
def test_an_unterminated_string_of_quotes_is_linear() -> None:
    # the old regex took 2.4 s for 20 KB and 45 s for 80 KB
    assert timed(b'\\"' * 1_000_000) < 1.0
    assert timed(b'"' * 2_000_000) < 1.0
    assert timed(b'["' + b'\\"' * 1_000_000) < 1.0


@pytest.mark.speed
def test_two_megabytes_of_opening_brackets_end_fast() -> None:
    assert timed(b"[" * 2_000_000) < 1.0
    assert timed(b"{" * 2_000_000) < 1.0


@pytest.mark.speed
def test_a_long_run_of_balanced_pairs_and_strings_is_linear() -> None:
    assert timed(b"[]" * 1_000_000) < 1.0
    assert timed(b'"[{"' * 500_000) < 1.0


def test_an_unterminated_string_ends_the_scan_without_an_error() -> None:
    check_depth('["' + "[" * 500)  # invalid JSON: json.loads refuses it, the guard does not


def test_escapes_are_exact() -> None:
    check_depth('["\\\\", ' + "[" * (MAX_JSON_DEPTH - 2) + "]" * (MAX_JSON_DEPTH - 2) + "]")
    # an escaped quote does not close the string: the brackets after it are still text
    check_depth('["\\"' + "[" * 500 + '"]')
    # an escaped backslash does: the brackets after it are real
    with pytest.raises(TooDeep):
        check_depth('["\\\\"' + "[" * 500)


def test_loads_refuses_a_deep_document_as_too_deep() -> None:
    with pytest.raises(TooDeep):
        loads("[" * 200_000)
    with pytest.raises(TooDeep):
        loads(b"[" * 200_000)
    assert loads(b'{"a": [1, 2]}') == {"a": [1, 2]}
    assert loads('\ufeff{"a": 1}') == {"a": 1}


def test_loads_keeps_a_syntax_error_a_value_error() -> None:
    with pytest.raises(ValueError):
        loads("{nope")
    with pytest.raises(ValueError):
        loads(b"\xff\xfe")


def test_loads_survives_a_giant_integer() -> None:
    assert loads("[" + "9" * 5000 + "]") == [0]  # the parser refuses 4300+ digits on its own


@pytest.mark.speed
def test_a_64_mib_document_is_checked_in_bounded_time() -> None:
    doc = b'{"a": "' + b"x" * (64 * 1024 * 1024) + b'"}'
    assert timed(doc) < 2.0


def test_yaml_load_reads_plain_yaml() -> None:
    from assay.jsonguard import yaml_load

    assert yaml_load("a:\n  - 1\n  - [2, {b: 3}]\n") == {"a": [1, [2, {"b": 3}]]}
    assert yaml_load(b"x: 1") == {"x": 1}


@pytest.mark.parametrize(
    "text",
    [
        "[" * 200_000,
        "{a: " * 200_000,
        "".join(" " * i + "a:\n" for i in range(300)) + " " * 300 + "x: 1",
        "- " * 300 + "x",
        "".join(" " * i + "-\n" for i in range(300)) + " " * 300 + "- x",
    ],
    ids=["flow-seq", "flow-map", "block-map", "inline-dashes", "block-seq"],
)
def test_yaml_load_refuses_a_deep_document_as_too_deep(text: str) -> None:
    import yaml

    from assay.jsonguard import yaml_load

    def run() -> None:
        with pytest.raises(TooDeep):
            yaml_load(text)
        with pytest.raises(yaml.YAMLError):
            yaml_load(text)

    assert cpu_best(run) < 2.0


def test_yaml_load_keeps_a_syntax_error_a_yaml_error() -> None:
    import yaml

    from assay.jsonguard import yaml_load

    with pytest.raises(yaml.YAMLError):
        yaml_load("a: [1, 2")
