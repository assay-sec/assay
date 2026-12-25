"""shell_segments tokenizes like shlex (posix, punctuation_chars) and is linear."""

from __future__ import annotations

import random
import shlex

import pytest

from assay.agent_config import launcher
from tests.cpu_time import cpu_best


def _shlex(text: str) -> list[str] | None:
    try:
        lex = shlex.shlex(text, posix=True, punctuation_chars=True)
        lex.whitespace_split = True
        return list(lex)
    except ValueError:
        return None


def test_the_tokenizer_matches_shlex_on_random_text() -> None:
    rng = random.Random(7)
    alphabet = [
        "a",
        "b",
        " ",
        "\n",
        "'",
        '"',
        "\\",
        "#",
        ";",
        "&",
        "|",
        "(",
        ")",
        "<",
        ">",
        "$",
        "-",
    ]
    for _ in range(20_000):
        text = "".join(rng.choice(alphabet) for _ in range(rng.randint(0, 14)))
        try:
            got: list[str] | None = launcher._tokens(text)
        except ValueError:
            got = None
        assert got == _shlex(text), repr(text)


@pytest.mark.speed
def test_one_mebibyte_single_token_is_linear() -> None:
    for text in ("a" * (1 << 20), "'a'" * 350_000, '"a"' * 350_000, "\\a" * 500_000):
        assert cpu_best(lambda text=text: launcher.shell_segments(text)) < 2.0
