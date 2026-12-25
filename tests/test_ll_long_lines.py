"""Long lines in the live log: a batch reads and masks each line once, and a long line that names
no credential is masked fast, with the same result."""

from __future__ import annotations

import json
import re
from itertools import pairwise
from pathlib import Path
from typing import Any

import pytest

from assay import redact, runlog
from assay.web import routes_logs
from tests.conftest import FIXTURES
from tests.cpu_time import cpu_best

ALWAYS = re.compile("")  # finds something in any text: the key and value rule always runs


def write_lines(directory: Path, lines: list[str]) -> None:
    directory.mkdir()
    records = [
        {"ts": "", "seq": i, "source": "trivy", "stream": "stdout", "level": "info", "line": line}
        for i, line in enumerate(lines, 1)
    ]
    text = "".join(json.dumps(r) + "\n" for r in records)
    (directory / "trivy.jsonl").write_text(text, encoding="utf-8")


def batches(directory: Path) -> list[list[dict[str, Any]]]:
    out, offset = [], 0
    while (page := routes_logs.poll_page(directory, "trivy", offset)[0]) is not None:
        out.append(page["lines"])
        offset = page["next"]
    return out


def test_a_batch_reads_each_line_once_and_one_line_more(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    write_lines(tmp_path / "logs", ["z" * 7000] * 50)
    parsed: list[bytes] = []
    parse = runlog._parse
    monkeypatch.setattr(runlog, "_parse", lambda s, raw: (parsed.append(raw), parse(s, raw))[1])
    got = batches(tmp_path / "logs")
    assert [r["seq"] for batch in got for r in batch] == list(range(1, 51))
    assert len(parsed) <= 50 + len(got)


@pytest.mark.parametrize(
    "lines",
    [
        ["short"] * 450,
        ["z" * 7000] * 30,
        ["é" * 3000, "a", "b" * 40_000, "c" * 40_000, "d"] * 4,
        ["first", "x" * 70_000, "last"],
        ["x" * 70_000],
    ],
)
def test_batches_are_full_but_inside_the_limits_and_lose_no_line(
    tmp_path: Path, lines: list[str]
) -> None:
    write_lines(tmp_path / "logs", lines)
    got = batches(tmp_path / "logs")
    assert [r["line"] for batch in got for r in batch] == lines

    def size(batch: list[dict[str, Any]]) -> int:
        return len(json.dumps(batch, ensure_ascii=False))

    for batch in got:
        assert len(batch) <= 200 and (size(batch) <= 65_536 or len(batch) == 1)
    for batch, after in pairwise(got):  # the next line did not fit
        assert len(batch) == 200 or size([*batch, after[0]]) > 65_536


def test_a_line_exactly_at_the_limit_fits_and_one_more_character_does_not(tmp_path: Path) -> None:
    write_lines(tmp_path / "a", ["a", "b"])
    whole = len(json.dumps(runlog.read_page(tmp_path / "a", "trivy")["lines"]))
    assert len(runlog.read_page(tmp_path / "a", "trivy", max_chars=whole)["lines"]) == 2
    page = runlog.read_page(tmp_path / "a", "trivy", max_chars=whole - 1)
    assert len(page["lines"]) == 1 and page["eof"] is False
    with pytest.raises(runlog.LogRangeError):  # a tail would ignore the limit
        runlog.read_page(tmp_path / "a", "trivy", tail=1, max_chars=whole)


def test_the_check_for_a_key_word_changes_no_result(monkeypatch: pytest.MonkeyPatch) -> None:
    lines = {
        line[:2000]
        for path in FIXTURES.rglob("*")
        if path.is_file() and path.suffix in {".json", ".txt", ".yaml", ".yml", ".py", ".env"}
        for line in path.read_text(encoding="utf-8", errors="replace").splitlines()
    }
    lines |= {
        "PASSWORD=hunter2",
        "db.pa\u017f\u017fword: hunter2",  # the long s folds to s
        '\\"authentication\\": {\\"token\\": \\"abc\\"}',
        "author: Ann, authorization: abc, authorisation=abc",
        "x" * 45 + "_api_key_" + "y" * 45 + " = abc",
    }
    ordered = sorted(lines)
    quick = [redact.mask_secrets(line) for line in ordered]
    monkeypatch.setattr(redact, "_KEY_WORD", ALWAYS)
    assert quick == [redact.mask_secrets(line) for line in ordered]
    assert sum(a != b for a, b in zip(quick, ordered, strict=True)) > 20  # some are masked


@pytest.mark.speed
def test_a_long_line_without_a_key_word_is_fast() -> None:
    line = "z" * 1_000_000  # about 2.5 CPU seconds when the key and value rule reads it
    assert cpu_best(lambda: redact.mask_secrets(line)) < 1.0
