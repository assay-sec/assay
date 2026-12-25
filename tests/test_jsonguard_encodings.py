"""A document in UTF-16/32 is counted on the characters json.loads sees, and the depth check is
fast on a 64 MiB adversarial text."""

from __future__ import annotations

import codecs

import pytest

from assay import jsonguard
from tests.cpu_time import cpu_best

DEEP = '["\\"", ' + "[" * 300 + "]" * 300 + "]"
ENCODINGS = ["utf-8", "utf-16-le", "utf-16-be", "utf-16", "utf-32-le", "utf-32-be", "utf-32"]


@pytest.mark.parametrize("encoding", ENCODINGS)
def test_a_deep_document_in_any_encoding_is_refused(encoding: str) -> None:
    with pytest.raises(jsonguard.TooDeep):
        jsonguard.loads(DEEP.encode(encoding))


@pytest.mark.parametrize("bom", [codecs.BOM_UTF8, codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE])
def test_a_bom_variant_is_refused(bom: bytes) -> None:
    enc = {codecs.BOM_UTF8: "utf-8", codecs.BOM_UTF16_LE: "utf-16-le"}.get(bom, "utf-16-be")
    with pytest.raises(jsonguard.TooDeep):
        jsonguard.loads(bom + DEEP.encode(enc))


@pytest.mark.parametrize("encoding", ENCODINGS)
def test_a_shallow_document_in_any_encoding_loads(encoding: str) -> None:
    assert jsonguard.loads('{"a": ["\\"", [1]]}'.encode(encoding)) == {"a": ['"', [1]]}


@pytest.mark.speed
def test_check_depth_on_64_mib_of_adversarial_text_is_fast() -> None:
    hostile = b'""[' * (64 * 2**20 // 3)

    def refuse() -> None:
        with pytest.raises(jsonguard.TooDeep):
            jsonguard.check_depth(hostile)

    assert cpu_best(refuse) < 5.0
    near = b"[" * 120 + b'""][' * (64 * 2**20 // 4)  # stays just under the limit
    assert cpu_best(lambda: jsonguard.check_depth(near)) < 5.0
