"""The structural limits a capture passes before it is parsed."""

from __future__ import annotations

import pytest

from raildash import json_safety
from raildash.json_safety import JSONStructureGuard, JSONStructureTooComplex

TEXT = '{"a\\"[b": ["\\\\", "x{y", -1.5e3, {"é\\u20ac": null}], "": ":,"}'


def scanned(*chunks, **limits) -> tuple:
    guard = JSONStructureGuard(**limits)
    for chunk in chunks:
        guard.feed(chunk)
    return guard.tokens, guard.depth, guard._in_string, guard._escaped, guard._scalar_chars


@pytest.mark.parametrize("data", [TEXT, TEXT.encode(), bytearray(TEXT.encode()), memoryview(TEXT.encode())])
def test_a_document_reads_the_same_however_it_is_cut(data):
    # 3 `{`/`[` and as many closing, 3 `:` and 4 `,` outside strings.
    assert scanned(data) == (13, 0, False, False, 0)
    for cut in range(len(data) + 1):
        assert scanned(data[:cut], data[cut:]) == scanned(data)
    assert scanned(*(data[at:at + 1] for at in range(len(data)))) == scanned(data)


def test_each_limit_is_exact(monkeypatch):
    monkeypatch.setattr(json_safety, "MAX_JSON_SCALAR_CHARS", 5)
    scanned('["1234",12345,"\\"\\""]')  # a string counts with its closing quote
    scanned("[[]]", max_depth=2, max_tokens=4)
    for text, limits, said in [
        ('["12345"]', {}, "scalar exceeds 5"), ("[123456]", {}, "scalar exceeds 5"), ('["\\"\\"1"]', {}, "scalar exceeds 5"),
        ("123456", {}, "scalar exceeds 5"), ("[[[", {"max_depth": 2}, "nesting exceeds 2"),
        ("[[]]", {"max_tokens": 3}, "exceeds 3 tokens"),
    ]:
        for chunks in ([text], list(text), [text.encode()]):
            with pytest.raises(JSONStructureTooComplex, match=said):
                scanned(*chunks, **limits)
