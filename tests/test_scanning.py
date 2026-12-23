from __future__ import annotations

import random
import re

import pytest

from hookhunter.core.models import AnalysisCancelled
from hookhunter.core.scanning import iter_matches
from hookhunter.core.strings import extract_text


def _extract(data: bytes) -> list[tuple[str, str, int]]:
    result = []
    for block in extract_text(data):
        position = 0
        for text in block.text.split("\n"):
            result.append((text, block.encoding, block.file_offset(position)))
            position += len(text) + 1
    return result


def test_windowed_matching_is_equivalent_to_finditer() -> None:
    generator = random.Random(7)
    pattern = re.compile(r"(?<![a-z])[ab]{3,40}(?!c)")
    for _ in range(300):
        text = "".join(generator.choice("aaabbbc .") for _ in range(400))
        expected = [match.span() for match in pattern.finditer(text)]
        actual = [match.span() for match in iter_matches(pattern, text, window=64, overlap=12)]
        assert actual == expected


def test_cancellation_is_checked_between_windows() -> None:
    def cancel() -> None:
        raise AnalysisCancelled

    with pytest.raises(AnalysisCancelled):
        list(iter_matches(re.compile("a"), "aaa", cancel))


@pytest.mark.parametrize("padding", [b"\x00\x00", b"\x01\x02", b"\xff\x00", b"\x00\xff"])
@pytest.mark.parametrize("encoding", ["utf-16-le", "utf-16-be"])
def test_utf16_is_reported_once_and_complete(encoding: str, padding: bytes) -> None:
    data = padding + "hello world".encode(encoding) + padding
    assert [text for text, _, _ in _extract(data)] == ["hello world"]


def test_offsets_point_to_the_file() -> None:
    data = b"\x00" * 10 + b"first string" + b"\x01" * 5 + b"second string" + b"\x80"
    data += "wide string".encode("utf-16-le")
    for text, encoding, offset in _extract(data):
        raw = text.encode("ascii" if encoding == "ASCII" else "utf-16-le")
        assert data[offset : offset + len(raw)] == raw
    assert len(_extract(data)) == 3
