from __future__ import annotations

import re
from bisect import bisect_right
from collections.abc import Iterator
from dataclasses import dataclass

from hookhunter.core.models import CancelCheck, never_cancel
from hookhunter.core.scanning import iter_matches

MIN_LENGTH = 6
BLOCK_SIZE = 1024 * 1024

_ASCII = re.compile(rb"[\x20-\x7e]{%d,}" % MIN_LENGTH)
_UTF16LE = re.compile(rb"(?:[\x20-\x7e]\x00){%d,}" % MIN_LENGTH)
_UTF16BE = re.compile(rb"(?:\x00[\x20-\x7e]){%d,}" % MIN_LENGTH)


@dataclass(frozen=True)
class TextBlock:
    """Extracted strings joined by newlines, with a mapping back to file offsets."""

    text: str
    encoding: str
    char_width: int
    _text_starts: tuple[int, ...]
    _file_offsets: tuple[int, ...]

    def file_offset(self, position: int) -> int:
        index = bisect_right(self._text_starts, position) - 1
        delta = position - self._text_starts[index]
        return self._file_offsets[index] + delta * self.char_width


def _spans(
    pattern: re.Pattern[bytes], data: bytes, check_cancel: CancelCheck
) -> Iterator[tuple[int, int]]:
    for match in iter_matches(pattern, data, check_cancel):
        yield match.span()


def _without_shadows(
    spans: list[tuple[int, int]], others: list[tuple[int, int]], keep_ties: bool
) -> Iterator[tuple[int, int]]:
    """Drop spans that are a one-byte-shifted reading of a longer span in `others`.

    UTF-16 text surrounded by null bytes matches in both byte orders.
    """
    index = 0
    for start, end in spans:
        while index < len(others) and others[index][1] <= start:
            index += 1
        probe = index
        shadowed = False
        while probe < len(others) and others[probe][0] < end:
            other_start, other_end = others[probe]
            overlap = min(end, other_end) - max(start, other_start)
            length, other_length = end - start, other_end - other_start
            if overlap > 2 and (
                other_length > length or (other_length == length and not keep_ties)
            ):
                shadowed = True
                break
            probe += 1
        if not shadowed:
            yield start, end


def _blocks(
    data: bytes, spans: Iterator[tuple[int, int]], encoding: str, label: str, width: int
) -> Iterator[TextBlock]:
    parts: list[str] = []
    starts: list[int] = []
    offsets: list[int] = []
    length = 0
    for start, end in spans:
        text = data[start:end].decode(encoding)
        starts.append(length)
        offsets.append(start)
        parts.append(text)
        length += len(text) + 1
        if length >= BLOCK_SIZE:
            yield TextBlock("\n".join(parts), label, width, tuple(starts), tuple(offsets))
            parts, starts, offsets, length = [], [], [], 0
    if parts:
        yield TextBlock("\n".join(parts), label, width, tuple(starts), tuple(offsets))


def extract_text(data: bytes, check_cancel: CancelCheck = never_cancel) -> Iterator[TextBlock]:
    """Yield the printable ASCII, UTF-16LE and UTF-16BE strings found in `data`."""
    yield from _blocks(data, _spans(_ASCII, data, check_cancel), "ascii", "ASCII", 1)

    little = list(_spans(_UTF16LE, data, check_cancel))
    big = list(_spans(_UTF16BE, data, check_cancel))
    yield from _blocks(
        data, _without_shadows(little, big, keep_ties=True), "utf-16-le", "UTF-16LE", 2
    )
    yield from _blocks(
        data, _without_shadows(big, little, keep_ties=False), "utf-16-be", "UTF-16BE", 2
    )
