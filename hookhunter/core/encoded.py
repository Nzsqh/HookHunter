from __future__ import annotations

import base64
import binascii
from collections.abc import Iterator
from dataclasses import dataclass, field

from hookhunter.core import patterns
from hookhunter.core.models import CancelCheck, never_cancel
from hookhunter.core.scanning import iter_matches

MAX_ENCODED_LENGTH = 1024 * 1024
_PROBE_LENGTH = 32


@dataclass(frozen=True)
class DecodedBlob:
    position: int
    is_executable: bool
    text: str = field(repr=False)


def _decode(encoded: str) -> bytes | None:
    normalized = encoded.rstrip("=").translate(str.maketrans("-_", "+/"))
    if len(normalized) % 4 == 1:
        normalized = normalized[:-1]
    try:
        return base64.b64decode(normalized + "=" * (-len(normalized) % 4), validate=True)
    except (binascii.Error, ValueError):
        return None


def _is_readable(text: str) -> bool:
    if not text or not all(char.isprintable() or char in "\r\n\t" for char in text):
        return False
    return sum(char.isascii() for char in text) >= 0.75 * len(text)


def _to_text(data: bytes) -> str | None:
    # PowerShell's -EncodedCommand uses UTF-16LE.
    encoding = "utf-16-le" if len(data) > 3 and data[1] == 0 and data[3] == 0 else "utf-8"
    if encoding == "utf-16-le":
        data = data[: len(data) & ~1]
    try:
        text = data.decode(encoding).removesuffix("\x00")
    except UnicodeDecodeError:
        return None
    return text if _is_readable(text) else None


def _looks_promising(encoded: str) -> bool:
    """Reject most non-Base64 candidates by decoding only their first bytes."""
    head = _decode(encoded[:_PROBE_LENGTH])
    if head is None:
        return False
    if head.startswith(b"MZ"):
        return True
    return all(byte >= 0x20 or byte in b"\x00\t\r\n" for byte in head)


def _is_pe(data: bytes) -> bool:
    if len(data) < 0x40 or not data.startswith(b"MZ"):
        return False
    header = int.from_bytes(data[0x3C:0x40], "little")
    return data[header : header + 4] == b"PE\x00\x00"


def find_base64(text: str, check_cancel: CancelCheck = never_cancel) -> Iterator[DecodedBlob]:
    """Yield the Base64 strings in `text` that decode to readable text or a PE file."""
    for match in iter_matches(patterns.BASE64, text, check_cancel):
        encoded = match.group()[:MAX_ENCODED_LENGTH]
        if not _looks_promising(encoded):
            continue
        data = _decode(encoded)
        if data is None:
            continue
        if _is_pe(data):
            yield DecodedBlob(match.start(), True, "")
            continue
        decoded = _to_text(data)
        if decoded:
            yield DecodedBlob(match.start(), False, decoded)
