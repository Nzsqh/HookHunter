from __future__ import annotations

import re
from collections.abc import Iterator
from typing import AnyStr

from hookhunter.core.models import CancelCheck, never_cancel

WINDOW = 1024 * 1024
OVERLAP = 4096


def iter_matches(
    pattern: re.Pattern[AnyStr],
    data: AnyStr,
    check_cancel: CancelCheck = never_cancel,
    window: int = WINDOW,
    overlap: int = OVERLAP,
) -> Iterator[re.Match[AnyStr]]:
    """Equivalent of `pattern.finditer(data)`, processed window by window.

    `re` holds the GIL while it searches. Working in windows lets the interface
    thread run and gives cancellation a chance to take effect. `overlap` must be at
    least as long as the shortest text needed to start a match.
    """
    if overlap >= window:
        raise ValueError("overlap must be smaller than window")
    size = len(data)
    pos = 0
    while pos < size:
        check_cancel()
        end = min(pos + window, size)
        resume = pos
        for match in pattern.finditer(data, pos, end):
            if end < size and match.end() > end - overlap:
                # The window may have cut this match short: retry without the limit.
                full = pattern.match(data, match.start())
                resume = full.end() if full else match.start() + 1
                if full:
                    yield full
                break
            resume = match.end()
            yield match
        if end == size:
            return
        pos = max(resume, end - overlap)
