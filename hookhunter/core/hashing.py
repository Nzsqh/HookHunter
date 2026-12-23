from __future__ import annotations

import hashlib

from hookhunter.core.models import CancelCheck, FileHashes, never_cancel

_CHUNK = 4 * 1024 * 1024


def compute_hashes(data: bytes, check_cancel: CancelCheck = never_cancel) -> FileHashes:
    # MD5 and SHA-1 identify samples in threat databases; they are not used for security.
    md5 = hashlib.md5(usedforsecurity=False)
    sha1 = hashlib.sha1(usedforsecurity=False)
    sha256 = hashlib.sha256()
    view = memoryview(data)
    for start in range(0, len(view), _CHUNK):
        check_cancel()
        chunk = view[start : start + _CHUNK]
        md5.update(chunk)
        sha1.update(chunk)
        sha256.update(chunk)
    return FileHashes(md5.hexdigest(), sha1.hexdigest(), sha256.hexdigest())
