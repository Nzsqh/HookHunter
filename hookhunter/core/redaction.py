from __future__ import annotations

import hashlib
import re

from hookhunter.core import patterns

MASK = "[redacted]"

_URL_CREDENTIALS = re.compile(r"(?P<scheme>[a-z][a-z0-9+.-]*://)[^\s/@?#]+@", re.IGNORECASE)
_SECRET_PARAMETER = re.compile(
    r"(?P<name>[?&;](?:access_?token|api_?key|auth|key|pass(?:word|wd)?|pwd|secret|sig"
    r"(?:nature)?|token)=)[^&#\s]+",
    re.IGNORECASE,
)
_DISCORD_BOT_TOKEN = re.compile(
    r"(?<![\w-])[MNO][A-Za-z0-9_-]{23,27}\.[A-Za-z0-9_-]{6}\.[A-Za-z0-9_-]{27,45}(?![\w-])"
)


def _fingerprint(secret: str) -> str:
    """Let two reports be correlated without revealing a high-entropy secret."""
    digest = hashlib.sha256(secret.encode("utf-8", "replace")).hexdigest()
    return f"[redacted:{digest[:8]}]"


def _mask_webhook(match: re.Match[str]) -> str:
    start = match.start("token") - match.start()
    return match.group()[:start] + _fingerprint(match["token"])


def _mask_telegram(match: re.Match[str]) -> str:
    bot_id, _, secret = match.group().partition(":")
    return f"{bot_id}:{_fingerprint(secret)}"


def redact(text: str) -> str:
    """Mask credentials in text that will be displayed or exported."""
    text = patterns.DISCORD_WEBHOOK.sub(_mask_webhook, text)
    text = patterns.TELEGRAM_TOKEN.sub(_mask_telegram, text)
    text = _DISCORD_BOT_TOKEN.sub(lambda m: _fingerprint(m.group()), text)
    text = _URL_CREDENTIALS.sub(lambda m: f"{m['scheme']}{MASK}@", text)
    return _SECRET_PARAMETER.sub(lambda m: f"{m['name']}{MASK}", text)
