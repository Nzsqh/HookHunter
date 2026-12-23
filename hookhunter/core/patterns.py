"""Regular expressions shared by the detectors and the redaction code."""

from __future__ import annotations

import re

# Current tokens are 68 characters long. The upper bound also separates a token from
# whatever follows it in binaries that store strings without a delimiter.
DISCORD_WEBHOOK = re.compile(
    r"(?:https?://)?(?:(?:www|canary|ptb)\.)?discord(?:app)?\.com"
    r"/api(?:/v\d{1,2})?/webhooks/(?P<id>\d{17,20})/(?P<token>[A-Za-z0-9_-]{60,68})",
    re.IGNORECASE,
)

DISCORD_WEBHOOK_REFERENCE = re.compile(
    r"(?:https?://)?(?:(?:www|canary|ptb)\.)?discord(?:app)?\.com/api(?:/v\d{1,2})?/webhooks\b",
    re.IGNORECASE,
)

TELEGRAM_API = re.compile(r"(?:https?://)?api\.telegram\.org(?![\w-]|\.\w)", re.IGNORECASE)

# Tokens issued by BotFather start with "AA". The prefix is only waived when the token
# is part of an API URL, where the context is already unambiguous.
TELEGRAM_TOKEN = re.compile(
    r"(?:(?i:(?<=api\.telegram\.org/bot)|(?<=api\.telegram\.org/file/bot))"
    r"\d{6,12}:[A-Za-z0-9_-]{35}"
    r"|(?<!\d)\d{8,12}:AA[A-Za-z0-9_-]{33}(?![A-Za-z0-9_-]))"
)

URL = re.compile(
    r"(?<![A-Za-z0-9])(?:https?|ftps?|wss?|tcp)://[^\s\"'<>\\^`{|}]{3,2048}", re.IGNORECASE
)

DOMAIN = re.compile(
    r"(?<![A-Za-z0-9._@/\\-])(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.){1,8}[a-z]{2,18}"
    r"(?![A-Za-z0-9_-]|\.[A-Za-z0-9]|\()"
)

IPV4 = re.compile(
    r"(?<![\w.])(?P<ip>\d{1,3}(?:\.\d{1,3}){3})(?::(?P<port>\d{1,5}))?(?![\w]|\.\d)"
)

IPV6 = re.compile(r"(?<![\w:.])(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{1,4}(?![\w:.])")

BASE64 = re.compile(r"(?<![A-Za-z0-9+/_-])[A-Za-z0-9+/_-]{20,}={0,2}")
