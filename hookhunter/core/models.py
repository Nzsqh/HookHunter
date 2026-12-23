from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum, IntEnum


class Severity(IntEnum):
    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3

    @property
    def label(self) -> str:
        return self.name.capitalize()


class IndicatorKind(str, Enum):
    DISCORD_WEBHOOK = "discord_webhook"
    DISCORD_WEBHOOK_REFERENCE = "discord_webhook_reference"
    TELEGRAM_BOT_TOKEN = "telegram_bot_token"
    TELEGRAM_API = "telegram_api"
    URL = "url"
    DOMAIN = "domain"
    IP_ADDRESS = "ip_address"
    BASE64_TEXT = "base64_text"
    BASE64_EXECUTABLE = "base64_executable"
    YARA_MATCH = "yara_match"

    @property
    def label(self) -> str:
        return _KIND_LABELS[self]


_KIND_LABELS = {
    IndicatorKind.DISCORD_WEBHOOK: "Discord webhook",
    IndicatorKind.DISCORD_WEBHOOK_REFERENCE: "Discord webhook endpoint",
    IndicatorKind.TELEGRAM_BOT_TOKEN: "Telegram bot token",
    IndicatorKind.TELEGRAM_API: "Telegram API",
    IndicatorKind.URL: "URL",
    IndicatorKind.DOMAIN: "Domain",
    IndicatorKind.IP_ADDRESS: "IP address",
    IndicatorKind.BASE64_TEXT: "Base64 text",
    IndicatorKind.BASE64_EXECUTABLE: "Base64 executable",
    IndicatorKind.YARA_MATCH: "YARA rule",
}


@dataclass(frozen=True)
class RawIndicator:
    """A detector hit, before masking, classification and de-duplication."""

    kind: IndicatorKind
    value: str = field(repr=False)
    offset: int
    source: str


@dataclass
class Finding:
    """A classified indicator. `secret_value` must never be displayed or exported."""

    kind: IndicatorKind
    display_value: str
    severity: Severity
    reason: str
    secret_value: str = field(repr=False)
    count: int = 0
    offsets: list[int] = field(default_factory=list)
    sources: list[str] = field(default_factory=list)


@dataclass(frozen=True)
class FileHashes:
    md5: str
    sha1: str
    sha256: str


@dataclass
class FileReport:
    name: str
    path: str
    analyzed_at: datetime
    size: int | None = None
    hashes: FileHashes | None = None
    findings: list[Finding] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    error: str | None = None

    @property
    def highest_severity(self) -> Severity | None:
        return max((f.severity for f in self.findings), default=None)


class AnalysisCancelled(Exception):
    """Raised inside the engine when the user cancels an analysis."""


CancelCheck = Callable[[], None]
"""Raises AnalysisCancelled when the current analysis should stop."""


def never_cancel() -> None:
    return None
