from __future__ import annotations

import base64

import pytest

from hookhunter.core.classifier import classify
from hookhunter.core.detectors import find_indicators
from hookhunter.core.encoded import find_base64
from hookhunter.core.models import IndicatorKind, Severity
from tests.conftest import TELEGRAM_TOKEN, WEBHOOK_TOKEN, WEBHOOK_URL


def _values(text: str, kind: IndicatorKind) -> list[str]:
    return [value for found, value, _ in find_indicators(text) if found is kind]


@pytest.mark.parametrize(
    "variant",
    [
        WEBHOOK_URL,
        WEBHOOK_URL.replace("discord.com", "discordapp.com"),
        WEBHOOK_URL.replace("discord.com", "canary.discord.com"),
        WEBHOOK_URL.replace("/api/", "/api/v10/"),
        WEBHOOK_URL.replace("https://", ""),
        WEBHOOK_URL + "https://next.example.com",
    ],
)
def test_discord_webhook_variants_are_normalised(variant: str) -> None:
    assert _values(f'x = "{variant}"', IndicatorKind.DISCORD_WEBHOOK) == [WEBHOOK_URL]
    assert not _values(variant, IndicatorKind.DISCORD_WEBHOOK_REFERENCE)


def test_incomplete_webhook_is_only_a_reference() -> None:
    text = "https://discord.com/api/webhooks/{id}/{token}"
    assert not _values(text, IndicatorKind.DISCORD_WEBHOOK)
    assert len(_values(text, IndicatorKind.DISCORD_WEBHOOK_REFERENCE)) == 1


def test_lookalike_host_is_not_a_webhook_with_its_real_host() -> None:
    text = f"https://api.telegram.org.example.com/bot{TELEGRAM_TOKEN}"
    assert not _values(text, IndicatorKind.TELEGRAM_API)


def test_telegram_token_and_api() -> None:
    text = f"https://api.telegram.org/bot{TELEGRAM_TOKEN}/sendDocument"
    assert _values(text, IndicatorKind.TELEGRAM_BOT_TOKEN) == [TELEGRAM_TOKEN]
    assert _values(text, IndicatorKind.TELEGRAM_API) == ["api.telegram.org"]
    assert _values(f"token={TELEGRAM_TOKEN}", IndicatorKind.TELEGRAM_BOT_TOKEN) == [TELEGRAM_TOKEN]
    assert not _values("12345678:short", IndicatorKind.TELEGRAM_BOT_TOKEN)


def test_url_punctuation() -> None:
    assert _values("(see https://a.example.com/x_(1)).", IndicatorKind.URL) == [
        "https://a.example.com/x_(1)"
    ]
    assert _values("http://ocsp.digicert.com0C", IndicatorKind.URL) == ["http://ocsp.digicert.com"]
    assert not _values("https://[broken", IndicatorKind.URL)


@pytest.mark.parametrize("text", ["evil-panel.top", "cdn.evil-panel.top", "host: evil.example.ru"])
def test_domains(text: str) -> None:
    assert len(_values(text, IndicatorKind.DOMAIN)) == 1


@pytest.mark.parametrize(
    "text",
    ["kernel32.dll", "main.py", "System.Net", "java.net", "user@mail.com", "archive.zip",
     "document.is", "/usr/lib/foo.so", "f8.fi"],
)
def test_names_that_are_not_domains(text: str) -> None:
    assert not _values(text, IndicatorKind.DOMAIN)


def test_ip_addresses() -> None:
    assert _values("8.8.8.8", IndicatorKind.IP_ADDRESS) == ["8.8.8.8"]
    assert _values("8.8.4.4:4444", IndicatorKind.IP_ADDRESS) == ["8.8.4.4:4444"]
    assert _values("2606:4700:4700::1111", IndicatorKind.IP_ADDRESS) == ["2606:4700:4700::1111"]


@pytest.mark.parametrize("text", ["999.1.1.1", "Version=4.0.1.2", "6.0.0.0", "1.2.3.4.5", "a::b"])
def test_values_that_are_not_ip_addresses(text: str) -> None:
    assert not _values(text, IndicatorKind.IP_ADDRESS)


@pytest.mark.parametrize("encoding", ["utf-8", "utf-16-le"])
@pytest.mark.parametrize("encode", [base64.b64encode, base64.urlsafe_b64encode])
@pytest.mark.parametrize("strip", [True, False])
def test_base64_text(encoding: str, encode, strip: bool) -> None:  # type: ignore[no-untyped-def]
    encoded = encode("connect to https://a.example.com/?>".encode(encoding)).decode()
    encoded = encoded.rstrip("=") if strip else encoded
    assert [b.text for b in find_base64(f'"{encoded}"')] == ["connect to https://a.example.com/?>"]


def test_base64_ignores_ordinary_text_and_detects_pe() -> None:
    text = "ThisIsAnOrdinaryIdentifierName /usr/local/share/applications " + "ab12" * 16
    assert not list(find_base64(text))
    header = bytearray(b"MZ" + b"\x00" * 0x80)
    header[0x3C] = 0x40
    header[0x40:0x44] = b"PE\x00\x00"
    blobs = list(find_base64(base64.b64encode(header).decode()))
    assert [blob.is_executable for blob in blobs] == [True]
    assert not list(find_base64(base64.b64encode(b"MZ" + bytes(100)).decode()))


@pytest.mark.parametrize(
    ("kind", "value", "expected"),
    [
        (IndicatorKind.DISCORD_WEBHOOK, WEBHOOK_URL, Severity.HIGH),
        (IndicatorKind.URL, "https://pastebin.com/raw/x", Severity.MEDIUM),
        (IndicatorKind.URL, "http://8.8.8.8/x", Severity.MEDIUM),
        (IndicatorKind.URL, "http://192.168.1.1/x", Severity.INFO),
        (IndicatorKind.URL, "http://www.w3.org/2001/XMLSchema", Severity.INFO),
        (IndicatorKind.URL, "https://notpastebin.com/", Severity.LOW),
        (IndicatorKind.DOMAIN, "example.com", Severity.LOW),
        (IndicatorKind.IP_ADDRESS, "8.8.8.8:80", Severity.LOW),
        (IndicatorKind.IP_ADDRESS, "2606:4700:4700::1111", Severity.LOW),
        (IndicatorKind.IP_ADDRESS, "127.0.0.1", Severity.INFO),
    ],
)
def test_classification(kind: IndicatorKind, value: str, expected: Severity) -> None:
    assert classify(kind, value)[0] is expected


def test_base64_raises_severity() -> None:
    assert classify(IndicatorKind.DOMAIN, "example.com", True)[0] is Severity.MEDIUM


def test_webhook_repr_does_not_leak() -> None:
    from hookhunter.network.discord import Webhook

    assert WEBHOOK_TOKEN not in repr(Webhook.parse(WEBHOOK_URL))
