from __future__ import annotations

import ipaddress

from hookhunter.core.detectors import split_host
from hookhunter.core.domains import is_common_infrastructure, notable_service
from hookhunter.core.models import IndicatorKind, Severity

Classification = tuple[Severity, str]

_FIXED: dict[IndicatorKind, Classification] = {
    IndicatorKind.DISCORD_WEBHOOK: (
        Severity.HIGH,
        "Complete webhook URL with its token, a common exfiltration channel",
    ),
    IndicatorKind.DISCORD_WEBHOOK_REFERENCE: (
        Severity.MEDIUM,
        "Webhook endpoint without a complete token; it may be assembled at run time",
    ),
    IndicatorKind.TELEGRAM_BOT_TOKEN: (
        Severity.HIGH,
        "String in the Telegram bot token format, a common exfiltration channel",
    ),
    IndicatorKind.TELEGRAM_API: (Severity.MEDIUM, "Reference to the Telegram Bot API host"),
    IndicatorKind.BASE64_TEXT: (Severity.INFO, "Base64 string that decodes to readable text"),
    IndicatorKind.BASE64_EXECUTABLE: (
        Severity.HIGH,
        "Base64 string that decodes to a Windows executable",
    ),
}


def _classify_ip(value: str) -> Classification:
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        address = ipaddress.ip_address(value.rpartition(":")[0])
    if address.is_global and not address.is_multicast:
        return Severity.LOW, "Public IP address"
    return Severity.INFO, "Private, local or reserved IP address"


def _classify_host(host: str, what: str) -> Classification:
    service = notable_service(host)
    if service:
        return Severity.MEDIUM, service
    if is_common_infrastructure(host):
        return Severity.INFO, "Common infrastructure such as XML schemas or certificates"
    return Severity.LOW, f"{what} without a specific known association"


def _classify_url(url: str) -> Classification:
    host = split_host(url) or ""
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        if host == "localhost":
            return Severity.INFO, "URL pointing to the local machine"
        return _classify_host(host, "URL")
    if address.is_global:
        return Severity.MEDIUM, "URL that uses a public IP address instead of a host name"
    return Severity.INFO, "URL pointing to a private, local or reserved address"


def classify(kind: IndicatorKind, value: str, hidden_in_base64: bool = False) -> Classification:
    """Return a severity and the reason for it. Severity is a triage aid, not a verdict."""
    if kind in _FIXED:
        severity, reason = _FIXED[kind]
    elif kind is IndicatorKind.URL:
        severity, reason = _classify_url(value)
    elif kind is IndicatorKind.DOMAIN:
        severity, reason = _classify_host(value, "Domain")
    elif kind is IndicatorKind.IP_ADDRESS:
        severity, reason = _classify_ip(value)
    else:
        raise ValueError(f"No classification rule for {kind.value}")

    if hidden_in_base64 and kind is not IndicatorKind.BASE64_TEXT:
        if severity in (Severity.LOW, Severity.MEDIUM):
            severity = Severity(severity + 1)
        reason += "; found inside a Base64 string"
    return severity, reason
