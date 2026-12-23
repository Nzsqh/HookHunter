from __future__ import annotations

import ipaddress
import re
from collections.abc import Iterator
from urllib.parse import urlsplit

from hookhunter.core import patterns
from hookhunter.core.domains import is_ambiguous_name, is_plausible_domain
from hookhunter.core.models import CancelCheck, IndicatorKind, never_cancel
from hookhunter.core.scanning import iter_matches

Hit = tuple[IndicatorKind, str, int]

_TELEGRAM_HOST = "api.telegram.org"
_VERSION_PREFIX = re.compile(r"(?:version|ver|v)[\s\"'=:,]{0,4}$", re.IGNORECASE)


# In signed binaries, a certificate URL is directly followed by the next DER header, which
# starts with 0x30 ("0").
_DER_SUFFIX = re.compile(r"(?<=\.[a-z]{3})0[^/]{0,2}$")


def split_host(url: str) -> str | None:
    """Return the host of a URL, or None when the URL is malformed."""
    try:
        parts = urlsplit(url)
        _ = parts.port
        host = parts.hostname
    except ValueError:
        return None
    return host.rstrip(".") if host else None


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return False
    return True


def _clean_url(url: str) -> str:
    url = _DER_SUFFIX.sub("", url).rstrip(".,;:!*")
    for opening, closing in (("(", ")"), ("[", "]")):
        while url.endswith(closing) and url.count(closing) > url.count(opening):
            url = url[:-1].rstrip(".,;:!*")
    return url


def _find_discord(text: str, check: CancelCheck) -> Iterator[Hit]:
    complete: set[int] = set()
    for match in iter_matches(patterns.DISCORD_WEBHOOK, text, check):
        complete.add(match.start())
        value = f"https://discord.com/api/webhooks/{match['id']}/{match['token']}"
        yield IndicatorKind.DISCORD_WEBHOOK, value, match.start()
    for match in iter_matches(patterns.DISCORD_WEBHOOK_REFERENCE, text, check):
        if match.start() not in complete:
            yield IndicatorKind.DISCORD_WEBHOOK_REFERENCE, match.group().lower(), match.start()


def _find_telegram(text: str, check: CancelCheck) -> Iterator[Hit]:
    for match in iter_matches(patterns.TELEGRAM_API, text, check):
        yield IndicatorKind.TELEGRAM_API, _TELEGRAM_HOST, match.start()
    for match in iter_matches(patterns.TELEGRAM_TOKEN, text, check):
        yield IndicatorKind.TELEGRAM_BOT_TOKEN, match.group(), match.start()


def _find_urls(text: str, check: CancelCheck, already_reported: set[int]) -> Iterator[Hit]:
    for match in iter_matches(patterns.URL, text, check):
        if match.start() in already_reported:
            continue
        url = _clean_url(match.group())
        host = split_host(url)
        if not host:
            continue
        if _is_ip(host) or host == "localhost":
            yield IndicatorKind.URL, url, match.start()
        elif "." in host:
            yield IndicatorKind.URL, url, match.start()
            if _is_reportable_domain(host):
                yield IndicatorKind.DOMAIN, host, match.start()


def _is_reportable_domain(host: str) -> bool:
    return host != _TELEGRAM_HOST and is_plausible_domain(host)


def _find_domains(text: str, check: CancelCheck) -> Iterator[Hit]:
    for match in iter_matches(patterns.DOMAIN, text, check):
        host = match.group()
        if _is_reportable_domain(host) and not is_ambiguous_name(host):
            yield IndicatorKind.DOMAIN, host, match.start()


def _find_ips(text: str, check: CancelCheck) -> Iterator[Hit]:
    for match in iter_matches(patterns.IPV4, text, check):
        try:
            address = ipaddress.IPv4Address(match["ip"])
        except ValueError:
            continue
        port = match["port"]
        # Version numbers share the dotted-quad format; x.y.0.0 is almost always one.
        if not port and (
            match["ip"].endswith(".0.0")
            or _VERSION_PREFIX.search(text, max(0, match.start() - 16), match.start())
        ):
            continue
        valid_port = port is not None and 0 < int(port) <= 65535
        value = f"{address}:{int(port)}" if valid_port else str(address)
        yield IndicatorKind.IP_ADDRESS, value, match.start()

    for match in iter_matches(patterns.IPV6, text, check):
        candidate = match.group()
        if sum(1 for group in candidate.split(":") if group) < 3:
            continue
        try:
            yield (
                IndicatorKind.IP_ADDRESS,
                str(ipaddress.IPv6Address(candidate)),
                match.start(),
            )
        except ValueError:
            continue


def find_indicators(text: str, check_cancel: CancelCheck = never_cancel) -> Iterator[Hit]:
    """Yield (kind, value, position) for each network indicator in `text`."""
    webhook_positions: set[int] = set()
    for hit in _find_discord(text, check_cancel):
        webhook_positions.add(hit[2])
        yield hit
    yield from _find_telegram(text, check_cancel)
    yield from _find_urls(text, check_cancel, webhook_positions)
    yield from _find_domains(text, check_cancel)
    yield from _find_ips(text, check_cancel)
