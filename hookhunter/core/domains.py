"""Reference data used to filter and classify host names."""

from __future__ import annotations

# Bare host names are only reported for these suffixes. Accepting every registered TLD
# would turn file names and code identifiers (main.py, libc.so, setup.zip) into domains.
KNOWN_TLDS = frozenset(
    """
    com net org info biz io co me xyz top site online shop store club live pro
    ru su cn tk ml ga cf gq pw cc ws ly gg gl to tv fm im is in it eu us uk de fr
    es nl be ch at pl cz ro ua by kz br ar mx jp kr tw hk vn id ir tr gr pt se
    no fi dk ie ca au nz za icu vip fun space website tech link click host press
    cloud dev ai app buzz cyou monster quest rest bar lol wtf life world today
    agency digital network systems email news blog wiki onion
    """.split()
)

# First labels that indicate a code namespace or a file name.
NAMESPACE_LABELS = frozenset(
    """
    com org net java javax io system microsoft windows android kotlin self this
    window document console process module exports math json string array object os sys
    """.split()
)

# Infrastructure found in almost every signed or managed binary.
COMMON_INFRASTRUCTURE = (
    "w3.org",
    "xmlsoap.org",
    "openxmlformats.org",
    "schemas.microsoft.com",
    "go.microsoft.com",
    "crl.microsoft.com",
    "digicert.com",
    "verisign.com",
    "symcb.com",
    "symcd.com",
    "thawte.com",
    "globalsign.com",
    "globalsign.net",
    "sectigo.com",
    "comodoca.com",
    "usertrust.com",
    "entrust.net",
    "godaddy.com",
    "letsencrypt.org",
    "python.org",
    "openssl.org",
)

# Legitimate services that malware often uses to host payloads, exfiltrate files or
# profile the victim. Their presence is a reason to look closer, not a verdict.
NOTABLE_SERVICES: dict[str, str] = {
    "api.telegram.org": "Request to the Telegram Bot API",
    "pastebin.com": "Text-sharing service often used to host configuration or payloads",
    "paste.ee": "Text-sharing service often used to host configuration or payloads",
    "rentry.co": "Text-sharing service often used to host configuration or payloads",
    "hastebin.com": "Text-sharing service often used to host configuration or payloads",
    "raw.githubusercontent.com": "Raw file host often used to deliver payloads",
    "cdn.discordapp.com": "File host often used to deliver payloads",
    "transfer.sh": "File-sharing service often used for exfiltration",
    "gofile.io": "File-sharing service often used for exfiltration",
    "file.io": "File-sharing service often used for exfiltration",
    "catbox.moe": "File-sharing service often used for exfiltration",
    "anonfiles.com": "File-sharing service often used for exfiltration",
    "ngrok.io": "Tunnelling service that hides the real destination",
    "ngrok-free.app": "Tunnelling service that hides the real destination",
    "trycloudflare.com": "Tunnelling service that hides the real destination",
    "ipify.org": "IP lookup service often used to profile a victim",
    "ip-api.com": "IP lookup service often used to profile a victim",
    "ipinfo.io": "IP lookup service often used to profile a victim",
    "icanhazip.com": "IP lookup service often used to profile a victim",
}


def _is_under(host: str, parent: str) -> bool:
    return host == parent or host.endswith("." + parent)


def is_common_infrastructure(host: str) -> bool:
    return any(_is_under(host, parent) for parent in COMMON_INFRASTRUCTURE)


def notable_service(host: str) -> str | None:
    for parent, reason in NOTABLE_SERVICES.items():
        if _is_under(host, parent):
            return reason
    return "Tor hidden service" if host.endswith(".onion") else None


def is_plausible_domain(host: str) -> bool:
    labels = host.split(".")
    return (
        len(labels) >= 2
        and len(host) <= 253
        and labels[-1] in KNOWN_TLDS
        and labels[0] not in NAMESPACE_LABELS
        and not all(len(label) == 1 for label in labels[:-1])
        and not labels[-2].isdigit()
    )


def is_ambiguous_name(host: str) -> bool:
    """Short names such as "f8.fi" appear by chance in binary data."""
    labels = host.split(".")
    return len(labels) == 2 and len(labels[0]) < 4 and labels[1] not in {"com", "net", "org"}
