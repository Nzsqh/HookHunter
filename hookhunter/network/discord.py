"""Deletion of a Discord webhook. This is the only module that uses the network."""

from __future__ import annotations

import http.client
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from enum import Enum
from typing import Any

from hookhunter import PROJECT_URL, __version__
from hookhunter.core.patterns import DISCORD_WEBHOOK

API_BASE = "https://discord.com/api/v10"
TIMEOUT_SECONDS = 15


class DeletionStatus(Enum):
    DELETED = "The webhook was deleted."
    NOT_FOUND = "Discord does not recognise this webhook. It may already have been deleted."
    FORBIDDEN = "Discord refused the request. The token is not valid for this webhook."
    RATE_LIMITED = "Discord is limiting requests. Wait a moment and try again."
    NETWORK_ERROR = "Discord could not be reached. The state of the webhook is unknown."
    UNEXPECTED = "Discord returned an unexpected response. The state of the webhook is unknown."


@dataclass(frozen=True)
class Webhook:
    webhook_id: str
    token: str = field(repr=False)

    @classmethod
    def parse(cls, url: str) -> Webhook:
        match = DISCORD_WEBHOOK.fullmatch(url)
        if match is None:
            raise ValueError("Not a complete Discord webhook URL")
        return cls(match["id"], match["token"])


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args: Any, **kwargs: Any) -> None:
        return None


def _status_from_code(code: int) -> DeletionStatus:
    return {
        204: DeletionStatus.DELETED,
        401: DeletionStatus.FORBIDDEN,
        403: DeletionStatus.FORBIDDEN,
        404: DeletionStatus.NOT_FOUND,
        429: DeletionStatus.RATE_LIMITED,
    }.get(code, DeletionStatus.UNEXPECTED)


def delete_webhook(webhook: Webhook, api_base: str = API_BASE) -> DeletionStatus:
    """Send one DELETE request. The caller must have obtained explicit confirmation.

    The host always comes from `api_base`, never from the analysed file.
    """
    request = urllib.request.Request(
        f"{api_base}/webhooks/{webhook.webhook_id}/{webhook.token}",
        method="DELETE",
        headers={"User-Agent": f"DiscordBot ({PROJECT_URL}, {__version__})"},
    )
    opener = urllib.request.build_opener(_NoRedirect)
    try:
        with opener.open(request, timeout=TIMEOUT_SECONDS) as response:
            return _status_from_code(response.status)
    except urllib.error.HTTPError as exc:
        with exc:
            return _status_from_code(exc.code)
    except (OSError, http.client.HTTPException):
        return DeletionStatus.NETWORK_ERROR
