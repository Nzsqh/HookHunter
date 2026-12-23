from __future__ import annotations

import threading
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from hookhunter.network.discord import DeletionStatus, Webhook, delete_webhook
from tests.conftest import WEBHOOK_ID, WEBHOOK_TOKEN, WEBHOOK_URL


class _Server(HTTPServer):
    response_code = 204
    received: list[tuple[str, str]]


class _Handler(BaseHTTPRequestHandler):
    server: _Server

    def do_DELETE(self) -> None:
        self.server.received.append((self.command, self.path))
        self.send_response(self.server.response_code)
        if self.server.response_code == 302:
            self.send_header("Location", "/elsewhere")
        self.end_headers()

    do_GET = do_DELETE

    def log_message(self, *_args: object) -> None:
        return None


@pytest.fixture
def server(monkeypatch: pytest.MonkeyPatch) -> Iterator[_Server]:
    monkeypatch.setenv("no_proxy", "127.0.0.1")
    instance = _Server(("127.0.0.1", 0), _Handler)
    instance.received = []
    thread = threading.Thread(target=instance.serve_forever, daemon=True)
    thread.start()
    yield instance
    instance.shutdown()
    instance.server_close()
    thread.join()


@pytest.mark.parametrize(
    ("code", "status"),
    [
        (204, DeletionStatus.DELETED),
        (401, DeletionStatus.FORBIDDEN),
        (403, DeletionStatus.FORBIDDEN),
        (404, DeletionStatus.NOT_FOUND),
        (429, DeletionStatus.RATE_LIMITED),
        (500, DeletionStatus.UNEXPECTED),
        (302, DeletionStatus.UNEXPECTED),
    ],
)
def test_deletion_sends_exactly_one_request(
    server: _Server, code: int, status: DeletionStatus
) -> None:
    server.response_code = code
    base = f"http://127.0.0.1:{server.server_port}"
    assert delete_webhook(Webhook.parse(WEBHOOK_URL), base) is status
    assert server.received == [("DELETE", f"/webhooks/{WEBHOOK_ID}/{WEBHOOK_TOKEN}")]


def test_unreachable_server(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("no_proxy", "127.0.0.1")
    webhook = Webhook.parse(WEBHOOK_URL)
    assert delete_webhook(webhook, "http://127.0.0.1:1") is DeletionStatus.NETWORK_ERROR


@pytest.mark.parametrize(
    "url", ["https://example.com", WEBHOOK_URL + "/../x", "https://discord.com/api/webhooks/1/a"]
)
def test_invalid_webhooks_are_rejected(url: str) -> None:
    with pytest.raises(ValueError):
        Webhook.parse(url)
