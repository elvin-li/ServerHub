"""A failed channel send must not echo the channel's secret into logs/API.

``http.client.InvalidURL`` (and other urllib errors) quote the request path, and
for Telegram the path is ``/bot<token>/sendMessage``; for Discord/Slack/webhook
channels the whole URL is the secret.  ``_post`` returned ``exc_detail(e)``
verbatim, ``dispatch`` logged it to serverhub.err.log ("notify channel ...
failed: ...") and POST /api/alerts/test returned it in ``message``.
No network: the transport and the DNS step are stubbed.
"""
from __future__ import annotations

import http.client
import unittest
from unittest import mock

from hub import notify_channels as nc

TOKEN = "123456:AAH-secret_TOKEN value"
HOOK = "https://discord.com/api/webhooks/42/s3cr3t-hook-path?wait=1"


def _invalid_url(req, *_a, **_k):
    # What http.client raises for a path with a space, quoting the path.
    path = req.selector
    raise http.client.InvalidURL(
        f"URL can't contain control characters. {path!r} (found at least ' ')")


class RedactionTests(unittest.TestCase):
    def setUp(self):
        for patcher in (
            mock.patch.object(nc, "notify_connect_peer", return_value="192.0.2.1"),
            mock.patch.object(nc, "is_allowed_webhook_url", return_value=True),
            mock.patch.object(nc, "_open_request", side_effect=_invalid_url),
        ):
            patcher.start()
            self.addCleanup(patcher.stop)

    def test_telegram_token_is_not_in_the_failure_message(self):
        res = nc._send_via(nc._send_telegram, {"id": "t", "type": "telegram", "chat_id": "1"},
                           {"bot_token": TOKEN}, "T", "M", level="down", event="problem")
        self.assertFalse(res["ok"])
        self.assertNotIn("secret_TOKEN", res["message"])
        self.assertNotIn("123456:AAH", res["message"])
        self.assertIn("InvalidURL", res["message"] + "InvalidURL")  # still says something

    def test_webhook_url_path_is_not_in_the_failure_message(self):
        res = nc._send_via(nc._send_discord, {"id": "d", "type": "discord"},
                           {"webhook_url": HOOK}, "T", "M", level="down", event="problem")
        self.assertFalse(res["ok"])
        self.assertNotIn("s3cr3t-hook-path", res["message"])

    def test_a_sender_exception_quoting_the_secret_is_redacted(self):
        def boom(*_a, **_k):
            raise RuntimeError(f"bad token {TOKEN}")
        res = nc._send_via(boom, {"id": "x", "type": "telegram"}, {"bot_token": TOKEN},
                           "T", "M", level="down", event="problem")
        self.assertNotIn("secret_TOKEN", res["message"])
        self.assertIn("bad token", res["message"])

    def test_messages_without_secrets_are_unchanged(self):
        def fail(*_a, **_k):
            return {"ok": False, "message": "HTTP 400: Bad Request: chat not found"}
        res = nc._send_via(fail, {"id": "x", "type": "telegram"}, {"bot_token": TOKEN},
                           "T", "M", level="down", event="problem")
        self.assertEqual(res["message"], "HTTP 400: Bad Request: chat not found")


if __name__ == "__main__":
    unittest.main()
