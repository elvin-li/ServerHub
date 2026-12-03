"""R4: a failed send's text is redacted before it is cut to 200 characters.

``exc_detail(e)`` capped the exception text at 200 characters inside the
sender, and ``_send_via`` redacted afterwards.  When the cut fell inside a
secret (a long webhook path behind a long exception prefix) the full-fragment
match failed and the leading part of the token reached POST /api/alerts/test
and serverhub.err.log.  The transport and DNS step are stubbed: no network.
"""
from __future__ import annotations

import http.client
import unittest
from unittest import mock

from hub import notify_channels as nc

SECRET_PATH = "/api/webhooks/4242/" + "Zq9" * 30  # 109 characters
HOOK = "https://discord.com" + SECRET_PATH


def _invalid_url_with_long_prefix(req, *_a, **_k):
    # Long enough that a 200-character cut lands in the middle of the path.
    raise http.client.InvalidURL("x" * 150 + f" {req.selector!r}")


class RedactBeforeCap(unittest.TestCase):
    def setUp(self):
        for patcher in (
            mock.patch.object(nc, "notify_connect_peer", return_value="192.0.2.1"),
            mock.patch.object(nc, "is_allowed_webhook_url", return_value=True),
            mock.patch.object(nc, "_open_request", side_effect=_invalid_url_with_long_prefix),
        ):
            patcher.start()
            self.addCleanup(patcher.stop)

    def _send(self):
        return nc._send_via(nc._send_discord, {"id": "d", "type": "discord"},
                            {"webhook_url": HOOK}, "T", "M", level="down", event="problem")

    def test_a_cut_inside_the_webhook_path_leaks_no_part_of_it(self):
        res = self._send()
        self.assertFalse(res["ok"])
        self.assertNotIn("Zq9Zq9", res["message"])
        self.assertNotIn("/api/webhooks/4242/", res["message"])
        self.assertLessEqual(len(res["message"]), 200)

    def test_the_logged_line_leaks_no_part_of_it_either(self):
        with mock.patch.object(nc, "_raw_notify_cfg",
                               return_value={"channels": [{"id": "d", "type": "discord",
                                                           "enabled": True}]}), \
                mock.patch.object(nc, "channel_secrets", return_value={"webhook_url": HOOK}), \
                self.assertLogs(nc._log, level="WARNING") as logs:
            nc.dispatch("T", "M", level="down", channel_id="d")
        self.assertTrue(logs.output)
        self.assertFalse([line for line in logs.output if "Zq9Zq9" in line], logs.output)


class RedactTrailingPrefix(unittest.TestCase):
    """A text that already arrives cut (an HTTP body read capped at 200 bytes)."""

    def test_a_trailing_secret_prefix_is_dropped(self):
        cut = "error near " + SECRET_PATH[:40]
        out = nc._redact(cut, {"webhook_url": HOOK})
        self.assertNotIn(SECRET_PATH[:40], out)
        self.assertNotIn("Zq9Zq9", out)
        self.assertTrue(out.startswith("error near "))

    def test_a_short_common_tail_is_kept(self):
        # Fewer than 8 characters of overlap is ordinary text, not a secret.
        out = nc._redact("see /api/", {"webhook_url": HOOK})
        self.assertEqual(out, "see /api/")


if __name__ == "__main__":
    unittest.main()
