"""settings.ollama.url never keeps or echoes URL userinfo.

``validate_settings_url`` accepted ``http://user:pw@127.0.0.1:11434`` as is,
and GET /api/settings echoed the stored value, password included, to every
member who opened the Settings page.  The userinfo does nothing: urllib does
not turn it into an Authorization header (Ollama has no basic auth anyway),
and the pinned opener dials the hostname, so the daemon answers the same with
or without it.  Refusing it would block every Settings save while such a URL
is stored (the form always sends ``ollama.url``), so the userinfo is dropped
on write and on the echo instead; the host, port and path are kept.
"""
from __future__ import annotations

import sys
import unittest
from pathlib import Path
from unittest import mock

from fastapi import HTTPException

BASE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE))

from hub import ollama_svc  # noqa: E402
from hub.routers import settings_api  # noqa: E402


class ValidateTests(unittest.TestCase):
    def test_userinfo_is_dropped(self):
        for raw, want in (
            ("http://user:pw@127.0.0.1:11434", "http://127.0.0.1:11434"),
            ("http://user@127.0.0.1:11434/", "http://127.0.0.1:11434"),
            ("http://:pw@[::1]:11434", "http://[::1]:11434"),
            ("https://a:b@nas.local:443/ollama", "https://nas.local:443/ollama"),
            ("http://a@b@127.0.0.1:11434", "http://127.0.0.1:11434"),
        ):
            with self.subTest(raw=raw):
                self.assertEqual(ollama_svc.validate_settings_url(raw), want)

    def test_plain_urls_unchanged(self):
        for raw in ("http://127.0.0.1:11434", "http://nas.local:11434/x"):
            self.assertEqual(ollama_svc.validate_settings_url(raw), raw)

    def test_public_host_behind_userinfo_is_still_refused(self):
        with self.assertRaises(HTTPException) as raised:
            ollama_svc.validate_settings_url("http://127.0.0.1@example.com:11434")
        self.assertEqual(raised.exception.detail["code"], "ollama.bad_url")


class EchoTests(unittest.TestCase):
    def test_get_settings_does_not_echo_a_stored_password(self):
        stored = {"settings": {"ollama": {"url": "http://user:s3cret@127.0.0.1:11434"}}}
        with mock.patch.object(settings_api, "cfg", return_value=stored):
            body = settings_api._public_settings()
        self.assertEqual(body["ollama"]["url"], "http://127.0.0.1:11434")
        self.assertNotIn("s3cret", repr(body))


if __name__ == "__main__":
    unittest.main()
