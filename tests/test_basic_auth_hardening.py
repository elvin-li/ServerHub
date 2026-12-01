"""HTTP Basic is an administrator transport: it must obey the login rate
limit and must not bypass an enabled second factor."""
from __future__ import annotations

import unittest
from unittest.mock import patch

from fastapi import HTTPException, Request
from fastapi.security import HTTPBasicCredentials

from hub import auth


def _request(client: str = "192.0.2.10") -> Request:
    return Request({
        "type": "http",
        "method": "GET",
        "path": "/api/status",
        "headers": [],
        "scheme": "http",
        "server": ("localhost", 8086),
        "client": (client, 12345),
    })


def _creds(password: str = "test-password") -> HTTPBasicCredentials:
    return HTTPBasicCredentials(username="admin", password=password)


class BasicAuthHardeningTests(unittest.TestCase):
    def setUp(self):
        auth._login_attempts.clear()
        self.addCleanup(auth._login_attempts.clear)
        patches = [
            patch("hub.auth.setup_required", return_value=False),
            patch("hub.auth.browser_authenticated", return_value=False),
            patch("hub.auth.local_client_authenticated", return_value=False),
            patch("hub.auth._auth_cfg", return_value={"username": "admin"}),
            patch("hub.auth.is_admin", return_value=True),
        ]
        for p in patches:
            p.start()
            self.addCleanup(p.stop)

    def _call(self, password: str, client: str = "192.0.2.10"):
        return auth.require_auth(_request(client), credentials=_creds(password))

    def test_basic_password_guessing_is_rate_limited(self):
        def verify(_user, password):
            return password == "right-password"

        with patch("hub.auth.verify_account_password", side_effect=verify) as checked:
            for _ in range(5):
                with self.assertRaises(HTTPException) as raised:
                    self._call("guess")
                self.assertEqual(raised.exception.status_code, 401)
            # Sixth guess: refused before any password check, even when right.
            calls_before = checked.call_count
            with self.assertRaises(HTTPException) as raised:
                self._call("right-password")
            self.assertEqual(raised.exception.status_code, 429)
            self.assertEqual(raised.exception.detail["code"], "auth.rate_limited")
            self.assertEqual(checked.call_count, calls_before)
            # Another client has its own bucket.
            self.assertTrue(self._call("right-password", client="192.0.2.11"))

    def test_successful_basic_requests_do_not_spend_the_budget(self):
        with patch("hub.auth.verify_account_password", return_value=True):
            for _ in range(20):
                self.assertTrue(self._call("right-password"))
        self.assertNotIn("192.0.2.10", auth._login_attempts)

    def test_basic_cannot_bypass_enabled_totp(self):
        with (
            patch("hub.auth.verify_account_password", return_value=True),
            patch("hub.twofa_svc.enabled", return_value=True),
        ):
            with self.assertRaises(HTTPException) as raised:
                self._call("right-password")
        self.assertEqual(raised.exception.status_code, 401)
        self.assertEqual(raised.exception.detail["code"], "auth.totp_required")

    def test_basic_still_works_without_totp(self):
        with (
            patch("hub.auth.verify_account_password", return_value=True),
            patch("hub.twofa_svc.enabled", return_value=False),
        ):
            self.assertTrue(self._call("right-password"))


if __name__ == "__main__":
    unittest.main()
