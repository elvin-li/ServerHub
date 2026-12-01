"""TOTP guessing is capped per account, not only per client address.

With the password known, an attacker can mint pending tokens at will and
spread second-factor guesses across many source addresses; the per-client
bucket alone then never fills.
"""
from __future__ import annotations

import itertools
import time
import unittest
from unittest import mock

from hub import auth, totp
from tests.test_twofa_login import _AppSandbox


class TotpAccountRateLimitTests(_AppSandbox, unittest.TestCase):
    def _rotating_clients(self):
        counter = itertools.count()
        return mock.patch(
            "hub.auth.request_client_id",
            side_effect=lambda _req: f"198.51.100.{next(counter) % 250 + 1}",
        )

    def test_guesses_from_many_addresses_hit_the_account_bucket(self):
        secret, _codes = self.enable_twofa()
        with self._rotating_clients():
            pending = self.login().json()["pending"]
            for _ in range(5):
                r = self.client.post(
                    "/api/auth/totp/verify", json={"pending": pending, "code": "000000"}
                )
                self.assertEqual(r.status_code, 401, r.text)
            good = totp.totp_at(secret, int(time.time()))
            r = self.client.post(
                "/api/auth/totp/verify", json={"pending": pending, "code": good}
            )
        self.assertEqual(r.status_code, 429, r.text)
        self.assertEqual(r.json()["detail"]["code"], "auth.rate_limited")

    def test_success_clears_the_account_bucket(self):
        secret, _codes = self.enable_twofa()
        pending = self.login().json()["pending"]
        for _ in range(2):
            self.client.post(
                "/api/auth/totp/verify", json={"pending": pending, "code": "000000"}
            )
        good = totp.totp_at(secret, int(time.time()))
        r = self.client.post(
            "/api/auth/totp/verify", json={"pending": pending, "code": good}
        )
        self.assertEqual(r.status_code, 200, r.text)
        self.assertNotIn("totp-account:admin", auth._login_attempts)


if __name__ == "__main__":
    unittest.main()
