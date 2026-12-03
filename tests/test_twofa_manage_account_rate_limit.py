"""L25 S16: TOTP management code guesses are capped per account too.

``/api/auth/totp/disable`` and ``/api/auth/totp/recovery`` take a code checked
against the account's real secret.  They only spent the per-client bucket, so
a stolen session cookie used from many source addresses (a trusted proxy
reports each one as its own client) could guess codes without limit, then
strip 2FA or mint fresh recovery codes.  They now share the sign-in step's
``totp-account:<user>`` bucket, as /verify already does (L05 S3).
"""
from __future__ import annotations

import itertools
import time
import unittest
from unittest import mock

from hub import auth, totp, twofa_svc
from tests.test_twofa_login import _AppSandbox


class TotpManageAccountRateLimitTests(_AppSandbox, unittest.TestCase):
    def _rotating_clients(self):
        counter = itertools.count()
        return mock.patch(
            "hub.auth.request_client_id",
            side_effect=lambda _req: f"198.51.100.{next(counter) % 250 + 1}",
        )

    def _signed_in_with_twofa(self):
        self.assertEqual(self.login().status_code, 200)
        secret, _codes = self.enable_twofa()
        return secret

    def _guess_then_good(self, route, secret):
        with self._rotating_clients():
            for _ in range(5):
                r = self.client.post(route, json={"code": "000000"})
                self.assertEqual(r.status_code, 401, r.text)
            good = totp.totp_at(secret, int(time.time()))
            return self.client.post(route, json={"code": good})

    def test_disable_guesses_from_many_addresses_hit_the_account_bucket(self):
        secret = self._signed_in_with_twofa()
        r = self._guess_then_good("/api/auth/totp/disable", secret)
        self.assertEqual(r.status_code, 429, r.text)
        self.assertEqual(r.json()["detail"]["code"], "auth.rate_limited")
        self.assertTrue(twofa_svc.enabled("admin"))

    def test_recovery_guesses_from_many_addresses_hit_the_account_bucket(self):
        secret = self._signed_in_with_twofa()
        r = self._guess_then_good("/api/auth/totp/recovery", secret)
        self.assertEqual(r.status_code, 429, r.text)
        self.assertEqual(r.json()["detail"]["code"], "auth.rate_limited")

    def test_good_code_still_works_and_clears_the_account_bucket(self):
        secret = self._signed_in_with_twofa()
        self.client.post("/api/auth/totp/recovery", json={"code": "000000"})
        good = totp.totp_at(secret, int(time.time()))
        r = self.client.post("/api/auth/totp/recovery", json={"code": good})
        self.assertEqual(r.status_code, 200, r.text)
        self.assertNotIn("totp-account:admin", auth._login_attempts)


if __name__ == "__main__":
    unittest.main()
