"""A start with a new token that fails must not destroy the working one.

``start_with_token`` / ``start_with_tunnel`` overwrote ``tunnel.token`` before
the bootstrap; when the new connector then died (a revoked or wrong-account
token that still looks like ``eyJ...``) the job was booted out and the only
copy of the previous token was gone, so Restart could not bring the old
tunnel back.  The previous token is now put back on a confirmed failed start
(not on an unconfirmed one, which leaves the new job loaded).

A token file that cannot be written answered ``cloudflared.no_token`` (400
"no tunnel token saved yet"), blaming the operator for a disk problem; it is
now the coded 503 ``cloudflared.token_write_failed``.

No launchctl / cloudflared runs: the bootstrap and plist writer are stubbed.
"""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from unittest import mock

from fastapi import HTTPException

from hub import cloudflared_svc

OLD = "eyJ" + "a" * 60
NEW = "eyJ" + "b" * 60


class _Sandbox(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix="cf-keep-")
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        self.state = root / "state"
        self.state.mkdir()
        self.token = self.state / "tunnel.token"
        for name, value in {
            "STATE_DIR": self.state,
            "STATE_FILE": self.state / "serverhub-state.json",
            "TOKEN_FILE": self.token,
            "LOG_FILE": self.state / "tunnel.log",
            "CF_HOME": root / "cf",
            "PLIST": root / "local.cloudflared-tunnel.plist",
        }.items():
            p = mock.patch.object(cloudflared_svc, name, value)
            p.start()
            self.addCleanup(p.stop)
        for name, kwargs in {
            "token_looks_valid": {"side_effect": lambda t: str(t).startswith("eyJ")},
            "_write_launchagent_token": {},
            "fetch_token": {"return_value": NEW},
        }.items():
            p = mock.patch.object(cloudflared_svc, name, **kwargs)
            p.start()
            self.addCleanup(p.stop)
        self.token.write_text(OLD + "\n")

    def _start(self, answer, via="token"):
        with mock.patch.object(cloudflared_svc, "_launchctl_bootstrap", return_value=answer):
            if via == "token":
                return cloudflared_svc.start_with_token(NEW)
            return cloudflared_svc.start_with_tunnel("home")


class FailedStartKeepsTheOldToken(_Sandbox):
    def test_dead_new_token_puts_the_old_one_back(self):
        for via in ("token", "tunnel"):
            self.token.write_text(OLD + "\n")
            with self.assertRaises(HTTPException) as ctx:
                self._start({"ok": False, "message": "cloudflared exited with code 1"}, via)
            self.assertEqual(ctx.exception.detail["code"], "cloudflared.start_failed")
            self.assertEqual(self.token.read_text().strip(), OLD, via)
            self.assertIn("previous token", ctx.exception.detail["params"]["error"])

    def test_invalid_new_token_puts_the_old_one_back(self):
        with self.assertRaises(HTTPException) as ctx:
            self._start({"ok": False, "message": "Provided Tunnel token is not valid."})
        self.assertEqual(ctx.exception.detail["code"], "cloudflared.invalid_token")
        self.assertEqual(self.token.read_text().strip(), OLD)

    def test_unconfirmed_start_keeps_the_new_token(self):
        with self.assertRaises(HTTPException) as ctx:
            self._start({"ok": False, "unconfirmed": True, "message": "no answer"})
        self.assertEqual(ctx.exception.detail["code"], "cloudflared.start_unconfirmed")
        self.assertEqual(self.token.read_text().strip(), NEW)

    def test_good_start_keeps_the_new_token(self):
        self._start({"ok": True, "message": "Started"})
        self.assertEqual(self.token.read_text().strip(), NEW)

    def test_first_start_without_an_old_token_still_fails_cleanly(self):
        self.token.unlink()
        with self.assertRaises(HTTPException):
            self._start({"ok": False, "message": "cloudflared exited with code 1"})


class TokenWriteFailure(_Sandbox):
    def test_unwritable_token_is_a_coded_503(self):
        from hub import secure_io
        with mock.patch.object(secure_io, "replace_secret_text", side_effect=OSError("read-only")):
            with self.assertRaises(HTTPException) as ctx:
                cloudflared_svc.start_with_token(NEW)
        self.assertEqual(ctx.exception.detail["code"], "cloudflared.token_write_failed")
        self.assertEqual(ctx.exception.status_code, 503)


if __name__ == "__main__":
    unittest.main()
