"""S7: privileged WebSockets check Origin before the session cookie.

A cross-site page could open ``wss://panel/api/terminal/ws`` and read the
close code: 4401 (no session) vs 4403 (signed in, cross-site) told it whether
the visitor was signed in to the panel.  A cross-site handshake now gets the
same 4403 ``auth.cross_site_denied`` either way; same-origin clients keep the
4401 ``auth.login_required`` code.
"""
from __future__ import annotations

import asyncio
import unittest
from unittest.mock import patch

from hub import websocket_security


class _WS:
    def __init__(self, origin, cookie):
        self.cookies = {"serverhub_session": cookie} if cookie else {}
        self.headers = {"host": "panel.example"}
        if origin is not None:
            self.headers["origin"] = origin
        self.messages = []
        self.close_code = None

    async def accept(self):
        return None

    async def send_json(self, payload):
        self.messages.append(payload)

    async def close(self, code):
        self.close_code = code


def _run(ws, *, signed_in):
    with (
        patch.object(websocket_security, "setup_required", return_value=False),
        patch.object(websocket_security, "verify_session", return_value=signed_in),
        patch.object(websocket_security, "session_username", return_value="admin" if signed_in else None),
        patch.object(websocket_security, "is_admin", return_value=True),
    ):
        return asyncio.run(websocket_security.authenticate_websocket(ws))


class OriginBeforeCookieTests(unittest.TestCase):
    def test_cross_site_close_code_does_not_reveal_sign_in_state(self):
        for origin in ("https://evil.example", None, "null"):
            with self.subTest(origin=origin):
                anon = _WS(origin, None)
                signed = _WS(origin, "tok")
                self.assertIsNone(_run(anon, signed_in=False))
                self.assertIsNone(_run(signed, signed_in=True))
                self.assertEqual(anon.close_code, 4403)
                self.assertEqual(anon.close_code, signed.close_code)
                self.assertEqual(anon.messages, signed.messages)
                self.assertEqual(anon.messages, [{"type": "error", "code": "auth.cross_site_denied"}])

    def test_cross_site_rejection_does_not_consult_the_session(self):
        ws = _WS("https://evil.example", "tok")
        with (
            patch.object(websocket_security, "setup_required", side_effect=AssertionError("setup checked")),
            patch.object(websocket_security, "verify_session", side_effect=AssertionError("cookie checked")),
        ):
            self.assertIsNone(asyncio.run(websocket_security.authenticate_websocket(ws)))
        self.assertEqual(ws.close_code, 4403)

    def test_same_origin_keeps_login_required_code(self):
        ws = _WS("https://panel.example", None)
        self.assertIsNone(_run(ws, signed_in=False))
        self.assertEqual(ws.close_code, 4401)
        self.assertEqual(ws.messages, [{"type": "error", "code": "auth.login_required"}])

    def test_same_origin_admin_still_accepted(self):
        ws = _WS("https://panel.example", "tok")
        self.assertEqual(_run(ws, signed_in=True), ("tok", "admin"))
        self.assertIsNone(ws.close_code)


if __name__ == "__main__":
    unittest.main()
