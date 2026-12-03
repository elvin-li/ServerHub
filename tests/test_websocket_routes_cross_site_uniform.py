"""L25 S7 follow-up: every mounted WebSocket route answers a cross-site page alike.

L10 (e72e0002) moved the Origin check ahead of the session cookie in
``authenticate_websocket``.  This drives the real app, so a route added later
that skips the shared helper (or checks the cookie first) shows up here: a
cross-site handshake gets the same first message and close code whether or not
the browser holds a valid admin session.
"""
from __future__ import annotations

import unittest

from starlette.routing import WebSocketRoute
from starlette.websockets import WebSocketDisconnect

from tests.test_twofa_login import _AppSandbox, app

_PATHS = {
    "/api/terminal/ws": "/api/terminal/ws",
    "/api/vms/{console_id}/console/ws": "/api/vms/utm:0000/console/ws?ticket=x",
}


class CrossSiteWebSocketTests(_AppSandbox, unittest.TestCase):
    def _answer(self, url, origin):
        headers = {"origin": origin} if origin else {}
        with self.client.websocket_connect(url, headers=headers) as ws:
            first = ws.receive_json()
            try:
                ws.receive_text()
            except WebSocketDisconnect as exc:
                return first, exc.code
        return first, None

    def test_every_websocket_route_is_covered(self):
        mounted = {r.path for r in app().routes if isinstance(r, WebSocketRoute)}
        self.assertEqual(mounted, set(_PATHS))

    def test_cross_site_answer_does_not_depend_on_sign_in(self):
        for url in _PATHS.values():
            for origin in ("https://evil.example", None):
                with self.subTest(url=url, origin=origin):
                    self.client.cookies.clear()
                    anon = self._answer(url, origin)
                    self.assertEqual(self.login().status_code, 200)
                    signed = self._answer(url, origin)
                    self.client.cookies.clear()
                    self.assertEqual(anon, signed)
                    self.assertEqual(
                        anon, ({"type": "error", "code": "auth.cross_site_denied"}, 4403)
                    )


if __name__ == "__main__":
    unittest.main()
