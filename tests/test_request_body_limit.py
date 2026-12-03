"""L25 S18: request bodies are capped before anything reads them.

FastAPI reads a route's JSON body *before* it runs ``require_auth``, and
neither uvicorn nor FastAPI caps the size, so an anonymous client could make
the panel hold an arbitrarily large body in memory and only then answer 401.
``hub.body_limit`` refuses a declared ``Content-Length`` over the cap with 413
before the app sees the request, and stops a chunked body once it passes the
cap.  ``/api/files/upload`` keeps its own configured cap (it authenticates
before it reads, see S17).
"""
from __future__ import annotations

import asyncio
import unittest
from unittest import mock

from starlette.requests import Request

from hub import body_limit
from tests.test_twofa_login import _AppSandbox


class BodyLimitAppTests(_AppSandbox, unittest.TestCase):
    def test_declared_oversize_body_is_413_before_the_route_reads_it(self):
        reads = []
        real_body = Request.body

        async def spy(req):
            reads.append(1)
            return await real_body(req)

        big = b"{" + b" " * (body_limit.MAX_BODY_BYTES + 10) + b"}"
        with mock.patch.object(Request, "body", spy):
            r = self.client.put(
                "/api/settings", content=big, headers={"content-type": "application/json"}
            )
        self.assertEqual(r.status_code, 413, r.text[:300])
        self.assertEqual(r.json()["detail"]["code"], "request.too_large")
        self.assertEqual(reads, [])
        self.assertEqual(r.headers.get("x-content-type-options"), "nosniff")

    def test_chunked_oversize_body_is_cut_off(self):
        sent = []

        def gen():
            chunk = b" " * (1024 * 1024)
            for _ in range(body_limit.MAX_BODY_BYTES // len(chunk) + 4):
                sent.append(1)
                yield chunk

        r = self.client.put(
            "/api/settings", content=gen(), headers={"content-type": "application/json"}
        )
        self.assertEqual(r.status_code, 413, r.text[:300])
        self.assertEqual(r.json()["detail"]["code"], "request.too_large")

    def test_ordinary_body_still_reaches_the_route(self):
        r = self.client.post(
            "/api/auth/login", json={"username": "admin", "password": "wrong-one"}
        )
        self.assertEqual(r.status_code, 401, r.text)
        self.assertEqual(r.json()["detail"]["code"], "auth.bad_credentials")


class BodyLimitUnitTests(unittest.TestCase):
    def _run(self, headers, chunks, path="/api/x", cap=10):
        seen = {"body": b"", "sent": []}

        async def app(scope, receive, send):
            while True:
                msg = await receive()
                seen["body"] += msg.get("body", b"")
                if not msg.get("more_body"):
                    break
            await send({"type": "http.response.start", "status": 200, "headers": []})
            await send({"type": "http.response.body", "body": b"ok"})

        queue = [
            {"type": "http.request", "body": c, "more_body": i < len(chunks) - 1}
            for i, c in enumerate(chunks)
        ]

        async def receive():
            return queue.pop(0) if queue else {"type": "http.disconnect"}

        async def send(msg):
            seen["sent"].append(msg)

        mw = body_limit.BodyLimitMiddleware(app, max_bytes=cap)
        scope = {"type": "http", "method": "POST", "path": path, "headers": headers}
        try:
            asyncio.run(mw(scope, receive, send))
        except body_limit.BodyTooLarge:
            seen["raised"] = True
        return seen

    def test_small_body_passes(self):
        seen = self._run([(b"content-length", b"5")], [b"hello"])
        self.assertEqual(seen["body"], b"hello")
        self.assertEqual(seen["sent"][0]["status"], 200)

    def test_declared_length_over_cap_is_413_without_calling_app(self):
        seen = self._run([(b"content-length", b"11")], [b"x" * 11])
        self.assertEqual(seen["body"], b"")
        self.assertEqual(seen["sent"][0]["status"], 413)

    def test_streamed_body_over_cap_raises(self):
        seen = self._run([], [b"x" * 6, b"x" * 6])
        self.assertTrue(seen.get("raised"))

    def test_exempt_path_is_untouched(self):
        seen = self._run(
            [(b"content-length", b"11")], [b"x" * 11], path="/api/files/upload"
        )
        self.assertEqual(seen["body"], b"x" * 11)


if __name__ == "__main__":
    unittest.main()
