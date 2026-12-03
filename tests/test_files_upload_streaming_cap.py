"""L35: an over-cap upload is cut while the body streams in, not after.

Since L25 the upload route authenticates before it parses the multipart body,
but Starlette's ``request.form()`` still read and spooled the whole body to the
temp disk before ``files_svc.upload`` compared the file with
``files.max_upload_mb``.  The route now refuses a declared ``Content-Length``
over the cap without reading, and counts a chunked body as it arrives, with the
same coded ``files.upload_too_large`` answer the service gives.  The rest of
an over-cap body is read and dropped (never parsed or spooled), so the browser
gets that answer instead of a reset connection; that drain stops at 2 x cap
body bytes or 30 s (RSEC2 T5), so an endless body cannot hold the task.

The route function is driven with a hand-made ASGI ``receive`` and the bytes
written to Starlette's spool files are counted; nothing listens or connects.
"""
from __future__ import annotations

import asyncio
import shutil
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from fastapi import HTTPException
from starlette.datastructures import UploadFile
from starlette.requests import Request

from hub import files_svc
from hub.routers import files_api
from tests.test_files_upload_auth_before_body import _multipart

MIB = 1024 * 1024


class _Body:
    """ASGI receive over *body* in *step*-byte messages, counting what was read."""

    def __init__(self, body: bytes, step: int = 64 * 1024):
        self.body, self.step, self.sent = body, step, 0

    async def __call__(self):
        chunk = self.body[self.sent:self.sent + self.step]
        self.sent += len(chunk)
        return {"type": "http.request", "body": chunk,
                "more_body": self.sent < len(self.body)}


def _request(body: _Body, ctype: str, length: int | None) -> Request:
    headers = [(b"content-type", ctype.encode())]
    if length is not None:
        headers.append((b"content-length", str(length).encode()))
    scope = {"type": "http", "method": "POST", "path": "/api/files/upload",
             "headers": headers, "query_string": b""}
    return Request(scope, body)


class UploadStreamingCap(unittest.TestCase):
    def setUp(self):
        self.root = Path(tempfile.mkdtemp(prefix="l35-upload-"))
        self.addCleanup(shutil.rmtree, self.root, True)
        for target, value in (
            ("default_roots", [{"id": "r", "name": "R", "path": str(self.root.resolve())}]),
            ("_max_upload_mb", 1),
        ):
            p = mock.patch.object(files_svc, target, return_value=value)
            p.start()
            self.addCleanup(p.stop)
        p = mock.patch.object(files_api, "_audit_write")
        p.start()
        self.addCleanup(p.stop)

    def _upload(self, payload: bytes, *, declare_length: bool):
        body, ctype = _multipart({"path": str(self.root), "root_id": "r"}, "big.bin", payload)
        recv = _Body(body)
        req = _request(recv, ctype, len(body) if declare_length else None)
        self.spooled = 0
        real_write = UploadFile.write

        async def counting_write(upload, data):
            self.spooled += len(data)
            return await real_write(upload, data)

        with mock.patch.object(UploadFile, "write", counting_write):
            try:
                out = asyncio.run(files_api.files_upload(req))
            except HTTPException as exc:
                return exc, recv, len(body)
        return out, recv, len(body)

    def _assert_too_large(self, exc):
        self.assertIsInstance(exc, HTTPException)
        self.assertEqual(exc.detail["code"], "files.upload_too_large")
        self.assertEqual(exc.status_code, 400)
        self.assertEqual(list(self.root.iterdir()), [])

    # cap = 1 MiB max_upload_mb + 1 MiB form allowance = 2 MiB.

    def test_declared_length_over_the_cap_spools_nothing(self):
        exc, recv, total = self._upload(b"A" * (3 * MIB), declare_length=True)
        self._assert_too_large(exc)
        self.assertEqual(self.spooled, 0)
        self.assertEqual(recv.sent, total, "the rest of the body is drained, not left unread")

    def test_chunked_body_over_the_cap_is_cut_while_streaming(self):
        exc, recv, total = self._upload(b"A" * (3 * MIB), declare_length=False)
        self._assert_too_large(exc)
        # 1 MiB cap + 1 MiB form allowance + one receive message.
        self.assertLessEqual(self.spooled, 2 * MIB + 64 * 1024)
        self.assertEqual(recv.sent, total, "the rest of the body is drained, not left unread")

    # RSEC2 T5: the drain is bounded (2 x cap bytes in all, or 30 s).

    def test_declared_length_far_over_the_cap_is_not_drained(self):
        exc, recv, _total = self._upload(b"A" * (8 * MIB), declare_length=True)
        self._assert_too_large(exc)
        self.assertEqual(self.spooled, 0)
        self.assertEqual(recv.sent, 0)

    def test_chunked_body_far_over_the_cap_drains_at_most_2x_cap(self):
        exc, recv, total = self._upload(b"A" * (8 * MIB), declare_length=False)
        self._assert_too_large(exc)
        self.assertLess(recv.sent, total)
        self.assertLessEqual(recv.sent, 4 * MIB + 2 * 64 * 1024)

    def test_endless_body_drain_stops(self):
        async def endless():
            return {"type": "http.request", "body": b"x" * 65536, "more_body": True}

        counter = {"n": 0}

        async def counted():
            counter["n"] += 1
            return await endless()

        asyncio.run(files_api._discard_rest(counted, 10 * 65536))
        self.assertEqual(counter["n"], 11)

    def test_trickling_body_drain_stops_at_the_time_bound(self):
        async def trickle():
            await asyncio.sleep(0.05)
            return {"type": "http.request", "body": b"x", "more_body": True}

        async def silent():
            await asyncio.sleep(60)

        with mock.patch.object(files_api, "_DRAIN_SECONDS", 0.3):
            for receive in (trickle, silent):
                with self.subTest(receive=receive.__name__):
                    t0 = time.monotonic()
                    asyncio.run(files_api._discard_rest(receive, 2 * MIB))
                    self.assertLess(time.monotonic() - t0, 2.0)

    def test_upload_under_the_cap_still_lands(self):
        for declare in (True, False):
            with self.subTest(declare_length=declare):
                name = self.root / "big.bin"
                if name.exists():
                    name.unlink()
                out, _, _ = self._upload(b"B" * (MIB - 4096), declare_length=declare)
                self.assertNotIsInstance(out, HTTPException, getattr(out, "detail", None))
                self.assertEqual(name.stat().st_size, MIB - 4096)

    def test_file_over_the_cap_inside_the_allowance_keeps_the_service_answer(self):
        # Body under cap + allowance, file over cap: files_svc still refuses it.
        exc, _, _ = self._upload(b"C" * (MIB + 4096), declare_length=False)
        self._assert_too_large(exc)


if __name__ == "__main__":
    unittest.main()
