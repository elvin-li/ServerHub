"""The console teardown still waits for the VNC writer after a clean session.

Moving the ``vm_console_end`` audit into a worker thread once nested the
``await writer.wait_closed()`` block inside the audit's ``except`` clause, so
the writer was only waited for when the audit raised.  Pin the normal path:
the VNC side ends the session and the handler finishes before the client
leaves (the TestClient cancels a handler still running at that point, which
would take the exception path instead).
"""
from __future__ import annotations

import asyncio
import contextlib
import socket
import threading
import time
import unittest
from unittest import mock

from tests.test_vms6_leftover_console_ws_pins import _WsCase


# unittest.TestCase is listed again so the AST-based discoverability check
# (tests/test_every_test_is_discoverable.py) sees a TestCase in this module.
class ConsoleTeardownWaitsForWriterTests(_WsCase, unittest.TestCase):
    def _start_banner_then_close_vnc(self):
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(("127.0.0.1", 0))
        srv.listen(4)
        self.addCleanup(srv.close)

        def loop():
            while True:
                try:
                    conn, _ = srv.accept()
                except OSError:
                    return
                with contextlib.suppress(OSError):
                    conn.sendall(b"RFB 003.008\n")
                    time.sleep(0.2)
                    conn.close()

        threading.Thread(target=loop, daemon=True).start()
        return srv.getsockname()[1]

    def test_clean_session_awaits_writer_wait_closed(self):
        self._allow(self._start_banner_then_close_vnc())
        waited = []
        real_open = asyncio.open_connection

        async def spying_open(*args, **kwargs):
            reader, writer = await real_open(*args, **kwargs)
            original = writer.wait_closed

            async def wait_closed():
                waited.append(True)
                return await original()

            writer.wait_closed = wait_closed
            return reader, writer

        p = self._bridge_patches()
        with p[0], p[1], p[2], mock.patch("asyncio.open_connection", spying_open):
            with self._connect(self._ticket()) as ws:
                self.assertTrue(ws.receive_bytes().startswith(b"RFB"))
                closed = self._drain_to_close(ws)
                self.assertIsNotNone(closed, "server never closed the console socket")
                self._assert_sessions_release()
        self.assertEqual(waited, [True])


if __name__ == "__main__":
    unittest.main()
