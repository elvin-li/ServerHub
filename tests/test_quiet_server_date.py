"""The quiet server dates each response itself, so its tick can be long.

hub/quiet_server.py used to refresh uvicorn's Date header from a one-second
tick.  The Date now comes from the server state when a response starts, and
the tick is a minute: these tests pin that the Date stays current, the other
default headers are kept, and ``date_header=False`` still turns it off.
"""
from __future__ import annotations

import asyncio
import email.utils
import http.client
import os
import socket
import subprocess
import sys
import time
import unittest
from pathlib import Path
from unittest import mock

BASE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE))

import uvicorn  # noqa: E402

from hub import quiet_server  # noqa: E402


async def _app(scope, receive, send):
    if scope["type"] == "http":
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"ok"})


def _server(**kwargs) -> quiet_server.QuietServer:
    config = uvicorn.Config(_app, log_config=None, **kwargs)
    config.load()
    server = quiet_server.QuietServer(config)
    asyncio.run(server.on_tick(0))
    return server


def _dates(headers) -> list:
    return [value for name, value in headers if name == b"date"]


class FreshDateTests(unittest.TestCase):
    def test_the_date_follows_the_clock_between_ticks(self):
        server = _server()
        start = 1_800_000_000.25
        for offset in (0, 5, 61, 3600):
            with self.subTest(seconds_after_the_tick=offset):
                with mock.patch.object(quiet_server.time, "time", return_value=start + offset):
                    dates = _dates(server.server_state.default_headers)
                self.assertEqual(
                    dates, [email.utils.formatdate(start + offset, usegmt=True).encode()],
                )

    def test_the_other_default_headers_are_kept(self):
        server = _server(headers=[("x-panel", "1")])
        headers = server.server_state.default_headers
        self.assertEqual(len(_dates(headers)), 1)
        self.assertIn((b"server", b"uvicorn"), headers)
        self.assertIn((b"x-panel", b"1"), headers)

    def test_date_header_off_still_means_no_date(self):
        server = _server(date_header=False)
        self.assertEqual(_dates(server.server_state.default_headers), [])
        self.assertIn((b"server", b"uvicorn"), server.server_state.default_headers)

    def test_each_read_is_a_new_list(self):
        server = _server()
        first = server.server_state.default_headers
        first.append((b"x-mutated", b"1"))
        self.assertNotIn((b"x-mutated", b"1"), server.server_state.default_headers)

    def test_the_tick_is_long_now(self):
        self.assertGreaterEqual(quiet_server._TICK_S, 30.0)


_SERVE = r"""
import sys
sys.path.insert(0, sys.argv[1])
from hub import quiet_server

async def app(scope, receive, send):
    if scope["type"] == "http":
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"ok"})

quiet_server.run(app, host="127.0.0.1", port=int(sys.argv[2]), access_log=False, log_level="warning")
"""


def _free_port() -> int:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


@unittest.skipUnless(os.name == "posix", "POSIX")
class ServedDateTests(unittest.TestCase):
    def test_a_response_long_after_the_tick_is_dated_now(self):
        port = _free_port()
        proc = subprocess.Popen(
            [sys.executable, "-c", _SERVE, str(BASE), str(port)],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        self.addCleanup(lambda: (proc.kill(), proc.communicate()))
        deadline = time.monotonic() + 30
        while True:
            self.assertIsNone(proc.poll(), "server exited before serving")
            try:
                socket.create_connection(("127.0.0.1", port), timeout=0.5).close()
                break
            except OSError:
                self.assertLess(time.monotonic(), deadline, "server never listened")
                time.sleep(0.05)
        # Well past the first tick, far before the next one.
        time.sleep(2.5)
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
        try:
            conn.request("GET", "/")
            response = conn.getresponse()
            response.read()
            date = response.getheader("date")
        finally:
            conn.close()
        served = email.utils.parsedate_to_datetime(date).timestamp()
        self.assertLess(abs(served - time.time()), 1.5)


if __name__ == "__main__":
    unittest.main()
