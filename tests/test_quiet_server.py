"""The panel's uvicorn ticks once a second and still stops at once on a signal.

``uvicorn.Server.main_loop`` wakes every 0.1 s; at idle that was most of the
panel's CPU.  hub/quiet_server.py waits a second per tick, advances uvicorn's
tick counter by ten so the Date header is refreshed on every tick, and wakes
the loop from ``handle_exit`` so SIGTERM and Ctrl-C do not wait for the tick.
The served behaviour (responses, exit status on a signal or a failed start)
is compared with stock ``uvicorn.run`` in a child process.
"""
from __future__ import annotations

import asyncio
import http.client
import os
import runpy
import signal
import socket
import subprocess
import sys
import threading
import time
import types
import unittest
from collections import namedtuple
from pathlib import Path
from unittest import mock

BASE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE))

import uvicorn  # noqa: E402

from hub import log_format, quiet_server  # noqa: E402


async def _app(scope, receive, send):
    if scope["type"] == "http":
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"ok"})


def _server() -> quiet_server.QuietServer:
    return quiet_server.QuietServer(uvicorn.Config(_app, log_config=None))


def _timed(coro, limit: float = 10.0) -> float:
    async def drive():
        start = time.monotonic()
        await asyncio.wait_for(coro, limit)
        return time.monotonic() - start

    return asyncio.run(drive())


def _has_date(server) -> bool:
    return any(name == b"date" for name, _value in server.server_state.default_headers)


class TickTests(unittest.TestCase):
    def test_uvicorn_refreshes_the_date_header_on_every_tenth_tick(self):
        """The unit QuietServer counts in: if this changes, _STEP must too."""
        server = uvicorn.Server(uvicorn.Config(_app, log_config=None))
        for counter, refreshed in ((5, False), (10, True), (0, True), (13, False)):
            with self.subTest(counter=counter):
                server.server_state.default_headers = []
                asyncio.run(server.on_tick(counter))
                self.assertEqual(_has_date(server), refreshed)

    def test_every_quiet_tick_refreshes_the_date_header(self):
        server = _server()
        stock = server.on_tick
        seen = []

        async def on_tick(counter):
            server.server_state.default_headers = []
            should_exit = await stock(counter)
            seen.append((counter, _has_date(server)))
            if len(seen) == 4:
                server.should_exit = True
                return True
            return should_exit

        server.on_tick = on_tick
        with mock.patch.object(quiet_server, "_TICK_S", 0.01):
            _timed(server.main_loop())
        self.assertEqual(seen, [(0, True), (10, True), (20, True), (30, True)])

    def test_the_loop_waits_a_whole_tick_between_ticks(self):
        server = _server()
        stock = server.on_tick
        stamps = []

        async def on_tick(counter):
            stamps.append(time.monotonic())
            if len(stamps) == 3:
                return True
            return await stock(counter)

        server.on_tick = on_tick
        with mock.patch.object(quiet_server, "_TICK_S", 0.2):
            _timed(server.main_loop())
        gaps = [later - earlier for earlier, later in zip(stamps, stamps[1:])]
        self.assertTrue(all(gap >= 0.18 for gap in gaps), gaps)

    def test_handle_exit_ends_a_long_tick_at_once(self):
        for via_thread in (False, True):
            with self.subTest(from_another_thread=via_thread):
                server = _server()

                async def drive():
                    if via_thread:
                        threading.Timer(0.2, server.handle_exit, (signal.SIGTERM, None)).start()
                    else:
                        asyncio.get_running_loop().call_later(
                            0.2, server.handle_exit, signal.SIGTERM, None)
                    await server.main_loop()

                with mock.patch.object(quiet_server, "_TICK_S", 60.0):
                    elapsed = _timed(drive())
                self.assertTrue(server.should_exit)
                self.assertLess(elapsed, 3.0)

    def test_a_signal_between_the_tick_and_the_wait_is_not_missed(self):
        server = _server()
        stock = server.on_tick
        seen = []

        async def on_tick(counter):
            should_exit = await stock(counter)
            seen.append(counter)
            if len(seen) == 1:
                # After on_tick has looked, before the loop waits.
                server.handle_exit(signal.SIGTERM, None)
            return should_exit

        server.on_tick = on_tick
        with mock.patch.object(quiet_server, "_TICK_S", 60.0):
            elapsed = _timed(server.main_loop())
        self.assertEqual(seen, [0, 10])
        self.assertLess(elapsed, 3.0)

    def test_handle_exit_outside_the_loop_only_sets_the_flags(self):
        server = _server()
        server.handle_exit(signal.SIGINT, None)
        self.assertTrue(server.should_exit)


class RunTests(unittest.TestCase):
    def test_the_installed_uvicorn_has_the_shape_it_relies_on(self):
        self.assertTrue(quiet_server.compatible())

    def test_a_different_uvicorn_falls_back_to_uvicorn_run(self):
        with mock.patch.object(quiet_server, "compatible", return_value=False), \
                mock.patch.object(quiet_server.uvicorn, "run") as stock_run, \
                mock.patch.object(quiet_server, "QuietServer") as quiet:
            quiet_server.run(_app, host="127.0.0.1", port=8086)
        stock_run.assert_called_once_with(_app, host="127.0.0.1", port=8086)
        quiet.assert_not_called()

    def test_reload_workers_sockets_and_import_strings_go_to_uvicorn_run(self):
        cases = (
            ((_app,), {"workers": 2, "log_config": None}),
            ((_app,), {"uds": "/nonexistent/serverhub-test.sock", "log_config": None}),
            (("app:app",), {"log_config": None}),
            ((_app,), {"app_dir": str(BASE), "log_config": None}),
        )
        for args, kwargs in cases:
            with self.subTest(args=args, kwargs=kwargs), \
                    mock.patch.object(quiet_server.uvicorn, "run") as stock_run, \
                    mock.patch.object(quiet_server, "QuietServer") as quiet:
                quiet_server.run(*args, **kwargs)
                stock_run.assert_called_once_with(*args, **kwargs)
                quiet.assert_not_called()



class AppEntryTests(unittest.TestCase):
    """``python app.py``, the launchd entry point, with the server calls stubbed."""

    _SERVE_ARGS = {"host": "127.0.0.1", "port": 8086, "access_log": False,
                   "log_level": "warning",
                   "log_config": log_format.uvicorn_log_config()}

    def _run_app_py(self):
        app = object()
        factory = types.ModuleType("hub.app_factory")
        factory.create_app = lambda: app
        with mock.patch.dict(sys.modules, {"hub.app_factory": factory}), \
                mock.patch.dict(os.environ):
            os.environ.pop("SERVERHUB_HOST", None)
            os.environ.pop("SERVERHUB_PORT", None)
            runpy.run_path(str(BASE / "app.py"), run_name="__main__")
        return app

    def test_app_py_serves_through_the_quiet_server(self):
        with mock.patch.object(quiet_server, "run") as quiet, \
                mock.patch.object(uvicorn, "run") as stock:
            app = self._run_app_py()
        quiet.assert_called_once_with(app, **self._SERVE_ARGS)
        stock.assert_not_called()

    def test_app_py_still_starts_when_the_quiet_server_cannot_load(self):
        with mock.patch.dict(sys.modules, {"hub.quiet_server": None}), \
                mock.patch.object(uvicorn, "run") as stock, \
                self.assertLogs("serverhub", level="WARNING") as logs:
            app = self._run_app_py()
        stock.assert_called_once_with(app, **self._SERVE_ARGS)
        self.assertIn("using uvicorn.run", logs.output[0])


#: Serves a tiny ASGI app on 127.0.0.1 with stock uvicorn.run or quiet_server.run.
_SERVE = r"""
import os, sys
sys.path.insert(0, sys.argv[1])
mode, port = sys.argv[2], int(sys.argv[3])

async def app(scope, receive, send):
    if scope["type"] == "lifespan":
        while True:
            message = await receive()
            if message["type"] == "lifespan.startup":
                if os.environ.get("QS_FAIL_STARTUP"):
                    await send({"type": "lifespan.startup.failed", "message": "refused"})
                else:
                    await send({"type": "lifespan.startup.complete"})
            elif message["type"] == "lifespan.shutdown":
                await send({"type": "lifespan.shutdown.complete"})
                return
    else:
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"ok"})

kwargs = dict(host="127.0.0.1", port=port, access_log=False, log_level="warning")
if mode == "stock":
    import uvicorn
    uvicorn.run(app, **kwargs)
else:
    from hub import quiet_server
    # A minute-long tick: a signal that had to wait for it would show.
    quiet_server._TICK_S = 60.0
    quiet_server.run(app, **kwargs)
"""

_Served = namedtuple("_Served", "rc elapsed body date")


def _free_port() -> int:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


@unittest.skipUnless(hasattr(signal, "SIGTERM") and os.name == "posix", "POSIX signals")
class ServedLikeStockTests(unittest.TestCase):
    def _start(self, mode: str, port: int, env=None) -> subprocess.Popen:
        proc = subprocess.Popen(
            [sys.executable, "-c", _SERVE, str(BASE), mode, str(port)],
            stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
            env=dict(os.environ, **(env or {})),
        )
        self.addCleanup(self._reap, proc)
        return proc

    @staticmethod
    def _reap(proc: subprocess.Popen) -> None:
        if proc.poll() is None:
            proc.kill()
        proc.communicate()

    def _serve_then_signal(self, mode: str, sig) -> _Served:
        port = _free_port()
        proc = self._start(mode, port)
        deadline = time.monotonic() + 30
        while True:
            self.assertIsNone(proc.poll(), f"{mode} server exited before serving")
            try:
                socket.create_connection(("127.0.0.1", port), timeout=0.5).close()
                break
            except OSError:
                self.assertLess(time.monotonic(), deadline, f"{mode} server never listened")
                time.sleep(0.05)
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
        try:
            conn.request("GET", "/")
            response = conn.getresponse()
            body, date = response.read(), response.getheader("date")
        finally:
            conn.close()
        time.sleep(0.5)
        start = time.monotonic()
        proc.send_signal(sig)
        proc.communicate(timeout=60)
        return _Served(proc.returncode, time.monotonic() - start, body, date)

    def test_a_signal_ends_it_with_stock_exit_status_and_as_fast(self):
        for sig in (signal.SIGTERM, signal.SIGINT):
            with self.subTest(signal=sig.name):
                stock = self._serve_then_signal("stock", sig)
                quiet = self._serve_then_signal("quiet", sig)
                self.assertEqual((quiet.body, bool(quiet.date)), (b"ok", True))
                self.assertEqual(quiet.rc, stock.rc)
                self.assertLess(quiet.elapsed, 5.0)

    def test_a_failed_start_exits_with_stock_status(self):
        with socket.socket() as busy:
            busy.bind(("127.0.0.1", 0))
            busy.listen()
            port = busy.getsockname()[1]
            codes = {}
            for mode in ("stock", "quiet"):
                proc = self._start(mode, port)
                proc.communicate(timeout=60)
                codes[mode] = proc.returncode
        self.assertNotEqual(codes["stock"], 0)
        self.assertEqual(codes["quiet"], codes["stock"])
        codes = {}
        for mode in ("stock", "quiet"):
            proc = self._start(mode, _free_port(), env={"QS_FAIL_STARTUP": "1"})
            proc.communicate(timeout=60)
            codes[mode] = proc.returncode
        self.assertNotEqual(codes["stock"], 0)
        self.assertEqual(codes["quiet"], codes["stock"])


if __name__ == "__main__":
    unittest.main()
