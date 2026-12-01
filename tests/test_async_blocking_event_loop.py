"""Blocking work inside ``async def`` handlers must not stall the event loop.

FastAPI runs ``def`` routes in a threadpool but ``async def`` routes, WebSocket
handlers and middleware on the one event loop.  A blocking call there (a file
lock, a ``fork``/``exec``, a disk append) freezes every other request, the
terminal and the VM console for as long as it takes.

One test per pattern, not per route:

* an ``async def`` HTTP route that does blocking disk work after its awaits
  (``POST /api/files/upload`` and its audit append) -- a cheap route on the
  same app must still answer while the stubbed blocking call sleeps 0.5 s;
* an ``async def`` WebSocket handler that spawns a process and appends to an
  audit trail (terminal PTY, VM console) -- the loop's own heartbeat must keep
  ticking while the stubbed ``Popen`` / ``_audit`` sleep.
"""
from __future__ import annotations

import asyncio
import contextlib
import shutil
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

from fastapi.testclient import TestClient

from hub import audit, files_svc, terminal_pty, terminal_svc, vm_console, vms_svc
from hub.app_factory import create_app
from hub.auth import require_auth

#: How long each stubbed blocking call sleeps.
SLOW = 0.5
#: A cheap call that waited for the slow one would take at least SLOW; the
#: threshold sits well under it so a loaded host cannot flake the pass case.
CHEAP_LIMIT = 0.25


class AsyncRouteDoesNotBlockLoopTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="async-block-"))
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.root = self.tmp / "root"
        self.root.mkdir()
        patched = mock.patch.object(
            files_svc,
            "settings_section",
            side_effect=lambda *_: {"roots": [{"id": "r", "path": str(self.root)}]},
        )
        patched.start()
        self.addCleanup(patched.stop)

    def test_blocking_audit_after_upload_does_not_delay_a_cheap_route(self):
        app = create_app()
        app.dependency_overrides[require_auth] = lambda: None
        entered = threading.Event()

        def slow_record(event, /, **fields):
            entered.set()
            time.sleep(SLOW)
            return {}

        waited: list[float] = []
        upload_status: list[int] = []

        # ``with``: one shared event loop for every thread using this client.
        with TestClient(app, raise_server_exceptions=False) as client:

            def upload():
                resp = client.post(
                    "/api/files/upload",
                    data={"path": str(self.root), "root_id": "r"},
                    files={"file": ("probe.bin", b"hello")},
                )
                upload_status.append(resp.status_code)

            with mock.patch.object(audit, "record", slow_record):
                worker = threading.Thread(target=upload)
                worker.start()
                self.assertTrue(entered.wait(10), "upload never reached the audit")
                started = time.perf_counter()
                cheap = client.get("/api/health")
                waited.append(time.perf_counter() - started)
                worker.join(15)

        self.assertEqual(cheap.status_code, 200)
        self.assertEqual(upload_status, [200])
        self.assertLess(
            waited[0], CHEAP_LIMIT,
            f"cheap route waited {waited[0]:.2f}s behind the blocking audit",
        )
        self.assertEqual((self.root / "probe.bin").read_bytes(), b"hello")


class _LoopLag:
    """Heartbeat coroutine: the longest gap between two ticks is the stall."""

    def __init__(self, period: float = 0.01):
        self.period = period
        self.max_gap = 0.0
        self._task: asyncio.Task | None = None

    async def start(self) -> None:
        self._task = asyncio.get_running_loop().create_task(self._run())
        # Let the heartbeat take its first tick before the handler can block.
        await asyncio.sleep(self.period * 3)

    async def _run(self) -> None:
        last = time.perf_counter()
        while True:
            await asyncio.sleep(self.period)
            now = time.perf_counter()
            self.max_gap = max(self.max_gap, now - last)
            last = now

    async def stop(self) -> float:
        assert self._task is not None
        self._task.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await self._task
        return self.max_gap


class _FakeSocket:
    """Just enough WebSocket: the client goes away shortly after connecting."""

    def __init__(self, query=None):
        self.cookies = {}
        self.headers = {}
        self.query_params = query or {}
        self.sent: list = []
        self.close_code = None

    async def accept(self):
        return None

    async def send_json(self, payload):
        self.sent.append(payload)

    async def send_bytes(self, data):
        return None

    async def receive(self):
        await asyncio.sleep(0.05)
        return {"type": "websocket.disconnect", "code": 1000}

    async def close(self, code=1000):
        self.close_code = code


def _slow(real=None):
    """A blocking stand-in that sleeps SLOW seconds (then calls *real*)."""

    def call(*args, **kwargs):
        time.sleep(SLOW)
        return real(*args, **kwargs) if real is not None else None

    return call


class WebSocketHandlerDoesNotBlockLoopTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="async-block-ws-"))
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        with terminal_pty._sessions_lock:
            terminal_pty._sessions.clear()
        self.addCleanup(terminal_pty._sessions.clear)

    def test_terminal_spawn_and_audit_run_off_the_loop(self):
        async def fake_auth(_ws):
            return ("tok", "admin")

        real_popen = terminal_pty.subprocess.Popen
        real_audit = terminal_svc._audit
        sock = _FakeSocket({"target": "host"})

        async def scenario() -> float:
            lag = _LoopLag()
            await lag.start()
            with (
                mock.patch.object(terminal_svc, "AUDIT_PATH", self.tmp / "audit.jsonl"),
                mock.patch.object(terminal_pty, "authenticate_websocket", fake_auth),
                mock.patch.object(
                    terminal_pty, "_argv",
                    return_value=(["/bin/sh", "-c", "sleep 1"], "/"),
                ),
                mock.patch.object(terminal_pty.subprocess, "Popen", _slow(real_popen)),
                mock.patch.object(terminal_svc, "_audit", _slow(real_audit)),
            ):
                await terminal_pty.terminal_websocket(sock)
            return await lag.stop()

        started = time.perf_counter()
        gap = asyncio.run(scenario())
        elapsed = time.perf_counter() - started
        # The stubs really ran (spawn + pty_start + pty_end = 3 x SLOW) ...
        self.assertGreaterEqual(elapsed, 3 * SLOW * 0.9)
        self.assertEqual(sock.sent[0]["type"], "ready", sock.sent)
        # ... and none of that time was spent holding the loop.
        self.assertLess(gap, CHEAP_LIMIT, f"event loop stalled {gap:.2f}s")
        self.assertEqual(terminal_pty._sessions, {})

    def test_vm_console_audit_runs_off_the_loop(self):
        uuid = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
        real_audit = terminal_svc._audit

        async def fake_auth(_ws):
            return ("session-token", "admin")

        async def serve(reader, writer):
            with contextlib.suppress(Exception):
                await reader.read()
            with contextlib.suppress(Exception):
                writer.close()

        async def scenario() -> float:
            server = await asyncio.start_server(serve, "127.0.0.1", 0)
            port = server.sockets[0].getsockname()[1]
            target = vm_console.ConsoleTarget(
                console_id=vm_console.console_id_for_utm(uuid), vm_uuid=uuid,
                protocol="vnc", host="127.0.0.1", port=port, view_only=False,
            )
            ticket = vm_console.issue_ticket(
                target, user="admin", session_token="session-token",
            )
            sock = _FakeSocket({"ticket": ticket["ticket"]})
            lag = _LoopLag()
            await lag.start()
            with (
                mock.patch.object(terminal_svc, "AUDIT_PATH", self.tmp / "audit.jsonl"),
                mock.patch("hub.websocket_security.authenticate_websocket", fake_auth),
                mock.patch.object(vm_console, "resolve_target", return_value=target),
                mock.patch.object(vms_svc, "utm_vm_running", return_value=True),
                mock.patch.object(terminal_svc, "_audit", _slow(real_audit)),
            ):
                await vm_console.console_websocket(sock, f"utm:{uuid}")
            gap = await lag.stop()
            server.close()
            with contextlib.suppress(asyncio.TimeoutError):
                await asyncio.wait_for(server.wait_closed(), timeout=5)
            return gap

        started = time.perf_counter()
        gap = asyncio.run(scenario())
        # start + end audit = 2 x SLOW really slept, none of it on the loop.
        self.assertGreaterEqual(time.perf_counter() - started, 2 * SLOW * 0.9)
        self.assertLess(gap, CHEAP_LIMIT, f"event loop stalled {gap:.2f}s")
        with vm_console._lock:
            self.assertEqual(vm_console._sessions, {})


if __name__ == "__main__":
    unittest.main()
