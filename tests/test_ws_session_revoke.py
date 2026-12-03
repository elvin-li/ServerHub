"""An open terminal / VM console must stop when its browser session is revoked.

Both sockets authenticated only at connect, so logout-everywhere, a password
change, an account delete or a demotion left a live host shell or VM console
running for up to an hour.  The watchdog now re-checks the session.

Fake PTY (a socketpair), fake child process and fake VNC streams only: no
shell, docker or VM console is ever started.
"""
from __future__ import annotations

import asyncio
import os
import socket
import unittest
from unittest import mock

from hub import terminal_pty, terminal_svc, vm_console, websocket_security


class _FakeWebSocket:
    def __init__(self, query=None):
        self.query_params = dict(query or {})
        self.headers = {}
        self.cookies = {}
        self.sent = []
        self.closed = None
        self._gone = asyncio.Event()

    async def accept(self):
        pass

    async def receive(self):
        await self._gone.wait()
        return {"type": "websocket.disconnect", "code": 1000}

    async def send_json(self, payload):
        self.sent.append(payload)

    async def send_bytes(self, data):
        self.sent.append(bytes(data))

    async def close(self, code=1000):
        self.closed = code
        self._gone.set()


class _FakeProc:
    pid = 2_000_000_000  # never a real pid: killpg is patched anyway

    def __init__(self):
        self.rc = None

    def poll(self):
        return self.rc

    def wait(self, timeout=None):
        if self.rc is None:
            self.rc = -9
        return self.rc


async def _admin(_ws):
    return ("tok", "admin")


class SessionStillValidTests(unittest.TestCase):
    def _check(self, *, setup=False, valid=True, name="admin", admin=True):
        with mock.patch.object(websocket_security, "setup_required", return_value=setup), \
                mock.patch.object(websocket_security, "verify_session", return_value=valid), \
                mock.patch.object(websocket_security, "session_username", return_value=name), \
                mock.patch.object(websocket_security, "is_admin", return_value=admin):
            return websocket_security.session_still_valid("tok", "admin")

    def test_valid_admin_session(self):
        self.assertTrue(self._check())

    def test_revoked_cookie(self):
        self.assertFalse(self._check(valid=False))

    def test_other_user(self):
        self.assertFalse(self._check(name="bob"))

    def test_demoted(self):
        self.assertFalse(self._check(admin=False))

    def test_setup_reset(self):
        self.assertFalse(self._check(setup=True))

    def test_error_is_revoked(self):
        with mock.patch.object(websocket_security, "verify_session", side_effect=RuntimeError):
            self.assertFalse(websocket_security.session_still_valid("tok", "admin"))


class TerminalRevokeTests(unittest.TestCase):
    def setUp(self):
        with terminal_pty._sessions_lock:
            terminal_pty._sessions.clear()
        self.audit = []
        self.ours, theirs = socket.socketpair()
        self.addCleanup(self.ours.close)
        self.master_fd = theirs.detach()
        os.set_blocking(self.master_fd, False)  # _spawn_pty does this for a real PTY
        self.proc = _FakeProc()

        def killpg(_pid, _sig):
            self.proc.rc = -1

        for p in (
            mock.patch.object(terminal_pty, "authenticate_websocket", new=_admin),
            mock.patch.object(terminal_pty, "_argv", return_value=(["/fake/shell"], None)),
            mock.patch.object(terminal_pty, "_spawn_pty",
                              side_effect=lambda *a: (self.master_fd, self.proc)),
            mock.patch.object(terminal_pty.os, "killpg", side_effect=killpg),
            mock.patch.object(terminal_svc, "_audit", side_effect=self.audit.append),
            mock.patch.object(terminal_pty, "WATCHDOG_SECONDS", 0.01),
        ):
            p.start()
            self.addCleanup(p.stop)

    def _run(self, still_valid):
        ws = _FakeWebSocket({"target": "host"})
        with mock.patch.object(terminal_pty, "session_still_valid", side_effect=still_valid):
            asyncio.run(asyncio.wait_for(terminal_pty.terminal_websocket(ws), 3))
        return ws

    def test_revoked_session_closes_the_open_terminal(self):
        calls = []

        def still_valid(token, user):
            calls.append((token, user))
            return len(calls) < 3

        ws = self._run(still_valid)
        self.assertEqual(calls[0], ("tok", "admin"))
        self.assertEqual(ws.closed, 4401)
        self.assertIn({"type": "error", "code": "auth.login_required"}, ws.sent)
        end = [e for e in self.audit if e.get("event") == "pty_end"]
        self.assertEqual(len(end), 1)
        self.assertEqual(end[0]["reason"], "session_revoked")
        self.assertIsNotNone(self.proc.rc, "child not killed")
        self.assertEqual(terminal_pty._sessions, {})

    def test_valid_session_keeps_running_until_exit(self):
        ticks = []

        def still_valid(token, user):
            ticks.append(1)
            if len(ticks) == 5:
                self.proc.rc = 0  # the shell exits on its own
            return True

        ws = self._run(still_valid)
        self.assertNotEqual(ws.closed, 4401)
        end = [e for e in self.audit if e.get("event") == "pty_end"]
        self.assertNotEqual(end[0]["reason"], "session_revoked")
        self.assertNotIn({"type": "error", "code": "auth.login_required"}, ws.sent)


class _FakeWriter:
    def __init__(self):
        self.data = bytearray()

    def write(self, data):
        self.data += data

    async def drain(self):
        pass

    def close(self):
        pass

    async def wait_closed(self):
        pass


class ConsoleRevokeTests(unittest.TestCase):
    def setUp(self):
        with vm_console._lock:
            vm_console._sessions.clear()
        p = mock.patch.object(vm_console, "WATCHDOG_SECONDS", 0.01)
        p.start()
        self.addCleanup(p.stop)

    def test_bridge_ends_as_session_revoked(self):
        async def go():
            ws = _FakeWebSocket()
            reader = asyncio.StreamReader()
            return await asyncio.wait_for(
                vm_console.bridge(ws, reader, _FakeWriter(), still_valid=lambda: False), 3)

        reason, _, _ = asyncio.run(go())
        self.assertEqual(reason, "session_revoked")

    def test_console_websocket_rechecks_the_session_and_closes_4401(self):
        target = vm_console.ConsoleTarget(
            console_id="utm:" + "0" * 36, vm_uuid="0" * 36, protocol="vnc",
            host="127.0.0.1", port=5900, view_only=False)
        ticket = vm_console._Ticket("d", target.console_id, "admin", "s", False, 0)
        audit = []
        seen = []

        def still_valid(token, user):
            seen.append((token, user))
            return False

        async def go():
            ws = _FakeWebSocket({"ticket": "t"})

            async def open_connection(host, port):
                return asyncio.StreamReader(), _FakeWriter()

            with mock.patch.object(websocket_security, "authenticate_websocket", new=_admin), \
                    mock.patch.object(websocket_security, "session_still_valid", side_effect=still_valid), \
                    mock.patch.object(vm_console, "resolve_target", return_value=target), \
                    mock.patch.object(vm_console, "consume_ticket", return_value=ticket), \
                    mock.patch("hub.vms_svc.utm_vm_running", return_value=True), \
                    mock.patch.object(vm_console.asyncio, "open_connection", new=open_connection), \
                    mock.patch.object(terminal_svc, "_audit", side_effect=audit.append):
                await asyncio.wait_for(vm_console.console_websocket(ws, target.console_id), 3)
            return ws

        ws = asyncio.run(go())
        self.assertEqual(seen[0], ("tok", "admin"))
        self.assertEqual(ws.closed, 4401)
        end = [e for e in audit if e.get("event") == "vm_console_end"]
        self.assertEqual(end[0]["reason"], "session_revoked")
        self.assertEqual(vm_console._sessions, {})


if __name__ == "__main__":
    unittest.main()
