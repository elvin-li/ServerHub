"""A view-only VM console is enforced by the server, not only by noVNC.

The bridge forwarded every browser byte to the VNC port, so a modified page
could type, click and paste into a VM whose allowlist entry says
``view_only: true``.  Fake streams only: no VNC server or VM is touched.
"""
from __future__ import annotations

import asyncio
import struct
import unittest
from unittest import mock

from hub import terminal_svc, vm_console, websocket_security

HANDSHAKE = b"RFB 003.008\n" + b"\x02" + b"A" * 16 + b"\x01"
PIXFMT = b"\x00" + b"\x00" * 19
ENCODINGS = b"\x02\x00" + struct.pack(">H", 2) + struct.pack(">ii", 0, -223)
FBREQ = b"\x03\x01" + struct.pack(">HHHH", 0, 0, 800, 600)
KEY = b"\x04\x01\x00\x00" + struct.pack(">I", 0x61)
POINTER = b"\x05\x01" + struct.pack(">HH", 10, 10)
CUT = b"\x06\x00\x00\x00" + struct.pack(">i", 5) + b"rm -r"
CUT_EXT = b"\x06\x00\x00\x00" + struct.pack(">i", -4) + b"\x00\x00\x00\x01"
FENCE = b"\xf8\x00\x00\x00" + struct.pack(">I", 1) + b"\x02" + b"xy"
DESKTOP = b"\xfb\x00" + struct.pack(">HH", 640, 480) + b"\x01\x00" + b"S" * 16
QEMU_KEY = b"\xff\x00" + b"\x00\x01" + struct.pack(">II", 0x61, 30)
CONT = b"\x96\x01" + struct.pack(">HHHH", 0, 0, 800, 600)

ALLOWED = HANDSHAKE + PIXFMT + ENCODINGS + FBREQ + FENCE + CONT
INPUT = KEY + POINTER + CUT + CUT_EXT + DESKTOP + QEMU_KEY


def _interleaved() -> bytes:
    return (HANDSHAKE + PIXFMT + KEY + ENCODINGS + POINTER + FBREQ + CUT
            + FENCE + CUT_EXT + DESKTOP + QEMU_KEY + CONT)


class FilterTests(unittest.TestCase):
    def test_input_messages_are_dropped_and_the_rest_passes(self):
        f = vm_console.RfbViewOnlyFilter()
        self.assertEqual(f.feed(_interleaved()), ALLOWED)
        self.assertEqual(f.dropped, len(INPUT))

    def test_byte_at_a_time_gives_the_same_stream(self):
        f = vm_console.RfbViewOnlyFilter()
        data = _interleaved()
        out = b"".join(f.feed(data[i:i + 1]) for i in range(len(data)))
        self.assertEqual(out, ALLOWED)

    def test_split_inside_a_dropped_body(self):
        f = vm_console.RfbViewOnlyFilter()
        data = HANDSHAKE + CUT + FBREQ
        cut = len(HANDSHAKE) + 10
        self.assertEqual(f.feed(data[:cut]) + f.feed(data[cut:]), HANDSHAKE + FBREQ)

    def test_security_none(self):
        f = vm_console.RfbViewOnlyFilter()
        data = b"RFB 003.007\n\x01\x00" + KEY + FBREQ
        self.assertEqual(f.feed(data), b"RFB 003.007\n\x01\x00" + FBREQ)

    def test_unparseable_streams_fail_closed(self):
        for data in (
            b"RFB 003.003\n",               # 3.3: server picks the security type
            b"GET / HTTP/1.1\n",
            b"RFB 003.008\n\x13",           # VeNCrypt: cannot follow the stream
            HANDSHAKE + b"\x07",            # unknown message type
            HANDSHAKE + b"\xff\x01",        # QEMU audio message
        ):
            with self.subTest(data=data):
                with self.assertRaises(vm_console.ViewOnlyViolation):
                    vm_console.RfbViewOnlyFilter().feed(data)


class _FakeWebSocket:
    def __init__(self, frames):
        self.frames = list(frames)
        self.sent = []

    async def receive(self):
        if self.frames:
            return {"type": "websocket.receive", "bytes": self.frames.pop(0)}
        await asyncio.sleep(0)
        return {"type": "websocket.disconnect", "code": 1000}

    async def send_bytes(self, data):
        self.sent.append(data)


class _FakeWriter:
    def __init__(self):
        self.data = bytearray()

    def write(self, data):
        self.data += data

    async def drain(self):
        pass


def _bridge(frames, view_only):
    writer = _FakeWriter()

    async def go():
        reader = asyncio.StreamReader()
        return await asyncio.wait_for(
            vm_console.bridge(_FakeWebSocket(frames), reader, writer,
                              view_only=view_only), 3)

    return asyncio.run(go()), bytes(writer.data)


class BridgeTests(unittest.TestCase):
    def test_view_only_bridge_never_forwards_input(self):
        data = _interleaved()
        frames = [data[i:i + 7] for i in range(0, len(data), 7)]
        (reason, up, _), forwarded = _bridge(frames, True)
        self.assertEqual(forwarded, ALLOWED)
        self.assertEqual(reason, "disconnect")
        self.assertEqual(up, len(data))

    def test_view_only_violation_ends_the_bridge(self):
        (reason, _, _), forwarded = _bridge([b"RFB 003.003\n", KEY], True)
        self.assertEqual(reason, "view_only_violation")
        self.assertEqual(forwarded, b"")

    def test_interactive_bridge_is_unchanged(self):
        data = _interleaved()
        (reason, _, _), forwarded = _bridge([data], False)
        self.assertEqual(forwarded, data)


class ConsoleWebsocketTests(unittest.TestCase):
    def test_view_only_ticket_turns_the_filter_on(self):
        target = vm_console.ConsoleTarget(
            console_id="utm:" + "0" * 36, vm_uuid="0" * 36, protocol="vnc",
            host="127.0.0.1", port=5900, view_only=True)
        ticket = vm_console._Ticket("d", target.console_id, "admin", "s", True, 0)
        seen = {}

        async def fake_bridge(ws, reader, writer, still_valid=None, view_only=False):
            seen["view_only"] = view_only
            return "disconnect", 0, 0

        class WS:
            query_params = {"ticket": "t"}

            async def accept(self):
                pass

            async def close(self, code=1000):
                pass

        class W:
            def close(self):
                pass

            async def wait_closed(self):
                pass

        async def open_connection(host, port):
            return asyncio.StreamReader(), W()

        async def admin(_ws):
            return ("tok", "admin")

        with mock.patch.object(websocket_security, "authenticate_websocket", new=admin), \
                mock.patch.object(vm_console, "resolve_target", return_value=target), \
                mock.patch.object(vm_console, "consume_ticket", return_value=ticket), \
                mock.patch("hub.vms_svc.utm_vm_running", return_value=True), \
                mock.patch.object(vm_console.asyncio, "open_connection", new=open_connection), \
                mock.patch.object(vm_console, "bridge", new=fake_bridge), \
                mock.patch.object(terminal_svc, "_audit"):
            with vm_console._lock:
                vm_console._sessions.clear()
            asyncio.run(vm_console.console_websocket(WS(), target.console_id))
        self.assertIs(seen["view_only"], True)


if __name__ == "__main__":
    unittest.main()
