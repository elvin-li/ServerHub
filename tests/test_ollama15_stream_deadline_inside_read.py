"""The chat-stream wall deadline must hold inside one read, not only between reads.

``GENERATE_TIMEOUT`` is a per-``recv`` socket timeout, and the stream used
``readline(64 KiB)``: a peer that trickled one byte at a time with no newline,
each byte inside the read timeout, kept a single ``readline`` (and the
threadpool worker) busy far past ``STREAM_DEADLINE``; a silent peer was
waited on for the whole ``GENERATE_TIMEOUT`` even with a second left on the
deadline.  The upstream is a real ``http.client.HTTPResponse`` over a
``socketpair``: nothing connects anywhere.
"""
from __future__ import annotations

import http.client
import json
import socket
import sys
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

BASE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE))

from hub import ollama_svc  # noqa: E402

MSGS = [{"role": "user", "content": "hi"}]
HEAD = (b"HTTP/1.1 200 OK\r\nContent-Type: application/x-ndjson\r\n"
        b"Transfer-Encoding: chunked\r\n\r\n")


class _Peer:
    """Server half of a socketpair that writes *first* and then trickles."""

    def __init__(self, first: bytes, trickle: bytes | None, every: float):
        self.ours, self.theirs = socket.socketpair()
        self.stop = threading.Event()
        self.first, self.trickle, self.every = first, trickle, every
        self.thread = threading.Thread(target=self._run, daemon=True)

    def _run(self):
        try:
            self.theirs.sendall(HEAD + self.first)
            while not self.stop.wait(self.every):
                if self.trickle is not None:
                    self.theirs.sendall(self.trickle)
        except OSError:
            pass

    def response(self):
        self.thread.start()
        resp = http.client.HTTPResponse(self.ours)
        resp.begin()
        return resp

    def close(self):
        self.stop.set()
        for s in (self.theirs, self.ours):
            try:
                s.close()
            except OSError:
                pass


class StreamDeadlineInsideRead(unittest.TestCase):
    def _drain_in_thread(self, peer, deadline, read_timeout, budget=8.0):
        out: list = []
        errors: list = []

        def consume():
            try:
                with mock.patch.object(ollama_svc, "_open_chat_http",
                                       return_value=peer.response()):
                    out.extend(ollama_svc.start_chat_stream("qwen3:4b", MSGS))
            except BaseException as e:  # noqa: BLE001 - reported to the test
                errors.append(e)

        with mock.patch.object(ollama_svc, "STREAM_DEADLINE", deadline), \
                mock.patch.object(ollama_svc, "GENERATE_TIMEOUT", read_timeout):
            t0 = time.monotonic()
            worker = threading.Thread(target=consume, daemon=True)
            worker.start()
            worker.join(budget)
            elapsed = time.monotonic() - t0
            alive = worker.is_alive()
            peer.close()
            worker.join(5)
        self.assertFalse(alive, "one read outlived the stream deadline")
        self.assertFalse(errors, errors)
        return out, elapsed

    def test_byte_trickle_without_newline_is_cut_at_the_deadline(self):
        # One 64 KiB chunk announced, then one byte every 20 ms: each recv is
        # well inside the read timeout, the line never ends.
        peer = _Peer(b"10000\r\n" + b'{"message":{"content":"', b"x", 0.02)
        out, elapsed = self._drain_in_thread(peer, deadline=0.5, read_timeout=5.0)
        self.assertLess(elapsed, 3.0)
        last = json.loads(out[-1])
        self.assertTrue(last.get("error"))
        self.assertTrue(last.get("done"))

    def test_silent_peer_is_cut_at_the_deadline_not_the_read_timeout(self):
        line = b'{"message":{"content":"a"},"done":false}\n'
        first = b"%x\r\n" % len(line) + line + b"\r\n"
        peer = _Peer(first, None, 0.05)
        out, elapsed = self._drain_in_thread(peer, deadline=0.5, read_timeout=30.0)
        self.assertLess(elapsed, 3.0)
        self.assertEqual(out[0], line)
        last = json.loads(out[-1])
        self.assertTrue(last.get("error"))
        self.assertTrue(last.get("done"))

    def test_chunk_size_line_trickle_is_cut_at_the_deadline(self):
        # RSEC2 T3: the body is chunked, and ``read1`` reads the chunk-size
        # line with ``readline(65537)``.  A peer trickling hex digits of that
        # line every 20 ms (each recv inside the read timeout) held one read
        # for up to 65 536 timeouts; the deadline timer must cut it.
        peer = _Peer(b"", b"1", 0.02)
        out, elapsed = self._drain_in_thread(peer, deadline=0.5, read_timeout=5.0)
        self.assertLess(elapsed, 3.0)
        self.assertEqual(len(out), 1, out)
        self.assertEqual(out[-1], ollama_svc._STREAM_CUT)

    def test_finished_stream_cancels_the_deadline_timer(self):
        line = b'{"message":{"content":""},"done":true}\n'
        body = b"%x\r\n" % len(line) + line + b"\r\n0\r\n\r\n"
        peer = _Peer(body, None, 10.0)
        timers = []
        real = ollama_svc._arm_stream_deadline

        def spy(*a, **kw):
            t = real(*a, **kw)
            timers.append(t)
            return t

        with mock.patch.object(ollama_svc, "_arm_stream_deadline", spy):
            out, _ = self._drain_in_thread(peer, deadline=30.0, read_timeout=5.0)
        self.assertEqual(out, [line])
        self.assertEqual(len(timers), 1)
        timers[0].join(2)
        self.assertFalse(timers[0].is_alive(), "timer left running after the stream")

    def test_lines_split_across_reads_are_reassembled(self):
        lines = [b'{"message":{"content":"he"},"done":false}\n',
                 b'{"message":{"content":"llo"},"done":false}\n',
                 b'{"message":{"content":""},"done":true}\n']
        blob = b"".join(lines)
        # Chunk boundaries fall in the middle of lines.
        parts = [blob[:10], blob[10:50], blob[50:]]
        body = b"".join(b"%x\r\n" % len(p) + p + b"\r\n" for p in parts) + b"0\r\n\r\n"
        peer = _Peer(body, None, 10.0)
        out, _ = self._drain_in_thread(peer, deadline=5.0, read_timeout=5.0)
        self.assertEqual(out, lines)


class StreamCutIsCoded(unittest.TestCase):
    """The cut line carries a code the SPA translates (en / zh-CN / ja)."""

    def test_cut_line_has_the_code_and_the_english_text(self):
        line = json.loads(ollama_svc._STREAM_CUT)
        self.assertEqual(line["code"], "ollama.stream_cut")
        self.assertTrue(line["done"])
        self.assertEqual(line["error"], ollama_svc.CODES["ollama.stream_cut"][1])
        self.assertTrue(ollama_svc._STREAM_CUT.endswith(b"\n"))


if __name__ == "__main__":
    unittest.main()
