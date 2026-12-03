"""Streaming /api/chat must end even when the upstream never does.

``GENERATE_TIMEOUT`` is a per-read socket timeout, so a peer that keeps
sending bytes (normal-looking lines, or one endless line with no newline)
held the upstream connection and a threadpool worker open forever.  The
HTTP open is stubbed (``_open_chat_http``): nothing leaves the process.
"""
from __future__ import annotations

import contextlib
import json
import sys
import unittest
from pathlib import Path
from unittest import mock

BASE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE))

from hub import ollama_svc  # noqa: E402

MSGS = [{"role": "user", "content": "hi"}]


class _EndlessResp:
    def __init__(self, chunk: bytes):
        self.chunk = chunk
        self.reads = 0
        self.closed = False

    def readline(self, limit=-1):
        self.reads += 1
        if self.reads > 200_000:
            raise AssertionError("stream was never cut")
        return self.chunk[:limit] if limit and limit > 0 else self.chunk

    read1 = readline  # the stream reads bounded chunks since L35

    def close(self):
        self.closed = True


class ChatStreamBounds(unittest.TestCase):
    def _drain(self, resp, **patches):
        with contextlib.ExitStack() as stack:
            stack.enter_context(mock.patch.object(ollama_svc, "_open_chat_http", return_value=resp))
            for name, value in patches.items():
                stack.enter_context(mock.patch.object(ollama_svc, name, value, create=True))
            return list(ollama_svc.start_chat_stream("qwen3:4b", MSGS))

    def test_endless_token_lines_are_cut_by_the_byte_budget(self):
        line = json.dumps({"message": {"content": "x" * 200}, "done": False}).encode() + b"\n"
        resp = _EndlessResp(line)
        out = self._drain(resp, MAX_STREAM_BYTES=64 * 1024)
        last = json.loads(out[-1])
        self.assertTrue(last.get("error"))
        self.assertTrue(last.get("done"))
        self.assertTrue(resp.closed)
        self.assertLess(sum(len(x) for x in out), 64 * 1024 + 2 * len(line))

    def test_one_endless_line_is_cut_too(self):
        resp = _EndlessResp(b"x" * ollama_svc.MAX_NDJSON_LINE)
        out = self._drain(resp, MAX_STREAM_BYTES=1024 * 1024)
        self.assertEqual(len(out), 1)
        self.assertTrue(json.loads(out[0]).get("error"))
        self.assertTrue(resp.closed)

    def test_wall_deadline_cuts_a_slow_trickle(self):
        line = b'{"message":{"content":"a"},"done":false}\n'
        resp = _EndlessResp(line)
        clock = iter(range(0, 10_000_000, 30))
        with mock.patch.object(ollama_svc.time, "monotonic", side_effect=lambda: float(next(clock))):
            out = self._drain(resp)
        self.assertTrue(json.loads(out[-1]).get("error"))
        # 240 s deadline at 30 s per clock read: a handful of lines, not 200k.
        self.assertLess(len(out), 20)
        self.assertTrue(resp.closed)

    def test_normal_stream_passes_through_unchanged(self):
        body = [
            b'{"message":{"content":"he"},"done":false}\n',
            b'{"message":{"content":"llo"},"done":false}\n',
            b'{"message":{"content":""},"done":true}\n',
        ]

        class _Resp:
            closed = False

            def __init__(self):
                self.it = iter(body + [b""])

            def readline(self, limit=-1):
                return next(self.it)

            read1 = readline

            def close(self):
                _Resp.closed = True

        resp = _Resp()
        out = self._drain(resp)
        self.assertEqual(out, body)
        self.assertTrue(_Resp.closed)


if __name__ == "__main__":
    unittest.main()
