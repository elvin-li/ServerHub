"""A failed listener read keeps the last good snapshot.

``lsof_listen_snapshot`` cached ``[]`` for _LSOF_TTL when the in-process read
was unavailable and ``lsof`` failed or timed out (rc != 0, 10 s timeout on a
loaded host).  For those 5 s every running agent resolved no listening port
(``ports_for_pid``), so the status rows lost the ports and URLs they had a
moment before.  A failure now keeps the last good rows; a real empty answer
(rc 0, header only) is still published as empty, and invalidate (a start or
stop) forgets the old rows.
"""
from __future__ import annotations

import sys
import unittest
from pathlib import Path
from unittest import mock

BASE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE))

from hub import adaptive  # noqa: E402

_HEADER = "COMMAND PID USER FD TYPE DEVICE SIZE/OFF NODE NAME\n"
_ROW = "node 4242 me 20u IPv4 0x1 0t0 TCP *:3000 (LISTEN)\n"


class KeepLastGoodTests(unittest.TestCase):
    def setUp(self):
        adaptive.invalidate_lsof_snapshot()
        self.addCleanup(adaptive.invalidate_lsof_snapshot)
        p = mock.patch.object(adaptive, "listen_rows", return_value=None)
        p.start()
        self.addCleanup(p.stop)

    def _read(self, answer):
        with mock.patch.object(adaptive, "sh", return_value=answer):
            # Expire the TTL without bumping the generation.
            adaptive._lsof_cache["t"] = 0.0
            return adaptive.lsof_listen_snapshot()

    def test_timeout_keeps_the_previous_rows(self):
        good = self._read((0, _HEADER + _ROW, ""))
        self.assertEqual([r["port"] for r in good], [3000])
        kept = self._read((-1, "", "timeout"))
        self.assertEqual([r["port"] for r in kept], [3000])
        with mock.patch.object(adaptive, "sh", return_value=(-1, "", "timeout")):
            self.assertEqual(adaptive.ports_for_pid(4242), [3000])

    def test_real_empty_answer_is_published(self):
        self._read((0, _HEADER + _ROW, ""))
        self.assertEqual(self._read((0, _HEADER, "")), [])

    def test_invalidate_forgets_the_last_good_rows(self):
        self._read((0, _HEADER + _ROW, ""))
        adaptive.invalidate_lsof_snapshot()
        self.assertEqual(self._read((-1, "", "timeout")), [])

    def test_failure_with_no_history_is_empty(self):
        self.assertEqual(self._read((1, "", "boom")), [])


if __name__ == "__main__":
    unittest.main()
