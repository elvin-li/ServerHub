"""POST /api/terminal/run has a concurrency ceiling.

The interactive PTY has MAX_SESSIONS; the one-shot run had none.  Each run is
a sync route that holds one of anyio's 40 worker threads for up to
MAX_TIMEOUT (120 s), and every other sync route in the panel waits for the
same threads.  Forty slow commands (a stuck ``docker exec``, ``sleep``) froze
the whole panel for two minutes.  Past MAX_CONCURRENT_RUNS the run now answers
the coded 429 ``terminal.too_many_runs`` at once, and a finished or failed run
gives its slot back.
"""
from __future__ import annotations

import sys
import threading
import unittest
from pathlib import Path
from unittest import mock

from fastapi import HTTPException

BASE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE))

from hub import terminal_svc  # noqa: E402
from hub.errors import CODES, api_error  # noqa: E402


class RunSlotTests(unittest.TestCase):
    def test_code_is_registered(self):
        self.assertEqual(CODES["terminal.too_many_runs"][0], 429)

    def test_runs_past_the_ceiling_are_refused_and_slots_come_back(self):
        limit = terminal_svc.MAX_CONCURRENT_RUNS
        release = threading.Event()
        started = threading.Semaphore(0)

        def slow(*_a, **_k):
            started.release()
            release.wait(10)
            return {"ok": True}

        errors = []
        with mock.patch.object(terminal_svc, "run_host", side_effect=slow):
            threads = [
                threading.Thread(target=terminal_svc.execute, args=("host", "sleep 1"))
                for _ in range(limit)
            ]
            for t in threads:
                t.start()
            for _ in range(limit):
                self.assertTrue(started.acquire(timeout=5))
            try:
                terminal_svc.execute("host", "true")
            except HTTPException as exc:
                errors.append(exc)
            release.set()
            for t in threads:
                t.join(5)
            self.assertEqual(len(errors), 1)
            self.assertEqual(errors[0].status_code, 429)
            self.assertEqual(errors[0].detail["code"], "terminal.too_many_runs")
            # Every slot is free again.
            self.assertEqual(terminal_svc.execute("host", "true"), {"ok": True})

    def test_a_failed_run_gives_its_slot_back(self):
        with mock.patch.object(
            terminal_svc, "run_host",
            side_effect=api_error("terminal.timeout", seconds=1),
        ):
            for _ in range(terminal_svc.MAX_CONCURRENT_RUNS + 2):
                with self.assertRaises(HTTPException) as raised:
                    terminal_svc.execute("host", "x")
                self.assertEqual(raised.exception.detail["code"], "terminal.timeout")


if __name__ == "__main__":
    unittest.main()
