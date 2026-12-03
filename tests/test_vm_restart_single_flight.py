"""One restart worker per VM, however many times the button is pressed.

``vms_svc._utm_restart_async`` and ``actions.vm_restart_async`` started a new
daemon thread for every POST.  Each worker runs ``utmctl stop --force`` and
then polls status up to 40 times (several minutes), so a double click or a
looping script stacked workers that all force-stopped and started the same VM
and held a thread each until they finished.
"""
from __future__ import annotations

import sys
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch

BASE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE))

from hub import actions, vms_svc  # noqa: E402


class _Spawn:
    """A ``utmctl`` runner that parks the first ``stop`` until released."""

    def __init__(self):
        self.stops = 0
        self.starts = 0
        self.parked = threading.Event()
        self.release = threading.Event()
        self.lock = threading.Lock()

    def __call__(self, argv, timeout=10):
        verb = argv[1]
        with self.lock:
            if verb == "stop":
                self.stops += 1
            elif verb == "start":
                self.starts += 1
        if verb == "stop":
            self.parked.set()
            self.release.wait(timeout=10)
            return (0, "", "")
        if verb == "status":
            return (0, "stopped", "")
        return (0, "", "")


def _join_workers(_prefix: str = "", timeout: float = 5.0) -> None:
    """Wait for every restart worker to end (each frees its slot last)."""
    deadline = time.monotonic() + timeout
    while vms_svc._restarting and time.monotonic() < deadline:
        time.sleep(0.01)


class UtmRestartSingleFlight(unittest.TestCase):
    def setUp(self):
        self.addCleanup(vms_svc._restarting.clear)
        self.spawn = _Spawn()
        for patcher in (
            patch.object(vms_svc, "_spawn", self.spawn),
            patch.object(vms_svc, "_invalidate", lambda: None),
        ):
            patcher.start()
            self.addCleanup(patcher.stop)
        self.addCleanup(self.spawn.release.set)
        self.addCleanup(_join_workers, "vm-restart")

    def test_repeat_posts_while_one_runs_start_no_second_worker(self):
        first = vms_svc._utm_restart_async("vm1")
        self.assertTrue(first["ok"])
        self.assertTrue(self.spawn.parked.wait(5))
        before = threading.active_count()
        for _ in range(10):
            again = vms_svc._utm_restart_async("vm1")
            self.assertTrue(again["ok"])
            self.assertIn("already", again["message"].lower())
        self.assertEqual(threading.active_count(), before)
        self.assertEqual(self.spawn.stops, 1)
        self.spawn.release.set()
        _join_workers("vm-restart")
        self.assertEqual(self.spawn.starts, 1)

    def test_other_vms_restart_independently(self):
        vms_svc._utm_restart_async("vm1")
        self.assertTrue(self.spawn.parked.wait(5))
        other = vms_svc._utm_restart_async("vm2")
        self.assertNotIn("already", other["message"].lower())
        self.spawn.release.set()
        _join_workers("vm-restart")
        self.assertEqual(self.spawn.starts, 2)

    def test_the_slot_frees_when_the_worker_ends(self):
        self.spawn.release.set()
        vms_svc._utm_restart_async("vm1")
        _join_workers("vm-restart")
        again = vms_svc._utm_restart_async("vm1")
        self.assertNotIn("already", again["message"].lower())
        _join_workers("vm-restart")
        self.assertEqual(self.spawn.stops, 2)

    def test_the_slot_frees_when_the_runner_raises(self):
        calls = []

        def boom(argv, timeout=10):
            calls.append(argv[1])
            raise RuntimeError("runner broke")

        with patch.object(vms_svc, "_spawn", boom), patch.object(threading, "excepthook", lambda args: None):
            vms_svc._utm_restart_async("vm1")
            _join_workers("vm-restart")
        self.assertNotIn("vm1", vms_svc._restarting)


class LegacyRestartSingleFlight(unittest.TestCase):
    def test_repeat_calls_share_the_vms_guard(self):
        stops = []
        release = threading.Event()

        def fake_sh(argv, timeout=10, **kw):
            if argv[1] == "stop":
                stops.append(argv)
                release.wait(10)
            return (0, "stopped", "")

        self.addCleanup(release.set)
        self.addCleanup(_join_workers, "vm-restart")
        with patch.object(actions, "sh", fake_sh), patch.object(actions.time, "sleep", lambda s: None):
            rc, msg, _ = actions.vm_restart_async("vm9")
            self.assertEqual(rc, 0)
            for _ in range(5):
                rc, msg, _ = actions.vm_restart_async("vm9")
                self.assertEqual(rc, 0)
                self.assertIn("already", msg.lower())
            release.set()
            _join_workers("vm-restart")
        self.assertEqual(len(stops), 1)


if __name__ == "__main__":
    unittest.main()
