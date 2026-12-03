"""softwareupdate / brew outdated are slow probes: one run at a time, cached, backed off.

The panel log showed ``softwareupdate -l`` timing out 48 times (45 s limit on a
30-120 s command, relaunched by every warmer pass) and ``brew outdated`` 42 times.
"""
from __future__ import annotations

import sys
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

BASE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE))

from hub import tools_svc  # noqa: E402

OK_OUT = "Software Update Tool\n* Label: macOS 26.2\n"


class Base(unittest.TestCase):
    def setUp(self):
        self._saved = (
            tools_svc._macos_retry_at, tools_svc._macos_fail_streak,
            tools_svc._brew_retry_at, tools_svc._brew_fail_streak,
        )
        tools_svc._macos_cache.update(t=0.0, v=None)
        tools_svc._macos_retry_at = 0.0
        tools_svc._macos_fail_streak = 0
        tools_svc._brew_retry_at = 0.0
        tools_svc._brew_fail_streak = 0
        tools_svc._updates_cache.update(t=0.0, v=None)
        self.addCleanup(self.restore)

    def restore(self):
        (tools_svc._macos_retry_at, tools_svc._macos_fail_streak,
         tools_svc._brew_retry_at, tools_svc._brew_fail_streak) = self._saved
        tools_svc._macos_cache.update(t=0.0, v=None)
        tools_svc._updates_cache.update(t=0.0, v=None)


class MacosProbeTests(Base):
    def test_timeout_is_long_enough_for_softwareupdate(self):
        seen = {}

        def fake_sh(cmd, timeout=10, **kw):
            seen["timeout"] = timeout
            return 0, OK_OUT, ""

        with mock.patch.object(tools_svc, "_sh", fake_sh):
            tools_svc._macos_updates()
        self.assertGreaterEqual(seen["timeout"], 120)

    def test_second_snapshot_reuses_the_clean_answer(self):
        calls = []

        def fake_sh(cmd, **kw):
            calls.append(cmd)
            return 0, OK_OUT, ""

        with mock.patch.object(tools_svc, "_sh", fake_sh):
            first = tools_svc._macos_snapshot(False)
            second = tools_svc._macos_snapshot(False)
        self.assertTrue(first["has_updates"])
        self.assertIs(first, second)
        self.assertEqual(len(calls), 1)

    def test_concurrent_requests_share_one_run(self):
        calls = []

        def fake_sh(cmd, **kw):
            calls.append(cmd)
            time.sleep(0.2)
            return 0, OK_OUT, ""

        with mock.patch.object(tools_svc, "_sh", fake_sh):
            threads = [threading.Thread(target=tools_svc._macos_snapshot, args=(True,))
                       for _ in range(6)]
            for t in threads:
                t.start()
            for t in threads:
                t.join()
        self.assertEqual(len(calls), 1)

    def test_slow_run_answers_checking_then_the_snapshot_is_patched(self):
        gate = threading.Event()

        def fake_sh(cmd, **kw):
            gate.wait(5)
            return 0, OK_OUT, ""

        with mock.patch.object(tools_svc, "_sh", fake_sh), \
                mock.patch.object(tools_svc, "_MACOS_GRACE", 0.05):
            out = tools_svc._macos_snapshot(False)
            self.assertTrue(out["checking"])
            tools_svc._updates_cache.update(
                t=time.time(), v={"macos": out, "brew": {}, "github": {}})
            gate.set()
            deadline = time.time() + 5
            while time.time() < deadline:
                if not tools_svc._updates_cache["v"]["macos"].get("checking"):
                    break
                time.sleep(0.02)
        self.assertTrue(tools_svc._updates_cache["v"]["macos"]["has_updates"])

    def test_a_person_force_over_an_old_answer_says_checking_until_the_new_one(self):
        # Before the single-flight cache, Check now waited for softwareupdate
        # and showed its fresh answer.  A run that outlives the grace must not
        # hand back the previous answer as if it were the new one: the SPA
        # rechecks only while ``checking`` is set, and the finished run patches
        # only a ``checking`` snapshot, so the old lines stayed for 10 minutes.
        old = {"ok": True, "lines": ["old"], "raw": "old", "has_updates": False}
        tools_svc._macos_cache.update(t=time.time(), v=old)
        gate = threading.Event()

        def fake_sh(cmd, **kw):
            gate.wait(5)
            return 0, OK_OUT, ""

        with mock.patch.object(tools_svc, "_sh", fake_sh), \
                mock.patch.object(tools_svc, "_MACOS_GRACE", 0.05):
            out = tools_svc._macos_snapshot(True)
            self.assertTrue(out.get("checking"), out)
            self.assertFalse(old.get("checking"), "the cached answer is not mutated")
            tools_svc._updates_cache.update(
                t=time.time(), v={"macos": out, "brew": {}, "github": {}})
            gate.set()
            deadline = time.time() + 5
            while time.time() < deadline:
                if not tools_svc._updates_cache["v"]["macos"].get("checking"):
                    break
                time.sleep(0.02)
        self.assertTrue(tools_svc._updates_cache["v"]["macos"]["has_updates"])

    def test_a_run_that_ends_before_the_snapshot_is_stored_is_not_left_checking(self):
        # The run can finish after the grace but before check_updates stores
        # its snapshot (brew outdated is still running): the worker's patch
        # then finds no "checking" snapshot, and the one stored next said
        # "checking" for the whole 10 min TTL.
        old = {"ok": True, "lines": ["old"], "raw": "old", "has_updates": False}
        tools_svc._macos_cache.update(t=time.time(), v=old)
        gate = threading.Event()
        ran = threading.Event()
        answered = threading.Event()
        real_snapshot = tools_svc._macos_snapshot

        def snapshot(explicit=False):
            try:
                return real_snapshot(explicit)
            finally:
                answered.set()

        def fake_sh(cmd, **kw):
            gate.wait(5)
            ran.set()
            return 0, OK_OUT, ""

        def slow_brew():
            # The macOS card has answered "checking"; now let softwareupdate
            # finish (its worker patches nothing yet) before the store.
            answered.wait(5)
            gate.set()
            ran.wait(5)
            deadline = time.time() + 5
            while tools_svc._macos_inflight is not None and time.time() < deadline:
                time.sleep(0.01)
            return {"ok": True, "outdated": [], "count": 0, "raw": ""}

        with mock.patch.object(tools_svc, "_sh", fake_sh), \
                mock.patch.object(tools_svc, "_MACOS_GRACE", 0.0), \
                mock.patch.object(tools_svc, "_brew_outdated", slow_brew), \
                mock.patch.object(tools_svc, "_macos_snapshot", snapshot), \
                mock.patch.object(tools_svc, "github_update_status",
                                  return_value={"ok": False}):
            out = tools_svc.check_updates(force=True)
        self.assertFalse(out["macos"].get("checking"), out["macos"])
        self.assertTrue(out["macos"]["has_updates"])
        self.assertFalse(tools_svc._updates_cache["v"]["macos"].get("checking"))

    def test_a_person_force_that_finishes_in_the_grace_returns_the_new_answer(self):
        old = {"ok": True, "lines": ["old"], "raw": "old", "has_updates": False}
        tools_svc._macos_cache.update(t=time.time(), v=old)
        with mock.patch.object(tools_svc, "_sh", lambda *a, **k: (0, OK_OUT, "")):
            out = tools_svc._macos_snapshot(True)
        self.assertTrue(out["has_updates"])
        self.assertFalse(out.get("checking"))

    def test_timeout_backs_off_and_serves_the_previous_answer(self):
        good = {"ok": True, "lines": ["old"], "raw": "old", "has_updates": False}
        tools_svc._macos_cache.update(t=time.time() - tools_svc._MACOS_TTL - 1, v=good)
        calls = []

        def fake_sh(cmd, **kw):
            calls.append(cmd)
            return -1, "", "timeout"

        with mock.patch.object(tools_svc, "_sh", fake_sh):
            self.assertIs(tools_svc._macos_snapshot(False), good)
            self.assertIs(tools_svc._macos_snapshot(False), good)
            self.assertIs(tools_svc._macos_snapshot(False), good)
        self.assertEqual(len(calls), 1)
        self.assertGreater(tools_svc._macos_retry_at, time.time() + 1000)

    def test_timeout_without_history_reads_as_timeout_not_checking(self):
        with mock.patch.object(tools_svc, "_sh", lambda *a, **k: (-1, "", "timeout")):
            tools_svc._macos_snapshot(False)
            out = tools_svc._macos_snapshot(False)
        self.assertEqual(out["raw"], "timeout")
        self.assertFalse(out.get("checking"))

    def test_a_person_force_bypasses_the_backoff(self):
        tools_svc._macos_retry_at = time.time() + 5000
        calls = []

        def fake_sh(cmd, **kw):
            calls.append(cmd)
            return 0, OK_OUT, ""

        with mock.patch.object(tools_svc, "_sh", fake_sh):
            tools_svc._macos_snapshot(True)
        self.assertEqual(len(calls), 1)


class BrewBackoffTests(Base):
    def test_consecutive_timeouts_double_the_cooldown(self):
        gaps = []
        with mock.patch.object(tools_svc, "BREW", "/bin/sh"), \
                mock.patch.object(tools_svc, "_brew_busy", return_value=False), \
                mock.patch.object(tools_svc, "_sh", return_value=(-1, "", "timeout")):
            for _ in range(3):
                tools_svc._brew_retry_at = 0.0
                now = time.time()
                tools_svc._brew_outdated()
                gaps.append(round(tools_svc._brew_retry_at - now))
        self.assertEqual(gaps[1], 2 * gaps[0])
        self.assertEqual(gaps[2], 2 * gaps[1])

    def test_success_resets_the_streak(self):
        tools_svc._brew_fail_streak = 3
        with mock.patch.object(tools_svc, "BREW", "/bin/sh"), \
                mock.patch.object(tools_svc, "_brew_busy", return_value=False), \
                mock.patch.object(tools_svc, "_sh", return_value=(0, "", "")):
            tools_svc._brew_outdated()
        self.assertEqual(tools_svc._brew_fail_streak, 0)


class LaunchesPerHourTests(Base):
    def test_warmer_launches_per_simulated_hour_on_a_stuck_host(self):
        """Warmer cadence (400 s) for 1 h, both probes timing out."""
        now = [time.time()]
        launches = {"softwareupdate": 0, "brew": 0}

        def fake_sh(cmd, **kw):
            launches["softwareupdate" if "softwareupdate" in cmd[0] else "brew"] += 1
            return -1, "", "timeout"

        clock = mock.Mock(side_effect=lambda: now[0])
        tools_svc._warm_ctx.on = True
        self.addCleanup(setattr, tools_svc._warm_ctx, "on", False)
        with mock.patch.object(tools_svc, "BREW", "/bin/sh"), \
                mock.patch.object(tools_svc, "_brew_busy", return_value=False), \
                mock.patch.object(tools_svc, "_sh", fake_sh), \
                mock.patch.object(tools_svc, "_MACOS_GRACE", 5.0), \
                mock.patch.object(tools_svc, "_github_latest", return_value={"ok": False}), \
                mock.patch.object(tools_svc.time, "time", clock):
            for _ in range(9):
                tools_svc.check_updates(force=True)
                now[0] += 400
        print(f"\n[L03] softwareupdate+brew outdated launches/hour (9 warmer passes): "
              f"before 9+2, after {launches['softwareupdate']}+{launches['brew']}")
        self.assertLessEqual(launches["softwareupdate"], 2)
        self.assertLessEqual(launches["brew"], 2)


if __name__ == "__main__":
    unittest.main()
