"""A read probe that timed out is not respawned on every poll.

``ps aux``, ``diskutil info``, ``top -l 1``, ``ifconfig`` and friends timed out
23 / 20 / 7 / 2 times in the panel log on a loaded host: each poll paid the whole
timeout again.  After a timeout the same argv is held off for a growing window
and answered as the timeout it would have been.
"""
from __future__ import annotations

import subprocess
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

BASE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE))

from hub import util  # noqa: E402

PS = ["/bin/ps", "aux"]


class Clock:
    def __init__(self):
        self.t = 1000.0

    def __call__(self):
        return self.t


class ProbeHoldTests(unittest.TestCase):
    def setUp(self):
        self.clock = Clock()
        p = patch.object(util, "_probe_clock", self.clock)
        p.start()
        self.addCleanup(p.stop)
        with util._probe_lock:
            util._probe_hold.clear()
        with util._noisy_log_lock:
            util._noisy_log_at.clear()
        self.addCleanup(util._probe_hold.clear)
        self.calls = []

    def stall(self, argv, timeout=1):
        self.calls.append(list(argv))
        raise subprocess.TimeoutExpired(argv, timeout)

    def test_second_poll_is_answered_without_spawning(self):
        with patch.object(util, "_run_pipe_bounded", side_effect=lambda a, **k: self.stall(a)), \
                patch.object(util.log, "warning"):
            first = util.sh(PS, timeout=1)
            second = util.sh(PS, timeout=1)
        self.assertEqual(first, (-1, "", "timeout"))
        self.assertEqual(second, (-1, "", "timeout"))
        self.assertEqual(len(self.calls), 1)

    def test_hold_expires_and_grows(self):
        with patch.object(util, "_run_pipe_bounded", side_effect=lambda a, **k: self.stall(a)), \
                patch.object(util.log, "warning"):
            util.sh(PS)
            self.clock.t += util._PROBE_HOLD_FIRST + 1
            util.sh(PS)  # second spawn, second timeout -> hold doubles
            self.clock.t += util._PROBE_HOLD_FIRST + 1
            util.sh(PS)  # still inside the doubled hold
        self.assertEqual(len(self.calls), 2)

    def test_hold_is_capped(self):
        with patch.object(util, "_run_pipe_bounded", side_effect=lambda a, **k: self.stall(a)), \
                patch.object(util.log, "warning"):
            for _ in range(12):
                util.sh(PS)
                self.clock.t += util._PROBE_HOLD_MAX + 1
        self.assertEqual(len(self.calls), 12)

    def test_success_clears_the_hold(self):
        ok = (0, b"USER PID\n", b"", False)
        with patch.object(util, "_run_pipe_bounded", side_effect=lambda a, **k: self.stall(a)), \
                patch.object(util.log, "warning"):
            util.sh(PS)
        self.clock.t += util._PROBE_HOLD_FIRST + 1
        with patch.object(util, "_run_pipe_bounded", return_value=ok):
            self.assertEqual(util.sh(PS)[0], 0)
            self.assertEqual(util.sh(PS)[0], 0)
        self.assertEqual(util._probe_hold, {})

    def test_other_argv_and_actions_are_never_held(self):
        with patch.object(util, "_run_pipe_bounded", side_effect=lambda a, **k: self.stall(a)), \
                patch.object(util.log, "warning"):
            util.sh(PS)
            util.sh(["/bin/ps", "-p", "1"])
            for _ in range(3):
                util.sh(["/bin/launchctl", "kickstart", "gui/501/x"])
        self.assertEqual(len(self.calls), 5)

    def test_probe_set(self):
        for cmd in (
            ["/usr/sbin/diskutil", "info", "-plist", "disk4s1"],
            ["/usr/bin/top", "-l", "1"],
            ["/sbin/ifconfig", "-a"],
            ["/usr/sbin/networksetup", "-listallhardwareports"],
            ["/usr/sbin/ipconfig", "getifaddr", "en0"],
            ["/opt/homebrew/bin/brew", "services", "list", "--json"],
            ["/opt/homebrew/bin/cloudflared", "tunnel", "list"],
            ["/usr/local/bin/orb", "list"],
            ["utmctl", "list"],
        ):
            self.assertIsNotNone(util._probe_key(cmd), cmd)
        for cmd in (
            ["/usr/sbin/diskutil", "unmount", "disk4s1"],
            ["/opt/homebrew/bin/brew", "install", "x"],
            ["/usr/sbin/networksetup", "-setairportpower", "en0", "on"],
            ["/bin/launchctl", "kickstart", "-k", "x"],
            ["/usr/bin/diskutil", "eraseDisk"],
        ):
            self.assertIsNone(util._probe_key(cmd), cmd)

    def test_run_bytes_shares_the_hold(self):
        argv = ["/usr/sbin/diskutil", "info", "-plist", "disk9"]
        with patch.object(util, "_run_pipe_bounded", side_effect=lambda a, **k: self.stall(a)), \
                patch.object(util.log, "warning"):
            self.assertEqual(util.run_bytes(argv, timeout=1), (-1, b"", b"timeout"))
            self.assertEqual(util.run_bytes(argv, timeout=1), (-1, b"", b"timeout"))
        self.assertEqual(len(self.calls), 1)

    def test_launches_per_simulated_hour_on_a_stalled_host(self):
        """Poll every 5 s for an hour with ps wedged: spawns before vs after."""
        with patch.object(util, "_run_pipe_bounded", side_effect=lambda a, **k: self.stall(a)), \
                patch.object(util.log, "warning"):
            for _ in range(720):
                util.sh(PS)
                self.clock.t += 5.0
        before = 720
        after = len(self.calls)
        print(f"\n[L03] ps aux launches/hour on a stalled host: {before} -> {after}")
        self.assertLessEqual(after, 20)


if __name__ == "__main__":
    unittest.main()


class KickstartTimeoutIsReportedTests(unittest.TestCase):
    def test_actions_launchctl_names_the_command_that_timed_out(self):
        from hub import actions

        with patch.object(actions, "sh", return_value=(-1, "", "timeout")), \
                patch.object(actions, "invalidate_launchd"):
            rc, _, err = actions._launchctl(["kickstart", "-k", "gui/501/x"])
        self.assertEqual(rc, -1)
        self.assertEqual(err, "launchctl kickstart timed out after 10s")

    def test_other_failures_pass_through(self):
        from hub import actions

        with patch.object(actions, "sh", return_value=(113, "", "Could not find service")), \
                patch.object(actions, "invalidate_launchd"):
            self.assertEqual(actions._launchctl(["kickstart", "x"]),
                             (113, "", "Could not find service"))
