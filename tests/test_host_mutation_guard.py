"""The suite must never act on the real host (launchd jobs, processes, power).

Before the guard, every backend run on the operator's Mac executed
``launchctl bootout gui/<uid>/local.cloudflared-tunnel`` (cloudflared
uninstall/stop tests) and ``pkill -x filebrowser-bin`` (FileBrowser host-seam
tests).  The live tunnel was unloaded on every gates run and the panel raised
"Cloudflare Tunnel changed to down: Not loaded" alerts.
"""
from __future__ import annotations

import os
import subprocess
import unittest
from unittest import mock

from tests import _host_guard


class GuardInstalledTests(unittest.TestCase):
    def test_the_suite_installs_the_guard(self):
        self.assertTrue(_host_guard._installed)

    def test_a_real_mutating_spawn_is_refused_before_it_runs(self):
        # Label that cannot exist, so even an unguarded run would be harmless.
        argv = ["/bin/launchctl", "bootout", "gui/0/serverhub.tests.never-a-job"]
        with self.assertRaises(PermissionError):
            subprocess.run(argv, capture_output=True, check=False)
        self.assertIn(tuple(argv), _host_guard.refused)

    def test_shell_strings_are_refused_too(self):
        with self.assertRaises(PermissionError):
            subprocess.run("pkill -x serverhub-tests-never-a-process",
                           shell=True, capture_output=True, check=False)

    def test_hub_sh_reports_a_refused_spawn_as_a_failed_command(self):
        from hub import util
        with mock.patch.object(util, "_exe_missing", return_value=False):
            rc, _out, err = util._sh_spawn(
                ["/usr/bin/pkill", "-x", "serverhub-tests-never-a-process"])
        self.assertEqual(rc, -1)
        self.assertIn("refused host-mutating command", err)


class ClassifierTests(unittest.TestCase):
    def test_mutating_commands(self):
        for argv in (
            ["/bin/launchctl", "bootout", "gui/502/local.cloudflared-tunnel"],
            ["/bin/launchctl", "kickstart", "-k", "gui/502/x"],
            ["launchctl", "bootstrap", "gui/502", "/x.plist"],
            ["/opt/homebrew/bin/brew", "services", "stop", "cloudflared"],
            ["/usr/bin/pkill", "-x", "filebrowser-bin"],
            ["/usr/bin/killall", "Finder"],
            ["/usr/bin/osascript", "-e", "display notification \"x\""],
            ["/usr/bin/pmset", "sleepnow"],
            ["/usr/bin/sudo", "-n", "/sbin/shutdown", "-h", "now"],
            ["/bin/sh", "-c", "launchctl bootout gui/502/x; true"],
            "brew services restart nginx",
        ):
            with self.subTest(argv=argv):
                self.assertTrue(_host_guard.mutates_host(argv))

    def test_reads_are_allowed(self):
        for argv in (
            ["/bin/launchctl", "list"],
            ["/bin/launchctl", "print", "gui/502/local.cloudflared-tunnel"],
            ["/opt/homebrew/bin/brew", "services", "list", "--json"],
            ["/usr/bin/pmset", "-g", "batt"],
            ["/bin/ps", "aux"],
            ["/usr/bin/sudo", "-n", "/usr/local/libexec/serverhub/wg", "show", "all", "dump"],
            ["/bin/sh", "-c", "launchctl list | grep x"],
            [],
        ):
            with self.subTest(argv=argv):
                self.assertFalse(_host_guard.mutates_host(argv))

    def test_a_fake_binary_under_the_temp_dir_is_allowed(self):
        import tempfile
        fake = os.path.join(tempfile.gettempdir(), "bin", "launchctl")
        self.assertFalse(_host_guard.mutates_host([fake, "bootout", "gui/502/x"]))


if __name__ == "__main__":
    unittest.main()


class SignalGuardTests(unittest.TestCase):
    """``os.kill`` reaches the host without any spawn: cloudflared stop()
    SIGTERMs every ``cloudflared ... tunnel`` pid in the real ps table."""

    def test_a_signal_to_a_foreign_process_is_refused(self):
        import signal
        before = len(_host_guard.refused)
        # pid 1 (launchd/init) is never ours; SIGCONT is harmless even if the
        # guard were missing, and an unprivileged user gets EPERM anyway, so
        # the assertion is on the guard's own record.
        with self.assertRaises(PermissionError) as ctx:
            os.kill(1, signal.SIGCONT)
        self.assertIn("refused host-mutating signal", str(ctx.exception))
        self.assertEqual(_host_guard.refused[before:], [("os.kill", "1", str(int(signal.SIGCONT)))])

    def test_kill_minus_one_is_refused(self):
        import signal
        self.assertEqual(_host_guard._signal_refused("os.kill", (-1, signal.SIGTERM)),
                         ("os.kill", "-1", str(int(signal.SIGTERM))))

    def test_existence_probe_is_allowed(self):
        # Signal 0 only checks the pid, so the guard never refuses it.
        self.assertIsNone(_host_guard._signal_refused("os.kill", (1, 0)))
        os.kill(os.getpid(), 0)

    def test_own_child_in_a_new_session_can_be_signalled(self):
        import signal
        proc = subprocess.Popen(["sleep", "30"], start_new_session=True)
        try:
            os.kill(proc.pid, signal.SIGTERM)
            self.assertEqual(proc.wait(timeout=10), -signal.SIGTERM)
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()

    def test_own_child_group_can_be_signalled(self):
        import signal
        proc = subprocess.Popen(["sleep", "30"], start_new_session=True)
        try:
            os.killpg(proc.pid, signal.SIGTERM)
            self.assertEqual(proc.wait(timeout=10), -signal.SIGTERM)
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()

    def test_a_vanished_pid_is_left_to_fail_on_its_own(self):
        import signal
        proc = subprocess.Popen(["true"])
        proc.wait()
        with self.assertRaises(ProcessLookupError):
            os.kill(proc.pid, signal.SIGTERM)

    def test_the_cloudflared_stop_cannot_signal_a_host_tunnel(self):
        """A stop() test that forgets to stub the ps table must not SIGTERM a
        tunnel this suite did not start (pid 1 stands in for it)."""
        from hub import cloudflared_svc
        with mock.patch.object(cloudflared_svc, "_launchctl_bootout"), \
                mock.patch.object(cloudflared_svc, "ps_pid_commands",
                                  return_value=[(1, "/opt/homebrew/bin/cloudflared tunnel run")]), \
                mock.patch.object(cloudflared_svc, "_is_running", return_value=False), \
                mock.patch.object(cloudflared_svc.time, "sleep"):
            before = len(_host_guard.refused)
            cloudflared_svc.stop()
        self.assertEqual(_host_guard.refused[before:][0][:2], ("os.kill", "1"))

    def test_an_ancestor_outside_our_group_is_not_ours(self):
        grandparent = _host_guard._parent_of(os.getppid())
        if not grandparent or grandparent <= 1:
            self.skipTest("no parent information on this platform")
        try:
            if os.getpgid(grandparent) == os.getpgrp():
                self.skipTest("the runner shares its group with its grandparent")
        except OSError:
            self.skipTest("grandparent not inspectable")
        self.assertFalse(_host_guard._ours(grandparent))
