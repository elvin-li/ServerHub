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
