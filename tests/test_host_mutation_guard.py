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


class ReportModeTests(unittest.TestCase):
    """SERVERHUB_TESTS_HOST_REPORT lists real spawns, lookups and local connects."""

    CHILD = (
        "import socket, subprocess, sys, unittest\n"
        "import tests\n"
        "from unittest import mock\n"
        "class T(unittest.TestCase):\n"
        "    def test_real(self):\n"
        "        subprocess.run(['/usr/bin/true', 'one', 'two', 'three'])\n"
        "        try: socket.getaddrinfo('report-mode.invalid', 80)\n"
        "        except OSError: pass\n"
        "        s = socket.socket(); s.settimeout(0.5)\n"
        "        try: s.connect(('127.0.0.1', 9))\n"
        "        except OSError: pass\n"
        "        s.close()\n"
        "    def test_stubbed(self):\n"
        "        with mock.patch('socket.getaddrinfo', return_value=[]):\n"
        "            socket.getaddrinfo('stubbed.invalid', 80)\n"
        "r = unittest.TextTestRunner(stream=open('/dev/null', 'w')).run(\n"
        "    unittest.defaultTestLoader.loadTestsFromTestCase(T))\n"
        "sys.exit(0 if r.wasSuccessful() else 1)\n"
    )

    def test_report_lists_each_real_contact_once_with_its_test(self):
        import subprocess
        import sys
        import tempfile
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        if not os.path.exists("/usr/bin/true"):
            self.skipTest("no /usr/bin/true")
        with tempfile.TemporaryDirectory() as tmp:
            report = os.path.join(tmp, "out", "report.tsv")
            env = dict(os.environ, SERVERHUB_TESTS_HOST_REPORT=report)
            done = subprocess.run([sys.executable, "-c", self.CHILD], cwd=root,
                                  env=env, capture_output=True, text=True, timeout=60)
            self.assertEqual(done.returncode, 0, done.stderr)
            with open(report, encoding="utf-8") as fh:
                lines = [ln.rstrip("\n").split("\t") for ln in fh]
        tests = {"spawn": [], "dns": [], "connect": []}
        for kind, test, detail in lines:
            tests[kind].append((test, detail))
        self.assertIn(("__main__.T.test_real", "/usr/bin/true one two"), tests["spawn"])
        self.assertEqual(tests["dns"], [("__main__.T.test_real", "report-mode.invalid")])
        self.assertEqual(tests["connect"], [("__main__.T.test_real", "127.0.0.1:9")])

    @unittest.skipIf(os.environ.get(_host_guard.REPORT_ENV), "this run is in report mode")
    def test_off_by_default(self):
        self.assertFalse(os.environ.get(_host_guard.REPORT_ENV))
        self.assertEqual(_host_guard._report_path, "")


if __name__ == "__main__":
    unittest.main()
