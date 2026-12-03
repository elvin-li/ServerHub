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
            ["/opt/homebrew/bin/brew", "install", "rclone"],
            ["brew", "--quiet", "uninstall", "--force", "x"],
            ["brew", "services", "restart", "ollama"],
            "brew update && true",
            ["/bin/sh", "-c", "brew cleanup"],
            ["/usr/bin/sudo", "-n", "brew", "upgrade"],
        ) + tuple(["brew", verb, "x"] for verb in sorted(_host_guard._BREW_MUTATING)):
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
            ["/opt/homebrew/bin/brew", "list", "--formula"],
            ["brew", "--prefix"],
            ["brew", "info", "--json=v2", "rclone"],
            ["brew", "outdated"],
            ["brew", "services", "info", "ollama"],
            [],
        ):
            with self.subTest(argv=argv):
                self.assertFalse(_host_guard.mutates_host(argv))

    def test_a_fake_binary_under_the_temp_dir_is_allowed(self):
        import tempfile
        fake = os.path.join(tempfile.gettempdir(), "bin", "launchctl")
        self.assertFalse(_host_guard.mutates_host([fake, "bootout", "gui/502/x"]))
        fake_brew = os.path.join(tempfile.gettempdir(), "bin", "brew")
        self.assertFalse(_host_guard.mutates_host([fake_brew, "install", "rclone"]))

    def test_a_real_brew_install_is_refused_before_it_runs(self):
        argv = ["/opt/homebrew/bin/brew", "install", "serverhub-tests-never-a-formula"]
        with self.assertRaises(PermissionError):
            subprocess.run(argv, capture_output=True, check=False)
        self.assertIn(tuple(argv), _host_guard.refused)


class HostProbeTests(unittest.TestCase):
    """Read-only host tools answer "not found" unless the test opts in."""

    def test_an_unstubbed_probe_is_not_run_and_reads_as_missing(self):
        with self.assertRaises(FileNotFoundError):
            subprocess.run(["/bin/ps", "aux"], capture_output=True, check=False)
        with self.assertRaises(FileNotFoundError):
            subprocess.run("launchctl list | head -1", shell=True, capture_output=True)
        with self.assertRaises(FileNotFoundError):
            subprocess.run(["/usr/bin/sudo", "-n", "/usr/local/libexec/serverhub/wg", "show"],
                           capture_output=True)

    def test_hub_sh_reports_a_probe_as_a_failed_command(self):
        from hub import util
        with mock.patch.object(util, "_exe_missing", return_value=False):
            rc, out, _err = util._sh_spawn(["/bin/launchctl", "list"])
        self.assertEqual((rc, out), (-1, ""))

    def test_local_tools_and_fake_binaries_still_run(self):
        import tempfile
        done = subprocess.run(["/bin/echo", "hi"], capture_output=True, text=True)
        self.assertEqual(done.stdout.strip(), "hi")
        with tempfile.TemporaryDirectory() as tmp:
            fake = os.path.join(tmp, "launchctl")
            with open(fake, "w") as fh:
                fh.write("#!/bin/sh\necho fake-list\n")
            os.chmod(fake, 0o755)
            done = subprocess.run([fake, "list"], capture_output=True, text=True)
            self.assertEqual(done.stdout.strip(), "fake-list")

    def test_allow_real_opens_one_tool_for_the_block_only(self):
        self.assertTrue(_host_guard.is_host_probe(["/usr/bin/pgrep", "-x", "x"]))
        with _host_guard.allow_real("pgrep"):
            self.assertFalse(_host_guard.is_host_probe(["/usr/bin/pgrep", "-x", "x"]))
            self.assertTrue(_host_guard.is_host_probe(["/bin/ps", "aux"]))
            with _host_guard.allow_real("pgrep"):
                pass
            self.assertFalse(_host_guard.is_host_probe(["pgrep", "x"]))
        self.assertTrue(_host_guard.is_host_probe(["/usr/bin/pgrep", "-x", "x"]))

    def test_allow_real_as_a_decorator(self):
        @_host_guard.allow_real("ps")
        def probe():
            return _host_guard.is_host_probe(["ps", "aux"])
        self.assertFalse(probe())
        self.assertTrue(_host_guard.is_host_probe(["ps", "aux"]))

    def test_classifier(self):
        for argv in (["/bin/launchctl", "list"], ["brew", "list", "--formula"],
                     ["/usr/sbin/ipconfig", "getifaddr", "en0"], "ps aux | grep x",
                     ["/bin/sh", "-c", "route -n get default"],
                     ["/usr/bin/sudo", "-n", "/usr/local/libexec/serverhub/smartctl", "-a"]):
            with self.subTest(argv=argv):
                self.assertTrue(_host_guard.is_host_probe(argv))
        for argv in (["/bin/echo", "x"], ["git", "status"], ["/bin/sh", "-c", "true"],
                     ["/usr/bin/sudo", "-n", "/bin/echo"], []):
            with self.subTest(argv=argv):
                self.assertFalse(_host_guard.is_host_probe(argv))


class HostNetworkTests(unittest.TestCase):
    """Names come from a fixed table; local service ports are not dialled."""

    def test_known_names_answer_from_the_table(self):
        import ipaddress
        import socket
        for name in ("example.com", "ntfy.sh", "hooks.slack.com", "region1.v2.argotunnel.com"):
            with self.subTest(name=name):
                infos = socket.getaddrinfo(name, 443, type=socket.SOCK_STREAM)
                self.assertTrue(ipaddress.ip_address(infos[0][4][0]).is_global)
        for name in ("ha.lan", socket.gethostname()):
            with self.subTest(name=name):
                infos = socket.getaddrinfo(name, None, socket.AF_INET)
                self.assertTrue(ipaddress.ip_address(infos[0][4][0]).is_private)

    def test_other_names_are_not_known_and_literals_still_work(self):
        import socket
        with self.assertRaises(socket.gaierror):
            socket.getaddrinfo("nothing-is-called-this.invalid", 80)
        self.assertEqual(socket.getaddrinfo("127.0.0.1", 80)[0][4], ("127.0.0.1", 80))
        self.assertEqual(socket.getaddrinfo("localhost", 80, socket.AF_INET)[0][4][0], "127.0.0.1")

    def test_hostile_spellings_fail_like_the_real_call(self):
        import socket
        for name in ("h" + chr(0xd800), "x" * 300):
            with self.subTest(name=name[:5]):
                with self.assertRaises(UnicodeError):
                    socket.getaddrinfo(name, 80)

    def test_a_service_port_nobody_in_this_run_bound_is_refused(self):
        import socket
        with socket.socket() as s:
            with self.assertRaises(ConnectionRefusedError):
                s.connect(("127.0.0.1", 11434))
        self.assertIn(("127.0.0.1", 11434), _host_guard.connects_refused)

    def test_a_server_the_test_binds_itself_is_reachable(self):
        import socket
        with socket.socket() as srv:
            srv.bind(("127.0.0.1", 0))
            srv.listen(1)
            with socket.create_connection(srv.getsockname(), timeout=5):
                pass

    def test_a_fixed_low_port_the_test_binds_is_reachable_and_allow_ports_opens_one(self):
        import socket
        with socket.socket() as srv:
            srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try:
                srv.bind(("127.0.0.1", 18791))
            except OSError:
                self.skipTest("port 18791 is taken")
            srv.listen(1)
            with socket.create_connection(("127.0.0.1", 18791), timeout=5):
                pass
        with _host_guard.allow_ports(18792):
            self.assertFalse(_host_guard._refuses_connect(("127.0.0.1", 18792)))
        self.assertTrue(_host_guard._refuses_connect(("127.0.0.1", 18792)))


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
        tests = {"spawn": [], "dns-unknown": [], "connect-refused": []}
        extra = ("which", "exists", "isfile", "isdir", "access", "listdir")
        for kind, test, detail in lines:
            if kind not in extra:  # "installed?" reads: covered by the next test
                tests[kind].append((test, detail))
        self.assertIn(("__main__.T.test_real", "/usr/bin/true one two"), tests["spawn"])
        self.assertEqual(tests["dns-unknown"], [("__main__.T.test_real", "report-mode.invalid")])
        self.assertEqual(tests["connect-refused"], [("__main__.T.test_real", "127.0.0.1:9")])

    def test_report_lists_installed_reads_that_found_something(self):
        import subprocess
        import sys
        import tempfile
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        child = ("import os, shutil, tests\n"
                 "shutil.which('sh'); os.path.exists('/bin/sh'); os.path.exists('/nope/x')\n")
        with tempfile.TemporaryDirectory() as tmp:
            report = os.path.join(tmp, "r.tsv")
            subprocess.run([sys.executable, "-c", child], cwd=root, timeout=60, check=True,
                           env=dict(os.environ, SERVERHUB_TESTS_HOST_REPORT=report))
            text = open(report, encoding="utf-8").read()
        self.assertRegex(text, r"which\t\?\tsh -> /")
        self.assertIn("exists\t?\t/bin/sh", text)
        self.assertNotIn("/nope/x", text)

    @unittest.skipIf(os.environ.get(_host_guard.REPORT_ENV), "this run is in report mode")
    def test_off_by_default(self):
        self.assertFalse(os.environ.get(_host_guard.REPORT_ENV))
        self.assertEqual(_host_guard._report_path, "")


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
