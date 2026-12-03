"""The suite answers "is it installed?" from a fixed table, not from this Mac."""
from __future__ import annotations

import os
import shutil
import tempfile
import unittest
from pathlib import Path

from tests import _host_view as view

BREW_TOOL = "/opt/homebrew/bin/wstunnel"
APP = "/Applications/Plex Media Server.app"
WG_DIR = "/opt/homebrew/etc/wireguard"
WG_CONF = WG_DIR + "/wg0.conf"
PINNED = "/usr/local/libexec/serverhub/wg"
PLIST = "/Library/LaunchDaemons/com.wireguard.wg0.plist"
UTM = "/Applications/UTM.app/Contents/MacOS/utmctl"
RUN = "/var/run/wireguard"
ANCHOR = "/etc/pf.anchors/serverhub-wireguard"


class CoveredPaths(unittest.TestCase):
    def test_the_installed_reads_of_the_panel_are_covered(self):
        for path in (BREW_TOOL, APP, WG_DIR, WG_CONF, PINNED, PLIST, UTM,
                     "/opt/homebrew/bin/brew", "/opt/homebrew/opt/postgresql@18/bin/pg_dump",
                     "/opt/homebrew/var/log/cloudflared.log", "/usr/local/bin/brew",
                     "/Applications", "/opt/homebrew", Path(BREW_TOOL), BREW_TOOL.encode(),
                     RUN, RUN + "/wg0.name", RUN + "/utun0.sock", ANCHOR):
            with self.subTest(path=path):
                self.assertTrue(view.is_virtual(path))

    def test_python_system_tools_and_temp_files_are_not_covered(self):
        for path in ("/bin/sh", "/usr/bin/git", "/usr/local/bin/python3", "/usr/local/lib",
                     "/opt/homebrew/Cellar/python@3.14/3.14.10/lib", "/opt/homebrew/lib",
                     "/opt/homebrew/opt/python@3.14/bin/python3.14", "/Applicationsfoo",
                     "/opt/homebrewed/bin/x", tempfile.gettempdir(), "relative/path", 3, None):
            with self.subTest(path=path):
                self.assertFalse(view.is_virtual(path))

    def test_dotted_spellings_cannot_step_outside_the_table(self):
        self.assertTrue(view.is_virtual("/opt/homebrew/bin/../bin/wstunnel"))
        self.assertFalse(view.is_virtual("/opt/homebrew/bin/../lib/x"))
        self.assertTrue(view.is_virtual("/opt/homebrew/bin/"))


class AbsentView(unittest.TestCase):
    """The default: nothing under those roots exists (what a Linux CI host answers)."""

    def setUp(self):
        cm = view.mode("absent")
        cm.__enter__()
        self.addCleanup(cm.__exit__, None, None, None)

    def test_every_reader_answers_missing(self):
        for path in (BREW_TOOL, APP, WG_DIR, WG_CONF, PINNED, PLIST, UTM, "/Applications",
                     RUN + "/wg0.name", ANCHOR, "/etc/pf.conf"):
            with self.subTest(path=path):
                self.assertFalse(os.path.exists(path))
                self.assertFalse(os.path.isfile(path))
                self.assertFalse(os.path.isdir(path))
                self.assertFalse(os.path.islink(path))
                self.assertFalse(os.path.lexists(path))
                self.assertFalse(os.access(path, os.F_OK))
                self.assertFalse(Path(path).exists())
                self.assertFalse(Path(path).is_file())
                self.assertFalse(Path(path).is_dir())
                with self.assertRaises(FileNotFoundError):
                    os.stat(path)
                with self.assertRaises(FileNotFoundError):
                    os.lstat(path)

    def test_listings_of_a_missing_directory_raise(self):
        with self.assertRaises(FileNotFoundError):
            os.listdir(WG_DIR)
        with self.assertRaises(FileNotFoundError):
            os.scandir("/Applications")
        with self.assertRaises(FileNotFoundError):
            list(Path(WG_DIR).iterdir())
        self.assertEqual(list(Path(RUN).glob("*.sock")), [])

    def test_which_never_finds_a_covered_tool(self):
        with tempfile.TemporaryDirectory() as tmp:
            # a real executable in a real directory is still found
            exe = Path(tmp) / "mytool"
            exe.write_text("#!/bin/sh\n")
            exe.chmod(0o755)
            self.assertEqual(shutil.which("mytool", path=tmp), str(exe))
        self.assertIsNone(shutil.which("wstunnel", path="/opt/homebrew/bin"))
        self.assertIsNone(shutil.which("brew", path="/opt/homebrew/bin:/usr/local/bin"))

    def test_a_read_only_os_open_of_a_covered_path_raises(self):
        with self.assertRaises(FileNotFoundError):
            os.open("/etc/pf.conf", os.O_RDONLY)
        with self.assertRaises(FileNotFoundError):
            os.open(WG_CONF, os.O_RDONLY | os.O_NONBLOCK)

    def test_other_paths_still_come_from_the_disk(self):
        self.assertTrue(os.path.exists("/bin/sh"))
        self.assertTrue(os.path.isdir("/"))
        with tempfile.TemporaryDirectory() as tmp:
            self.assertTrue(os.path.isdir(tmp))
            self.assertEqual(os.listdir(tmp), [])
            with os.scandir(tmp) as it:
                self.assertEqual(list(it), [])

    def test_fd_and_dir_fd_calls_pass_through(self):
        with tempfile.TemporaryDirectory() as tmp:
            fd = os.open(tmp, os.O_RDONLY)
            try:
                self.assertTrue(os.path.isdir(tmp))
                self.assertTrue(os.stat(fd))
                self.assertEqual(os.listdir(fd), [])
            finally:
                os.close(fd)


class InstalledView(unittest.TestCase):
    """Everything the panel looks for is present, and only that."""

    def setUp(self):
        cm = view.mode("installed")
        cm.__enter__()
        self.addCleanup(cm.__exit__, None, None, None)

    def test_tools_apps_and_the_wireguard_files_exist(self):
        for path in (BREW_TOOL, "/opt/homebrew/bin/rclone", PINNED, WG_CONF, PLIST, UTM,
                     RUN + "/wg0.name", ANCHOR,
                     "/opt/homebrew/opt/postgresql@18/bin/pg_dump", "/usr/local/bin/brew"):
            with self.subTest(path=path):
                self.assertTrue(os.path.isfile(path))
                self.assertTrue(os.path.exists(path))
                self.assertFalse(os.path.isdir(path))
                self.assertTrue(os.access(path, os.X_OK))
                self.assertTrue(Path(path).is_file())
        for path in (APP, WG_DIR, RUN, "/Applications", "/opt/homebrew",
                     "/Applications/UTM.app/Contents/MacOS"):
            with self.subTest(path=path):
                self.assertTrue(os.path.isdir(path))
                self.assertFalse(os.path.isfile(path))

    def test_names_the_panel_never_installs_stay_absent(self):
        for path in ("/opt/homebrew/bin/definitely-missing-tool", "/opt/homebrew/bin/sh",
                     "/opt/homebrew/bin/git", "/usr/local/libexec/serverhub/rm",
                     "/Applications/Nope", "/Applications/Nope.txt",
                     "/Library/LaunchDaemons/com.example.other.plist"):
            with self.subTest(path=path):
                self.assertFalse(os.path.exists(path))

    def test_which_finds_a_covered_tool_in_its_directory(self):
        self.assertEqual(shutil.which("wstunnel", path="/opt/homebrew/bin"), BREW_TOOL)
        self.assertIsNone(shutil.which("sh", path="/opt/homebrew/bin"))

    def test_the_wireguard_directory_lists_its_config(self):
        self.assertEqual(os.listdir(WG_DIR), ["wg0.conf"])
        self.assertEqual([e.name for e in os.scandir(WG_DIR)], ["wg0.conf"])
        self.assertEqual([p.name for p in Path(WG_DIR).iterdir()], ["wg0.conf"])
        self.assertEqual([p.name for p in Path(RUN).glob("*.sock")], ["utun0.sock"])
        with self.assertRaises(NotADirectoryError):
            os.listdir(WG_CONF)


class ReportMode(unittest.TestCase):
    def test_report_mode_lists_real_reads_only_not_the_views_answers(self):
        import subprocess
        import sys
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        child = ("import os, tests\n"
                 "os.path.exists('/opt/homebrew/bin/wstunnel'); os.path.exists('/bin/sh')\n")
        for mode in ("absent", "installed"):
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as tmp:
                report = os.path.join(tmp, "r.tsv")
                subprocess.run([sys.executable, "-c", child], cwd=root, timeout=60, check=True,
                               env=dict(os.environ, SERVERHUB_TESTS_HOST_REPORT=report,
                                        SERVERHUB_TESTS_HOST_VIEW=mode))
                with open(report, encoding="utf-8") as fh:
                    text = fh.read()
                self.assertIn("/bin/sh", text)
                self.assertNotIn("wstunnel", text)


class RealView(unittest.TestCase):
    def test_real_mode_asks_the_disk(self):
        with view.mode("real"):
            self.assertEqual(os.path.exists("/Applications"), view.real_exists("/Applications"))
            self.assertEqual(os.path.isdir("/opt/homebrew"), view.real_exists("/opt/homebrew"))

    def test_an_unknown_mode_is_refused(self):
        with self.assertRaises(ValueError):
            with view.mode("everything"):
                pass

    def test_the_mode_comes_back_after_the_block(self):
        before = view.current_mode()
        with view.mode("installed" if before != "installed" else "absent"):
            self.assertNotEqual(view.current_mode(), before)
        self.assertEqual(view.current_mode(), before)


if __name__ == "__main__":
    unittest.main()
