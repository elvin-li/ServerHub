"""``hub.apple_container`` reads the process table natively, without psutil.

psutil is not in requirements.txt, so a fresh install or the CI interpreter
could not import the module (and ``app``) when it did ``import psutil``.  The
buildkit idle check now uses ``hub.proc_names`` (one sysctl, no spawn, no disk).
"""
from __future__ import annotations

import importlib
import os
import subprocess
import sys
import time
import unittest
from pathlib import Path
from unittest import mock

BASE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE))

from hub import apple_container, proc_names  # noqa: E402

_ON_MAC = sys.platform == "darwin"


class ImportWithoutPsutilTests(unittest.TestCase):
    def test_modules_import_when_psutil_is_absent(self):
        code = (
            "import sys\n"
            "sys.modules['psutil'] = None\n"
            "import hub.apple_container\n"
            "import app\n"
            "assert 'psutil' not in [k for k, v in sys.modules.items() if v is not None]\n"
        )
        env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
        done = subprocess.run(
            [sys.executable, "-c", code], cwd=str(BASE), env=env,
            capture_output=True, text=True, timeout=120, check=False,
        )
        self.assertEqual(done.returncode, 0, done.stderr[-2000:])

    def test_reload_with_psutil_blocked(self):
        with mock.patch.dict(sys.modules, {"psutil": None}):
            module = importlib.reload(apple_container)
            self.assertTrue(callable(module.reap_idle_buildkit))
        importlib.reload(apple_container)


class BuildkitProbeTests(unittest.TestCase):
    ROWS = [
        (10, "launchd", 1000.0),
        (20, "container-runtim", time.time() - 600),
        (21, "container-runtim", time.time() - 5),
        (30, "container", time.time() - 3),
        (31, "container", time.time() - 3),
    ]
    ARGV = {
        20: ["/opt/homebrew/libexec/container-runtime-linux", "start", "--uuid", "other"],
        21: ["/opt/homebrew/libexec/container-runtime-linux", "start", "--uuid", "buildkit"],
        30: ["container", "ls"],
        31: ["container", "build", "-t", "x", "."],
    }

    def _patched(self, rows):
        return (
            mock.patch.object(proc_names, "process_rows", return_value=rows),
            mock.patch.object(proc_names, "process_argv", side_effect=lambda pid: self.ARGV.get(pid)),
        )

    def test_age_of_running_buildkit_vm(self):
        a, b = self._patched(self.ROWS)
        with a, b:
            age = apple_container._buildkit_runtime_age()
        self.assertIsNotNone(age)
        self.assertGreaterEqual(age, 4.0)
        self.assertLess(age, 60.0)

    def test_no_buildkit_vm_or_unreadable_table_is_none(self):
        a, b = self._patched(self.ROWS[:2])
        with a, b:
            self.assertIsNone(apple_container._buildkit_runtime_age())
        a, b = self._patched(None)
        with a, b:
            self.assertIsNone(apple_container._buildkit_runtime_age())
            self.assertFalse(apple_container._build_client_active())

    def test_build_client_detection(self):
        a, b = self._patched(self.ROWS)
        with a, b:
            self.assertTrue(apple_container._build_client_active())
        a, b = self._patched([self.ROWS[3]])
        with a, b:
            self.assertFalse(apple_container._build_client_active())

    def test_unreadable_table_never_stops_the_builder(self):
        a, b = self._patched(None)
        with a, b, mock.patch.object(apple_container.sys, "platform", "darwin"), \
                mock.patch.object(apple_container, "run") as runner:
            self.assertFalse(apple_container.reap_idle_buildkit())
        runner.assert_not_called()


@unittest.skipUnless(_ON_MAC, "kinfo_proc layout is macOS only")
class NativeProcessTableTests(unittest.TestCase):
    def test_rows_contain_this_process_with_its_start_time(self):
        rows = proc_names.process_rows()
        self.assertIsNotNone(rows)
        mine = [row for row in rows if row[0] == os.getpid()]
        self.assertEqual(len(mine), 1)
        started = mine[0][2]
        self.assertLess(started, time.time() + 1)
        self.assertGreater(started, time.time() - 30 * 86400)

    def test_argv_of_this_process(self):
        argv = proc_names.process_argv(os.getpid())
        self.assertIsNotNone(argv)
        self.assertEqual(" ".join(argv), proc_names.process_command(os.getpid()))
        self.assertIsNone(proc_names.process_argv(0))


if __name__ == "__main__":
    unittest.main()
