"""The memory card's local-model scan reads processes in-process, not via ``ps aux``.

The dashboard's light sensors poll runs ``_local_model_memory`` every 20 s.  It
used to read the shared ``ps aux`` table, whose 5 s TTL never spans two polls,
so the poll cost a setuid ``ps`` spawn three times a minute.  The scan only
counts processes ``proc_pid_rusage`` answers for, which are this user's own,
so ``_native_model_rows`` reads the footprint first and the arguments of the
few large processes through ``KERN_PROCARGS2``.
"""
from __future__ import annotations

import os
import subprocess
import sys
import time
import unittest
from pathlib import Path
from unittest import mock

BASE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE))

from hub import proc_cache, proc_names, sensors_svc  # noqa: E402

_ON_MAC = sys.platform == "darwin"


def _ps_must_not_run(*_args, **_kwargs):
    raise AssertionError("the model scan ran ps")


class _NativeOn(unittest.TestCase):
    def setUp(self):
        self.enterContext(mock.patch.dict(os.environ))
        os.environ.pop("SERVERHUB_NO_NATIVE_PROCARGS", None)

    def _child(self, *extra, keeps_argv=False):
        # A venv's python on macOS re-execs the framework binary, so its argv[0]
        # in KERN_PROCARGS2 is that path, not sys.executable.  `keeps_argv`
        # starts a plain shell instead, whose argv is exactly what was passed.
        # The `; :` stops sh exec-ing `sleep`, which would replace the argv.
        if keeps_argv:
            base = ["/bin/sh", "-c", "sleep 60; :"]
        else:
            base = [sys.executable, "-c", "import time; time.sleep(60)"]
        argv = [*base, *extra]
        child = subprocess.Popen(argv)
        self.addCleanup(child.wait)
        self.addCleanup(child.kill)
        # The arguments are in place once exec has happened.
        for _ in range(200):
            if proc_names.process_command(child.pid) == " ".join(argv):
                break
            time.sleep(0.01)
        return child, argv


@unittest.skipUnless(_ON_MAC, "KERN_PROCARGS2 is macOS-only")
class ProcessCommandTests(_NativeOn):
    def test_reads_the_arguments_as_ps_prints_them(self):
        child, argv = self._child("mlx_lm.server", "two words", "", keeps_argv=True)
        self.assertEqual(proc_names.process_command(child.pid), " ".join(argv))

    def test_matches_ps_where_ps_can_run(self):
        child, argv = self._child("--port", "8080")
        try:
            ps = subprocess.run(["/bin/ps", "-o", "command=", "-p", str(child.pid)],
                                capture_output=True, text=True, timeout=10, check=False)
        except OSError:
            self.skipTest("ps cannot run here")
        if ps.returncode != 0:
            self.skipTest("ps cannot run here")
        self.assertEqual(proc_names.process_command(child.pid), ps.stdout.rstrip("\n"))

    def test_other_users_and_missing_processes_are_unreadable(self):
        self.assertIsNone(proc_names.process_command(1))  # launchd, root's
        self.assertIsNone(proc_names.process_command(2**31 - 1))
        for junk in (0, -5, "12", None, True):
            with self.subTest(pid=junk):
                self.assertIsNone(proc_names.process_command(junk))

    def test_live_pids_hold_this_process_and_drop_a_reaped_child(self):
        child = subprocess.Popen([sys.executable, "-c", "pass"])
        child.wait()
        pids = proc_names.live_pids()
        self.assertIn(os.getpid(), pids)
        self.assertNotIn(child.pid, pids)


@unittest.skipUnless(_ON_MAC, "the native scan is macOS-only")
class ModelScanTests(_NativeOn):
    def test_finds_a_model_runtime_without_running_ps(self):
        child, _argv = self._child("mlx_lm.server")
        # Real reads, on two known processes, with a footprint floor the small
        # child clears.
        self.enterContext(mock.patch.object(proc_names, "live_pids",
                                            return_value=[os.getpid(), child.pid]))
        self.enterContext(mock.patch.object(sensors_svc, "_MODEL_MIN_FOOTPRINT", 1))
        self.enterContext(mock.patch.object(proc_cache, "ps_pid_commands", _ps_must_not_run))
        self.enterContext(mock.patch.object(proc_cache, "ps_lines", _ps_must_not_run))
        self.enterContext(mock.patch.object(sensors_svc, "sh", _ps_must_not_run))
        # A freshly exec'd child can still show a zero footprint, or its
        # arguments, for a moment on a loaded host: give the real reads time
        # to settle instead of racing them (the assertions are unchanged).
        got = None
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline:
            got = sensors_svc._local_model_memory()
            if got is not None and child.pid in got["pids"]:
                break
            time.sleep(0.05)
        self.assertIsNotNone(got)
        self.assertIn(child.pid, got["pids"])
        self.assertEqual(got["name"], "mlx-lm")

    def test_only_large_processes_have_their_arguments_read(self):
        # Footprints are fixtures, not live numbers: the test runner itself can
        # pass the 256 MiB floor when a heavy fixture is alive in the same
        # process, which made the old live comparison race under load.
        floor = sensors_svc._MODEL_MIN_FOOTPRINT
        footprints = {101: floor - 1, 102: floor, 103: 4 * floor, 104: 0}

        class _FakeLibc:
            @staticmethod
            def proc_pid_rusage(pid, _flavor, info_ref):
                if pid.value not in footprints:
                    return -1  # EPERM / gone, like another user's process
                info_ref._obj.ri_phys_footprint = footprints[pid.value]
                return 0

        read = []

        def spy(pid):
            read.append(pid)
            return f"/opt/model-{pid}"

        self.enterContext(mock.patch.object(sensors_svc, "_libc", _FakeLibc))
        self.enterContext(mock.patch.object(proc_names, "live_pids",
                                            return_value=[os.getpid(), 101, 102, 103, 104]))
        self.enterContext(mock.patch.object(proc_names, "process_command", spy))
        rows = sensors_svc._native_model_rows()
        self.assertEqual(sorted(read), [102, 103])
        self.assertEqual(sorted(rows), [(102, "/opt/model-102"), (103, "/opt/model-103")])

    def test_an_unreadable_large_process_falls_back_to_ps(self):
        self.enterContext(mock.patch.object(sensors_svc, "_MODEL_MIN_FOOTPRINT", 1))
        self.enterContext(mock.patch.object(proc_names, "process_command", return_value=None))
        self.assertIsNone(sensors_svc._native_model_rows())
        fixture = ((4242, "/opt/ollama serve"),)
        with mock.patch.object(proc_cache, "ps_pid_commands", return_value=fixture) as ps:
            sensors_svc._local_model_memory()
        ps.assert_called_once()

    def test_the_env_flag_turns_the_native_read_off(self):
        os.environ["SERVERHUB_NO_NATIVE_PROCARGS"] = "1"
        self.assertIsNone(sensors_svc._native_model_rows())

    def test_an_unreadable_process_table_falls_back_to_ps(self):
        self.enterContext(mock.patch.object(proc_names, "live_pids", return_value=None))
        self.assertIsNone(sensors_svc._native_model_rows())


if __name__ == "__main__":
    unittest.main()
