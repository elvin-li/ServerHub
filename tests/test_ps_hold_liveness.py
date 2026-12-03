"""A held or timed-out ``ps aux`` must not turn a running helper "down".

``ps aux`` is a held probe (``hub.util``, 0cb25c6d): after a timeout the same
argv is answered as a timeout without spawning, for up to 300 s.  The shared
table (``hub.proc_cache``) then reads as empty, and launchd discovery's orphan
check (an app-managed helper that runs outside its loaded LaunchAgent) used to
read that as "no such process": the row turned "down", and a hold longer than
one alert sweep paged it.  No reading is ``unknown``; a table that answers
without the process is still ``down``.
"""
from __future__ import annotations

import plistlib
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from hub import launchd_cache, proc_cache, proc_utils, util
from hub.discovery import launchd

PS = ("/bin/ps", "aux")
LABEL = "com.example.helper"
EXE = "/Applications/Helper.app/Contents/MacOS/helper"
HEADER = "USER PID %CPU %MEM VSZ RSS TT STAT STARTED TIME COMMAND"


def _row(pid: int, cmd: str) -> str:
    return f"me {pid} 0.0 0.1 1 1 ?? S 1:00AM 0:00.01 {cmd}"


class _Base(unittest.TestCase):
    def setUp(self):
        proc_cache.invalidate_processes()
        self.addCleanup(proc_cache.invalidate_processes)
        with util._probe_lock:
            util._probe_hold.clear()
        self.addCleanup(util._probe_hold.clear)
        self.spawns = []

    def hold_ps(self):
        """Put ``ps aux`` in the probe hold, as after a real timeout."""
        with util._probe_lock:
            util._probe_hold[PS] = (util._probe_clock() + 300.0, 4)

    def ps_answers(self, *lines):
        out = "\n".join((HEADER,) + lines)

        def run(argv, **_kw):
            self.spawns.append(list(argv))
            return 0, out, ""

        return patch.object(proc_cache, "sh", side_effect=run)


class StrictTableTests(_Base):
    def test_held_read_is_none_in_strict_mode_and_spawns_nothing(self):
        self.hold_ps()
        with patch.object(util, "_run_pipe_bounded") as spawn:
            self.assertIsNone(proc_cache.ps_pid_commands(strict=True))
            self.assertIsNone(proc_utils.pids_for_argv([EXE], strict=True))
            self.assertIsNone(proc_utils.pids_for_argv([EXE, "--hidden"], strict=True))
        spawn.assert_not_called()

    def test_default_callers_keep_the_empty_answer(self):
        self.hold_ps()
        with patch.object(util, "_run_pipe_bounded"):
            self.assertEqual(proc_cache.ps_pid_commands(), ())
            self.assertEqual(proc_utils.pids_for_argv([EXE]), [])
            self.assertEqual(proc_utils.pids_for_exe(EXE), [])

    def test_a_real_table_without_the_process_is_an_empty_list(self):
        with self.ps_answers(_row(10, "/bin/zsh")):
            self.assertEqual(proc_utils.pids_for_argv([EXE], strict=True), [])
            self.assertEqual(
                proc_utils.pids_for_argv([EXE, "--hidden"], strict=True), [])

    def test_header_only_table_is_a_reading(self):
        with self.ps_answers():
            self.assertEqual(proc_cache.ps_pid_commands(strict=True), ())
            self.assertEqual(proc_utils.pids_for_argv([EXE], strict=True), [])

    def test_bare_argv0_fallback_still_matches(self):
        with self.ps_answers(_row(42, EXE)):
            self.assertEqual(
                proc_utils.pids_for_argv([EXE, "--hidden"], strict=True), [42])


class DiscoveryTests(_Base):
    def setUp(self):
        super().setUp()
        launchd_cache.invalidate_launchd()
        self.addCleanup(launchd_cache.invalidate_launchd)

    def _discover(self):
        # Loaded (listed) but no pid: the agent exited on its singleton lock.
        listing = f"PID\tStatus\tLabel\n-\t0\t{LABEL}"
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, f"{LABEL}.plist").write_bytes(plistlib.dumps({
                "Label": LABEL,
                "ProgramArguments": [EXE, "--hidden"],
                "RunAtLoad": True,
            }))
            with (
                patch.object(launchd_cache, "sh", return_value=(0, listing, "")),
                patch.object(launchd, "AGENTS_DIR", tmp),
                patch.object(launchd, "override", return_value={}),
                patch.object(launchd, "configured_signatures", return_value=[]),
                patch.object(launchd, "ports_from_plist", return_value=[]),
                patch.object(launchd, "ports_for_pid", return_value=[]),
                patch.object(launchd, "url_from_plist", return_value=None),
                patch.object(launchd, "pid_exe_path", return_value=None),
                patch.object(launchd, "enrich_service", side_effect=lambda item, **_: item),
            ):
                items = launchd.discover_launchd()
        return items[0]

    def test_held_ps_reads_unknown_not_down(self):
        self.hold_ps()
        with patch.object(util, "_run_pipe_bounded") as spawn:
            item = self._discover()
        spawn.assert_not_called()
        self.assertEqual(item["state"], "unknown")
        self.assertEqual(item["detail"], launchd._PS_UNAVAILABLE)

    def test_timed_out_ps_reads_unknown_not_down(self):
        with patch.object(proc_cache, "sh", return_value=(-1, "", "timeout")):
            item = self._discover()
        self.assertEqual(item["state"], "unknown")

    def test_a_real_table_without_the_helper_is_still_down(self):
        with self.ps_answers(_row(10, "/bin/zsh")):
            item = self._discover()
        self.assertEqual(item["state"], "down")
        self.assertEqual(item["detail"], "Loaded but not running")

    def test_a_real_table_with_the_helper_is_ok(self):
        with self.ps_answers(_row(77, EXE)):
            item = self._discover()
        self.assertEqual(item["state"], "ok")
        self.assertIn("77", item["detail"])


if __name__ == "__main__":
    unittest.main()
