"""An absolute executable that does not exist must not be spawned per call.

A host without the Docker CLI (Apple container is used instead) spawned
``/usr/local/bin/docker`` for every info / ps / volume ls poll, each spawn
failed with ENOENT, and each distinct argv logged its own warning.  One
``stat`` now answers, and the absence is logged once per state change.
"""
from __future__ import annotations

import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

BASE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE))

from hub import util  # noqa: E402


class MissingExecutableTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.exe = os.path.join(self.tmp.name, "docker")
        with util._missing_exe_lock:
            util._missing_exe_reported.clear()
        with util._noisy_log_lock:
            util._noisy_log_at.clear()
        self.addCleanup(util._missing_exe_reported.clear)

    def spawns(self):
        return patch.object(util, "_run_pipe_bounded", side_effect=AssertionError("spawned"))

    def test_sh_answers_not_found_without_spawning(self):
        with self.spawns(), patch.object(util.log, "warning"):
            for args in (["info"], ["ps", "-a"], ["volume", "ls"]):
                self.assertEqual(util.sh([self.exe, *args]), (-1, "", "not found"))

    def test_run_capped_and_run_bytes_do_not_spawn(self):
        with self.spawns(), patch.object(util.log, "warning"):
            self.assertEqual(util.run_capped([self.exe, "stop", "x"]), (-1, "not found"))
            self.assertEqual(util.run_bytes([self.exe, "x"]), (-1, b"", b"not found"))

    def test_absence_is_logged_once_for_every_argv(self):
        with self.spawns(), patch.object(util.log, "warning") as warn:
            util.sh([self.exe, "info"])
            util.sh([self.exe, "ps", "-a"])
            util.sh([self.exe, "info"])
            util.run_capped([self.exe, "stop", "x"])
        self.assertEqual(warn.call_count, 1)

    def test_no_spawn_is_counted(self):
        util.spawn_counts.reset()
        with self.spawns(), patch.object(util.log, "warning"):
            util.sh([self.exe, "info"])
        self.assertEqual(util.spawn_counts.snapshot()["total"], 0)

    def test_installing_the_tool_takes_effect_on_the_next_call(self):
        with self.spawns(), patch.object(util.log, "warning"):
            self.assertEqual(util.sh([self.exe, "info"])[2], "not found")
        Path(self.exe).write_text("#!/bin/sh\necho engine\n")
        os.chmod(self.exe, 0o755)
        rc, out, _ = util.sh([self.exe, "info"], timeout=5)
        self.assertEqual((rc, out), (0, "engine"))

    def test_a_second_disappearance_is_logged_again(self):
        Path(self.exe).write_text("#!/bin/sh\necho engine\n")
        os.chmod(self.exe, 0o755)
        with patch.object(util.log, "warning") as warn:
            util.sh([self.exe, "info"], timeout=5)
            os.unlink(self.exe)
            util.sh([self.exe, "info"])
            util.sh([self.exe, "info"])
            self.assertEqual(warn.call_count, 1)
            Path(self.exe).write_text("#!/bin/sh\necho engine\n")
            os.chmod(self.exe, 0o755)
            util.sh([self.exe, "info"], timeout=5)
            os.unlink(self.exe)
            util.sh([self.exe, "info"])
        self.assertEqual(warn.call_count, 2)

    def test_dangling_symlink_counts_as_missing(self):
        os.symlink(os.path.join(self.tmp.name, "OrbStack-gone"), self.exe)
        with self.spawns(), patch.object(util.log, "warning"):
            self.assertEqual(util.sh([self.exe, "info"])[2], "not found")

    def test_bare_names_still_resolve_through_path(self):
        # No stat pre-check: PATH lookup belongs to the spawn.
        self.assertFalse(util._exe_missing(["serverhub-no-such-tool"]))
        self.assertFalse(util._exe_missing(["/bin/echo", "x"], shell=True))

    def test_stubbed_subprocess_run_is_untouched(self):
        # Tests (and tooling) that stub subprocess.run still see their stub.
        class Done:
            returncode = 0

        with patch.object(util.subprocess, "run", return_value=Done()) as run:
            self.assertEqual(util.sh([self.exe, "info"])[0], 0)
        run.assert_called_once()


class DockerSurfaceTests(unittest.TestCase):
    def test_docker_helper_reports_not_found(self):
        from hub import docker_cli

        with tempfile.TemporaryDirectory() as d, \
                patch.object(docker_cli, "DOCKER", os.path.join(d, "docker")), \
                patch.object(util.log, "warning"):
            self.assertEqual(docker_cli.docker("info"), (-1, "", "not found"))


if __name__ == "__main__":
    unittest.main()
