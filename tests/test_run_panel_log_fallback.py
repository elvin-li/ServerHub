"""deploy/run-panel.py: the TMPDIR log fallback must not follow planted symlinks."""
from __future__ import annotations

import importlib.util
import os
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest import mock

BASE = Path(__file__).resolve().parent.parent


def load():
    spec = importlib.util.spec_from_file_location("run_panel", BASE / "deploy" / "run-panel.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class RunPanelLogFallback(unittest.TestCase):
    def setUp(self):
        self.root = Path(tempfile.mkdtemp(prefix="serverhub-runpanel-test-"))
        self.addCleanup(shutil.rmtree, self.root, ignore_errors=True)
        self.module = load()
        self.tmp = self.root / "tmp"
        self.tmp.mkdir()
        # A log dir that cannot be opened forces the fallback.
        self.env = mock.patch.dict(
            os.environ, {"SERVERHUB_LOG_DIR": str(self.root / "missing" / "dir")}
        )
        self.env.start()
        self.addCleanup(self.env.stop)
        patcher = mock.patch("tempfile.gettempdir", return_value=str(self.tmp))
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_falls_back_to_tmpdir_when_the_log_dir_is_unavailable(self):
        fd = self.module._append("serverhub.out.log")
        self.addCleanup(os.close, fd)
        os.write(fd, b"hello\n")
        self.assertEqual((self.tmp / "serverhub.out.log").read_bytes(), b"hello\n")
        self.assertEqual((self.tmp / "serverhub.out.log").stat().st_mode & 0o777, 0o600)

    def test_a_planted_symlink_is_not_written_through(self):
        victim = self.root / "victim.txt"
        victim.write_text("keep me\n")
        (self.tmp / "serverhub.err.log").symlink_to(victim)
        fd = self.module._append("serverhub.err.log")
        self.addCleanup(os.close, fd)
        os.write(fd, b"attacker-chosen bytes\n")
        self.assertEqual(victim.read_text(), "keep me\n")


if __name__ == "__main__":
    unittest.main()
