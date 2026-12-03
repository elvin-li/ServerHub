"""L35 (L26 leftover): a plist that cannot be archived is a coded 503.

The uninstall moves the plist into data/uninstalled-agents/.  When that
directory cannot be created or written (read-only data dir, EIO on the
external disk) the route answered 500 ``services.uninstall_failed``, which
blames the panel; the cause is the storage it depends on.  It is now 503
``services.uninstall_archive_failed`` and the plist and the job stay as they
were (the L26 bootstrap-back is unchanged).  ``sh`` and the move are stubbed:
no launchctl runs.
"""
from __future__ import annotations

import plistlib
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from fastapi import HTTPException

from hub import services_uninstall_svc as svc
from hub.errors import CODES


class UninstallArchive503Tests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        root = Path(self.tmp.name)
        self.agents = root / "LaunchAgents"
        self.agents.mkdir()
        self.plist = self.agents / "com.example.worker.plist"
        self.plist.write_bytes(plistlib.dumps({
            "Label": "com.example.worker", "ProgramArguments": ["/usr/bin/true"],
        }))
        self.backup = root / "uninstalled-agents"
        for patched in (
            patch.object(svc, "AGENTS_DIR", self.agents),
            patch.object(svc, "BACKUP_DIR", self.backup),
            patch.object(svc, "_forget_override"),
            patch.object(svc, "sh", return_value=(0, "", "")),
        ):
            patched.start()
            self.addCleanup(patched.stop)

    def _assert_503(self, caught):
        detail = caught.exception.detail
        self.assertEqual(caught.exception.status_code, 503)
        self.assertEqual(detail["code"], "services.uninstall_archive_failed")
        self.assertEqual(detail["params"]["id"], "com.example.worker")
        self.assertIn("read-only", detail["params"]["error"])
        self.assertTrue(self.plist.is_file())
        svc._forget_override.assert_not_called()

    def test_move_failure_is_a_503(self):
        with patch.object(svc.shutil, "move", side_effect=OSError("read-only")):
            with self.assertRaises(HTTPException) as caught:
                svc.uninstall("com.example.worker")
        self._assert_503(caught)

    def test_backup_dir_failure_is_a_503_before_bootout(self):
        with patch.object(Path, "mkdir", side_effect=OSError("read-only")):
            with self.assertRaises(HTTPException) as caught:
                svc.uninstall("com.example.worker")
        self._assert_503(caught)
        svc.sh.assert_not_called()

    def test_code_is_registered_as_503(self):
        self.assertEqual(CODES["services.uninstall_archive_failed"][0], 503)


if __name__ == "__main__":
    unittest.main()
