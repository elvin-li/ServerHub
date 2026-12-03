"""L26: when the plist cannot be archived after a bootout, the job is loaded again.

Before: ``uninstall`` booted the job out, then ``shutil.move`` of the plist
failed (read-only data dir, EIO) and the route answered 500.  The agent was
left stopped but still installed: it came back at the next login, and until
then the Services page showed a supervised service as down.
"""
from __future__ import annotations

import plistlib
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from fastapi import HTTPException

from hub import services_uninstall_svc as svc


class UninstallArchiveFailedTests(unittest.TestCase):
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
        for patched in (
            patch.object(svc, "AGENTS_DIR", self.agents),
            patch.object(svc, "BACKUP_DIR", root / "uninstalled-agents"),
            patch.object(svc, "_forget_override"),
        ):
            patched.start()
            self.addCleanup(patched.stop)

    def _run(self, booted_rc):
        calls = []

        def run(argv, timeout=10, **kwargs):
            calls.append(list(argv))
            if argv[1] == "bootout":
                return booted_rc, "", ""
            if argv[1] == "print":
                return 113, "", "Could not find service"
            return 0, "", ""

        with patch.object(svc, "sh", side_effect=run), \
                patch.object(svc.shutil, "move", side_effect=OSError("read-only")):
            with self.assertRaises(HTTPException) as caught:
                svc.uninstall("com.example.worker")
        self.assertEqual(caught.exception.detail["code"], "services.uninstall_archive_failed")
        self.assertTrue(self.plist.is_file())
        svc._forget_override.assert_not_called()
        return calls

    def test_a_booted_out_job_is_bootstrapped_back(self):
        calls = self._run(0)
        self.assertEqual(calls[-1][:2], ["/bin/launchctl", "bootstrap"])
        self.assertEqual(calls[-1][3], str(self.plist.resolve()))

    def test_a_job_that_was_not_loaded_is_not_bootstrapped(self):
        calls = self._run(3)
        self.assertNotIn("bootstrap", [c[1] for c in calls])


if __name__ == "__main__":
    unittest.main()
