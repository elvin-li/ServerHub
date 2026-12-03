"""L26: a bootout that fails while the job is still loaded must not archive the plist.

Before: ``services_uninstall_svc.uninstall`` treated every non-zero bootout as
"already unloaded" and moved the plist into the backup directory anyway.  A
bootout refused for another reason (timeout, permission, launchd busy) left the
job loaded and supervised with no plist on disk, and the API answered ok.
"""
from __future__ import annotations

import plistlib
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from fastapi import HTTPException

from hub import services_uninstall_svc as svc


class UninstallBootoutFailedTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        root = Path(self.tmp.name)
        self.agents = root / "LaunchAgents"
        self.agents.mkdir()
        self.backups = root / "uninstalled-agents"
        self.plist = self.agents / "com.example.worker.plist"
        self.plist.write_bytes(plistlib.dumps({
            "Label": "com.example.worker",
            "ProgramArguments": ["/usr/bin/true"],
        }))
        for patched in (
            patch.object(svc, "AGENTS_DIR", self.agents),
            patch.object(svc, "BACKUP_DIR", self.backups),
            patch.object(svc, "_forget_override"),
        ):
            patched.start()
            self.addCleanup(patched.stop)

    def _fake_sh(self, bootout, still_loaded):
        calls = []

        def run(argv, timeout=10, **kwargs):
            calls.append(list(argv))
            if argv[1] == "bootout":
                return bootout
            if argv[1] == "print":
                return (0, "state = running\n", "") if still_loaded else (113, "", "Could not find service")
            raise AssertionError(f"unexpected command {argv!r}")

        return run, calls

    def test_failed_bootout_with_job_still_loaded_keeps_the_plist(self):
        run, calls = self._fake_sh((-1, "", "timeout"), still_loaded=True)
        with patch.object(svc, "sh", side_effect=run):
            with self.assertRaises(HTTPException) as caught:
                svc.uninstall("com.example.worker")
        detail = caught.exception.detail
        self.assertEqual(detail.get("code"), "services.uninstall_still_loaded")
        self.assertEqual(caught.exception.status_code, 409)
        self.assertIn("timed out", detail.get("message", ""))
        self.assertTrue(self.plist.is_file(), "plist archived while the job is still loaded")
        self.assertEqual(list(self.backups.glob("*.plist")), [])
        svc._forget_override.assert_not_called()
        self.assertEqual([c[1] for c in calls], ["bootout", "print"])

    def test_failed_bootout_of_an_unloaded_job_still_archives(self):
        run, _ = self._fake_sh((3, "", "Boot-out failed: 3: No such process"), still_loaded=False)
        with patch.object(svc, "sh", side_effect=run):
            result = svc.uninstall("com.example.worker")
        self.assertTrue(result["ok"])
        self.assertFalse(result["booted_out"])
        self.assertFalse(self.plist.is_file())
        self.assertTrue(Path(result["backup"]).is_file())

    def test_successful_bootout_does_not_probe(self):
        run, calls = self._fake_sh((0, "", ""), still_loaded=True)
        with patch.object(svc, "sh", side_effect=run):
            result = svc.uninstall("com.example.worker")
        self.assertTrue(result["booted_out"])
        self.assertEqual([c[1] for c in calls], ["bootout"])


if __name__ == "__main__":
    unittest.main()
