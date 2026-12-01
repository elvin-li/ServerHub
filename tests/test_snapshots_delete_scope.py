"""Deleting a disk's snapshots must not delete other disks' snapshots.

``tmutil deletelocalsnapshots <date>`` deletes that date's local snapshots
"on all mounted disks" (tmutil(8)), and Time Machine snapshots every volume at
the same moment.  "Delete all snapshots on /Volumes/Data" used to run one
date-form command per listed snapshot, which also wiped the boot disk's
same-dated recovery points.  The per-disk form ``deletelocalsnapshots
<mount_point>`` is used now.  The admin runner is stubbed; tmutil never runs.
"""
from __future__ import annotations

import unittest
from unittest import mock

from hub import snapshots_svc


class DeleteAllIsScopedToItsDisk(unittest.TestCase):
    def test_delete_all_uses_the_mount_point_form(self):
        rows = [
            {"deletable": True, "date_token": "2026-11-30-120000"},
            {"deletable": True, "date_token": "2026-12-01-120000"},
            {"deletable": False, "date_token": ""},
        ]
        with mock.patch.object(snapshots_svc, "list_snapshots", return_value=rows), \
                mock.patch.object(snapshots_svc, "run_admin_sequence",
                                  return_value={"ok": True}) as run:
            result = snapshots_svc.delete_all_snapshots("/Volumes/Data")
        self.assertTrue(result["ok"])
        self.assertEqual(result["deleted"], 2)
        commands = run.call_args[0][0]
        self.assertEqual(commands, [[snapshots_svc.TMUTIL, "deletelocalsnapshots", "/Volumes/Data"]])
        for argv in commands:
            self.assertFalse(any(snapshots_svc._SNAP_DATE.fullmatch(a) for a in argv),
                             "a date argument deletes on every mounted disk")

    def test_nothing_deletable_runs_nothing(self):
        with mock.patch.object(snapshots_svc, "list_snapshots", return_value=[]), \
                mock.patch.object(snapshots_svc, "run_admin_sequence") as run:
            result = snapshots_svc.delete_all_snapshots("/Volumes/Data")
        self.assertEqual(result["deleted"], 0)
        run.assert_not_called()


if __name__ == "__main__":
    unittest.main()
