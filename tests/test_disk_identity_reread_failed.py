"""A fresh re-read that fails is a coded 503, not "another disk now".

L14 made power and manage actions with ``expect`` re-read the disk before
acting.  When that read times out (diskutil wedged on a sleeping disk, a
loaded host) the empty answer compared unequal to the page's row and the
operator was told the disk had changed (409 ``*.identity_changed``) and to
refresh, which shows the same disk again.  Nothing runs either way; the
answer now says what happened.  All commands stubbed.
"""
from __future__ import annotations

import unittest
from unittest.mock import patch

from fastapi import HTTPException

from hub import disk_manage_svc, disk_power_svc

_ROW = {
    "id": "disk4", "device": "/dev/disk4", "name": "WD Elements",
    "size_gb": 4000.8, "system": False, "can_sleep": True,
}
_EXPECT = {"name": "WD Elements", "size_gb": 4000.8}


def _code(ctx) -> str:
    detail = ctx.exception.detail
    return detail.get("code") if isinstance(detail, dict) else str(detail)


class PowerReread(unittest.TestCase):
    def _sleep(self, info_rc):
        def describe(disk_id):
            # The real info reader against a stubbed runner, then the row
            # _describe_disk builds from an empty info dict.
            disk_power_svc._diskutil_info(f"/dev/{disk_id}")
            disk_power_svc._diskutil_info(disk_id)
            return dict(_ROW, name=disk_id, size_gb=None)

        with patch.object(disk_power_svc, "list_power_disks", return_value=[dict(_ROW)]), \
                patch.object(disk_power_svc, "run_bytes",
                             return_value=(info_rc, b"", b"timeout")), \
                patch.object(disk_power_svc, "_describe_disk", side_effect=describe), \
                patch.object(disk_power_svc, "sh", return_value=(0, "ok", "")) as shell:
            try:
                return disk_power_svc.sleep_disk("disk4", mode="eject", expect=_EXPECT)
            finally:
                self.assertEqual(shell.call_count, 0)

    def test_timed_out_reread_is_503(self):
        with self.assertRaises(HTTPException) as ctx:
            self._sleep(-1)
        self.assertEqual(_code(ctx), "disk_power.reread_failed")
        self.assertEqual(ctx.exception.status_code, 503)

    def test_disk_that_diskutil_no_longer_knows_is_still_409(self):
        with self.assertRaises(HTTPException) as ctx:
            self._sleep(1)
        self.assertEqual(_code(ctx), "disk_power.identity_changed")


class ManageReread(unittest.TestCase):
    _VOL = {"id": "disk4s1", "size_bytes": 500_000_000_000, "volume_name": "Backup"}

    def _act(self, list_rc):
        def listing():
            disk_manage_svc._plist(["/usr/sbin/diskutil", "list", "-plist"], timeout=5)
            return []

        with patch.object(disk_manage_svc, "_is_system_related", return_value=False), \
                patch.object(disk_manage_svc, "_info_read", return_value={}), \
                patch.object(disk_manage_svc, "run_bytes",
                             return_value=(list_rc, b"", b"timeout")), \
                patch.object(disk_manage_svc, "list_managed_volumes", side_effect=listing), \
                patch.object(disk_manage_svc, "sh", return_value=(0, "ok", "")) as shell:
            try:
                return disk_manage_svc.disk_action(
                    "disk4s1", "unmount",
                    expect={"size_bytes": 500_000_000_000, "volume_name": "Backup"})
            finally:
                self.assertEqual(shell.call_count, 0)

    def test_timed_out_listing_is_503(self):
        with self.assertRaises(HTTPException) as ctx:
            self._act(-1)
        self.assertEqual(_code(ctx), "disk.reread_failed")
        self.assertEqual(ctx.exception.status_code, 503)

    def test_readable_listing_without_the_volume_is_409(self):
        with self.assertRaises(HTTPException) as ctx:
            self._act(0)
        self.assertEqual(_code(ctx), "disk.identity_changed")


if __name__ == "__main__":
    unittest.main()
