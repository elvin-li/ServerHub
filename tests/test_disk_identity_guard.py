"""Power and manage actions refuse a BSD name that now means another disk.

macOS hands disk numbers out again after a replug: ``disk4`` on a storage page
rendered a minute ago can be a different disk now.  The power panel judged
eligibility from a 15 s listing memo and the manage path from a 30 s info
cache, and the erase confirmation accepts the device id itself -- so a stale
row could unmount, eject or erase whichever disk took the number.  With the
row's identity (``expect``) the service re-reads fresh state and refuses a
mismatch before any diskutil/smartctl command runs.  All commands stubbed.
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


def _code(ctx) -> str:
    detail = ctx.exception.detail
    return detail.get("code") if isinstance(detail, dict) else str(detail)


class PowerIdentity(unittest.TestCase):
    def _sleep(self, fresh, expect):
        with patch.object(disk_power_svc, "list_power_disks", return_value=[dict(_ROW)]), \
                patch.object(disk_power_svc, "_describe_disk", return_value=fresh), \
                patch.object(disk_power_svc, "sh", return_value=(0, "ok", "")) as shell:
            try:
                return disk_power_svc.sleep_disk("disk4", mode="eject", expect=expect), shell
            except HTTPException:
                self.assertEqual(shell.call_count, 0, "nothing may run on a refusal")
                raise

    def test_a_different_disk_behind_the_name_is_refused(self):
        fresh = dict(_ROW, name="Samsung T7", size_gb=1000.2)
        with self.assertRaises(HTTPException) as ctx:
            self._sleep(fresh, {"name": "WD Elements", "size_gb": 4000.8})
        self.assertEqual(_code(ctx), "disk_power.identity_changed")
        self.assertEqual(ctx.exception.status_code, 409)

    def test_a_vanished_disk_is_refused(self):
        with self.assertRaises(HTTPException) as ctx:
            self._sleep(None, {"name": "WD Elements"})
        self.assertEqual(_code(ctx), "disk_power.identity_changed")

    def test_fresh_row_redecides_protection(self):
        fresh = dict(_ROW, system=True)
        with self.assertRaises(HTTPException) as ctx:
            self._sleep(fresh, {"name": "WD Elements", "size_gb": 4000.8})
        self.assertEqual(_code(ctx), "disk_power.protected")

    def test_same_disk_proceeds(self):
        result, shell = self._sleep(dict(_ROW), {"name": "WD Elements", "size_gb": 4000.8})
        self.assertTrue(result["ok"])
        self.assertGreater(shell.call_count, 0)

    def test_no_expect_keeps_the_old_contract(self):
        with patch.object(disk_power_svc, "list_power_disks", return_value=[dict(_ROW)]), \
                patch.object(disk_power_svc, "_describe_disk") as describe, \
                patch.object(disk_power_svc, "sh", return_value=(0, "ok", "")):
            self.assertTrue(disk_power_svc.sleep_disk("disk4", mode="sleep")["ok"])
        describe.assert_not_called()

    def test_junk_expect_checks_nothing(self):
        for junk in ("disk4", 7, {"name": 5, "size_gb": "x"}, {"size_gb": float("nan")}):
            with self.subTest(junk=junk):
                result, _shell = self._sleep(dict(_ROW, name="other"), junk)
                self.assertTrue(result["ok"])


class ManageIdentity(unittest.TestCase):
    _VOL = {"id": "disk4s1", "size_bytes": 500_000_000_000, "volume_name": "Backup"}

    def _act(self, rows, expect, action="eraseVolume", **kw):
        kw.setdefault("confirm", True)
        kw.setdefault("confirm_name", "disk4s1")
        kw.setdefault("fs", "ExFAT")
        with patch.object(disk_manage_svc, "_is_system_related", return_value=False), \
                patch.object(disk_manage_svc, "_info_read", return_value={"VolumeName": "Photos"}), \
                patch.object(disk_manage_svc, "list_managed_volumes", **(
                    {"side_effect": AssertionError("listing read without expect")}
                    if rows is None else {"return_value": rows})), \
                patch.object(disk_manage_svc, "sh", return_value=(0, "ok", "")) as shell:
            try:
                return disk_manage_svc.disk_action("disk4s1", action, expect=expect, **kw), shell
            except HTTPException:
                self.assertEqual(shell.call_count, 0, "diskutil may not run on a refusal")
                raise

    def test_erase_by_device_id_refuses_a_different_volume(self):
        rows = [dict(self._VOL, size_bytes=2_000_000_000_000, volume_name="Photos")]
        with self.assertRaises(HTTPException) as ctx:
            self._act(rows, {"size_bytes": 500_000_000_000, "volume_name": "Backup"})
        self.assertEqual(_code(ctx), "disk.identity_changed")
        self.assertEqual(ctx.exception.status_code, 409)

    def test_vanished_device_is_refused(self):
        with self.assertRaises(HTTPException) as ctx:
            self._act([], {"size_bytes": 500_000_000_000})
        self.assertEqual(_code(ctx), "disk.identity_changed")

    def test_unmount_is_guarded_too(self):
        rows = [dict(self._VOL, volume_name="Photos")]
        with self.assertRaises(HTTPException):
            self._act(rows, {"volume_name": "Backup"}, action="unmount")

    def test_same_volume_proceeds(self):
        result, shell = self._act([dict(self._VOL)], {"size_bytes": 500_000_000_000,
                                                      "volume_name": "Backup"})
        self.assertTrue(result["ok"])
        self.assertTrue(any("eraseVolume" in c.args[0] for c in shell.call_args_list))

    def test_no_expect_keeps_the_old_contract(self):
        result, _shell = self._act(None, None)
        self.assertTrue(result["ok"])


if __name__ == "__main__":
    unittest.main()
