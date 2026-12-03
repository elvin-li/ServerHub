"""A volume whose ``diskutil info`` did not answer is not "not a system disk".

``disk_action`` judged eligibility from ``diskutil info``; with an empty answer
(a timeout under load) it fell back to "system only if the id starts with
disk0".  On Apple Silicon the boot volumes live on the synthesised container
``disk3``, so ``disk3s5`` (the Data volume) was offered unmount, rename and
erase while diskutil was slow.  The fallback now also checks every disk ``/``
resolves to, and a destructive action refuses an unreadable volume outright.
All commands stubbed.
"""
from __future__ import annotations

import unittest
from unittest.mock import patch

from fastapi import HTTPException

from hub import disk_manage_svc


def _code(ctx) -> str:
    detail = ctx.exception.detail
    return detail.get("code") if isinstance(detail, dict) else str(detail)


class UnreadableInfo(unittest.TestCase):
    def _act(self, device, action, **kw):
        with patch.object(disk_manage_svc, "_info_read", return_value={}), \
                patch.object(disk_manage_svc, "root_devices", return_value=frozenset({"disk3"})), \
                patch.object(disk_manage_svc, "_root_wholes", return_value=frozenset({"disk0", "disk3"})), \
                patch.object(disk_manage_svc, "_diskutil_on_disk", return_value=True), \
                patch.object(disk_manage_svc, "sh", return_value=(0, "ok", "")) as shell:
            try:
                return disk_manage_svc.disk_action(device, action, **kw)
            finally:
                self.calls = shell.call_count

    def test_boot_container_volume_is_protected(self):
        for action in ("unmount", "rename", "eject"):
            with self.subTest(action=action):
                with self.assertRaises(HTTPException) as ctx:
                    self._act("disk3s5", action, name="X")
                self.assertEqual(_code(ctx), "disk.system_protected")
                self.assertEqual(self.calls, 0)

    def test_erase_of_an_unreadable_volume_is_refused(self):
        with self.assertRaises(HTTPException) as ctx:
            self._act("disk6s1", "eraseVolume", confirm=True, confirm_name="disk6s1", fs="ExFAT")
        self.assertEqual(_code(ctx), "disk.reread_failed")
        self.assertEqual(ctx.exception.status_code, 503)
        self.assertEqual(self.calls, 0)

    def test_mount_of_an_unreadable_external_still_runs(self):
        result = self._act("disk6s1", "mount")
        self.assertTrue(result["ok"])
        self.assertEqual(self.calls, 1)


if __name__ == "__main__":
    unittest.main()
