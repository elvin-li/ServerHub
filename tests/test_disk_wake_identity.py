"""Wake carries the row identity, as sleep and eject do.

macOS hands disk numbers out again after a replug, so ``disk4`` on a storage
page rendered a minute ago can be another disk now -- for example a backup
disk kept unmounted on purpose.  Wake runs ``diskutil mountDisk``, so a stale
row mounted whichever disk took the number.  With the row's ``expect`` the
disk is re-read fresh and a mismatch is refused before dd, smartctl or
diskutil runs.  All commands stubbed.
"""
from __future__ import annotations

import unittest
from unittest.mock import patch

from fastapi import HTTPException

from hub import disk_power_svc

_ROW = {
    "id": "disk4", "device": "/dev/disk4", "name": "WD Elements",
    "size_gb": 4000.8, "system": False, "can_sleep": True,
}
_EXPECT = {"name": "WD Elements", "size_gb": 4000.8}


def _code(ctx) -> str:
    detail = ctx.exception.detail
    return detail.get("code") if isinstance(detail, dict) else str(detail)


class WakeIdentity(unittest.TestCase):
    def _wake(self, fresh, expect, exists=True):
        with patch.object(disk_power_svc, "_dev_exists", return_value=exists), \
                patch.object(disk_power_svc, "_describe_disk", return_value=fresh) as describe, \
                patch.object(disk_power_svc.time, "sleep"), \
                patch.object(disk_power_svc, "sh", return_value=(0, "ok", "")) as shell:
            try:
                return disk_power_svc.disk_power_action("disk4", "wake", expect=expect), shell, describe
            except HTTPException:
                # Nothing may run on a refusal: no dd, no smartctl, no mountDisk.
                self.assertEqual(shell.call_count, 0)
                raise

    def test_a_different_disk_behind_the_name_is_refused(self):
        fresh = dict(_ROW, name="Backup HDD", size_gb=2000.4)
        with self.assertRaises(HTTPException) as ctx:
            self._wake(fresh, _EXPECT)
        self.assertEqual(_code(ctx), "disk_power.identity_changed")
        self.assertEqual(ctx.exception.status_code, 409)

    def test_a_vanished_row_is_refused(self):
        with self.assertRaises(HTTPException) as ctx:
            self._wake(None, _EXPECT)
        self.assertEqual(_code(ctx), "disk_power.identity_changed")

    def test_same_disk_mounts(self):
        result, shell, describe = self._wake(dict(_ROW), _EXPECT)
        self.assertTrue(result["ok"])
        describe.assert_called_once_with("disk4")
        self.assertTrue(any("mountDisk" in c.args[0] for c in shell.call_args_list))

    def test_timed_out_reread_is_503(self):
        def describe(disk_id):
            disk_power_svc._diskutil_info(f"/dev/{disk_id}")
            return dict(_ROW, name=disk_id, size_gb=None)

        with patch.object(disk_power_svc, "_dev_exists", return_value=True), \
                patch.object(disk_power_svc, "run_bytes", return_value=(-1, b"", b"timeout")), \
                patch.object(disk_power_svc, "_describe_disk", side_effect=describe), \
                patch.object(disk_power_svc, "sh", return_value=(0, "ok", "")) as shell:
            with self.assertRaises(HTTPException) as ctx:
                disk_power_svc.wake_disk("disk4", expect=_EXPECT)
        self.assertEqual(_code(ctx), "disk_power.reread_failed")
        self.assertEqual(ctx.exception.status_code, 503)
        self.assertEqual(shell.call_count, 0)

    def test_missing_node_still_says_replug(self):
        # The node is gone (ejected): there is nothing to compare, and the
        # replug message is the answer, as before.
        result, _shell, describe = self._wake(dict(_ROW), _EXPECT, exists=False)
        self.assertFalse(result["ok"])
        self.assertIn("re-plug", result["message"])
        describe.assert_not_called()

    def test_no_expect_keeps_the_old_contract(self):
        result, _shell, describe = self._wake(dict(_ROW, name="other"), None)
        self.assertTrue(result["ok"])
        describe.assert_not_called()

    def test_junk_expect_checks_nothing(self):
        for junk in ("disk4", 7, {"name": 5, "size_gb": "x"}):
            with self.subTest(junk=junk):
                result, _shell, describe = self._wake(dict(_ROW, name="other"), junk)
                self.assertTrue(result["ok"])
                describe.assert_not_called()


if __name__ == "__main__":
    unittest.main()
