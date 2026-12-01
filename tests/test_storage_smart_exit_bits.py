"""smartctl's exit status is a bit mask; a failing disk must read as failing.

Only bits 0-1 mean "could not read the device" (bad command line, open
failed).  Bit 3 is "SMART status check returned DISK FAILING", bits 4-7 are
threshold / error-log / self-test-log findings.  _probe_smart accepted only
0 and 4, so a drive whose firmware says FAILING (exit 8, often 8|16|64...)
became an ``error`` row -- and the SMART alert sweep skips error rows as
"unknown, not broken", so the one disk that needed an alert never got one.
smartctl is stubbed; nothing touches a real disk.
"""
from __future__ import annotations

import unittest
from unittest import mock

from hub import alerts, health_svc, smart_test_svc, storage_svc
from hub.util import smartctl_readable

_ATA = (
    "smartctl 7.4 2023-08-01 r5530 [Darwin 24.0.0 arm64] (local build)\n"
    "=== START OF INFORMATION SECTION ===\n"
    "Device Model:     WDC WD40EFRX\n"
    "Serial Number:    WD-1234\n"
    "=== START OF READ SMART DATA SECTION ===\n"
    "SMART overall-health self-assessment test result: {verdict}\n"
    "ID# ATTRIBUTE_NAME          FLAG     VALUE WORST THRESH TYPE      UPDATED  WHEN_FAILED RAW_VALUE\n"
    "  5 Reallocated_Sector_Ct   0x0033   001   001   140    Pre-fail  Always   FAILING_NOW 2000\n"
    "197 Current_Pending_Sector  0x0032   200   200   000    Old_age   Always       -       12\n"
    "\n"
)


def _probe(rc: int, out: str) -> dict:
    info = {"device": "/dev/disk4", "id": "disk4", "smart": None, "error": None}
    with mock.patch.object(storage_svc, "sh", lambda argv, timeout=10: (rc, out, "")):
        return storage_svc._probe_smart("/dev/disk4", info)


class SmartExitBits(unittest.TestCase):
    def test_disk_failing_exit_is_a_smart_row_not_an_error(self):
        for rc in (8, 8 | 16, 8 | 64, 8 | 16 | 64 | 128, 4 | 8):
            with self.subTest(rc=rc):
                info = _probe(rc, _ATA.format(verdict="FAILED!"))
                self.assertIsNone(info["error"])
                self.assertEqual(info["smart"]["health"], "FAILED!")
                self.assertEqual(info["smart"]["pending"], "12")

    def test_error_log_bits_still_read_the_data(self):
        for rc in (64, 128, 192, 32):
            with self.subTest(rc=rc):
                info = _probe(rc, _ATA.format(verdict="PASSED"))
                self.assertIsNone(info["error"])
                self.assertEqual(info["smart"]["serial"], "WD-1234")

    def test_failing_bit_without_a_verdict_line_is_not_passed(self):
        out = _ATA.replace("SMART overall-health self-assessment test result: {verdict}\n", "")
        info = _probe(8, out)
        self.assertIsNone(info["error"])
        self.assertNotIn(info["smart"]["health"].upper().rstrip("!"), ("PASSED", "OK"))

    def test_unreadable_device_bits_stay_an_error(self):
        for rc in (1, 2, 2 | 4, -255):
            with self.subTest(rc=rc):
                info = _probe(rc, "Smartctl open device: /dev/disk4 failed: Operation not supported by device\n")
                self.assertIsNone(info["smart"])
                self.assertTrue(info["error"])

    def test_the_alert_sweep_sees_a_failing_disk(self):
        info = _probe(8 | 16, _ATA.format(verdict="FAILED!"))
        down, _warn = alerts._smart_reasons(info["smart"], {})
        self.assertTrue(down, "a firmware FAILING verdict is a down-level alert")


class SharedPredicate(unittest.TestCase):
    def test_bits(self):
        for rc in (0, 4, 8, 16, 32, 64, 128, 8 | 16 | 64):
            self.assertTrue(smartctl_readable(rc), rc)
        for rc in (1, 2, 3, 6, -1, -255, None, "0", True):
            self.assertFalse(smartctl_readable(rc), rc)


_SELFTEST_LOG = (
    "=== START OF READ SMART DATA SECTION ===\n"
    "SMART Self-test log structure revision number 1\n"
    "Num  Test_Description    Status                  Remaining  LifeTime(hours)  LBA_of_first_error\n"
    "# 1  Extended offline    Completed: read failure       90%     31000         123456789\n"
    "# 2  Short offline       Completed without error       00%     30990         -\n"
)


class SelfTestLogWithAFailure(unittest.TestCase):
    def test_a_failed_self_test_log_is_parsed_not_dropped(self):
        rows = smart_test_svc._selftest_log("/dev/disk4", (128, _SELFTEST_LOG, ""))
        self.assertEqual(len(rows), 2)
        self.assertFalse(rows[0]["passed"])
        self.assertEqual(rows[0]["failing_lba"], "123456789")

    def test_unreadable_log_still_yields_nothing(self):
        self.assertEqual(smart_test_svc._selftest_log("/dev/disk4", (2, _SELFTEST_LOG, "")), [])


class SystemDiskHealthCheck(unittest.TestCase):
    def _rows(self, rc, out):
        with mock.patch.object(health_svc, "sh", lambda argv, timeout=10: (rc, out, "")):
            return health_svc._smart_checks()

    def test_failing_system_disk_is_a_failed_check_not_a_missing_one(self):
        out = "SMART overall-health self-assessment test result: FAILED!\n"
        rows = self._rows(8, out)
        self.assertEqual(len(rows), 1)
        self.assertFalse(rows[0]["ok"])

    def test_failing_bit_overrides_a_passed_line(self):
        rows = self._rows(8, "SMART overall-health self-assessment test result: PASSED\n")
        self.assertFalse(rows[0]["ok"])

    def test_healthy_disk_still_passes(self):
        rows = self._rows(0, "SMART overall-health self-assessment test result: PASSED\n")
        self.assertTrue(rows[0]["ok"])


if __name__ == "__main__":
    unittest.main()
