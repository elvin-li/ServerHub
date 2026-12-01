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

from hub import alerts, storage_svc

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


if __name__ == "__main__":
    unittest.main()
