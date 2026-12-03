"""smartctl exit 2 is "device open failed" too, not only "in standby".

``smartctl -n standby`` exits 2 when it skips a disk in standby, and prints
"Device is in STANDBY mode".  Exit status bit 1 (2) also means the device
could not be opened (a USB bridge without SAT passthrough), with an open
error and no STANDBY line.  ``_power_state`` read every rc 2 as
``spun_down``, so an unmounted but spinning disk behind such a bridge showed
as asleep with only a Wake button.  Now rc 2 counts as spun down only when
smartctl says so (or prints nothing).  smartctl is stubbed.
"""
from __future__ import annotations

import unittest
from unittest import mock

from hub import disk_power_svc

HEADER = "smartctl 7.4 2023-08-01 r5530 [Darwin 25.1.0 arm64] (local build)\n"


class OpenFailedIsNotStandby(unittest.TestCase):
    def _state(self, answer):
        with mock.patch.object(disk_power_svc, "_dev_exists", return_value=True), \
                mock.patch.object(disk_power_svc, "sh", return_value=answer):
            return disk_power_svc._power_state("disk4", [], {"Internal": False})

    def test_open_failure_is_idle(self):
        out = HEADER + "Smartctl open device: /dev/disk4 failed: Operation not supported by device\n"
        self.assertEqual(self._state((2, out, "")), "idle")

    def test_unsupported_bridge_message_is_idle(self):
        out = HEADER + "/dev/disk4: Unable to detect device type\n"
        self.assertEqual(self._state((2, "", out)), "idle")

    def test_standby_answer_is_spun_down(self):
        out = HEADER + "Device is in STANDBY mode, exit(2)\n"
        self.assertEqual(self._state((2, out, "")), "spun_down")

    def test_sleep_answer_is_spun_down(self):
        out = HEADER + "Device is in SLEEP mode, exit(2)\n"
        self.assertEqual(self._state((2, out, "")), "spun_down")

    def test_silent_rc2_keeps_the_old_reading(self):
        self.assertEqual(self._state((2, "", "")), "spun_down")

    def test_timeout_still_parks(self):
        self.assertEqual(self._state((-1, "", "timeout")), "spun_down")


if __name__ == "__main__":
    unittest.main()
