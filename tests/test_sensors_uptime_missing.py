"""An unreadable boot time leaves the uptime text empty instead of "0m".

Dashboard.vue shows ``sensors.uptime.uptime_text || status.uptime``.  A
failed or unparseable ``sysctl -n kern.boottime`` used to answer "0m", which
is truthy, so the card claimed the host had just booted and never used the
status fallback.
"""
from __future__ import annotations

import sys
import time
import unittest
from pathlib import Path
from unittest import mock

BASE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE))

from hub import sensors_svc  # noqa: E402


def _uptime(answer):
    with mock.patch.object(sensors_svc, "sh", return_value=answer):
        return sensors_svc._uptime()


class UptimeMissingTests(unittest.TestCase):
    def test_failed_or_junk_read_has_no_text(self):
        for answer in ((1, "", "denied"), (0, "garbage", ""), (0, "{ sec = 0, usec = 0 }", "")):
            with self.subTest(answer=answer):
                up = _uptime(answer)
                self.assertEqual(up["uptime_text"], "")
                self.assertEqual(up["uptime_hours"], 0.0)

    def test_real_boot_time_renders(self):
        boot = int(time.time()) - (2 * 86400 + 3 * 3600 + 60)
        up = _uptime((0, f"{{ sec = {boot}, usec = 0 }} Mon Dec  1 10:00:00 2026", ""))
        self.assertEqual(up["uptime_text"], "2d 3h")

    def test_fresh_boot_still_shows_minutes(self):
        boot = int(time.time()) - 5 * 60
        up = _uptime((0, f"{{ sec = {boot}, usec = 0 }}", ""))
        self.assertEqual(up["uptime_text"], "5m")


if __name__ == "__main__":
    unittest.main()
