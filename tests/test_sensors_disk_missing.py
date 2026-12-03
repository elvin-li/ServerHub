"""An unreadable root volume is reported as absent, not as 0 % used.

``_disk()`` answered ``root_pct: 0`` when ``shutil.disk_usage("/")`` failed
(or reported a zero total).  The dashboard reads
``sensors.disk.root_pct ?? status.disk_pct``: ``??`` only falls back on a
missing value, so the 0 won and the disk card showed an empty disk.
"""
from __future__ import annotations

import sys
import unittest
from collections import namedtuple
from pathlib import Path
from unittest import mock

BASE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE))

from hub import sensors_svc  # noqa: E402

_Usage = namedtuple("_Usage", "total used free")


class DiskMissingTests(unittest.TestCase):
    def test_unreadable_root_is_none(self):
        with mock.patch.object(sensors_svc.shutil, "disk_usage", side_effect=OSError(5, "EIO")):
            disk = sensors_svc._disk()
        self.assertIsNone(disk["root_pct"])
        self.assertIsNone(disk["root_total_gb"])

    def test_zero_total_is_none(self):
        with mock.patch.object(sensors_svc.shutil, "disk_usage", return_value=_Usage(0, 0, 0)):
            self.assertIsNone(sensors_svc._disk()["root_pct"])

    def test_real_reading_keeps_its_percentage(self):
        gib = 1024 ** 3
        with mock.patch.object(sensors_svc.shutil, "disk_usage",
                               return_value=_Usage(100 * gib, 25 * gib, 75 * gib)):
            disk = sensors_svc._disk()
        self.assertEqual(disk["root_pct"], 25.0)
        self.assertEqual(disk["root_total_gb"], 100.0)


if __name__ == "__main__":
    unittest.main()
