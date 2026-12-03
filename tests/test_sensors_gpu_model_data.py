"""An Intel Mac's GPU ``model`` is CFData with a trailing NUL.

``ioreg -a`` (and the IOKit reader) hand it over as bytes such as
``b"Intel Iris Plus Graphics 655\\x00"``.  ``_gpu_model`` decoded the bytes
but kept the NUL, so GET /api/system/sensors carried ``"...655\\u0000"``.
"""
from __future__ import annotations

import plistlib
import sys
import unittest
from pathlib import Path
from unittest import mock

BASE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE))

from hub import sensors_svc  # noqa: E402


class GpuModelDataTests(unittest.TestCase):
    def test_data_model_drops_the_c_terminator(self):
        self.assertEqual(
            sensors_svc._gpu_model({"model": b"Intel Iris Plus Graphics 655\x00"}),
            "Intel Iris Plus Graphics 655",
        )

    def test_ioreg_plist_data_model(self):
        xml = plistlib.dumps([{
            "model": b"AMD Radeon Pro 5500M\x00",
            "PerformanceStatistics": {"Device Utilization %": 3},
        }], fmt=plistlib.FMT_XML).decode("utf-8")
        with mock.patch.object(sensors_svc, "sh", return_value=(0, xml, "")):
            data = sensors_svc._gpu()
        self.assertEqual(data["model"], "AMD Radeon Pro 5500M")

    def test_string_model_unchanged(self):
        self.assertEqual(sensors_svc._gpu_model({"model": "Apple M2 Max"}), "Apple M2 Max")
        self.assertIsNone(sensors_svc._gpu_model({"model": b"\x00"}))


if __name__ == "__main__":
    unittest.main()
