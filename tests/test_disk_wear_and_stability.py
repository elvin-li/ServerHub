"""Regression tests for SSD disk-wear reductions and stability fixes."""
from __future__ import annotations

import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

BASE = Path(__file__).resolve().parent.parent
if str(BASE) not in sys.path:
    sys.path.insert(0, str(BASE))

from hub import alerts, apple_container, brew_cache, metrics_rollup, secure_io, util  # noqa: E402


class PipeBoundedCaptureTests(unittest.TestCase):
    @unittest.skipUnless(os.path.exists("/bin/sh"), "needs /bin/sh")
    def test_run_capped_keeps_trailing_bytes_only(self):
        rc, out = util.run_capped(
            ["/bin/sh", "-c", "printf '%s' '0123456789abcdefghij'"],
            timeout=5,
            cap=6,
        )
        self.assertEqual(rc, 0)
        self.assertEqual(out, "efghij")

    @unittest.skipUnless(os.path.exists("/bin/sh"), "needs /bin/sh")
    def test_run_bytes_reports_truncation_past_cap(self):
        rc, out, err = util.run_bytes(
            ["/bin/sh", "-c", "printf '0123456789'"],
            timeout=5,
            cap=5,
        )
        self.assertEqual((rc, out, err), (-1, b"", b"truncated"))

    @unittest.skipUnless(os.path.exists("/bin/sh"), "needs /bin/sh")
    def test_sh_spawn_timeout_returns_timeout_sentinel(self):
        rc, out, err = util._sh_spawn(["/bin/sh", "-c", "sleep 2"], timeout=0.1)
        self.assertEqual((rc, out, err), (-1, "", "timeout"))


class DiskWriteSkipTests(unittest.TestCase):
    def test_replace_bytes_fsync_false_skips_os_fsync(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "cache.json"
            with mock.patch("hub.secure_io.os.fsync") as mock_fsync:
                secure_io.replace_bytes(target, b'{"ok":true}', fsync=False)
            mock_fsync.assert_not_called()
            self.assertEqual(target.read_bytes(), b'{"ok":true}')

    def test_brew_cache_write_disk_skips_identical_payload(self):
        with tempfile.TemporaryDirectory() as tmp:
            disk = Path(tmp) / "brew-services.cache.json"
            items = [{"name": "redis", "status": "started"}]
            with mock.patch.object(brew_cache, "_DISK", disk):
                brew_cache._write_disk(items)
                ino_first = disk.stat().st_ino
                brew_cache._write_disk(items)
                ino_second = disk.stat().st_ino
            self.assertEqual(ino_first, ino_second)

    def test_rollup_save_state_skips_identical_payload(self):
        with tempfile.TemporaryDirectory() as tmp:
            state_file = Path(tmp) / "metrics-rollup-state.json"
            with (
                mock.patch.object(metrics_rollup, "STATE_FILE", state_file),
                mock.patch.object(metrics_rollup, "_state", {"w5": 300, "w1h": 0}),
            ):
                metrics_rollup._save_state_locked()
                ino_first = state_file.stat().st_ino
                metrics_rollup._save_state_locked()
                ino_second = state_file.stat().st_ino
            self.assertEqual(ino_first, ino_second)


class SmartTempFlapTests(unittest.TestCase):
    def test_temperature_oscillation_respects_cooldown(self):
        thresholds = {
            "enabled": True,
            "cooldown_sec": 1800,
            "smart_enabled": True,
            "smart_temp_c": 60,
            "smart_wear_pct": 90,
            "smart_spare_pct": 10,
        }

        def make_dev(temp_c: int) -> dict:
            return {
                "id": "disk4",
                "device": "/dev/disk4",
                "name": "MR001920GWFMB",
                "size_bytes": 1920383410176,
                "error": None,
                "smart": {
                    "health": "PASSED",
                    "temp": f"{temp_c} Celsius",
                    "serial": "SN-FLAP",
                    "model": "MR001920GWFMB",
                    "reallocated": "63",
                    "attrs": [
                        {
                            "id": 5, "name": "Reallocated_Sector_Ct",
                            "value": "100", "worst": "100", "thresh": "010",
                            "type": "Pre-fail", "raw": "63",
                        },
                    ],
                },
            }

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            with (
                mock.patch.object(alerts, "ALERTS_FILE", root / "alerts.jsonl"),
                mock.patch.object(alerts, "STATE_FILE", root / "alert_state.json"),
                mock.patch.object(alerts, "_resource_thresholds", lambda: dict(thresholds)),
                mock.patch.object(alerts, "notify_settings", lambda: {"enabled": False}),
            ):
                t0 = 1_800_000
                s1: dict = {}
                with mock.patch("hub.storage_svc.smart_devices", lambda: [make_dev(60)]):
                    e1 = alerts._check_smart_health({}, s1, t0)
                self.assertEqual(len(e1), 1)

                # Dip below threshold (59C): no new alert
                s2: dict = {}
                with mock.patch("hub.storage_svc.smart_devices", lambda: [make_dev(59)]):
                    e2 = alerts._check_smart_health(s1, s2, t0 + 300)
                self.assertEqual(e2, [])

                # Bounce back to 61C inside cooldown (600s < 1800s): suppressed
                s3: dict = {}
                with mock.patch("hub.storage_svc.smart_devices", lambda: [make_dev(61)]):
                    e3 = alerts._check_smart_health(s2, s3, t0 + 600)
                self.assertEqual(e3, [])

                # After cooldown elapses (2000s >= 1800s): allowed again
                s4: dict = {}
                with mock.patch("hub.storage_svc.smart_devices", lambda: [make_dev(61)]):
                    e4 = alerts._check_smart_health(s2, s4, t0 + 2000)
                self.assertEqual(len(e4), 1)


class AppleContainerHardeningTests(unittest.TestCase):
    def setUp(self):
        apple_container.invalidate()

    def tearDown(self):
        apple_container.invalidate()

    def test_null_nested_fields_do_not_crash_inventory(self):
        payload = [
            {
                "id": "immich_server",
                "configuration": {
                    "image": None,
                    "resources": None,
                    "descriptor": None,
                },
                "status": {
                    "state": "running",
                    "networks": None,
                },
            }
        ]
        with mock.patch.object(apple_container, "read", return_value=payload):
            rows = apple_container.inventory("containers")
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["name"], "immich_server")
        self.assertIsNone(rows[0]["image"])
        self.assertEqual(rows[0]["networks"], [])

    def test_inventory_cache_and_invalidation(self):
        payload = [{"id": "c1", "configuration": {}, "status": {"state": "running"}}]
        with mock.patch.object(apple_container, "read", return_value=payload) as reader:
            self.assertEqual(len(apple_container.inventory("containers")), 1)
            self.assertEqual(len(apple_container.inventory("containers")), 1)
            self.assertEqual(reader.call_count, 1)
            apple_container.invalidate()
            self.assertEqual(len(apple_container.inventory("containers")), 1)
            self.assertEqual(reader.call_count, 2)

    def test_reap_idle_buildkit_guards_and_stops(self):
        with (
            mock.patch.object(apple_container.sys, "platform", "darwin"),
            mock.patch.object(apple_container, "_buildkit_runtime_age", return_value=None),
            mock.patch.object(apple_container, "run") as runner,
        ):
            self.assertFalse(apple_container.reap_idle_buildkit())
            runner.assert_not_called()

        with (
            mock.patch.object(apple_container.sys, "platform", "darwin"),
            mock.patch.object(apple_container, "_buildkit_runtime_age", return_value=45.0),
            mock.patch.object(apple_container, "run") as runner,
        ):
            self.assertFalse(apple_container.reap_idle_buildkit(min_age_s=180.0))
            runner.assert_not_called()

        with (
            mock.patch.object(apple_container.sys, "platform", "darwin"),
            mock.patch.object(apple_container, "_buildkit_runtime_age", return_value=600.0),
            mock.patch.object(apple_container, "_build_client_active", return_value=True),
            mock.patch.object(apple_container, "run") as runner,
        ):
            self.assertFalse(apple_container.reap_idle_buildkit(min_age_s=0.0))
            runner.assert_not_called()

        with (
            mock.patch.object(apple_container.sys, "platform", "darwin"),
            mock.patch.object(apple_container, "_buildkit_runtime_age", return_value=600.0),
            mock.patch.object(apple_container, "_build_client_active", return_value=False),
            mock.patch.object(apple_container.time, "sleep"),
            mock.patch.object(apple_container, "run", return_value=(0, "stopped")) as runner,
        ):
            self.assertTrue(apple_container.reap_idle_buildkit(min_age_s=180.0))
            runner.assert_called_once_with("builder", "stop", timeout=20, cap=4096)


if __name__ == "__main__":
    unittest.main()
