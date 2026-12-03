"""A self-test start on a real disk while ``diskutil list`` fails is a 503.

``_device_nodes`` falls back to ``/dev/disk0`` when ``diskutil list physical``
does not answer (timeout, spawn failure), so start / abort on any external
disk answered 400 ``smart.bad_device`` ("unknown disk device") for a disk that
is right there.  It stays fail-safe (nothing runs) but now says what happened:
503 ``smart.list_failed``.  A listing that answers and lacks the node is still
400 ``bad_device``.  diskutil/smartctl are stubbed.
"""
from __future__ import annotations

import unittest
from unittest import mock

from fastapi import HTTPException

from hub import smart_test_svc
from hub.routers import nas_storage
from hub.routers.nas_common import raise_service_error

LISTING = "/dev/disk0 (internal, physical):\n/dev/disk4 (external, physical):\n"


class ListingFailed(unittest.TestCase):
    def _call(self, fn, answer):
        spawned = []

        def sh(argv, timeout=None, **_kw):
            spawned.append(list(argv))
            if argv[:2] == ["/usr/sbin/diskutil", "list"]:
                return answer
            raise AssertionError(f"nothing may run: {argv}")

        with mock.patch.object(smart_test_svc, "sh", side_effect=sh):
            if fn == "start":
                result = smart_test_svc.start_test("/dev/disk4", "short")
            else:
                result = smart_test_svc.abort_test("/dev/disk4")
        self.assertTrue(all(a[0] == "/usr/sbin/diskutil" for a in spawned))
        return result

    def test_start_with_timed_out_listing_is_503(self):
        result = self._call("start", (-1, "", "timeout"))
        self.assertEqual(result["error"], "list_failed")
        with self.assertRaises(HTTPException) as ctx:
            raise_service_error(result, nas_storage._SMART_ERRORS)
        self.assertEqual(ctx.exception.status_code, 503)
        self.assertEqual(ctx.exception.detail["code"], "smart.list_failed")

    def test_abort_with_failed_listing_is_503(self):
        result = self._call("abort", (1, "", "diskutil: error"))
        self.assertEqual(result["error"], "list_failed")

    def test_answering_listing_without_the_disk_is_still_bad_device(self):
        with mock.patch.object(smart_test_svc, "sh",
                               return_value=(0, "/dev/disk0 (internal, physical):\n", "")):
            result = smart_test_svc.start_test("/dev/disk4", "short")
        self.assertEqual(result["error"], "bad_device")

    def test_junk_device_is_bad_device_without_listing(self):
        with mock.patch.object(smart_test_svc, "sh", side_effect=AssertionError("no spawn")):
            self.assertEqual(smart_test_svc.start_test("disk4; rm", "short")["error"], "bad_device")

    def test_patched_provider_keeps_bad_device(self):
        # Tests and tooling patch _device_nodes; a miss there is bad_device.
        with mock.patch.object(smart_test_svc, "_device_nodes", return_value=["/dev/disk0"]):
            self.assertEqual(smart_test_svc.start_test("/dev/disk4", "short")["error"], "bad_device")


if __name__ == "__main__":
    unittest.main()
