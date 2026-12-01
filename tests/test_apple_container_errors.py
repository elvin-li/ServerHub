"""The Apple container / XiaomiHub routes answer coded errors, not English prose."""
from __future__ import annotations

import unittest
from unittest import mock

from fastapi import HTTPException

from hub.routers import containers


def _detail(ctx):
    exc = ctx.exception
    assert isinstance(exc, HTTPException)
    return exc.status_code, exc.detail


class AppleContainerErrorTests(unittest.TestCase):
    def test_inventory_unavailable(self):
        with mock.patch.object(containers.apple_container, "inventory", return_value=None):
            with self.assertRaises(HTTPException) as ctx:
                containers.apple_inventory("containers")
        status, detail = _detail(ctx)
        self.assertEqual((status, detail["code"]), (503, "container.apple_unavailable"))

    def test_bad_name_uses_the_shared_container_name_code(self):
        with self.assertRaises(HTTPException) as ctx:
            containers._apple_name("bad name/..")
        status, detail = _detail(ctx)
        self.assertEqual((status, detail["code"]), (400, "container.bad_container_name"))

    def test_logs_unavailable(self):
        with mock.patch.object(containers.xiaomihub_svc, "is_installed", return_value=False), \
                mock.patch.object(containers.apple_container, "run", return_value=(1, "")):
            with self.assertRaises(HTTPException) as ctx:
                containers.apple_logs("web")
        status, detail = _detail(ctx)
        self.assertEqual((status, detail["code"]), (404, "container.apple_logs_unavailable"))

    def test_xiaomihub_not_installed(self):
        with mock.patch.object(containers.xiaomihub_svc, "is_installed", return_value=False):
            with self.assertRaises(HTTPException) as ctx:
                containers.apple_xiaomihub_logs(tail=80)
        status, detail = _detail(ctx)
        self.assertEqual((status, detail["code"]), (404, "container.xiaomihub_not_installed"))

    def test_xiaomihub_failure_carries_the_script_output_as_detail(self):
        exc = containers._xiaomihub_failed("  boom: port busy \n")
        self.assertEqual(exc.status_code, 409)
        self.assertEqual(exc.detail["code"], "container.xiaomihub_action_failed")
        self.assertEqual(exc.detail["params"], {"detail": "boom: port busy"})

    def test_xiaomihub_failure_without_output_has_no_params_and_caps_long_output(self):
        self.assertNotIn("params", containers._xiaomihub_failed("").detail)
        self.assertNotIn("params", containers._xiaomihub_failed(None).detail)
        long = containers._xiaomihub_failed("x" * 5000).detail["params"]["detail"]
        self.assertEqual(len(long), 600)


if __name__ == "__main__":
    unittest.main()
