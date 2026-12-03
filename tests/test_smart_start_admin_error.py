"""POST /api/smart/test keeps the authorization outcome of its sudo fallback.

Without a passwordless sudo rule ``start_test`` falls back to ``run_admin``,
which answers ``{"ok": False, "error": "password_required"}`` until the
operator types the admin password in the browser.  ``start_test`` dropped
that ``error`` (abort_test kept it), so the route answered the generic
``admin.failed`` and the SPA never opened its password dialog: a manual
self-test could not be started on a host without the sudoers rule.
"""
from __future__ import annotations

import unittest
from unittest import mock

from fastapi import HTTPException

from hub import smart_test_svc
from hub.routers import nas_storage
from hub.routers.nas_common import raise_service_error


class StartTestAdminFallback(unittest.TestCase):
    def _start(self, admin):
        caps = {"supported": ["short"], "reason": "", "available": True}
        self.journal = []
        with mock.patch.object(smart_test_svc, "_known_nodes", return_value={"/dev/disk4"}), \
                mock.patch.object(smart_test_svc, "_probe_caps", return_value=caps), \
                mock.patch.object(smart_test_svc, "_type_flags", return_value=()), \
                mock.patch.object(smart_test_svc, "sh",
                                  return_value=(1, "", "sudo: a password is required")), \
                mock.patch.object(smart_test_svc, "_smartctl_installed", return_value=True), \
                mock.patch.object(smart_test_svc, "run_admin", return_value=admin), \
                mock.patch.object(smart_test_svc, "_append_history",
                                  side_effect=self.journal.append), \
                mock.patch.object(smart_test_svc, "invalidate"):
            return smart_test_svc.start_test("/dev/disk4", "short")

    def test_password_required_reaches_the_route_as_its_code(self):
        result = self._start({"ok": False, "error": "password_required"})
        self.assertFalse(result["ok"])
        self.assertEqual(result["error"], "password_required")
        with self.assertRaises(HTTPException) as ctx:
            raise_service_error(result, nas_storage._SMART_ERRORS)
        self.assertEqual(ctx.exception.detail["code"], "admin.password_required")
        # Asking for the password is not a test run.
        self.assertEqual(self.journal, [])

    def test_cancelled_and_failed_keep_their_codes(self):
        for err, code in (("cancelled", "admin.cancelled"), ("failed", "admin.failed")):
            result = self._start({"ok": False, "error": err, "message": "boom"})
            with self.assertRaises(HTTPException) as ctx:
                raise_service_error(result, nas_storage._SMART_ERRORS)
            self.assertEqual(ctx.exception.detail["code"], code)
            self.assertEqual(self.journal[-1]["ok"], False)

    def test_admin_success_is_ok(self):
        result = self._start({"ok": True})
        self.assertTrue(result["ok"])
        self.assertTrue(self.journal[-1]["ok"])


if __name__ == "__main__":
    unittest.main()
