"""Starting a self-test on a drive that is already running one is not "started".

smartctl refuses with "Can't start self-test without aborting current test"
and exit status 4 (bit 2, SMART command failed).  ``start_test`` and the
scheduled run accepted 0 and 4 alike, so the page said the test had started
and the journal recorded a successful run.  Now a coded 409
``smart.test_running``; the schedule journals ``already_running``.
"""
from __future__ import annotations

import unittest
from unittest import mock

from fastapi import HTTPException

from hub import smart_test_svc
from hub.routers import nas_storage
from hub.routers.nas_common import raise_service_error

REFUSAL = (
    "smartctl 7.4 2023-08-01 r5530 [Darwin 25.1.0 arm64] (local build)\n"
    "=== START OF OFFLINE IMMEDIATE AND SELF-TEST SECTION ===\n"
    "Can't start self-test without aborting current test (90% remaining),\n"
    "add '-t force' option to override, or run 'smartctl -X' to abort test.\n"
)
CAPS = {"supported": ["short", "long"], "reason": "", "available": True}


class AlreadyRunning(unittest.TestCase):
    def _patches(self, stack, answer):
        self.journal = []
        for name, value in {
            "_known_nodes": lambda: {"/dev/disk4"},
            "_probe_caps": lambda node: dict(CAPS),
            "_type_flags": lambda node: (),
            "sh": lambda argv, timeout=None, **k: answer,
            "_append_history": self.journal.append,
            "invalidate": lambda: None,
            "run_admin": mock.Mock(side_effect=AssertionError("no sheet for a refusal")),
        }.items():
            stack.enter_context(mock.patch.object(smart_test_svc, name, value))

    def test_manual_start_is_a_coded_409(self):
        import contextlib
        with contextlib.ExitStack() as stack:
            self._patches(stack, (4, REFUSAL, ""))
            result = smart_test_svc.start_test("/dev/disk4", "short")
        self.assertFalse(result["ok"])
        self.assertEqual(result["error"], "already_running")
        with self.assertRaises(HTTPException) as ctx:
            raise_service_error(result, nas_storage._SMART_ERRORS)
        self.assertEqual(ctx.exception.status_code, 409)
        self.assertEqual(ctx.exception.detail["code"], "smart.test_running")
        self.assertEqual(self.journal, [])

    def test_rc4_without_the_refusal_still_counts_as_started(self):
        import contextlib
        with contextlib.ExitStack() as stack:
            self._patches(stack, (4, "Testing has begun.\n", ""))
            result = smart_test_svc.start_test("/dev/disk4", "short")
        self.assertTrue(result["ok"])

    def test_scheduled_run_journals_already_running(self):
        import contextlib
        schedule = {"interval": "daily", "kind": "short", "devices": ["/dev/disk4"], "last_run": 0}
        with contextlib.ExitStack() as stack:
            self._patches(stack, (4, REFUSAL, ""))
            for name, value in {
                "cfg": lambda: {"settings": {"smart_schedule": schedule}},
                "passwordless_available": lambda: True,
                "update_settings": lambda payload: None,
            }.items():
                stack.enter_context(mock.patch.object(smart_test_svc, name, value))
            result = smart_test_svc.run_due_tests()
        self.assertEqual(result["ran"], 0)
        self.assertEqual(self.journal[-1]["error"], "already_running")
        self.assertFalse(self.journal[-1]["ok"])


if __name__ == "__main__":
    unittest.main()
