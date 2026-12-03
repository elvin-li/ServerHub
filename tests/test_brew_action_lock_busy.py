"""A brew start/stop refused for Homebrew's lock is a coded 409, not a failure.

When another brew holds the lock (an upgrade, the panel's own list refresh),
``brew services start x`` exits 1 with ``OperationInProgressError``'s text
and never touches the service.  The route answered ``{ok: false}`` with that
text, so the Brew page reported the start itself as broken.  It now raises
``brew.busy`` (409) so the operator knows to retry.  A real failure keeps
its own message.
"""
from __future__ import annotations

import sys
import unittest
from pathlib import Path
from unittest.mock import patch

from fastapi import HTTPException

BASE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE))

from hub import brew_svc  # noqa: E402

_LOCKED = (
    "Error: A `brew services start redis` process has already locked "
    "/opt/homebrew/var/homebrew/locks/services.lock.\n"
    "Please wait for it to finish or terminate it to continue."
)


class BrewLockBusyTests(unittest.TestCase):
    def _act(self, answer):
        with (
            patch.object(brew_svc, "_brew_present", return_value=True),
            patch.object(brew_svc, "run_capped", return_value=answer),
            patch.object(brew_svc, "invalidate_brew_services"),
            patch.object(brew_svc, "invalidate_status"),
        ):
            return brew_svc.service_action("redis", "start")

    def test_lock_refusal_is_a_coded_409(self):
        for text in (_LOCKED, "Error: Another active Homebrew process is already in progress."):
            with self.subTest(text=text[:30]):
                with self.assertRaises(HTTPException) as ctx:
                    self._act((1, text))
                self.assertEqual(ctx.exception.status_code, 409)
                self.assertEqual(ctx.exception.detail["code"], "brew.busy")

    def test_real_failure_keeps_its_message(self):
        result = self._act((1, "Error: Formula `redis` is not installed."))
        self.assertFalse(result["ok"])
        self.assertIn("not installed", result["message"])

    def test_success_is_untouched(self):
        result = self._act((0, "==> Successfully started `redis`"))
        self.assertTrue(result["ok"])


if __name__ == "__main__":
    unittest.main()
