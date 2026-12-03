"""A stack-backup job's ``retain`` is a count, not anything ``int()`` takes.

``retain`` is how many backups survive pruning.  ``int(True)`` is 1, so a
JSON ``true`` was stored as "keep only the newest backup"; ``7.9`` was
silently truncated to 7.  Both are now the coded 400 every other bad value
gets.
"""
from __future__ import annotations

import sys
import unittest
from pathlib import Path

from fastapi import HTTPException

BASE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE))

from hub.routers import scheduler_api  # noqa: E402


def _params(retain):
    return scheduler_api._validated_params(
        "stack_backup", {"stack_id": "immich", "retain": retain},
    )


class RetainStrictTests(unittest.TestCase):
    def test_bool_and_fractional_retain_are_refused(self):
        for bad in (True, False, 7.9, float("nan"), "abc", 0, 366):
            with self.subTest(retain=bad):
                with self.assertRaises(HTTPException) as ctx:
                    _params(bad)
                self.assertEqual(ctx.exception.detail["code"], "scheduler.bad_params")

    def test_integral_values_still_pass(self):
        self.assertEqual(_params(7)["retain"], 7)
        self.assertEqual(_params("14")["retain"], 14)
        self.assertEqual(_params(30.0)["retain"], 30)
        self.assertNotIn("retain", _params(None))
        self.assertNotIn("retain", _params(""))


if __name__ == "__main__":
    unittest.main()
