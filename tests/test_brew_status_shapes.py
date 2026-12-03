"""Homebrew status values map to the right row state and actions.

Homebrew's ``FormulaWrapper#to_hash`` reports one of ``started``, ``none``,
``scheduled`` (a timed service between runs, last exit 0), ``stopped``,
``error`` (loaded, non-zero exit), ``unknown`` or ``other``.  ``scheduled``
is a healthy, loaded job: it used to read as ``down`` with only a ``start``
button, so every StartInterval service looked broken between runs.  The
plain-text fallback (used when ``--json`` fails) also ignored ``error`` and
painted a crashed service the same grey as a stopped one.
"""
from __future__ import annotations

import sys
import unittest
from pathlib import Path
from unittest.mock import patch

BASE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE))

from hub import brew_svc  # noqa: E402

_JSON_ROWS = [
    {"name": "redis", "status": "started", "user": "a0000", "file": "/x/redis.plist", "exit_code": None},
    {"name": "backup-job", "status": "scheduled", "user": "a0000", "file": "/x/b.plist", "exit_code": 0},
    {"name": "postgresql@18", "status": "error", "user": "a0000", "file": "/x/p.plist", "exit_code": 78},
    {"name": "mysql", "status": "none", "user": None, "file": None, "exit_code": None},
    {"name": "unbound", "status": "stopped", "user": "a0000", "file": "/x/u.plist", "exit_code": 0},
    {"name": "odd", "status": "other", "user": "a0000", "file": "/x/o.plist", "exit_code": None},
]

_TEXT = (
    "Name          Status    User  File\n"
    "redis         started   a0000 ~/Library/LaunchAgents/homebrew.mxcl.redis.plist\n"
    "backup-job    scheduled a0000 ~/Library/LaunchAgents/homebrew.mxcl.backup-job.plist\n"
    "postgresql@18 error  78 a0000 ~/Library/LaunchAgents/homebrew.mxcl.postgresql@18.plist\n"
    "mysql         none\n"
)


class BrewStatusShapeTests(unittest.TestCase):
    def _json_items(self):
        with (
            patch.object(brew_svc, "_brew_present", return_value=True),
            patch.object(brew_svc, "brew_services_list", return_value=_JSON_ROWS),
        ):
            return {i["id"]: i for i in brew_svc.list_services()}

    def _text_items(self):
        with (
            patch.object(brew_svc, "_brew_present", return_value=True),
            patch.object(brew_svc, "brew_services_list", return_value=[]),
            patch.object(brew_svc, "sh", return_value=(0, _TEXT, "")),
        ):
            return {i["id"]: i for i in brew_svc.list_services()}

    def test_scheduled_is_a_healthy_loaded_job(self):
        for items in (self._json_items(), self._text_items()):
            row = items["backup-job"]
            self.assertEqual(row["status"], "scheduled")
            self.assertEqual(row["state"], "ok")
            self.assertEqual(row["actions"], ["restart", "stop"])

    def test_error_is_a_warning_in_both_paths(self):
        for items in (self._json_items(), self._text_items()):
            self.assertEqual(items["postgresql@18"]["state"], "warn")
            self.assertEqual(items["postgresql@18"]["actions"], ["start"])

    def test_other_states_keep_their_mapping(self):
        items = self._json_items()
        self.assertEqual(items["redis"]["state"], "ok")
        self.assertEqual(items["redis"]["actions"], ["restart", "stop"])
        for name in ("mysql", "unbound", "odd"):
            self.assertEqual(items[name]["state"], "down", name)
            self.assertEqual(items[name]["actions"], ["start"], name)
        text = self._text_items()
        self.assertEqual(text["redis"]["state"], "ok")
        self.assertEqual(text["mysql"]["state"], "down")


if __name__ == "__main__":
    unittest.main()
