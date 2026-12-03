"""The plain-text brew listing reads an ``error`` row's columns right.

`brew services list` prints a failed service as
``postgresql@18 error  78 a0000 ~/Library/LaunchAgents/…``: the exit status
sits between the status and the user.  The text fallback took column 3 as
the user, so the row showed user "78" and no exit code.
"""
from __future__ import annotations

import sys
import unittest
from pathlib import Path
from unittest.mock import patch

BASE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE))

from hub import brew_svc  # noqa: E402

_TEXT = (
    "Name          Status  User  File\n"
    "postgresql@18 error  78 a0000 ~/Library/LaunchAgents/homebrew.mxcl.postgresql@18.plist\n"
    "redis         started a0000 ~/Library/LaunchAgents/homebrew.mxcl.redis.plist\n"
    "mysql         none\n"
)


class TextErrorColumnsTests(unittest.TestCase):
    def test_error_row(self):
        with (
            patch.object(brew_svc, "_brew_present", return_value=True),
            patch.object(brew_svc, "brew_services_list", return_value=[]),
            patch.object(brew_svc, "sh", return_value=(0, _TEXT, "")),
        ):
            items = {i["id"]: i for i in brew_svc.list_services()}
        self.assertEqual(items["postgresql@18"]["user"], "a0000")
        self.assertEqual(items["postgresql@18"]["exit_code"], 78)
        self.assertEqual(items["redis"]["user"], "a0000")
        self.assertIsNone(items["redis"]["exit_code"])
        self.assertIsNone(items["mysql"]["user"])


if __name__ == "__main__":
    unittest.main()
