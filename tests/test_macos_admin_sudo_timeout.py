"""``_run_with_password`` marks a sudo timeout as such (RSEC2 T4).

On a timeout only ``sudo`` is SIGKILLed; the root ``/bin/sh -c`` it started
may still be running.  The answer keeps ``error: failed`` (every router map
is unchanged) and adds ``timed_out: True`` so a caller can tell "the wait
ended" from "the command failed".  No real sudo runs: ``_sudo_run`` is faked.
"""
from __future__ import annotations

import unittest
from unittest import mock

from hub import macos_admin


class SudoTimeoutShape(unittest.TestCase):
    def _run(self, answer):
        with mock.patch.object(macos_admin, "_sudo_run", return_value=answer):
            return macos_admin._run_with_password("chmod -a# 0 /x", "pw", 5)

    def test_timeout_is_distinct(self):
        result = self._run((-1, "", "timeout"))
        self.assertEqual(result, {"ok": False, "error": "failed",
                                  "message": "sudo timeout", "timed_out": True})

    def test_other_failures_are_not_timeouts(self):
        for answer in ((1, "", "chmod: Failed to set ACL"), (-1, "", "ENOMEM")):
            with self.subTest(answer=answer), \
                    mock.patch.object(macos_admin, "_sudo_on_disk", return_value=True):
                result = self._run(answer)
                self.assertFalse(result["ok"])
                self.assertEqual(result["error"], "failed")
                self.assertNotIn("timed_out", result)

    def test_success_and_auth_failure_unchanged(self):
        self.assertEqual(self._run((0, "", "")), {"ok": True})
        self.assertEqual(self._run((1, "", "Sorry, try again.")),
                         {"ok": False, "error": "password_incorrect"})


if __name__ == "__main__":
    unittest.main()
