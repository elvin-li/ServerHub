"""A terminal command that times out is still written to the audit trail.

``run_host`` / ``run_container`` wrote the audit line after ``_spawn_receipt``
returned.  ``_run`` answers a timeout by raising the coded 504
``terminal.timeout`` after it has killed the process group, and that raise
skipped the ``_audit`` call: a host command that ran for up to two minutes
(and could have changed anything before it was killed) left no line in
data/terminal-audit.jsonl.  The line is now written on the timeout path too,
with ``timed_out: true``, and the 504 still reaches the caller.
"""
from __future__ import annotations

import sys
import unittest
from pathlib import Path
from unittest import mock

from fastapi import HTTPException

BASE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE))

from hub import terminal_svc  # noqa: E402
from hub.errors import api_error  # noqa: E402


def _timeout(*_a, **_k):
    raise api_error("terminal.timeout", seconds=7)


class TimeoutAuditTests(unittest.TestCase):
    def _audited(self, call):
        lines = []
        with (
            mock.patch.object(terminal_svc, "_run", side_effect=_timeout),
            mock.patch.object(terminal_svc, "_audit", side_effect=lines.append),
            mock.patch.object(terminal_svc, "host_enabled", return_value=True),
            mock.patch.object(terminal_svc, "_resolve_cwd", return_value="/"),
        ):
            with self.assertRaises(HTTPException) as raised:
                call()
        self.assertEqual(raised.exception.status_code, 504)
        self.assertEqual(raised.exception.detail["code"], "terminal.timeout")
        return lines

    def test_host_timeout_is_audited(self):
        lines = self._audited(
            lambda: terminal_svc.run_host("sleep 999", timeout=7, who="admin@1.2.3.4")
        )
        self.assertEqual(len(lines), 1)
        entry = lines[0]
        self.assertEqual(entry["target"], "host")
        self.assertEqual(entry["command"], "sleep 999")
        self.assertEqual(entry["who"], "admin@1.2.3.4")
        self.assertIs(entry["timed_out"], True)
        self.assertEqual(entry["rc"], -1)

    def test_container_timeout_is_audited(self):
        lines = self._audited(
            lambda: terminal_svc.run_container("web", "sleep 999", timeout=7, who="admin")
        )
        self.assertEqual(len(lines), 1)
        self.assertEqual(lines[0]["target"], "container")
        self.assertEqual(lines[0]["container"], "web")
        self.assertIs(lines[0]["timed_out"], True)

    def test_a_normal_run_is_audited_once_without_the_flag(self):
        lines = []
        with (
            mock.patch.object(terminal_svc, "_run", return_value={
                "ok": True, "rc": 0, "stdout": "", "stderr": "",
                "truncated": False, "duration_ms": 3,
            }),
            mock.patch.object(terminal_svc, "_audit", side_effect=lines.append),
            mock.patch.object(terminal_svc, "host_enabled", return_value=True),
            mock.patch.object(terminal_svc, "_resolve_cwd", return_value="/"),
        ):
            terminal_svc.run_host("true")
        self.assertEqual(len(lines), 1)
        self.assertNotIn("timed_out", lines[0])


if __name__ == "__main__":
    unittest.main()
