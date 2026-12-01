"""A job that keeps failing must not page on every single run.

``_alert_on_failure`` fired for every failure from the 2nd on: a minutely job
with a broken target sent ~1440 "failed N times in a row" notifications a day.
It now alerts at the 2nd consecutive failure, then at 4, 8, 16 ... (doubling),
so a long outage is still re-announced with the growing count.
"""
from __future__ import annotations

import unittest
from unittest import mock

from tests.test_scheduler_svc import _Sandbox

from hub import scheduler_svc


class FailureAlertBackoffTests(_Sandbox, unittest.TestCase):
    def test_alerts_back_off_while_the_streak_grows(self):
        job = {"id": "flaky", "name": "flaky", "type": "command",
               "params": {"command": "exit 3"}, "timeout": 30}
        with mock.patch("hub.alerts.emit_alert") as emit, \
                mock.patch.object(scheduler_svc, "_RUNNERS",
                                  {"command": lambda job, log: 3}):
            for _ in range(20):
                scheduler_svc._execute(job, "schedule")
        counts = [int(c.kwargs["message"].split(" failed ")[1].split()[0])
                  for c in emit.call_args_list]
        self.assertEqual(counts, [2, 4, 8, 16])
