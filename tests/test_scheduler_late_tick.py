"""A tick that wakes a minute or two late must not lose a fixed-time job.

The engine thread sleeps until just past the next minute.  On a loaded host
(load 100-150 while other sessions ran) that wake can land more than a minute
late: the tick at 03:29:58 is followed by one at 03:31:01 and the 03:30
nightly job never runs that day.  Minutes skipped by a *short* gap (at most
:data:`hub.scheduler_svc._LATE_TICK_MINUTES`) are now evaluated too, each job
launching at most once per tick.  Longer gaps (sleep, panel down) are still
not back-filled.
"""
from __future__ import annotations

import unittest

from tests.test_scheduler_svc import _Sandbox, _ts

from hub import scheduler_svc

NIGHTLY = {"id": "nightly", "name": "nightly", "type": "command",
           "cron": "30 3 * * *", "enabled": True, "params": {"command": "true"}}
MINUTELY = {**NIGHTLY, "id": "minutely", "cron": "* * * * *"}


class LateTickTests(_Sandbox, unittest.TestCase):
    def test_a_minute_skipped_by_a_late_wake_still_fires(self):
        self.use_jobs([NIGHTLY])
        launched = self.capture_launches()
        scheduler_svc._tick_once(_ts(2026, 8, 13, 3, 29, 58))
        scheduler_svc._tick_once(_ts(2026, 8, 13, 3, 31, 1))
        self.assertEqual([j for j, _ in launched], ["nightly"])

    def test_a_job_matching_several_skipped_minutes_fires_once(self):
        self.use_jobs([MINUTELY])
        launched = self.capture_launches()
        scheduler_svc._tick_once(_ts(2026, 8, 13, 3, 29))
        scheduler_svc._tick_once(_ts(2026, 8, 13, 3, 32))
        self.assertEqual(len(launched), 2)

    def test_a_long_gap_is_still_not_backfilled(self):
        self.use_jobs([NIGHTLY])
        launched = self.capture_launches()
        scheduler_svc._tick_once(_ts(2026, 8, 13, 3, 20))
        scheduler_svc._tick_once(_ts(2026, 8, 13, 3, 40))
        self.assertEqual(launched, [])

    def test_a_long_gap_ending_just_after_a_job_minute_is_not_backfilled(self):
        # The skipped-minute window only covers a *late* tick.  A wake from
        # sleep (03:20 -> 03:31) must not fire the 03:30 job: before 0072f24e
        # it did not, and the commit keeps "longer gaps are not back-filled".
        self.use_jobs([NIGHTLY])
        launched = self.capture_launches()
        scheduler_svc._tick_once(_ts(2026, 8, 13, 3, 20))
        scheduler_svc._tick_once(_ts(2026, 8, 13, 3, 31, 1))
        self.assertEqual(launched, [])

    def test_a_three_minute_gap_is_already_too_long(self):
        self.use_jobs([NIGHTLY])
        launched = self.capture_launches()
        scheduler_svc._tick_once(_ts(2026, 8, 13, 3, 27, 58))
        scheduler_svc._tick_once(_ts(2026, 8, 13, 3, 31, 1))
        self.assertEqual(launched, [])

    def test_boot_marks_only_the_boot_minute(self):
        # No previous mark (None): nothing before "now" is considered.
        self.use_jobs([NIGHTLY])
        launched = self.capture_launches()
        scheduler_svc._last_minute = None
        scheduler_svc._tick_once(_ts(2026, 8, 13, 3, 31))
        self.assertEqual(launched, [])


if __name__ == "__main__":

    unittest.main()
