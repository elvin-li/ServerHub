"""A snapshot stamped in the future is not fresh.

``_fresh`` compared ``time.time() - stamp < _TTL`` on the wall clock.  When
the clock steps back after a publish (an NTP correction after a boot with a
wrong RTC, a manual date change), the difference is negative and the snapshot
read as fresh until the clock caught up: hours of brew rows that never showed
a start or stop made outside the panel.  A negative age is now a miss.
"""
from __future__ import annotations

import sys
import time
import unittest
from pathlib import Path

BASE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE))

from hub import brew_cache  # noqa: E402


class FutureStampTests(unittest.TestCase):
    def setUp(self):
        self.addCleanup(brew_cache.invalidate_brew_services)

    def _prime(self, stamp):
        with brew_cache._lock:
            brew_cache._cache["t"] = stamp
            brew_cache._cache["v"] = [{"name": "redis", "status": "started"}]

    def test_future_stamp_is_a_miss(self):
        self._prime(time.time() + 3600)
        self.assertIsNone(brew_cache._fresh())

    def test_recent_stamp_is_a_hit(self):
        self._prime(time.time() - 1)
        self.assertEqual(brew_cache._fresh()[0]["name"], "redis")


if __name__ == "__main__":
    unittest.main()
