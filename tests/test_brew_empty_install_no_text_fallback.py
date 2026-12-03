"""A Homebrew install with no services does not re-run `brew services list`.

``brew_svc.list_services`` falls back to the plain-text ``brew services list``
whenever the JSON snapshot came back empty, because ``[]`` was also what a
failed or busy ``--json`` read returned.  On a host whose Homebrew has no
formula with a service, the cached JSON answer is a real ``[]``, so every
GET /api/brew/services (and every Apps inventory that lists brew rows) paid an
uncached ``brew services list`` spawn (~1.2 s on this host) for nothing.
The cache now marks a real empty answer, and the text fallback runs only when
the JSON read did not produce an answer.
"""
from __future__ import annotations

import sys
import unittest
from pathlib import Path
from unittest.mock import patch

BASE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE))

from hub import brew_cache, brew_svc  # noqa: E402


class EmptyInstallTests(unittest.TestCase):
    def setUp(self):
        brew_cache.invalidate_brew_services()
        self.addCleanup(brew_cache.invalidate_brew_services)
        for target, name, value in (
            (brew_cache, "_brew_busy", lambda: False),
            (brew_cache, "_inputs_fingerprint", lambda labels: None),
            (brew_cache, "_write_disk", lambda items: None),
            (brew_cache, "_read_disk_file", lambda: None),
            (brew_svc, "_brew_present", lambda: True),
        ):
            p = patch.object(target, name, value)
            p.start()
            self.addCleanup(p.stop)

    def _spawns(self, json_answer, calls=3):
        json_calls, text_calls = [], []

        def json_sh(argv, **_k):
            json_calls.append(argv)
            return json_answer

        def text_sh(argv, **_k):
            text_calls.append(argv)
            return (0, "Name Status User File\n", "")

        with (
            patch.object(brew_cache, "sh", json_sh),
            patch.object(brew_svc, "sh", text_sh),
        ):
            for _ in range(calls):
                self.assertEqual(brew_svc.list_services(), [])
        return len(json_calls), len(text_calls)

    def test_real_empty_answer_spawns_brew_once(self):
        # Before: (1, 3) -- one JSON run, then a text run on every call.
        self.assertEqual(self._spawns((0, "[]", "")), (1, 0))

    def test_stale_empty_answer_spawns_no_text_listing(self):
        # After the TTL the stale-while-revalidate hit is still brew's answer.
        self._spawns((0, "[]", ""), calls=1)
        with brew_cache._lock:
            brew_cache._cache["t"] = 1.0
        text_calls = []
        with (
            patch.object(brew_cache, "_kick_refresh", lambda: None),
            patch.object(brew_svc, "sh", lambda argv, **_k: text_calls.append(argv)
                         or (0, "Name Status\n", "")),
        ):
            self.assertEqual(brew_svc.list_services(), [])
        self.assertEqual(text_calls, [])

    def test_failed_json_read_still_tries_the_text_listing(self):
        json_runs, text_runs = self._spawns((1, "", "boom"), calls=1)
        self.assertEqual((json_runs, text_runs), (1, 1))

    def test_marker_is_still_a_plain_empty_list_to_other_callers(self):
        with patch.object(brew_cache, "sh", lambda argv, **_k: (0, "[]", "")):
            answer = brew_cache.brew_services()
        self.assertEqual(answer, [])
        self.assertIsInstance(answer, list)
        import json
        self.assertEqual(json.dumps(answer), "[]")


if __name__ == "__main__":
    unittest.main()
