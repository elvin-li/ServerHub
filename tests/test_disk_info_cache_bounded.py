"""The ``diskutil info`` cache holds a bounded number of nodes.

``POST /api/storage/manage/{id}`` accepts any ``diskN`` / ``diskNsM`` name, and
every disk-image mount takes a new ``diskN`` for as long as the panel lives.
Each node read was cached for 30 s but never dropped when it expired (only
``invalidate_disk_info`` cleared the table), so the table grew by one dict per
distinct node ever read.
"""
from __future__ import annotations

import sys
import unittest
from pathlib import Path
from unittest.mock import patch

BASE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE))

from hub import disk_manage_svc  # noqa: E402


class InfoCacheBoundTests(unittest.TestCase):
    def setUp(self):
        disk_manage_svc.invalidate_disk_info()
        self.addCleanup(disk_manage_svc.invalidate_disk_info)

    def _fetch(self, node: str) -> dict:
        return {"DeviceIdentifier": node}

    def test_distinct_nodes_never_exceed_the_cap(self):
        cap = disk_manage_svc._INFO_CACHE_MAX
        with patch.object(disk_manage_svc, "_diskutil_info_uncached", self._fetch):
            for n in range(cap * 3):
                disk_manage_svc._diskutil_info(f"disk{n}")
                self.assertLessEqual(len(disk_manage_svc._INFO_CACHE), cap)
        self.assertGreater(len(disk_manage_svc._INFO_CACHE), 0)

    def test_the_newest_nodes_survive_the_cap(self):
        cap = disk_manage_svc._INFO_CACHE_MAX
        with patch.object(disk_manage_svc, "_diskutil_info_uncached", self._fetch):
            for n in range(cap * 2):
                disk_manage_svc._diskutil_info(f"disk{n}")
        self.assertIn(f"disk{cap * 2 - 1}", disk_manage_svc._INFO_CACHE)
        self.assertNotIn("disk0", disk_manage_svc._INFO_CACHE)

    def test_expired_entries_go_before_fresh_ones(self):
        cap = disk_manage_svc._INFO_CACHE_MAX
        with patch.object(disk_manage_svc, "_diskutil_info_uncached", self._fetch):
            disk_manage_svc._diskutil_info("disk900")  # will be the only fresh one
            # Age every other entry past the TTL, then overflow the table.
            disk_manage_svc._INFO_CACHE.update({
                f"old{n}": (0.0, {}) for n in range(cap)
            })
            disk_manage_svc._diskutil_info("disk901")
        self.assertIn("disk900", disk_manage_svc._INFO_CACHE)
        self.assertIn("disk901", disk_manage_svc._INFO_CACHE)
        self.assertFalse([k for k in disk_manage_svc._INFO_CACHE if k.startswith("old")])

    def test_a_fresh_entry_is_still_served_without_a_spawn(self):
        calls = []

        def fetch(node):
            calls.append(node)
            return {"DeviceIdentifier": node}

        with patch.object(disk_manage_svc, "_diskutil_info_uncached", fetch):
            disk_manage_svc._diskutil_info("disk4")
            disk_manage_svc._diskutil_info("disk4")
        self.assertEqual(calls, ["disk4"])


if __name__ == "__main__":
    unittest.main()
