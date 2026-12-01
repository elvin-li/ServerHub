"""Pool members on one APFS container are not independent disks.

Two APFS volumes in one container each report the container's size and the
same free space.  The pool summary summed them (a 1 TB disk read as 2 TB with
2x its free space) and the fault model claimed losing one member affects no
other member -- false when both live on the same disk.  list_volumes stubbed.
"""
from __future__ import annotations

import unittest
from unittest import mock

from hub import storage_pool_svc, storage_svc

VOLS = [
    {"device": "/dev/disk6s1", "mount": "/Volumes/Media", "kind": "external",
     "total_gb": 1000.0, "used_gb": 300.0, "avail_gb": 400.0, "pct": 30, "disk_id": "disk6"},
    {"device": "/dev/disk6s2", "mount": "/Volumes/Docs", "kind": "external",
     "total_gb": 1000.0, "used_gb": 300.0, "avail_gb": 400.0, "pct": 30, "disk_id": "disk6"},
    {"device": "/dev/disk7s1", "mount": "/Volumes/Archive", "kind": "external",
     "total_gb": 500.0, "used_gb": 100.0, "avail_gb": 400.0, "pct": 20, "disk_id": "disk7"},
]


class SharedContainerMembers(unittest.TestCase):
    def setUp(self):
        p = mock.patch.object(storage_svc, "list_volumes", return_value=[dict(v) for v in VOLS])
        p.start()
        self.addCleanup(p.stop)
        storage_pool_svc.invalidate_pool()
        self.addCleanup(storage_pool_svc.invalidate_pool)

    def test_capacity_counts_a_shared_container_once(self):
        plan = storage_pool_svc.plan_pool(["/Volumes/Media", "/Volumes/Docs", "/Volumes/Archive"])
        summary = plan["summary"]
        self.assertEqual(summary["total_gb"], 1500.0)
        self.assertEqual(summary["avail_gb"], 800.0)
        self.assertEqual(summary["member_count"], 3)

    def test_fault_model_names_the_shared_disk(self):
        plan = storage_pool_svc.plan_pool(["/Volumes/Media", "/Volumes/Docs", "/Volumes/Archive"])
        rows = {r["mount"]: r for r in plan["fault_model"]}
        self.assertTrue(rows["/Volumes/Media"]["other_members_affected"])
        self.assertTrue(rows["/Volumes/Docs"]["other_members_affected"])
        self.assertFalse(rows["/Volumes/Archive"]["other_members_affected"])
        # Losing disk6 takes both of its volumes; only disk7 survives.
        self.assertEqual(rows["/Volumes/Media"]["survives_gb"], 500.0)
        self.assertEqual(rows["/Volumes/Archive"]["survives_gb"], 1000.0)

    def test_independent_disks_are_unchanged(self):
        plan = storage_pool_svc.plan_pool(["/Volumes/Media", "/Volumes/Archive"])
        self.assertEqual(plan["summary"]["total_gb"], 1500.0)
        self.assertFalse(any(r["other_members_affected"] for r in plan["fault_model"]))


if __name__ == "__main__":
    unittest.main()
