"""L26: a failed ``utmctl list`` / ``orbctl list`` must not empty the VM list for 45 s.

Before: a listing that timed out or exited non-zero (a loaded host, UTM busy)
answered ``[]``, and ``cached_snapshot`` kept that empty list for the whole
45 s ``_LIST_TTL``: every VM vanished from the VMs page and the status feed
until the TTL lapsed.  Now a failed read keeps the last good listing while it
is recent (3 x TTL), and a genuinely empty listing still empties it.
"""
from __future__ import annotations

import json
import unittest
from unittest import mock

from hub import vms_svc

UTM_OK = "UUID                                 Status   Name\n" \
         "11111111-2222-3333-4444-555555555555 started  Win11\n"
UTM_EMPTY = "UUID                                 Status   Name"
ORB_OK = json.dumps([{"name": "web", "state": "running", "id": "abc"}])


class VmListingFailureTests(unittest.TestCase):
    def setUp(self):
        self.utm = [(0, UTM_OK, "")]
        self.orb = [(0, ORB_OK, "")]
        self.now = [1000.0]

        def fake_spawn(argv, timeout):
            if argv[0] == vms_svc.UTMCTL:
                return self.utm[0]
            return self.orb[0]

        for target, attr, value in (
            (vms_svc, "_spawn", fake_spawn),
            (vms_svc, "_utm_available", lambda: True),
            (vms_svc, "_orb_available", lambda: True),
            (vms_svc, "override", lambda key: {}),
            (vms_svc, "_probe_port", lambda port: None),
            (vms_svc, "_now", lambda: self.now[0]),
        ):
            p = mock.patch.object(target, attr, value)
            p.start()
            self.addCleanup(p.stop)
        vms_svc._last_good.clear()
        self.addCleanup(vms_svc._last_good.clear)
        vms_svc.invalidate_vm_lists()
        self.addCleanup(vms_svc.invalidate_vm_lists)

    def test_a_failed_utm_listing_keeps_the_last_good_rows(self):
        self.assertEqual([v["id"] for v in vms_svc.list_utm_vms(force=True)], ["Win11"])
        for failure in ((-1, "", "timeout"), (1, "", "Error: busy")):
            with self.subTest(failure=failure):
                self.utm = [failure]
                self.now[0] += 30
                self.assertEqual([v["id"] for v in vms_svc.list_utm_vms(force=True)], ["Win11"])

    def test_a_failed_orb_listing_keeps_the_last_good_rows(self):
        self.assertEqual([v["id"] for v in vms_svc.list_orb_machines(force=True)], ["orb:web"])
        self.orb = [(-1, "", "timeout")]
        self.assertEqual([v["id"] for v in vms_svc.list_orb_machines(force=True)], ["orb:web"])

    def test_a_stale_last_good_listing_is_not_served_forever(self):
        vms_svc.list_utm_vms(force=True)
        self.utm = [(-1, "", "timeout")]
        self.now[0] += 3 * vms_svc._LIST_TTL + 1
        self.assertEqual(vms_svc.list_utm_vms(force=True), [])

    def test_a_real_empty_listing_still_empties_it(self):
        vms_svc.list_utm_vms(force=True)
        self.utm = [(0, UTM_EMPTY, "")]
        self.assertEqual(vms_svc.list_utm_vms(force=True), [])
        self.utm = [(-1, "", "timeout")]
        self.assertEqual(vms_svc.list_utm_vms(force=True), [])


if __name__ == "__main__":
    unittest.main()
