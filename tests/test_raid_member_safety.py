"""AppleRAID mutations never erase a live member or drop the last good copy.

A disk that is already a member of an AppleRAID set carries an ``Apple_RAID``
partition with no mount point -- the set's volume lives on the synthesized set
disk -- so ``candidate_devices`` offered it as an eligible, empty disk, and
create/add/repairMirror would erase a member of a live set.  ``remove_member``
counted members, not healthy members: a three-way mirror with two failed
members let the only online copy be removed.  diskutil is stubbed.
"""
from __future__ import annotations

import unittest
from unittest import mock

from hub import raid_svc

_LIST = {"AllDisksAndPartitions": [
    {"DeviceIdentifier": "disk4", "Partitions": [
        {"DeviceIdentifier": "disk4s2", "Content": "Apple_RAID"}]},
    {"DeviceIdentifier": "disk5", "Partitions": [
        {"DeviceIdentifier": "disk5s2", "Content": "Apple_RAID"}]},
    {"DeviceIdentifier": "disk6", "Partitions": []},
    {"DeviceIdentifier": "disk7", "Partitions": [
        {"DeviceIdentifier": "disk7s2", "Content": "Apple_RAID"}]},
]}

_SETS = {"AppleRAIDSets": [{
    "AppleRAIDSetUUID": "AAAAAAAA-1111", "Name": "Mirror", "Level": "Mirror",
    "Status": "Degraded", "AppleRAIDSetDeviceNode": "/dev/disk9",
    "AppleRAIDMembers": [
        {"AppleRAIDMemberDeviceNode": "/dev/disk4s2", "AppleRAIDMemberUUID": "M-ONE",
         "MemberStatus": "Online"},
        {"AppleRAIDMemberDeviceNode": "/dev/disk5s2", "AppleRAIDMemberUUID": "M-TWO",
         "MemberStatus": "Failed"},
        {"AppleRAIDMemberDeviceNode": "/dev/disk7s2", "AppleRAIDMemberUUID": "M-THREE",
         "MemberStatus": "Offline"},
    ],
}]}


def _plist(argv, *, timeout=15):
    if "appleRAID" in argv:
        return _SETS
    if argv[-1] in ("-plist", "physical"):
        return _LIST
    return {}


class _Stubbed(unittest.TestCase):
    def setUp(self):
        p = mock.patch.object(raid_svc, "_plist", _plist)
        p.start()
        self.addCleanup(p.stop)
        p = mock.patch.object(raid_svc, "_run_admin", return_value={"ok": True})
        self.run_admin = p.start()
        self.addCleanup(p.stop)
        raid_svc.invalidate()


class MembersAreNotCandidates(_Stubbed):
    def test_set_members_are_not_eligible(self):
        rows = {r["device"]: r for r in raid_svc.candidate_devices()}
        for device in ("disk4", "disk5", "disk7"):
            self.assertFalse(rows[device]["eligible"], device)
            self.assertEqual(rows[device]["blocked_reason"], "raid_member")
        self.assertTrue(rows["disk6"]["eligible"])

    def test_add_member_refuses_a_disk_of_a_live_set(self):
        with self.assertRaises(raid_svc.RaidError) as ctx:
            raid_svc.add_member(set_uuid="AAAAAAAA-1111", device="disk5", confirm=True)
        self.assertEqual(ctx.exception.code, "raid.device_not_eligible")
        self.run_admin.assert_not_called()

    def test_free_disk_is_still_accepted(self):
        result = raid_svc.repair_mirror(set_uuid="AAAAAAAA-1111", device="disk6", confirm=True)
        self.assertTrue(result["ok"])


class LastHealthyMember(_Stubbed):
    def test_the_only_online_member_cannot_be_removed(self):
        with self.assertRaises(raid_svc.RaidError) as ctx:
            raid_svc.remove_member(set_uuid="AAAAAAAA-1111", member_uuid="M-ONE", confirm=True)
        self.assertEqual(ctx.exception.code, "raid.last_redundant_member")
        self.run_admin.assert_not_called()

    def test_a_failed_member_can_be_removed(self):
        result = raid_svc.remove_member(set_uuid="AAAAAAAA-1111", member_uuid="M-TWO", confirm=True)
        self.assertTrue(result["ok"])


if __name__ == "__main__":
    unittest.main()
