"""SMART refreshes reuse `diskutil list physical` while the same disks exist."""
from __future__ import annotations

import os
import re
import subprocess
import sys
import unittest
from unittest import mock

from hub import disk_identity
from hub import storage_svc as ss

LISTING = """\
/dev/disk0 (internal, physical):
   #:                       TYPE NAME                    SIZE       IDENTIFIER
   0:      GUID_partition_scheme                        *1.0 TB     disk0
/dev/disk4 (external, physical):
   0:      GUID_partition_scheme                        *1.9 TB     disk4
"""


class PhysicalListingReuseTests(unittest.TestCase):
    def setUp(self):
        self.lists = 0
        self.disks = (("disk0", 1), ("disk3", 2), ("disk4", 3))
        self.answer = (0, LISTING, "")

        def fake_spawn(argv, timeout):
            if argv == ["/usr/sbin/diskutil", "list", "physical"]:
                self.lists += 1
                return self.answer
            return 1, "", "unexpected"

        for target, value in (
            ("_spawn", fake_spawn),
            ("_probe_disk", lambda d: {"id": d}),
        ):
            p = mock.patch.object(ss, target, value)
            p.start()
            self.addCleanup(p.stop)
        p = mock.patch.object(disk_identity, "whole_disks", lambda: self.disks)
        p.start()
        self.addCleanup(p.stop)
        ss.invalidate_smart()
        self.addCleanup(ss.invalidate_smart)

    def refresh(self):
        ss.smart_devices.invalidate()
        return [row["id"] for row in ss.smart_devices()]

    def test_same_disks_list_once_with_the_same_rows(self):
        self.assertEqual(self.refresh(), ["disk0", "disk4"])
        self.assertEqual(self.refresh(), ["disk0", "disk4"])
        self.assertEqual(self.lists, 1)

    def test_a_disk_that_comes_or_goes_lists_again(self):
        self.refresh()
        self.disks = self.disks + (("disk9", 9),)
        self.refresh()
        self.assertEqual(self.lists, 2)

    def test_a_replaced_disk_lists_again(self):
        self.refresh()
        self.disks = (("disk0", 1), ("disk3", 2), ("disk4", 33))
        self.refresh()
        self.assertEqual(self.lists, 2)

    def test_unknown_disks_always_list(self):
        self.disks = None
        self.refresh()
        self.refresh()
        self.assertEqual(self.lists, 2)

    def test_a_failed_listing_is_not_kept(self):
        self.answer = (1, "", "boom")
        self.assertEqual(self.refresh(), ["disk0"])  # the existing fallback
        self.answer = (0, LISTING, "")
        self.assertEqual(self.refresh(), ["disk0", "disk4"])
        self.assertEqual(self.lists, 2)

    def test_invalidate_smart_lists_again(self):
        self.refresh()
        ss.invalidate_smart()
        self.refresh()
        self.assertEqual(self.lists, 2)

    def test_age_backstop_lists_again(self):
        with mock.patch.object(ss, "_DISK_INFO_REUSE_MAX", 0.0):
            self.refresh()
            self.refresh()
        self.assertEqual(self.lists, 2)


class WholeDisksTests(unittest.TestCase):
    def test_switch_turns_it_off(self):
        self.assertIsNone(disk_identity.whole_disks())

    @unittest.skipUnless(sys.platform == "darwin", "macOS only")
    def test_every_listed_disk_is_in_the_set_and_it_is_stable(self):
        try:
            listed = re.findall(
                r"^/dev/(disk\d+)",
                subprocess.run(["/usr/sbin/diskutil", "list"], capture_output=True, text=True, timeout=30).stdout,
                re.M,
            )
        except (OSError, subprocess.SubprocessError):
            self.skipTest("diskutil unavailable")
        with mock.patch.dict(os.environ, {"SERVERHUB_NO_NATIVE_DISKID": ""}):
            first = disk_identity.whole_disks()
            second = disk_identity.whole_disks()
        if first is None:
            self.skipTest("IOKit gave no disk list here")
        self.assertEqual(first, second)
        names = {name for name, _entry in first}
        self.assertTrue(set(listed) <= names, (listed, sorted(names)))


if __name__ == "__main__":
    unittest.main()
