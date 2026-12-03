"""An empty boot-disk union is a failed read, not an answer to keep.

``root_whole_disks`` is the set the panel refuses to spin down, eject or
manage.  When all three reads behind it failed at once (diskutil wedged and
``df`` timing out under load) the empty set was cached for the TTL like a
real answer, so the boot disk stayed unprotected by this arm until it
expired even after diskutil recovered.  The sibling reads already drop an
empty result (``_forget_if_empty``); this one now does too.
"""
from __future__ import annotations

import unittest
from unittest import mock

from hub import disk_snapshot


class EmptyUnionIsNotCached(unittest.TestCase):
    def setUp(self):
        disk_snapshot.invalidate_disks()
        self.addCleanup(disk_snapshot.invalidate_disks)

    def test_recovered_reads_are_seen_without_waiting_for_the_ttl(self):
        with mock.patch.object(disk_snapshot, "_spawn", return_value=(-1, "", "timeout")), \
                mock.patch.object(disk_snapshot, "run_bytes", return_value=(-1, b"", b"timeout")):
            self.assertEqual(disk_snapshot.root_whole_disks(), frozenset())
        df = "Filesystem 1024-blocks Used Available Capacity Mounted on\n/dev/disk3s1s1 1 1 1 1% /\n"

        def spawn(argv, timeout):
            return (0, df, "") if argv[0] == "/bin/df" else (1, "", "")
        with mock.patch.object(disk_snapshot, "_spawn", side_effect=spawn), \
                mock.patch.object(disk_snapshot, "run_bytes", return_value=(1, b"", b"")):
            self.assertEqual(disk_snapshot.root_whole_disks(), frozenset({"disk3"}))


if __name__ == "__main__":
    unittest.main()
