"""SMART probes reuse `diskutil info` while the disk's IOMedia identity holds."""
from __future__ import annotations

import os
import re
import subprocess
import sys
import unittest
from unittest import mock

from hub import disk_identity
from hub import storage_svc as ss

INFO = """\
   Device Identifier:         disk0
   Device / Media Name:       APPLE SSD AP1024Z
   Protocol:                  Apple Fabric
   Disk Size:                 1.0 TB (1000555581440 Bytes) (exactly 1954210120 512-Byte-Units)
   Solid State:               Yes
"""


def _native_on():
    return mock.patch.dict(os.environ, {"SERVERHUB_NO_NATIVE_DISKID": ""})


class DiskInfoReuseTests(unittest.TestCase):
    def setUp(self):
        self.calls = []
        self.identity = (42, 1000555581440)
        self.answer = (0, INFO, "")

        def fake_sh(argv, timeout=None, **kw):
            self.calls.append(argv)
            if argv[:2] == ["/usr/sbin/diskutil", "info"]:
                return self.answer
            return 1, "", "no smartctl here"

        for target, value in (
            ("sh", fake_sh),
            ("_DISK_INFO_REUSE_MAX", 6 * 3600.0),
        ):
            p = mock.patch.object(ss, target, value)
            p.start()
            self.addCleanup(p.stop)
        p = mock.patch.object(disk_identity, "media_identity", lambda dev: self.identity)
        p.start()
        self.addCleanup(p.stop)
        ss._disk_info_store.clear()
        self.addCleanup(ss._disk_info_store.clear)

    def probe(self):
        return ss._probe_disk("disk0")

    def info_runs(self):
        return sum(1 for argv in self.calls if argv[:2] == ["/usr/sbin/diskutil", "info"])

    def test_same_disk_reads_once(self):
        with _native_on():
            first = self.probe()
            second = self.probe()
        self.assertEqual(self.info_runs(), 1)
        for key in ("name", "size", "size_bytes", "size_gb", "ssd", "protocol"):
            self.assertEqual(first[key], second[key], key)
        self.assertEqual(second["name"], "APPLE SSD AP1024Z")
        self.assertEqual(second["size"], "1.0 TB")
        self.assertEqual(second["size_bytes"], 1000555581440)
        self.assertIs(second["ssd"], True)
        self.assertEqual(second["protocol"], "Apple Fabric")

    def test_new_identity_rereads(self):
        with _native_on():
            self.probe()
            self.identity = (43, 1000555581440)
            self.probe()
        self.assertEqual(self.info_runs(), 2)

    def test_no_identity_always_reads(self):
        self.identity = None
        with _native_on():
            self.probe()
            self.probe()
        self.assertEqual(self.info_runs(), 2)
        self.assertEqual(ss._disk_info_store, {})

    def test_failed_read_is_not_kept(self):
        self.answer = (1, "", "Could not find disk")
        with _native_on():
            self.probe()
            self.answer = (0, INFO, "")
            row = self.probe()
        self.assertEqual(self.info_runs(), 2)
        self.assertEqual(row["size_bytes"], 1000555581440)

    def test_invalidate_smart_rereads(self):
        with _native_on():
            self.probe()
            ss.invalidate_smart()
            self.probe()
        self.assertEqual(self.info_runs(), 2)

    def test_age_backstop_rereads(self):
        with _native_on(), mock.patch.object(ss, "_DISK_INFO_REUSE_MAX", 0.0):
            self.probe()
            self.probe()
        self.assertEqual(self.info_runs(), 2)

    def test_smartctl_still_runs_every_probe(self):
        with _native_on():
            self.probe()
            self.probe()
        smart = [argv for argv in self.calls if "-a" in argv]
        self.assertEqual(len(smart), 2)


class DiskIdentityTests(unittest.TestCase):
    def test_switch_turns_it_off(self):
        self.assertIsNone(disk_identity.media_identity("disk0"))

    def test_odd_names_are_refused(self):
        with _native_on():
            for name in ("", "disk", "disk0/../x", "/dev/", "DISK0", "disk0\n", 0, None, b"disk0"):
                self.assertIsNone(disk_identity.media_identity(name), name)


@unittest.skipUnless(sys.platform == "darwin", "macOS only")
class DiskIdentityLiveTests(unittest.TestCase):
    def test_size_matches_diskutil_and_id_is_stable(self):
        try:
            out = subprocess.run(
                ["/usr/sbin/diskutil", "info", "disk0"], capture_output=True, text=True, timeout=20,
            ).stdout
        except (OSError, subprocess.SubprocessError):
            self.skipTest("diskutil unavailable")
        match = re.search(r"Disk Size:.*\(([\d,]+) Bytes\)", out)
        if not match:
            self.skipTest("no disk0 size")
        with _native_on():
            first = disk_identity.media_identity("disk0")
            second = disk_identity.media_identity("/dev/disk0")
        if first is None:
            self.skipTest("IOKit gave no identity here")
        self.assertEqual(first, second)
        self.assertEqual(first[1], int(match.group(1).replace(",", "")))


if __name__ == "__main__":
    unittest.main()
