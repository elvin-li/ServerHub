"""A scheduled self-test runs only on the disk it was scheduled for.

The schedule stored BSD nodes (``/dev/disk4``).  macOS hands disk numbers
out again after a replug or a reboot, so the scheduled test ran on
whichever disk took the number.  The schedule now pins each node's media
name + size when it is saved and checks it before each run.  diskutil and
smartctl are stubbed.
"""
from __future__ import annotations

import unittest
from unittest import mock

from hub import smart_test_svc

WD_INFO = (
    "   Device Identifier:         disk4\n"
    "   Device Node:               /dev/disk4\n"
    "   Device / Media Name:       WD Elements 25A3\n"
    "   Disk Size:                 4.0 TB (4000787030016 Bytes) (exactly 7814037168 512-Byte-Units)\n"
)
T7_INFO = WD_INFO.replace("WD Elements 25A3", "Samsung T7").replace(
    "4.0 TB (4000787030016 Bytes)", "1.0 TB (1000204886016 Bytes)")
WD = {"name": "WD Elements 25A3", "size": 4000787030016}


class MediaIdentity(unittest.TestCase):
    def _ident(self, answer):
        with mock.patch.object(smart_test_svc, "sh", return_value=answer) as sh:
            out = smart_test_svc._media_identity("/dev/disk4")
        self.assertEqual(sh.call_args.args[0], ["/usr/sbin/diskutil", "info", "/dev/disk4"])
        return out

    def test_parses_name_and_bytes(self):
        self.assertEqual(self._ident((0, WD_INFO, "")), WD)

    def test_no_such_disk_is_empty(self):
        self.assertEqual(self._ident((1, "Could not find disk: /dev/disk4\n", "")), {})

    def test_no_answer_is_none(self):
        self.assertIsNone(self._ident((-1, "", "timeout")))
        self.assertIsNone(self._ident((0, "garbage\n", "")))


class ScheduleRun(unittest.TestCase):
    def setUp(self):
        self.journal = []
        self.started = []

    def _run(self, schedule, identity):
        def sh(argv, timeout=None, **_kw):
            if "-t" in argv:
                self.started.append(argv)
            return 0, "", ""
        caps = {"supported": ["short", "long"], "reason": "", "available": True}
        with mock.patch.object(smart_test_svc, "cfg",
                               return_value={"settings": {"smart_schedule": schedule}}), \
                mock.patch.object(smart_test_svc, "passwordless_available", return_value=True), \
                mock.patch.object(smart_test_svc, "_probe_caps", return_value=caps), \
                mock.patch.object(smart_test_svc, "_type_flags", return_value=()), \
                mock.patch.object(smart_test_svc, "_media_identity", side_effect=identity), \
                mock.patch.object(smart_test_svc, "_append_history", side_effect=self.journal.append), \
                mock.patch.object(smart_test_svc, "update_settings"), \
                mock.patch.object(smart_test_svc, "invalidate"), \
                mock.patch.object(smart_test_svc, "sh", side_effect=sh):
            return smart_test_svc.run_due_tests()

    def _schedule(self, **kw):
        base = {"interval": "daily", "kind": "short", "devices": ["/dev/disk4"],
                "last_run": 0,
                "identities": [{"device": "/dev/disk4", **WD}]}
        base.update(kw)
        return base

    def test_same_disk_runs(self):
        result = self._run(self._schedule(), lambda node: dict(WD))
        self.assertEqual(result["ran"], 1)
        self.assertEqual(len(self.started), 1)

    def test_another_disk_behind_the_node_is_not_tested(self):
        result = self._run(self._schedule(),
                           lambda node: {"name": "Samsung T7", "size": 1000204886016})
        self.assertEqual(result["ran"], 0)
        self.assertEqual(self.started, [])
        self.assertEqual(self.journal[-1]["error"], "identity_changed")
        self.assertIn("Samsung T7", self.journal[-1]["message"])

    def test_absent_and_unreadable_are_journalled(self):
        self._run(self._schedule(), lambda node: {})
        self._run(self._schedule(), lambda node: None)
        self.assertEqual(self.started, [])
        self.assertEqual([r["error"] for r in self.journal],
                         ["identity_changed", "reread_failed"])

    def test_schedule_saved_before_pinning_runs_as_before(self):
        def no_probe(node):
            raise AssertionError("no identity to check")
        result = self._run(self._schedule(identities=[]), no_probe)
        self.assertEqual(result["ran"], 1)


class ScheduleSave(unittest.TestCase):
    def _save(self, identity, current=None):
        with mock.patch.object(smart_test_svc, "_device_nodes", return_value=["/dev/disk4"]), \
                mock.patch.object(smart_test_svc, "_schedule_cfg", return_value=current or {}), \
                mock.patch.object(smart_test_svc, "_media_identity", side_effect=identity), \
                mock.patch.object(smart_test_svc, "invalidate"), \
                mock.patch.object(smart_test_svc, "update_settings") as upd:
            smart_test_svc.set_schedule(interval="weekly", kind="short", devices=["/dev/disk4"])
        return upd.call_args.args[0]["smart_schedule"]

    def test_save_pins_the_identity(self):
        saved = self._save(lambda node: dict(WD))
        self.assertEqual(saved["identities"], [{"device": "/dev/disk4", **WD}])

    def test_failed_read_keeps_the_previous_pin(self):
        current = {"identities": [{"device": "/dev/disk4", **WD}]}
        saved = self._save(lambda node: None, current)
        self.assertEqual(saved["identities"], [{"device": "/dev/disk4", **WD}])
        self.assertEqual(self._save(lambda node: None)["identities"], [])

    def test_get_schedule_exposes_only_listed_devices(self):
        stored = {"interval": "daily", "devices": ["/dev/disk4"], "identities": [
            {"device": "/dev/disk4", **WD},
            {"device": "/dev/disk9", "name": "old", "size": 1},
            {"device": "junk", "name": "x", "size": 1}, "junk", {"device": "/dev/disk4"},
        ]}
        with mock.patch.object(smart_test_svc, "_schedule_cfg", return_value=stored):
            sched = smart_test_svc.get_schedule()
        self.assertEqual(sched["identities"], [{"device": "/dev/disk4", **WD}])


if __name__ == "__main__":
    unittest.main()


class ScheduleSaveKeepsUnlistedScheduledDisks(unittest.TestCase):
    """A save while ``diskutil list`` fails must not drop the scheduled disks.

    ``_device_nodes`` falls back to ``["/dev/disk0"]`` when the listing fails,
    and ``set_schedule`` silently dropped every requested node not in that
    list: changing only the interval during a diskutil hiccup (or with the
    disk briefly unplugged) unscheduled every external disk and answered ok.
    """

    def _save(self, nodes, current, devices):
        with mock.patch.object(smart_test_svc, "_device_nodes", return_value=nodes), \
                mock.patch.object(smart_test_svc, "_schedule_cfg", return_value=current), \
                mock.patch.object(smart_test_svc, "_media_identity", return_value=None), \
                mock.patch.object(smart_test_svc, "invalidate"), \
                mock.patch.object(smart_test_svc, "update_settings") as upd:
            out = smart_test_svc.set_schedule(interval="weekly", kind="short", devices=devices)
        self.assertTrue(out["ok"])
        return upd.call_args.args[0]["smart_schedule"]["devices"]

    def test_already_scheduled_node_survives_a_listing_failure(self):
        current = {"devices": ["/dev/disk4", "/dev/disk5"]}
        saved = self._save(["/dev/disk0"], current, ["/dev/disk4", "/dev/disk5"])
        self.assertEqual(saved, ["/dev/disk4", "/dev/disk5"])

    def test_new_unknown_node_is_still_dropped(self):
        saved = self._save(["/dev/disk0"], {"devices": []}, ["/dev/disk0", "/dev/disk7"])
        self.assertEqual(saved, ["/dev/disk0"])
