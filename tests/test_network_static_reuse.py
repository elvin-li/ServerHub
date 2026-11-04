"""The alias/failover loop keeps the static networksetup listings across wakes."""
from __future__ import annotations

import os
import tempfile
import unittest
from unittest import mock

from hub import network_svc as ns


class StaticListingReuseTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.prefs = os.path.join(self.tmp.name, "preferences.plist")
        with open(self.prefs, "w") as fh:
            fh.write("a")
        self.names = [(1, "lo0"), (2, "en0")]
        self.calls = 0
        patches = [
            mock.patch.object(ns, "_SC_PREFERENCES", self.prefs),
            mock.patch.object(ns.socket, "if_nameindex", lambda: list(self.names)),
        ]
        for p in patches:
            p.start()
            self.addCleanup(p.stop)
        self.addCleanup(self.tmp.cleanup)
        with ns._static_lock:
            ns._static_store.clear()
        self.addCleanup(ns._static_store.clear)
        ns._loop_local.reuse = True
        self.addCleanup(setattr, ns._loop_local, "reuse", False)

    def read(self):
        self.calls += 1
        return [{"n": self.calls}]

    def test_unchanged_inputs_read_once(self):
        a = ns._static_listing("service_order", self.read)
        b = ns._static_listing("service_order", self.read)
        self.assertEqual(self.calls, 1)
        self.assertEqual(a, b)

    def test_new_interface_rereads(self):
        ns._static_listing("hardware_ports", self.read)
        self.names.append((3, "en5"))
        ns._static_listing("hardware_ports", self.read)
        self.assertEqual(self.calls, 2)

    def test_preferences_edit_rereads(self):
        ns._static_listing("service_order", self.read)
        with open(self.prefs, "w") as fh:
            fh.write("bb")
        ns._static_listing("service_order", self.read)
        self.assertEqual(self.calls, 2)

    def test_bust_rereads(self):
        ns._static_listing("service_order", self.read)
        ns._bust()
        ns._static_listing("service_order", self.read)
        self.assertEqual(self.calls, 2)

    def test_age_limit_rereads(self):
        with mock.patch.object(ns, "_STATIC_REUSE_MAX", 0.0):
            ns._static_listing("service_order", self.read)
            ns._static_listing("service_order", self.read)
        self.assertEqual(self.calls, 2)

    def test_empty_answer_not_kept(self):
        ns._static_listing("service_order", lambda: [])
        ns._static_listing("service_order", self.read)
        self.assertEqual(self.calls, 1)

    def test_other_threads_never_reuse(self):
        ns._loop_local.reuse = False
        ns._static_listing("service_order", self.read)
        ns._static_listing("service_order", self.read)
        self.assertEqual(self.calls, 2)
        self.assertEqual(ns._static_store, {})

    def test_unreadable_interfaces_turn_reuse_off(self):
        def boom():
            raise OSError("no")
        with mock.patch.object(ns.socket, "if_nameindex", boom):
            ns._static_listing("hardware_ports", self.read)
            ns._static_listing("hardware_ports", self.read)
        self.assertEqual(self.calls, 2)


if __name__ == "__main__":
    unittest.main()
