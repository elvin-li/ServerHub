"""The alias pass keeps `route -n get` while the kernel's route entry holds."""
from __future__ import annotations

import os
import subprocess
import sys
import unittest
from unittest import mock

from hub import network_svc as ns
from hub import route_native

ROUTE_OUT = """\
   route to: 192.168.1.204
destination: 192.168.1.204
  interface: lo0
      flags: <UP,HOST,DONE,LLINFO,WASCLONED,LOCAL,IFSCOPE,IFREF>
 recvpipe  sendpipe  ssthresh  rtt,msec    rttvar  hopcount      mtu     expire
       0         0         0         0         0         0     16384         0
"""


class RouteGetReuseTests(unittest.TestCase):
    def setUp(self):
        self.spawns = 0
        self.fp = ("entry", 1)
        self.answer = (0, ROUTE_OUT, "")

        def fake_sh(cmd, timeout=None, **kw):
            if cmd[:3] == [ns.ROUTE, "-n", "get"]:
                self.spawns += 1
                return self.answer
            return 1, "", "unexpected"

        p = mock.patch.object(ns, "_sh", fake_sh)
        p.start()
        self.addCleanup(p.stop)
        p = mock.patch.object(route_native, "route_fingerprint", lambda ip: self.fp)
        p.start()
        self.addCleanup(p.stop)
        with ns._static_lock:
            ns._static_store.clear()
        self.addCleanup(ns._static_store.clear)
        ns._loop_local.reuse = True
        self.addCleanup(setattr, ns._loop_local, "reuse", False)

    def check(self):
        return ns._alias_local_route("192.168.1.204")

    def test_unchanged_entry_spawns_once_with_the_same_answer(self):
        first = self.check()
        second = self.check()
        self.assertEqual(self.spawns, 1)
        self.assertEqual(first, second)
        self.assertTrue(second["ok"])
        self.assertEqual(second["interface"], "lo0")
        self.assertIn("LOCAL", second["flags"])

    def test_changed_entry_spawns_again(self):
        self.check()
        self.fp = ("entry", 2)
        self.check()
        self.assertEqual(self.spawns, 2)

    def test_unknown_entry_always_spawns(self):
        self.fp = None
        self.check()
        self.check()
        self.assertEqual(self.spawns, 2)

    def test_requests_never_reuse_or_store(self):
        ns._loop_local.reuse = False
        self.check()
        self.check()
        self.assertEqual(self.spawns, 2)
        self.assertEqual(ns._static_store, {})

    def test_a_failed_lookup_is_not_kept(self):
        self.answer = (1, "", "route: writing to routing socket: not in table")
        self.assertFalse(self.check()["ok"])
        self.answer = (0, ROUTE_OUT, "")
        self.assertTrue(self.check()["ok"])
        self.assertEqual(self.spawns, 2)

    def test_each_ip_has_its_own_entry(self):
        ns._alias_local_route("192.168.1.204")
        ns._alias_local_route("192.168.1.205")
        self.assertEqual(self.spawns, 2)

    def test_bust_spawns_again(self):
        self.check()
        ns._bust()
        self.check()
        self.assertEqual(self.spawns, 2)

    def test_age_backstop_spawns_again(self):
        with mock.patch.object(ns, "_STATIC_REUSE_MAX", 0.0):
            self.check()
            self.check()
        self.assertEqual(self.spawns, 2)


class RouteFingerprintGateTests(unittest.TestCase):
    def test_switch_turns_it_off(self):
        self.assertIsNone(route_native.route_fingerprint("127.0.0.1"))

    def test_only_plain_dotted_ipv4_is_asked(self):
        with mock.patch.dict(os.environ, {"SERVERHUB_NO_NATIVE_ROUTE": ""}):
            for ip in ("", "1", "::1", "300.1.1.1", "127.0.0.1/32", " 127.0.0.1", None, 5, b"127.0.0.1"):
                with self.subTest(ip=ip):
                    with mock.patch.object(route_native, "_query") as query:
                        self.assertIsNone(route_native.route_fingerprint(ip))
                        query.assert_not_called()


#: Flag bits route prints, from <net/route.h>; the live test checks these.
_FLAG_BITS = {"UP": 0x1, "GATEWAY": 0x2, "HOST": 0x4, "LOCAL": 0x200000}


@unittest.skipUnless(sys.platform == "darwin", "macOS only")
class RouteFingerprintLiveParityTests(unittest.TestCase):
    """The interface and flags route prints are in the fingerprint."""

    def test_matches_route_and_is_stable(self):
        destinations = ["127.0.0.1", "8.8.8.8"]
        with mock.patch.dict(os.environ, {"SERVERHUB_NO_NATIVE_ROUTE": ""}):
            for ip in destinations:
                with self.subTest(ip=ip):
                    try:
                        out = subprocess.run(
                            ["/sbin/route", "-n", "get", ip], capture_output=True, text=True, timeout=10,
                        )
                    except (OSError, subprocess.SubprocessError):
                        self.skipTest("route unavailable")
                    if out.returncode != 0:
                        continue
                    interface, flags = "", set()
                    for line in out.stdout.splitlines():
                        if ":" in line:
                            key, value = line.split(":", 1)
                            if key.strip() == "interface":
                                interface = value.strip()
                            elif key.strip() == "flags":
                                flags = {f for f in value.strip().strip("<>").split(",") if f}
                    fp = route_native.route_fingerprint(ip)
                    again = route_native.route_fingerprint(ip)
                    if fp is None:
                        self.skipTest("no routing socket here")
                    self.assertEqual(fp, again)
                    self.assertEqual(fp[3], interface)
                    for name, bit in _FLAG_BITS.items():
                        self.assertEqual(bool(fp[0] & bit), name in flags, name)


if __name__ == "__main__":
    unittest.main()
