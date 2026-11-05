"""The alias/failover loop keeps `ifconfig -a` while the interface state holds."""
from __future__ import annotations

import os
import re
import socket
import subprocess
import sys
import unittest
from unittest import mock

from hub import ifstate_native
from hub import network_svc as ns

IFCONFIG_OUT = """\
lo0: flags=8049<UP,LOOPBACK,RUNNING,MULTICAST> mtu 16384
\tinet 127.0.0.1 netmask 0xff000000
en10: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500
\tether 84:3a:5b:a1:97:29
\tinet 192.168.1.204 netmask 0xffffff00 broadcast 192.168.1.255
\tmedia: autoselect (1000baseT <full-duplex,flow-control>)
\tstatus: active
"""


class IfconfigReuseTests(unittest.TestCase):
    def setUp(self):
        self.spawns = 0
        self.fp = ("state", 1)
        self.answer = (0, IFCONFIG_OUT, "")

        def fake_sh(cmd, timeout=None, **kw):
            if cmd[:2] == [ns.IFCONFIG, "-a"]:
                self.spawns += 1
                return self.answer
            return 1, "", "unexpected"

        def listing():
            # Stands in for a memoised listing: _bust() invalidates it.
            def empty():
                return []
            empty.invalidate = lambda: None
            return empty

        for target, value in (
            ("_sh", fake_sh),
            ("_network_service_order_entries", listing()),
            ("hardware_ports", listing()),
        ):
            p = mock.patch.object(ns, target, value)
            p.start()
            self.addCleanup(p.stop)
        p = mock.patch.object(ifstate_native, "fingerprint", lambda: self.fp)
        p.start()
        self.addCleanup(p.stop)
        with ns._static_lock:
            ns._static_store.clear()
        self.addCleanup(ns._static_store.clear)
        ns._loop_local.reuse = True
        self.addCleanup(setattr, ns._loop_local, "reuse", False)

    def test_unchanged_state_spawns_once_and_parses_the_same(self):
        first = ns._interfaces_uncached()
        second = ns._interfaces_uncached()
        self.assertEqual(self.spawns, 1)
        self.assertEqual(first, second)
        en10 = next(i for i in second if i["name"] == "en10")
        self.assertEqual(en10["ipv4"][0]["ip"], "192.168.1.204")
        self.assertEqual(en10["status"], "active")

    def test_changed_state_spawns_again(self):
        ns._interfaces_uncached()
        self.fp = ("state", 2)
        ns._interfaces_uncached()
        self.assertEqual(self.spawns, 2)

    def test_unknown_state_always_spawns(self):
        self.fp = None
        ns._interfaces_uncached()
        ns._interfaces_uncached()
        self.assertEqual(self.spawns, 2)
        self.assertNotIn("ifconfig", ns._static_store)

    def test_requests_never_reuse_or_store(self):
        ns._loop_local.reuse = False
        ns._interfaces_uncached()
        ns._interfaces_uncached()
        self.assertEqual(self.spawns, 2)
        self.assertNotIn("ifconfig", ns._static_store)

    def test_failed_ifconfig_is_not_kept(self):
        self.answer = (1, "", "boom")
        self.assertEqual(ns._interfaces_uncached(), [])
        self.answer = (0, IFCONFIG_OUT, "")
        ns._interfaces_uncached()
        self.assertEqual(self.spawns, 2)

    def test_bust_spawns_again(self):
        ns._interfaces_uncached()
        ns._bust()
        ns._interfaces_uncached()
        self.assertEqual(self.spawns, 2)

    def test_age_backstop_spawns_again(self):
        with mock.patch.object(ns, "_STATIC_REUSE_MAX", 0.0):
            ns._interfaces_uncached()
            ns._interfaces_uncached()
        self.assertEqual(self.spawns, 2)


class FingerprintSwitchTests(unittest.TestCase):
    def test_switch_turns_it_off(self):
        self.assertIsNone(ifstate_native.fingerprint())


_IFF_BROADCAST = 0x2


def _parse_ifconfig(out):
    blocks, cur = {}, None
    for line in out.splitlines():
        head = re.match(r"^([a-zA-Z0-9.\-]+):\s+flags=(\w+)<[^>]*>.*mtu\s+(\d+)", line)
        if head:
            cur = head.group(1)
            blocks[cur] = {"flags": int(head.group(2), 16), "mtu": int(head.group(3)),
                           "ipv4": [], "ipv6": [], "status": None, "media": None}
            continue
        s = line.strip()
        if not cur:
            continue
        if s.startswith("inet "):
            p = s.split()
            blocks[cur]["ipv4"].append((
                p[1],
                p[p.index("netmask") + 1] if "netmask" in p else None,
                p[p.index("broadcast") + 1] if "broadcast" in p else None,
            ))
        elif s.startswith("inet6 "):
            blocks[cur]["ipv6"].append(s.split()[1].split("%")[0])
        elif s.startswith("status:"):
            blocks[cur]["status"] = s.split(":", 1)[1].strip()
        elif s.startswith("media:"):
            blocks[cur]["media"] = s.split(":", 1)[1].strip()
    return blocks


def _decode(fp):
    nat = {}
    for name, flags, family, addr, mask, dst, mtu in fp[0]:
        row = nat.setdefault(name, {"flags": flags, "mtu": None, "ipv4": [], "ipv6": []})
        if family == socket.AF_INET:
            mk = mask[4:8].ljust(4, b"\0") if mask else b""
            row["ipv4"].append((
                socket.inet_ntoa(addr[4:8]),
                "0x" + mk.hex() if mk else None,
                socket.inet_ntoa(dst[4:8]) if flags & _IFF_BROADCAST and len(dst) >= 8 else None,
            ))
        elif family == socket.AF_INET6:
            row["ipv6"].append(socket.inet_ntop(socket.AF_INET6, addr[8:24]))
        elif family == ifstate_native.AF_LINK:
            row["mtu"] = mtu
    return nat


@unittest.skipUnless(sys.platform == "darwin", "macOS only")
class FingerprintLiveParityTests(unittest.TestCase):
    """Every field the parser reads from ifconfig is in the fingerprint, equal."""

    def test_every_parsed_field_matches_ifconfig(self):
        try:
            out = subprocess.run(
                ["/sbin/ifconfig", "-a"], capture_output=True, text=True, timeout=20,
            ).stdout
        except (OSError, subprocess.SubprocessError):
            self.skipTest("ifconfig unavailable")
        with mock.patch.dict(os.environ, {"SERVERHUB_NO_NATIVE_IFSTATE": ""}):
            fp = ifstate_native.fingerprint()
            again = ifstate_native.fingerprint()
        if fp is None:
            self.skipTest("no native interface state here")
        blocks, nat, media = _parse_ifconfig(out), _decode(fp), dict(fp[1])
        self.assertEqual(sorted(blocks), sorted(nat))
        for name, block in blocks.items():
            row, words = nat[name], media.get(name)
            with self.subTest(interface=name):
                self.assertEqual(block["flags"], row["flags"] & 0xFFFF)
                self.assertEqual(block["mtu"], row["mtu"])
                self.assertEqual(block["ipv4"], row["ipv4"])
                self.assertEqual(block["ipv6"], row["ipv6"])
                self.assertEqual(block["media"] is not None, words is not None)
                if block["status"] is not None:
                    self.assertTrue(words[1] & 1)
                    self.assertEqual(block["status"] == "active", bool(words[1] & 2))
        # Traffic counters are left out, so two reads in a row agree.
        self.assertEqual(fp, again)


if __name__ == "__main__":
    unittest.main()
