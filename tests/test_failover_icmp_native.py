"""The failover loop checks its gateway with an in-process echo, ping as fallback."""
from __future__ import annotations

import os
import subprocess
import sys
import unittest
from unittest import mock

from hub import icmp_native
from hub import network_svc as ns


class ProbeTests(unittest.TestCase):
    def setUp(self):
        self.pings = []
        self.ping_answer = (0, "1 packets transmitted, 1 packets received", "")

        def fake_sh(cmd, timeout=None, **kw):
            if cmd and cmd[0] == ns.PING:
                self.pings.append(cmd)
                return self.ping_answer
            return 1, "", "unexpected"

        for target, value in (
            ("_sh", fake_sh),
            ("_primary_ipv4_for_device", lambda device, iface=None: "192.168.1.206"),
            ("_service_gateway_for_device", lambda device: {"gateway": "192.168.1.202", "service": "Ethernet"}),
        ):
            p = mock.patch.object(ns, target, value)
            p.start()
            self.addCleanup(p.stop)
        self.echoes = []
        self.echo_answer = True

        def fake_echo(src, dst, ms):
            self.echoes.append((src, dst, ms))
            return self.echo_answer

        p = mock.patch.object(icmp_native, "echo", fake_echo)
        p.start()
        self.addCleanup(p.stop)

    def test_a_native_reply_skips_ping_with_the_same_result(self):
        native = ns._probe_wired_device("en10", 1200, native=True)
        self.assertEqual(self.pings, [])
        self.assertEqual(self.echoes, [("192.168.1.206", "192.168.1.202", 1200)])
        via_ping = ns._probe_wired_device("en10", 1200)
        self.assertEqual(native, via_ping)
        self.assertTrue(native["ok"])
        self.assertEqual(native["reason"], "gateway reachable")

    def test_no_native_reply_asks_ping_and_keeps_its_answer(self):
        self.echo_answer = False
        self.ping_answer = (2, "--- 192.168.1.202 ping statistics ---\n1 packets transmitted, 0 packets received", "")
        result = ns._probe_wired_device("en10", 1200, native=True)
        self.assertEqual(len(self.pings), 1)
        self.assertFalse(result["ok"])
        self.assertIn("0 packets received", result["reason"])

    def test_requests_still_ping(self):
        ns._probe_wired_device("en10", 1200)
        self.assertEqual(self.echoes, [])
        self.assertEqual(len(self.pings), 1)

    def test_the_tick_passes_the_loop_flag_to_pooled_probes(self):
        seen = []
        real = ns._probe_wired_device

        def spy(device, timeout_ms, iface=None, *, native=False):
            seen.append(native)
            return real(device, timeout_ms, iface=iface, native=native)

        def run_on_other_threads(fn, items, **kw):
            import concurrent.futures
            with concurrent.futures.ThreadPoolExecutor(2) as pool:
                return list(pool.map(fn, items))

        with mock.patch.object(ns, "_probe_wired_device", spy), \
                mock.patch.object(ns, "fan_out", run_on_other_threads), \
                mock.patch.object(ns, "_wired_devices", lambda: [{"device": "en10"}, {"device": "en11"}]), \
                mock.patch.object(ns, "interfaces", lambda: []), \
                mock.patch.object(ns, "wifi_power_status", lambda: {"ok": True, "on": False, "device": "en0"}), \
                mock.patch.object(ns, "_failover_settings", lambda: {
                    "enabled": True, "power_save_wifi": False, "interval": 60,
                    "fail_threshold": 2, "recover_threshold": 2, "probe_timeout_ms": 1200}):
            ns._loop_local.reuse = True
            try:
                ns.network_failover_tick(force=False)
            finally:
                ns._loop_local.reuse = False
            ns.network_failover_tick(force=False)
        self.assertEqual(seen, [True, True, False, False])


class EchoGateTests(unittest.TestCase):
    def test_switch_turns_it_off(self):
        self.assertFalse(icmp_native.echo("127.0.0.1", "127.0.0.1", 500))

    def test_odd_arguments_never_open_a_socket(self):
        with mock.patch.dict(os.environ, {"SERVERHUB_NO_NATIVE_ICMP": ""}), \
                mock.patch.object(icmp_native.socket, "socket") as opened:
            for src, dst, ms in (
                ("1", "127.0.0.1", 500), ("127.0.0.1", "::1", 500), (None, "127.0.0.1", 500),
                ("127.0.0.1", "127.0.0.1", 0), ("127.0.0.1", "127.0.0.1", 10**6),
                ("127.0.0.1", "127.0.0.1", 1.5), ("127.0.0.1", "127.0.0.1", True),
            ):
                with self.subTest(src=src, dst=dst, ms=ms):
                    self.assertFalse(icmp_native.echo(src, dst, ms))
            opened.assert_not_called()


def _default_route():
    try:
        out = subprocess.run(["/sbin/route", "-n", "get", "default"],
                             capture_output=True, text=True, timeout=10).stdout
    except (OSError, subprocess.SubprocessError):
        return None, None
    gateway = interface = None
    for line in out.splitlines():
        if ":" in line:
            key, value = line.split(":", 1)
            if key.strip() == "gateway":
                gateway = value.strip()
            elif key.strip() == "interface":
                interface = value.strip()
    if not gateway or not interface:
        return None, None
    try:
        src = subprocess.run(["/usr/sbin/ipconfig", "getifaddr", interface],
                             capture_output=True, text=True, timeout=10).stdout.strip()
    except (OSError, subprocess.SubprocessError):
        return None, None
    return (src or None), gateway


@unittest.skipUnless(sys.platform == "darwin", "macOS only")
class EchoLiveParityTests(unittest.TestCase):
    """Same verdict as ping for the host's own default gateway."""

    def test_agrees_with_ping(self):
        src, gateway = _default_route()
        if not src or icmp_native._plain_ipv4(gateway) is None:
            self.skipTest("no IPv4 default gateway here")
        cases = [(src, True)]
        # 192.0.2.0/24 is TEST-NET-1: never assigned to this host.
        cases.append(("192.0.2.1", False))
        with mock.patch.dict(os.environ, {"SERVERHUB_NO_NATIVE_ICMP": ""}):
            for source, _expected in cases:
                with self.subTest(source=source):
                    ping = subprocess.run(
                        ["/sbin/ping", "-c", "1", "-W", "1200", "-S", source, gateway],
                        capture_output=True, text=True, timeout=10,
                    )
                    native = icmp_native.echo(source, gateway, 1200)
                    if ping.returncode == 0 and not native:
                        # A lost packet on either side: ask once more.
                        native = icmp_native.echo(source, gateway, 1200)
                    self.assertEqual(native, ping.returncode == 0)


if __name__ == "__main__":
    unittest.main()
