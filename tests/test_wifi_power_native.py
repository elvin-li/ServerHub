"""wifi_power_status reads the radio's power from configd, not networksetup."""
from __future__ import annotations

import os
import subprocess
import sys
import unittest
from unittest import mock

from hub import network_svc as ns
from hub import wifi_native


def _native_on():
    return mock.patch.dict(os.environ, {"SERVERHUB_NO_NATIVE_WIFI": ""})


class WifiPowerNativeTests(unittest.TestCase):
    def setUp(self):
        p = mock.patch.object(ns, "_wifi_devices", lambda: ["en0"])
        p.start()
        self.addCleanup(p.stop)
        self.spawns = []

        def fake_sh(cmd, timeout=None, **kw):
            self.spawns.append(cmd)
            return 0, "Wi-Fi Power (en0): Off", ""

        p = mock.patch.object(ns, "_sh", fake_sh)
        p.start()
        self.addCleanup(p.stop)

    def test_native_answer_skips_networksetup(self):
        with _native_on(), mock.patch.object(wifi_native, "airport_power", lambda d: True):
            out = ns.wifi_power_status()
        self.assertEqual(self.spawns, [])
        # Every field it always had, plus the dictionary key of the message.
        self.assertEqual(
            out,
            {"ok": True, "on": True, "device": "en0", "message": "Wi-Fi Power (en0): On",
             "message_key": "netmsg.wifi_power_on", "params": {"device": "en0"}},
        )

    def test_native_off_has_networksetup_text(self):
        with _native_on(), mock.patch.object(wifi_native, "airport_power", lambda d: False):
            out = ns.wifi_power_status()
        self.assertEqual(self.spawns, [])
        self.assertEqual(out["message"], "Wi-Fi Power (en0): Off")
        self.assertIs(out["on"], False)

    def test_unknown_falls_back_to_networksetup(self):
        with _native_on(), mock.patch.object(wifi_native, "airport_power", lambda d: None):
            out = ns.wifi_power_status()
        self.assertEqual(len(self.spawns), 1)
        self.assertIs(out["on"], False)

    def test_switch_turns_native_off(self):
        self.assertIsNone(wifi_native.airport_power("en0"))

    def test_odd_device_names_are_refused(self):
        with _native_on():
            for name in ("en0/../x", "", "EN0", "en", 5, None, "en0\n"):
                self.assertIsNone(wifi_native.airport_power(name), name)


@unittest.skipUnless(sys.platform == "darwin", "macOS only")
class WifiPowerLiveParityTests(unittest.TestCase):
    """Same answer as networksetup on this host, for every Wi-Fi device."""

    def test_matches_networksetup(self):
        try:
            ports = subprocess.run(
                ["/usr/sbin/networksetup", "-listallhardwareports"],
                capture_output=True, text=True, timeout=10,
            ).stdout
        except (OSError, subprocess.SubprocessError):
            self.skipTest("networksetup unavailable")
        devices = []
        lines = ports.splitlines()
        for i, line in enumerate(lines):
            if line.startswith("Hardware Port:") and "Wi-Fi" in line and i + 1 < len(lines):
                devices.append(lines[i + 1].split(":", 1)[1].strip())
        if not devices:
            self.skipTest("no Wi-Fi adapter")
        with _native_on():
            for device in devices:
                text = subprocess.run(
                    ["/usr/sbin/networksetup", "-getairportpower", device],
                    capture_output=True, text=True, timeout=10,
                ).stdout.strip()
                native = wifi_native.airport_power(device)
                if native is None:
                    self.skipTest("dynamic store has no power field here")
                self.assertEqual(f"Wi-Fi Power ({device}): {'On' if native else 'Off'}", text)


if __name__ == "__main__":
    unittest.main()
