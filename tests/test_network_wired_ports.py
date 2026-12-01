"""Wired-adapter discovery for the failover loop (opt100h L12).

``_wired_devices`` dropped every port whose label mentions Thunderbolt, so
Apple's Thunderbolt-to-Gigabit adapter ("Thunderbolt Ethernet") and the Mac
Pro's "Thunderbolt Ethernet Slot N" ports were never probed: with one of them
as the only wired link the failover loop read "no wired link" and kept
Wi-Fi on.  Only the Thunderbolt *bridge* is not a LAN adapter.
"""
from __future__ import annotations

import unittest
from unittest.mock import patch

from hub import network_svc


class WiredPortDiscoveryTests(unittest.TestCase):
    def _devices(self, ports):
        with patch.object(network_svc, "hardware_ports", return_value=ports):
            return [d["device"] for d in network_svc._wired_devices()]

    def test_thunderbolt_ethernet_adapter_is_wired(self):
        ports = [
            {"port": "Thunderbolt Ethernet", "device": "en5"},
            {"port": "Thunderbolt Ethernet Slot 1", "device": "en6"},
        ]
        self.assertEqual(self._devices(ports), ["en5", "en6"])

    def test_bridge_wifi_and_bare_thunderbolt_ports_are_not_wired(self):
        ports = [
            {"port": "Thunderbolt Bridge", "device": "bridge0"},
            {"port": "Thunderbolt 1", "device": "en1"},
            {"port": "Wi-Fi", "device": "en0"},
            {"port": "Ethernet", "device": "en7"},
            {"port": "USB 10/100/1000 LAN", "device": "en8"},
        ]
        self.assertEqual(self._devices(ports), ["en7", "en8"])


if __name__ == "__main__":
    unittest.main()
