"""A networksetup write that timed out must say so, and that it may have landed.

``sh`` reports a timeout as ``(-1, "", "timeout")``; the DHCP, manual-IP, DNS,
enable, service-order and Wi-Fi-power writes put that bare word in
``message``, which the Network page toasts as "timeout".  networksetup is
killed at the deadline after configd may already have committed the change,
so "timeout" read as "nothing changed" while the service could already be
reordered or its DNS rewritten.  No networksetup runs: ``_sh`` is stubbed.
"""
from __future__ import annotations

import unittest
from unittest.mock import patch

from hub import network_svc

_SERVICES = [{"name": "Wi-Fi"}, {"name": "LAN"}]


class NetworkWriteTimeoutTests(unittest.TestCase):
    def setUp(self):
        for target, kwargs in (
            ("_sh", {"return_value": (-1, "", "timeout")}),
            ("_validate_service", {"side_effect": lambda s: s}),
            ("network_services", {"return_value": [dict(s) for s in _SERVICES]}),
            ("_bust", {}),
            ("_wifi_devices", {"return_value": ["en0"]}),
        ):
            p = patch.object(network_svc, target, **kwargs)
            p.start()
            self.addCleanup(p.stop)

    def _check(self, result, seconds):
        self.assertFalse(result["ok"])
        self.assertIn(f"timed out after {seconds}s", result["message"])
        self.assertIn("may have been applied", result["message"])

    def test_every_write_names_the_timeout(self):
        self._check(network_svc.set_service_dhcp("LAN"), 15)
        self._check(network_svc.set_service_manual("LAN", "192.168.1.9", "255.255.255.0"), 15)
        self._check(network_svc.set_service_dns("LAN", ["1.1.1.1"]), 10)
        self._check(network_svc.set_service_enabled("LAN", True), 15)
        self._check(network_svc.set_service_order(["LAN", "Wi-Fi"]), 20)
        self._check(network_svc.set_wifi_power(True), 10)

    def test_a_plain_failure_keeps_its_own_text(self):
        with patch.object(network_svc, "_sh", return_value=(4, "", "** Error: bad service")):
            result = network_svc.set_service_dns("LAN", ["1.1.1.1"])
        self.assertEqual(result["message"], "** Error: bad service")


if __name__ == "__main__":
    unittest.main()
