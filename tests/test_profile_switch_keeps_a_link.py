"""An *_only profile must not disable the remaining link before the new one is up.

``wifi_only`` disabled every Ethernet service and only then tried to power the
radio on -- as a non-critical step, so a radio that would not come on (no
sudo rule, airportd busy, a timeout) answered ``ok: true`` with Ethernet
disabled and Wi-Fi off: the Mac, and this panel with it, dropped off the
network.  ``ethernet_only`` likewise disabled Wi-Fi even when enabling the
wired service had failed.  The link being kept now has to come up first.
No networksetup runs: every mutation is stubbed.
"""
from __future__ import annotations

import unittest
from unittest.mock import patch

from hub import network_svc

_SERVICES = [
    {"name": "Wi-Fi", "hardware_port": "Wi-Fi", "device": "en0"},
    {"name": "USB 10/100/1000 LAN", "hardware_port": "USB 10/100/1000 LAN", "device": "en7"},
]


class ProfileKeepsALinkTests(unittest.TestCase):
    def _switch(self, profile, *, enable_ok=True, radio_ok=True):
        calls = []

        def enabled(name, on):
            calls.append(("enabled", name, on))
            ok = enable_ok if on else True
            return {"ok": ok, "message": "" if ok else "exit 1"}

        def radio(on):
            calls.append(("radio", on))
            return {"ok": radio_ok, "on": on if radio_ok else None, "message": "" if radio_ok else "timeout"}

        with patch.object(network_svc, "network_services", return_value=[dict(s) for s in _SERVICES]), \
                patch.object(network_svc, "set_service_enabled", side_effect=enabled), \
                patch.object(network_svc, "set_wifi_power", side_effect=radio), \
                patch.object(network_svc, "set_service_order", return_value={"ok": True, "message": ""}), \
                patch.object(network_svc, "ensure_aliases_on_preferred", return_value={"ok": True}), \
                patch.object(network_svc, "_bust"), \
                patch.object(network_svc.time, "sleep"):
            return network_svc.switch_profile(profile), calls

    def test_wifi_only_with_a_dead_radio_keeps_ethernet(self):
        result, calls = self._switch("wifi_only", radio_ok=False)
        self.assertFalse(result["ok"])
        self.assertNotIn(("enabled", "USB 10/100/1000 LAN", False), calls)

    def test_wifi_only_powers_the_radio_before_disabling_ethernet(self):
        result, calls = self._switch("wifi_only")
        self.assertTrue(result["ok"])
        self.assertLess(calls.index(("radio", True)),
                        calls.index(("enabled", "USB 10/100/1000 LAN", False)))

    def test_ethernet_only_with_a_failed_enable_keeps_wifi(self):
        result, calls = self._switch("ethernet_only", enable_ok=False)
        self.assertFalse(result["ok"])
        self.assertNotIn(("enabled", "Wi-Fi", False), calls)

    def test_ethernet_only_still_disables_wifi_after_a_good_enable(self):
        result, calls = self._switch("ethernet_only")
        self.assertTrue(result["ok"])
        self.assertIn(("enabled", "Wi-Fi", False), calls)

    def test_plain_wifi_profile_keeps_the_radio_non_critical(self):
        # Ethernet stays enabled there, so a dead radio does not strand the host.
        result, calls = self._switch("wifi", radio_ok=False)
        self.assertTrue(result["ok"])


if __name__ == "__main__":
    unittest.main()
