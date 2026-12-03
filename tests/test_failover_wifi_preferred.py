"""The failover loop must not power off the radio the user made the preferred path.

``switch_profile("wifi")`` / ``("wifi_only")`` turn the radio on and put Wi-Fi
first in the service order.  With failover on and the wired gateway still
answering, the next tick (15 s by default, recover_threshold 2) powered Wi-Fi
off again because "wired is healthy": the profile the user just picked was
silently undone and traffic went back over Ethernet.  Power-saving Wi-Fi is
for a wired-preferred order; when Wi-Fi heads the order it is left on.
No networksetup / ifconfig / ping runs: every reader is stubbed.
"""
from __future__ import annotations

import unittest
from unittest.mock import patch

from hub import network_svc

_CONF = {
    "enabled": True, "power_save_wifi": True, "interval": 15,
    "fail_threshold": 2, "recover_threshold": 2, "probe_timeout_ms": 1200,
}
_HEALTHY = {"ok": True, "device": "en7", "ip": "198.51.100.206", "gateway": "198.51.100.1"}


def _order(*pairs):
    return [{"order": i + 1, "name": name, "disabled": disabled, "port": name, "device": dev}
            for i, (name, dev, disabled) in enumerate(pairs)]


class WifiPreferredTests(unittest.TestCase):
    def setUp(self):
        network_svc._failover_state.update(
            mode="starting", wired_failures=0, wired_successes=0,
            last_action=None, last_action_at=None, last_check_at=None, last_result=None,
        )

    def _ticks(self, order, n=3):
        with patch.object(network_svc, "_failover_settings", return_value=dict(_CONF)), \
                patch.object(network_svc, "_wired_devices", return_value=[{"device": "en7"}]), \
                patch.object(network_svc, "interfaces", return_value=[]), \
                patch.object(network_svc, "_probe_wired_device", return_value=dict(_HEALTHY)), \
                patch.object(network_svc, "wifi_power_status",
                             return_value={"ok": True, "on": True, "device": "en0"}), \
                patch.object(network_svc, "_network_service_order_entries", return_value=order), \
                patch.object(network_svc, "set_wifi_power", return_value={"ok": True}) as set_power:
            results = [network_svc.network_failover_tick() for _ in range(n)]
        return results, set_power

    def test_wifi_first_in_the_order_stays_on(self):
        results, set_power = self._ticks(_order(
            ("Wi-Fi", "en0", False), ("USB 10/100/1000 LAN", "en7", False),
        ))
        set_power.assert_not_called()
        self.assertTrue(all(r["action"] is None for r in results))
        self.assertTrue(results[-1]["wifi_preferred"])

    def test_disabled_and_deviceless_services_ahead_are_skipped(self):
        results, set_power = self._ticks(_order(
            ("Old Ethernet", "en9", True), ("Tailscale", "", False),
            ("Wi-Fi", "en0", False), ("USB 10/100/1000 LAN", "en7", False),
        ))
        set_power.assert_not_called()

    def test_wired_first_still_power_saves_wifi(self):
        results, set_power = self._ticks(_order(
            ("USB 10/100/1000 LAN", "en7", False), ("Wi-Fi", "en0", False),
        ), n=2)
        set_power.assert_called_once_with(False)
        self.assertEqual(results[1]["action"], "wifi_off")
        self.assertFalse(results[1]["wifi_preferred"])

    def test_unreadable_order_keeps_the_old_behaviour(self):
        _, set_power = self._ticks([], n=2)
        set_power.assert_called_once_with(False)


if __name__ == "__main__":
    unittest.main()
