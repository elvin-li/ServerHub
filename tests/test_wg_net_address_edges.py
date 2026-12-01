"""WireGuard address edge cases (opt100h L12).

* A manually chosen / imported peer address could be the subnet's network or
  broadcast address (the server's ``wg`` interface holds ``.1/24``, so the
  kernel treats ``.255`` as broadcast and the peer is unreachable), or the
  server's own default address when the config has no ``Address`` yet.
* The subnet setting accepted /31, /32 and IPv6 networks.  The server address
  is ``network + 1`` (outside a /32), peers are written as ``/32`` host routes
  (an IPv6 ``/32`` is a 2^96-address prefix, so every peer overlapped), and the
  pf anchor NATs ``inet`` only -- none of these configurations ever worked.
"""
from __future__ import annotations

import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from hub import wireguard_svc

SETTINGS = {**wireguard_svc.DEFAULTS, "subnet": "10.10.0.0/24"}


class PeerAddressEdgeTests(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.conf = Path(tmp.name) / "wg0.conf"
        for p in (
            patch.object(wireguard_svc, "conf_path", return_value=self.conf),
            patch.object(wireguard_svc, "settings", return_value=dict(SETTINGS)),
        ):
            p.start()
            self.addCleanup(p.stop)

    def _code(self, ip):
        with self.assertRaises(wireguard_svc.WireGuardError) as ctx:
            wireguard_svc._validate_ip(ip)
        return ctx.exception.code

    def test_network_and_broadcast_addresses_are_refused(self):
        self.assertEqual(self._code("10.10.0.0"), "wg.bad_ip")
        self.assertEqual(self._code("10.10.0.255"), "wg.bad_ip")

    def test_server_default_address_is_refused_before_any_conf_exists(self):
        self.assertFalse(self.conf.exists())
        self.assertEqual(self._code("10.10.0.1"), "wg.ip_in_use")

    def test_ordinary_host_address_still_accepted(self):
        self.assertEqual(wireguard_svc._validate_ip("10.10.0.254"), "10.10.0.254/32")
        self.assertEqual(wireguard_svc._validate_ip("10.10.0.2/24"), "10.10.0.2/32")


class SubnetSettingEdgeTests(unittest.TestCase):
    def _save(self, subnet):
        with (
            patch.object(wireguard_svc, "cfg", return_value={"settings": {"wireguard": {}}}),
            patch.object(wireguard_svc, "update_settings") as saved,
        ):
            wireguard_svc.save_settings({"subnet": subnet})
        return saved

    def test_point_to_point_and_host_subnets_are_refused(self):
        for subnet in ("10.10.0.0/31", "10.10.0.4/32"):
            with self.subTest(subnet=subnet):
                with self.assertRaises(wireguard_svc.WireGuardError) as ctx:
                    self._save(subnet)
                self.assertEqual(ctx.exception.code, "wg.bad_subnet")

    def test_ipv6_subnet_is_refused(self):
        with self.assertRaises(wireguard_svc.WireGuardError) as ctx:
            self._save("fd00:10::/64")
        self.assertEqual(ctx.exception.code, "wg.bad_subnet")

    def test_small_ipv4_subnets_still_accepted(self):
        for subnet in ("10.10.0.0/30", "10.20.0.0/16"):
            with self.subTest(subnet=subnet):
                self._save(subnet).assert_called_once()


if __name__ == "__main__":
    unittest.main()
