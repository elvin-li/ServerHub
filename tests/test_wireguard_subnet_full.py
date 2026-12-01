"""A full tunnel subnet: coded 409, and a batch that would overflow it is all or nothing.

``allocate_ip`` raises ``wg.subnet_full`` once every host address is taken.
What was never pinned: the HTTP status the routes answer, and what a batch does
when the subnet fills part-way through -- minting is done before anything is
written, so the batch must leave the config and registry exactly as they were
rather than keep the peers that fitted.  No wg, sudo or syncconf runs here.
"""
from __future__ import annotations

import unittest
from unittest.mock import patch

from hub import wireguard_svc
from tests.test_wireguard_peer_ops import PeerOpsTestCase

_SMALL = {
    "interface": "wg0", "subnet": "10.10.0.0/29", "listen_port": 51820,
    "dns": "", "mtu": 1280, "keepalive": 25, "endpoint": "vpn.example",
    "lan_cidr": "", "wan_interface": "",
}


class SubnetFullTests(PeerOpsTestCase):
    def setUp(self):
        super().setUp()
        # /29: hosts .1-.6, .1 is the server, so five peers fit.
        p = patch.object(wireguard_svc, "settings", return_value=dict(_SMALL))
        p.start()
        self.addCleanup(p.stop)
        self.conf.write_text(self.conf.read_text().replace("10.10.0.1/24", "10.10.0.1/29"))

    def test_a_batch_that_overflows_writes_nothing(self):
        wireguard_svc.batch_add(count=3, prefix="a")
        conf_before = self.conf.read_text()
        registry_before = self.registry.read_text()
        synced_before = self.synced
        with self.assertRaises(wireguard_svc.WireGuardError) as ctx:
            wireguard_svc.batch_add(count=3, prefix="b")  # only 2 left
        self.assertEqual(ctx.exception.code, "wg.subnet_full")
        self.assertEqual(self.conf.read_text(), conf_before)
        self.assertEqual(self.registry.read_text(), registry_before)
        self.assertEqual(self.synced, synced_before)

    def test_a_batch_that_exactly_fills_the_subnet_succeeds(self):
        result = wireguard_svc.batch_add(count=5, prefix="c")
        self.assertEqual(result["created"], 5)
        with self.assertRaises(wireguard_svc.WireGuardError) as ctx:
            wireguard_svc.next_ip()
        self.assertEqual(ctx.exception.code, "wg.subnet_full")

    def test_routes_answer_the_coded_409(self):
        from fastapi.testclient import TestClient
        from hub.app_factory import create_app
        from hub.auth import require_auth
        from hub.routers import wireguard_api

        wireguard_svc.batch_add(count=5, prefix="d")
        app = create_app()
        app.dependency_overrides[require_auth] = lambda: "admin"
        client = TestClient(app, raise_server_exceptions=False)
        with patch.object(wireguard_api, "require_admin_browser", return_value="admin"), \
                patch.object(wireguard_svc, "installation", return_value={"installed": True}):
            for method, path, body in (
                ("GET", "/api/wireguard/next-ip", None),
                ("POST", "/api/wireguard/peers", {"name": "x"}),
                ("POST", "/api/wireguard/peers/batch", {"count": 2}),
            ):
                resp = client.request(method, path, json=body)
                self.assertEqual(resp.status_code, 409, (path, resp.text[:200]))
                self.assertIn("wg.subnet_full", resp.text)


if __name__ == "__main__":
    unittest.main()
