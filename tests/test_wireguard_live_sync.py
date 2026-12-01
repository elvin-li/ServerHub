"""Peer mutations must say when the running tunnel did not take the change.

``add_peer`` and ``batch_add`` reported ``applied``; ``del_peer``,
``import_peer`` and ``toggle_psk`` threw the ``wg syncconf`` answer away and
returned ``ok`` either way.  A delete whose live sync failed therefore looked
done while the revoked key kept working on the running interface until the
next restart, and the status page could not show it: ``status()`` only walks
the peers in the config, so a peer that is live but no longer configured was
invisible.
"""
from __future__ import annotations

import unittest
from unittest.mock import patch

from hub import wireguard_svc
from tests.test_wireguard_peer_ops import PeerOpsTestCase, _key

FAILED_SYNC = {"ok": False, "error": "sync_failed", "detail": "Operation not permitted"}


class MutationReportsLiveSyncTests(PeerOpsTestCase):
    def _fail_sync(self):
        p = patch.object(wireguard_svc, "apply_live", return_value=FAILED_SYNC)
        p.start()
        self.addCleanup(p.stop)

    def test_a_delete_whose_sync_failed_is_reported_not_applied(self):
        created = wireguard_svc.add_peer(name="phone")
        self._fail_sync()
        result = wireguard_svc.del_peer(created["pub"])
        self.assertTrue(result["ok"], "the config change itself happened")
        self.assertFalse(result["applied"])

    def test_a_synced_delete_is_reported_applied(self):
        created = wireguard_svc.add_peer(name="phone")
        self.assertTrue(wireguard_svc.del_peer(created["pub"])["applied"])

    def test_import_reports_the_sync_outcome(self):
        self._fail_sync()
        result = wireguard_svc.import_peer(pubkey=_key("q"), ip="10.10.0.9/32")
        self.assertFalse(result["applied"])

    def test_psk_toggle_reports_the_sync_outcome(self):
        created = wireguard_svc.add_peer(name="phone")
        self._fail_sync()
        result = wireguard_svc.toggle_psk(pubkey=created["pub"], op="add")
        self.assertFalse(result["applied"])


class StatusShowsLiveOnlyPeersTests(PeerOpsTestCase):
    def test_a_peer_live_on_the_interface_but_not_configured_is_counted(self):
        created = wireguard_svc.add_peer(name="phone")
        revoked = _key("r")
        rows = [
            ["(hidden)", _key("S"), "51820", "off"],
            [created["pub"], "(none)", "(none)", "10.10.0.2/32", "0", "0", "0", "25"],
            [revoked, "(none)", "1.2.3.4:5000", "10.10.0.7/32", "0", "0", "0", "25"],
        ]
        with (
            patch.object(wireguard_svc, "installation", return_value={"installed": True}),
            patch.object(wireguard_svc, "_dump", return_value=(True, rows, "")),
            patch.object(wireguard_svc, "wstunnel_status", return_value={}),
        ):
            snap = wireguard_svc.status()
        self.assertEqual(snap["peer_count"], 1)
        self.assertEqual(snap["live_only"], [revoked])
        self.assertEqual(snap["live_only_count"], 1)

    def test_an_in_sync_interface_reports_none(self):
        created = wireguard_svc.add_peer(name="phone")
        rows = [
            ["(hidden)", _key("S"), "51820", "off"],
            [created["pub"], "(none)", "(none)", "10.10.0.2/32", "0", "0", "0", "25"],
        ]
        with (
            patch.object(wireguard_svc, "installation", return_value={"installed": True}),
            patch.object(wireguard_svc, "_dump", return_value=(True, rows, "")),
            patch.object(wireguard_svc, "wstunnel_status", return_value={}),
        ):
            snap = wireguard_svc.status()
        self.assertEqual(snap["live_only"], [])
        self.assertEqual(snap["live_only_count"], 0)


if __name__ == "__main__":
    unittest.main()
