"""An unreadable peer registry must not be overwritten by the next mutation.

``_load_registry`` answers ``{"peers": {}}`` for a registry it cannot parse
(torn JSON, a file past the read cap, a read error).  Every peer mutation then
added its one entry to that empty map and saved it, replacing the file: the
stored private keys of every other peer -- the only copies, which re-issue
depends on -- were gone after one "add phone".
"""
from __future__ import annotations

import json
import unittest

from hub import wireguard_svc
from tests.test_wireguard_peer_ops import PeerOpsTestCase

BROKEN = '{"peers": {"OLDKEY=": {"name": "laptop", "private_key": "SECRET"}'


class UnreadableRegistryTests(PeerOpsTestCase):
    def _aside(self):
        return sorted(self.registry.parent.glob(self.registry.name + ".unreadable-*"))

    def test_the_unreadable_registry_is_kept_aside_before_the_write(self):
        self.registry.write_text(BROKEN)
        created = wireguard_svc.add_peer(name="phone")
        aside = self._aside()
        self.assertEqual(len(aside), 1, "the unreadable registry was overwritten")
        self.assertEqual(aside[0].read_text(), BROKEN)
        self.assertEqual(aside[0].stat().st_mode & 0o777, 0o600)
        self.assertIn(created["pub"], self._registry())

    def test_the_marker_is_not_written_into_the_registry(self):
        self.registry.write_text(BROKEN)
        wireguard_svc.add_peer(name="phone")
        self.assertNotIn("_unreadable", json.loads(self.registry.read_text()))

    def test_a_missing_registry_sets_nothing_aside(self):
        self.assertFalse(self.registry.exists())
        wireguard_svc.add_peer(name="phone")
        self.assertEqual(self._aside(), [])

    def test_a_readable_registry_sets_nothing_aside(self):
        wireguard_svc.add_peer(name="one")
        wireguard_svc.add_peer(name="two")
        self.assertEqual(self._aside(), [])
        self.assertEqual(len(self._registry()), 2)


if __name__ == "__main__":
    unittest.main()
