"""L26: two adopts racing on a stale config snapshot must not write duplicate ids.

``adopt_service`` picked the new id from ``cfg()`` -- a cached snapshot read
outside the write lock -- and appended inside ``config.mutate``.  Two adopts in
flight together (two tabs, a double submit) therefore both wrote ``redis``:
two ``scripts`` entries with one id, of which edit/forget only ever reach the
first.  Adopting the same auto row twice also wrote it twice.
"""
from __future__ import annotations

import unittest
from unittest.mock import patch

from hub import config, services_manage_svc as svc


def _auto(port):
    return {
        "id": f"auto.port.{port}",
        "kind": "auto",
        "name": f"redis-ser :{port}",
        "port": port,
        "meta": {"process": "redis-ser", "pid": 4242, "port": port, "ports": [port]},
    }


class AdoptRaceTests(unittest.TestCase):
    def setUp(self):
        self.disk = {"scripts": []}
        stale = {"scripts": []}  # what cfg() still answers mid-race

        def fake_mutate(mutator):
            mutator(self.disk)
            return self.disk

        for target, attr, kwargs in (
            (svc, "_full_process_name", {"return_value": "redis-server"}),
            (svc, "_process_command_path", {"return_value": ""}),
            (svc, "configured_signatures", {"return_value": []}),
            (svc, "cfg", {"return_value": stale}),
            (svc, "invalidate_status", {}),
            (config, "mutate", {"side_effect": fake_mutate}),
        ):
            p = patch.object(target, attr, **kwargs)
            p.start()
            self.addCleanup(p.stop)

    def _adopt(self, row, body=None):
        with patch.object(svc, "find_service", return_value=row):
            return svc.adopt_service(row["id"], dict(body or {"remember": False}))

    def test_two_rows_suggesting_the_same_id_get_distinct_ids(self):
        first = self._adopt(_auto(8079))
        second = self._adopt(_auto(8080))
        ids = [entry["id"] for entry in self.disk["scripts"]]
        self.assertEqual(ids, ["redis", "redis-2"])
        self.assertEqual((first["id"], second["id"]), ("redis", "redis-2"))
        self.assertEqual(second["entry"]["id"], "redis-2")

    def test_adopting_the_same_row_twice_writes_one_entry(self):
        first = self._adopt(_auto(8079))
        second = self._adopt(_auto(8079))
        self.assertEqual(len(self.disk["scripts"]), 1)
        self.assertTrue(second["ok"])
        self.assertEqual(second["id"], first["id"])


if __name__ == "__main__":
    unittest.main()
