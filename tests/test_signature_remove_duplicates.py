"""DELETE /api/services/signatures/{slug} removes every row with that slug.

Operator rows normalise to a slug (``Redis`` and ``redis`` are both
``redis``), and a hand-edited services.yaml can repeat one.
``remove_from`` dropped only the first match, so ``configured_signatures()``
went on serving the next one and the deleted rule stayed in force.
"""
from __future__ import annotations

import sys
import unittest
from pathlib import Path
from unittest import mock

BASE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE))

from hub import service_signatures  # noqa: E402


class RemoveDuplicateTests(unittest.TestCase):
    def test_every_row_with_the_slug_goes(self):
        data = {"service_signatures": [
            {"slug": "redis", "name": "Redis", "procs": ["redis-server"]},
            {"slug": "grafana", "name": "Grafana"},
            {"slug": "Redis", "name": "Redis (old)", "ports": [6379]},
        ]}
        removed = service_signatures.remove_from(data, "redis")
        self.assertEqual(removed["name"], "Redis")
        self.assertEqual([r["slug"] for r in data["service_signatures"]], ["grafana"])
        with mock.patch("hub.config.cfg", return_value=data):
            slugs = [s["slug"] for s in service_signatures.configured_signatures()]
        self.assertEqual(slugs, ["grafana"])

    def test_unknown_slug_changes_nothing(self):
        rows = [{"slug": "grafana", "name": "Grafana"}]
        data = {"service_signatures": list(rows)}
        self.assertIsNone(service_signatures.remove_from(data, "redis"))
        self.assertEqual(data["service_signatures"], rows)


if __name__ == "__main__":
    unittest.main()
