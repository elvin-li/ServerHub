"""A new rule for a known group must not take an existing rule's id.

``_slugify`` answered the fixed slug for the known yaml groups (定时任务 →
``scheduled-tasks``, 网关 → ``gateway`` …) without checking it against the
ids already taken.  Adding a second rule for such a group without an id
therefore got the built-in rule's id, and the upsert *replaced* that rule
instead of adding one; two id-less rules for the same group in a replace-all
save (or in services.yaml) both came out as the same id.
"""
from __future__ import annotations

import sys
import unittest
from pathlib import Path
from unittest.mock import patch

BASE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE))

from hub import group_rules  # noqa: E402


def _save(data: dict, payload: dict) -> dict:
    def fake(mutator):
        mutator(data)
        return data

    with patch.object(group_rules, "mutate", side_effect=fake), \
            patch.object(group_rules, "cfg", return_value=data):
        return group_rules.save_rules(payload)


class KnownGroupSlugTests(unittest.TestCase):
    def test_upsert_adds_beside_the_seed_rule(self):
        data: dict = {}
        result = _save(data, {
            "group": "定时任务",  # cjk-input: yaml inventory group id matching live services.yaml
            "launchd_prefix": "com.me.cron",
        })
        ids = [r["id"] for r in data["group_rules"]]
        self.assertEqual(len(ids), len(group_rules.SEED_RULES) + 1, ids)
        self.assertEqual(len(set(ids)), len(ids), ids)
        self.assertIn("scheduled-tasks", ids)
        self.assertEqual(result["rule"]["id"], "scheduled-tasks-2")
        seed = next(r for r in data["group_rules"] if r["id"] == "scheduled-tasks")
        self.assertIs(seed.get("launchd_interval"), True)

    def test_replace_all_keeps_ids_unique(self):
        data: dict = {}
        _save(data, {"rules": [
            {"group": "网关", "ports": [80]},  # cjk-input: yaml inventory group id matching live services.yaml
            {"group": "网关", "ports": [443]},  # cjk-input: yaml inventory group id matching live services.yaml
        ]})
        self.assertEqual([r["id"] for r in data["group_rules"]], ["gateway", "gateway-2"])

    def test_yaml_list_without_ids_parses_unique(self):
        rules = group_rules._parse_many([
            {"group": "网关", "ports": [80]},  # cjk-input: yaml inventory group id matching live services.yaml
            {"group": "网关", "ports": [443]},  # cjk-input: yaml inventory group id matching live services.yaml
        ])
        self.assertEqual([r["id"] for r in rules], ["gateway", "gateway-2"])


if __name__ == "__main__":
    unittest.main()
