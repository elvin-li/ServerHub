"""A probe that fails for one sweep must not reset UPS / resource alert state.

``alert_state.json`` is rebuilt from scratch on every sweep.  When ``pmset -g
batt`` timed out (loaded host) the UPS read came back ``present: false`` and
``_check_ups`` returned without writing ``ups:power``; the next good read saw
``old is None`` and announced "Power lost" a second time for the same outage
(or never announced "Power restored" if AC came back meanwhile).  A missing
metrics sample did the same to ``resource:*``: a warn row was forgotten, so its
recovery was never journalled.  The last known state is now carried.
"""
from __future__ import annotations

import unittest
from unittest.mock import patch

from hub import alerts


def _ups(on_battery=None):
    if on_battery is None:
        return {"present": False, "settings": {}}
    return {"present": True, "on_battery": on_battery, "battery_percent": 80,
            "name": "UPS", "settings": {}}


class UpsBlipTests(unittest.TestCase):
    def _sweeps(self, prev, *reads):
        out = []
        with (
            patch("hub.ups_svc.ups_status", side_effect=list(reads)),
            patch.object(alerts, "_append_alert", lambda a: None),
            patch.object(alerts, "notify_settings", return_value={"enabled": False}),
        ):
            for _ in reads:
                new = {}
                out += [a["message"] for a in alerts._check_ups(prev, new, 0)]
                prev = new
        return out, prev

    def test_a_failed_read_during_an_outage_does_not_re_announce(self):
        msgs, _ = self._sweeps({}, _ups(True), _ups(None), _ups(True))
        self.assertEqual(len([m for m in msgs if m.startswith("Power lost")]), 1)

    def test_power_restored_during_a_failed_read_is_still_announced(self):
        msgs, _ = self._sweeps({}, _ups(True), _ups(None), _ups(False))
        self.assertTrue(any(m.startswith("Power restored") for m in msgs))


class ResourceBlipTests(unittest.TestCase):
    def test_a_missing_sample_keeps_a_warn_row_so_it_can_resolve(self):
        samples = [{"cpu_used_pct": 99}, None, {"cpu_used_pct": 10}]
        events = []
        prev = {}
        with (
            patch("hub.metrics.latest_sample", side_effect=samples),
            patch("hub.metrics.history", return_value=[]),
            patch.object(alerts, "_resource_thresholds",
                         return_value={"enabled": True, "cpu_pct": 90}),
            patch.object(alerts, "_append_alert", lambda a: None),
            patch.object(alerts, "notify_settings", return_value={"enabled": False}),
        ):
            for _ in samples:
                new = {}
                events += [(a["id"], a["event"]) for a in
                           alerts._check_resource_thresholds(prev, new, 10_000)]
                prev = new
        self.assertEqual(events, [("resource:cpu", "problem"),
                                  ("resource:cpu", "resolved")])


if __name__ == "__main__":
    unittest.main()
