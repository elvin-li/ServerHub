"""UPS low-battery alert fires once per outage, not once per charge bounce.

A UPS charge reading on battery moves with the load (19% → 21% → 20%).
``ups:battery`` cleared silently whenever the reading rose above the floor
and fired "UPS battery low" again on the next dip, so one outage could page
the operator several times.  It now stays latched until AC returns, which
is what the docstring of ``alerts._check_ups`` already promised.
"""
from __future__ import annotations

import unittest
from unittest import mock

from hub import alerts, ups_svc
from tests.test_ups_svc import _status


class LowBatteryLatch(unittest.TestCase):
    def setUp(self):
        self.appended: list = []
        for p in (
            mock.patch.object(alerts, "_append_alert", self.appended.append),
            mock.patch.object(alerts, "notify_settings", lambda: {"enabled": False}),
            mock.patch.object(alerts, "send_ha_notify", lambda *a, **k: {"ok": True}),
        ):
            p.start()
            self.addCleanup(p.stop)

    def _sweep(self, prev, status):
        new_state: dict = {}
        with mock.patch.object(ups_svc, "ups_status", lambda force=False: status):
            emitted = alerts._check_ups(prev, new_state, now=1_700_000_000)
        return emitted, new_state

    def test_charge_bouncing_around_the_floor_alerts_once(self):
        state = {"ups:power": "down"}
        fired = []
        for pct in (20, 21, 20, 22, None, 19):
            emitted, state = self._sweep(state, _status(on_battery=True, pct=pct, low=20))
            fired += [a["id"] for a in emitted]
            self.assertEqual(state["ups:battery"], "down", pct)
        self.assertEqual(fired, ["ups:battery"])

    def test_ac_return_clears_and_rearms(self):
        state = {"ups:power": "down", "ups:battery": "down"}
        _, state = self._sweep(state, _status(on_battery=False, pct=21))
        self.assertEqual(state["ups:battery"], "ok")
        emitted, _ = self._sweep(state, _status(on_battery=True, pct=18, low=20))
        self.assertIn("ups:battery", [a["id"] for a in emitted])

    def test_above_floor_without_a_prior_low_stays_ok(self):
        _, state = self._sweep({"ups:power": "down"}, _status(on_battery=True, pct=60))
        self.assertEqual(state["ups:battery"], "ok")


if __name__ == "__main__":
    unittest.main()
