"""A row missing from ONE status sweep is not "removed" and not "recovered".

``hub.status`` answers ``[]`` for a whole collector that raised or timed out
(``_future_result(f_l, [])``), so on a loaded host every LaunchAgent can vanish
from one /api/status pass.  The vanished-row branch used to:

* send "<sid> is no longer monitored" (a *resolved* notification) for every
  row that was down/warn, although the service was still down; and
* drop every vanished row from alert_state, so when the rows came back the
  next sweep saw ``old is None`` and silently re-baselined them -- a service
  that went down meanwhile was never announced.

A vanished row now keeps its last state for one sweep; only a second absence
in a row resolves (down/warn) or forgets (ok) it.
"""
from __future__ import annotations

import unittest
from unittest.mock import patch

from hub import alerts

SID = "local.cloudflared-tunnel"


def _svc(state):
    return {SID: {"id": SID, "name": "Cloudflare Tunnel", "kind": "launchd",
                  "group": "gw", "state": state, "detail": state}}


def _sweeps(prev, *service_maps):
    """Run consecutive sweeps the way check_once carries state between them."""
    emitted = []
    sent = []
    with (
        patch.object(alerts, "notify_settings", return_value={"enabled": True}),
        patch.object(alerts, "_append_alert", lambda alert: None),
        patch.object(alerts, "send_ha_notify", lambda *a, **k: sent.append(a[0])),
    ):
        for services in service_maps:
            new_state = {}
            if isinstance(prev.get("_service_pending"), dict):
                new_state["_service_pending"] = dict(prev["_service_pending"])
            emitted += alerts._service_transition_alerts(prev, new_state, services, 0)
            prev = new_state
    return [(a["id"], a["event"]) for a in emitted], sent, prev


class VanishDebounceTests(unittest.TestCase):
    def test_one_empty_sweep_does_not_resolve_a_down_service(self):
        events, sent, state = _sweeps({SID: "down"}, {}, _svc("down"))
        self.assertEqual(events, [])
        self.assertEqual(sent, [])
        self.assertEqual(state[SID], "down")

    def test_a_service_that_went_down_during_a_blip_still_alerts(self):
        events, _sent, _ = _sweeps({SID: "ok"}, {}, _svc("down"), _svc("down"))
        self.assertEqual(events, [(SID, "problem")])

    def test_two_absences_in_a_row_resolve_a_down_row(self):
        events, _sent, state = _sweeps({SID: "down"}, {}, {})
        self.assertEqual(events, [(SID, "resolved")])
        self.assertNotIn(SID, state)

    def test_an_unannounced_pending_fault_vanishing_is_not_resolved(self):
        events, sent, state = _sweeps({SID: "ok"}, _svc("down"), {}, {})
        self.assertEqual(events, [])
        self.assertEqual(sent, [])
        self.assertNotIn(SID, state)
        self.assertNotIn(SID, state.get("_service_pending") or {})

    def test_an_ok_row_is_forgotten_after_two_absences(self):
        _events, _sent, state = _sweeps({SID: "ok"}, {})
        self.assertEqual(state[SID], "ok")
        _events, _sent, state = _sweeps(state, {})
        self.assertNotIn(SID, state)

    def test_steady_state_is_unchanged(self):
        _e, _s, state = _sweeps({SID: "ok"}, _svc("ok"))
        self.assertEqual(state, {SID: "ok", "_service_pending": {}})


if __name__ == "__main__":
    unittest.main()
