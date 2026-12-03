"""A ``launchctl list`` that times out must not turn every agent "down".

On a loaded host (load 100-150 while other sessions ran) the shared
``launchctl list`` read can hit its 8 s timeout.  ``hub.launchd_cache`` then
answers an empty listing, and discovery used to read "label absent" as
"Not loaded" for every LaunchAgent -- two such sweeps in a row page the
operator about every KeepAlive job at once.  "We could not read launchd" is
``unknown``; a listing that answers without the label is still ``down``.
"""
from __future__ import annotations

import plistlib
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from hub import alerts, launchd_cache
from hub.discovery import launchd


class ListingTimeoutTests(unittest.TestCase):
    def setUp(self):
        launchd_cache.invalidate_launchd()
        self.addCleanup(launchd_cache.invalidate_launchd)

    def _discover(self, sh_answer):
        with tempfile.TemporaryDirectory() as tmp:
            label = "com.example.tunnel"
            Path(tmp, f"{label}.plist").write_bytes(plistlib.dumps({
                "Label": label,
                "ProgramArguments": ["/usr/local/bin/tunnel"],
                "RunAtLoad": True,
                "KeepAlive": True,
            }))
            with (
                patch.object(launchd_cache, "sh", return_value=sh_answer),
                patch.object(launchd, "AGENTS_DIR", tmp),
                patch.object(launchd, "override", return_value={}),
                patch.object(launchd, "configured_signatures", return_value=[]),
                patch.object(launchd, "ports_from_plist", return_value=[]),
                patch.object(launchd, "ports_for_pid", return_value=[]),
                patch.object(launchd, "url_from_plist", return_value=None),
                patch.object(launchd, "enrich_service", side_effect=lambda item, **_: item),
                patch.object(launchd, "pids_for_argv", return_value=[]),
            ):
                items = launchd.discover_launchd()
        return items[0]

    def test_timed_out_listing_is_unknown_not_down(self):
        item = self._discover((-1, "", "timeout"))
        self.assertEqual(item["state"], "unknown")
        self.assertNotEqual(item["detail"], "Not loaded")

    def test_a_listing_without_the_label_is_still_not_loaded(self):
        out = "PID\tStatus\tLabel\n123\t0\tcom.other.job"
        item = self._discover((0, out, ""))
        self.assertEqual(item["state"], "down")
        self.assertEqual(item["detail"], "Not loaded")

    def test_unknown_sweeps_between_ok_and_down_still_alert_a_real_outage(self):
        sid = "com.example.tunnel"

        def svc(state):
            return {sid: {"id": sid, "name": "Tunnel", "state": state,
                          "detail": "", "kind": "launchd"}}

        sent = []
        with (
            patch.object(alerts, "_append_alert", lambda a: None),
            patch.object(alerts, "notify_settings", return_value={"enabled": True}),
            patch.object(alerts, "send_ha_notify", lambda *a, **k: sent.append(a)),
        ):
            prev = {sid: "ok"}
            emitted = []
            for state in ("unknown", "unknown", "ok", "down", "down"):
                new = {"_service_pending": dict(prev.get("_service_pending") or {})}
                emitted += alerts._service_transition_alerts(prev, new, svc(state), 0)
                prev = new
        self.assertEqual([a["event"] for a in emitted], ["problem"])
        self.assertEqual(len(sent), 1)

    def _events(self, start: str, states):
        sid = "com.example.tunnel"
        emitted = []
        with (
            patch.object(alerts, "_append_alert", lambda a: None),
            patch.object(alerts, "notify_settings", return_value={"enabled": False}),
        ):
            prev = {sid: start}
            for state in states:
                new = {"_service_pending": dict(prev.get("_service_pending") or {})}
                emitted += alerts._service_transition_alerts(
                    prev, new,
                    {sid: {"id": sid, "name": "Tunnel", "state": state,
                           "detail": "", "kind": "launchd"}},
                    0,
                )
                prev = new
        return [a["event"] for a in emitted], prev[sid]

    def test_an_unknown_sweep_does_not_re_announce_a_service_already_down(self):
        # Before cc05d209 the failed listing read "down" for a down job, so
        # nothing changed.  Recording "unknown" made the next real "down" a
        # fresh fault: a second "changed to down" page per listing timeout.
        events, last = self._events("down", ("unknown", "down", "down", "down"))
        self.assertEqual(events, [])
        self.assertEqual(last, "down")

    def test_a_down_service_that_recovers_after_an_unknown_sweep_resolves(self):
        # ... and "unknown -> ok" was not a recovery, so the journal's last
        # line for the job stayed "problem" (the red Recent alerts LED).
        events, last = self._events("down", ("unknown", "ok"))
        self.assertEqual(events, ["resolved"])
        self.assertEqual(last, "ok")

    def test_a_fault_pending_across_an_unknown_sweep_still_alerts_once(self):
        events, _ = self._events("ok", ("down", "unknown", "down", "down"))
        self.assertEqual(events, ["problem"])


if __name__ == "__main__":
    unittest.main()
