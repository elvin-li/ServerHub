"""The tunnel liveness probe must not read a stalled launchd as a dead tunnel.

Under load ``ps aux`` times out (serverhub.err.log: 23 times) and ``sh`` then
holds it, so ``_process_running`` sees an empty table; ``launchctl print`` can
time out too (the same log has ``kickstart -k local.cloudflared-tunnel`` timing
out).  ``_is_running`` used to answer False for both, so

* GET /api/cloudflared/status reported a running tunnel as ``down``, and
* ``_launchctl_bootstrap`` (start / start-token / restart) polled eight
  unanswered probes, called that a failed start and booted the job out --
  unloading a tunnel that was up, which the alerter then reported as
  "changed to down: Not loaded".

A timed-out ``launchctl print`` now falls back to the shared ``launchctl list``
listing, and a start whose probes never answered leaves the job loaded.
"""
from __future__ import annotations

import unittest
from unittest import mock

from hub import cloudflared_svc
from hub.launchd_cache import Listing

LABEL = cloudflared_svc.LABEL


def _timed_out_sh(cmd, *a, **k):
    if cmd[:2] == ["/bin/launchctl", "print"]:
        return -1, b"", b"timeout"
    return 0, b"", b""


class LivenessUnderLoadTests(unittest.TestCase):
    def test_timed_out_print_falls_back_to_the_listing(self):
        listing = Listing({LABEL: ("4242", "0")})
        with (
            mock.patch.object(cloudflared_svc, "ps_lines", return_value=()),
            mock.patch.object(cloudflared_svc, "sh", side_effect=_timed_out_sh),
            mock.patch.object(cloudflared_svc, "launchd_listing", return_value=listing),
        ):
            self.assertTrue(cloudflared_svc._is_running())

    def test_timed_out_print_and_no_listing_entry_is_not_running(self):
        with (
            mock.patch.object(cloudflared_svc, "ps_lines", return_value=()),
            mock.patch.object(cloudflared_svc, "sh", side_effect=_timed_out_sh),
            mock.patch.object(cloudflared_svc, "launchd_listing",
                              return_value=Listing({LABEL: ("-", "1")})),
        ):
            self.assertFalse(cloudflared_svc._is_running())

    def test_an_answered_print_does_not_consult_the_listing(self):
        listing = mock.Mock(side_effect=AssertionError("listing consulted"))
        with (
            mock.patch.object(cloudflared_svc, "ps_lines", return_value=()),
            mock.patch.object(
                cloudflared_svc, "sh",
                return_value=(113, b"", b"Could not find service"),
            ),
            mock.patch.object(cloudflared_svc, "launchd_listing", listing),
        ):
            self.assertFalse(cloudflared_svc._is_running())
        listing.assert_not_called()

    def test_print_timeout_is_reported_as_unanswered(self):
        with mock.patch.object(cloudflared_svc, "sh", side_effect=_timed_out_sh):
            info = cloudflared_svc._launchd_job_info()
        self.assertFalse(info["answered"])
        self.assertFalse(info["running"])
        with mock.patch.object(cloudflared_svc, "sh", return_value=(113, b"", b"")):
            self.assertTrue(cloudflared_svc._launchd_job_info()["answered"])


class StartUnderLoadTests(unittest.TestCase):
    def _bootstrap(self, info):
        with (
            mock.patch.object(cloudflared_svc, "_launchctl_bootout") as bootout,
            mock.patch.object(cloudflared_svc, "_path_is_file", return_value=True),
            mock.patch.object(cloudflared_svc, "sh", return_value=(-1, b"", b"timeout")),
            mock.patch.object(cloudflared_svc, "_forget_host_state"),
            mock.patch.object(cloudflared_svc, "_is_running", return_value=False),
            mock.patch.object(cloudflared_svc, "_launchd_job_info", return_value=info),
            mock.patch.object(cloudflared_svc, "_recent_tunnel_error", return_value=""),
            mock.patch.object(cloudflared_svc.time, "sleep"),
        ):
            result = cloudflared_svc._launchctl_bootstrap()
        return result, bootout.call_count

    def test_unanswered_probes_leave_the_job_loaded(self):
        result, bootouts = self._bootstrap({
            "loaded": False, "running": False, "state": "", "runs": None,
            "last_exit": None, "answered": False,
        })
        self.assertFalse(result["ok"])
        self.assertIn("did not answer", result["message"])
        # Only the bootout that opens every bootstrap; no teardown afterwards.
        self.assertEqual(bootouts, 1)

    def test_a_confirmed_dead_job_is_still_booted_out(self):
        result, bootouts = self._bootstrap({
            "loaded": True, "running": False, "state": "spawn scheduled",
            "runs": 3, "last_exit": 1, "answered": True,
        })
        self.assertFalse(result["ok"])
        self.assertEqual(bootouts, 2)

    def test_unconfirmed_start_has_its_own_code(self):
        from fastapi import HTTPException
        with self.assertRaises(HTTPException) as ctx:
            cloudflared_svc._raise_if_start_failed(
                {"ok": False, "unconfirmed": True, "message": "launchd did not answer"}
            )
        self.assertEqual(ctx.exception.detail["code"], "cloudflared.start_unconfirmed")
        self.assertEqual(ctx.exception.status_code, 503)


if __name__ == "__main__":
    unittest.main()
