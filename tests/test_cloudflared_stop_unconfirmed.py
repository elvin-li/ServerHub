"""cloudflared stop / uninstall-service must not report success for a tunnel
that is still running.

* ``stop`` read ``_is_running`` three times (``ok``, ``message``, ``running``):
  under load the probes can answer differently, so one reply could say
  ``ok: true, running: true`` or "Stopped" beside ``ok: false``.
* ``uninstall_service`` ignored the stop result: with the tunnel still up it
  removed the LaunchAgent plist and the connector token and answered
  ``ok: true`` "Stopped and removed", leaving a live tunnel the panel could no
  longer restart or stop through its own plist.

No launchctl / brew / ps runs: every host call is stubbed.
"""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from unittest import mock

from hub import cloudflared_svc


class _Sandbox(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix="cf-stop-")
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        state = root / "state"
        state.mkdir()
        self.plist = root / "local.cloudflared-tunnel.plist"
        self.token = state / "tunnel.token"
        self.state_file = state / "serverhub-state.json"
        for name, value in {
            "STATE_DIR": state,
            "STATE_FILE": self.state_file,
            "TOKEN_FILE": self.token,
            "LOGIN_PID": state / "login.pid",
            "LOGIN_LOG": state / "login.log",
            "LOGIN_URL_FILE": state / "login.url",
            "PLIST": self.plist,
        }.items():
            p = mock.patch.object(cloudflared_svc, name, value)
            p.start()
            self.addCleanup(p.stop)
        self.plist.write_text("<plist/>")
        self.token.write_text("eyJtoken")
        self.state_file.write_text('{"tunnel_name": "home", "mode": "token"}')
        self.bootout = mock.Mock()
        for name, value in {
            "_launchctl_bootout": self.bootout,
            "ps_pid_commands": mock.Mock(return_value=[]),
            "_terminate_login_process": mock.Mock(return_value=True),
        }.items():
            p = mock.patch.object(cloudflared_svc, name, value)
            p.start()
            self.addCleanup(p.stop)
        p = mock.patch.object(cloudflared_svc.time, "sleep")
        p.start()
        self.addCleanup(p.stop)


class StopReadsLivenessOnce(_Sandbox):
    def test_one_answer_for_ok_message_and_running(self):
        # Probes that flip between calls: the old code answered
        # ok=True ("not running") yet running=True in the same reply.
        with mock.patch.object(cloudflared_svc, "_is_running", side_effect=[False, True, True]):
            result = cloudflared_svc.stop()
        self.assertEqual(result["ok"], not result["running"])
        self.assertEqual(result["message"] == "Stopped", result["ok"])

    def test_still_running_is_not_ok(self):
        with mock.patch.object(cloudflared_svc, "_is_running", return_value=True):
            result = cloudflared_svc.stop()
        self.assertFalse(result["ok"])
        self.assertTrue(result["running"])


class UninstallNeedsAStoppedTunnel(_Sandbox):
    def test_failed_stop_keeps_plist_and_token_and_is_not_ok(self):
        with mock.patch.object(cloudflared_svc, "_is_running", return_value=True):
            result = cloudflared_svc.uninstall_service()
        self.assertFalse(result["ok"])
        self.assertTrue(result["running"])
        self.assertTrue(self.plist.exists(), "plist removed under a live tunnel")
        self.assertTrue(self.token.exists(), "token removed under a live tunnel")
        self.assertIn("home", self.state_file.read_text())

    def test_stopped_tunnel_is_removed(self):
        with mock.patch.object(cloudflared_svc, "_is_running", return_value=False):
            result = cloudflared_svc.uninstall_service()
        self.assertTrue(result["ok"])
        self.assertFalse(self.plist.exists())
        self.assertFalse(self.token.exists())
        self.assertNotIn("tunnel_name", self.state_file.read_text())


if __name__ == "__main__":
    unittest.main()
