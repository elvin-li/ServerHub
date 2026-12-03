"""POST /api/wireguard/sync must let the SPA ask for the administrator password.

Without a passwordless sudoers rule ``wg syncconf`` goes through ``run_admin``,
which answers ``password_required`` until the browser supplies the password.
The route turned every failed answer into ``wg.sync_failed`` (500), so the
SPA's password dialog (keyed on ``admin.password_required`` /
``admin.password_incorrect``) never opened and "Reload config" -- the button the
page names after a peer change missed the running tunnel -- could never work on
such a host.  Interface up/down/restart already passed those codes through.
No wg or sudo runs: ``sh``, ``run_admin`` and the device lookup are stubbed.
"""
from __future__ import annotations

import unittest
import shutil
import tempfile
from pathlib import Path
from unittest import mock

from hub import wireguard_svc
from tests.test_wg12_leftover_write_path_answer_shape_500s import _MountedRouteTests


class SyncPasswordRouteTests(_MountedRouteTests, unittest.TestCase):
    def _sync(self, run_admin_answer):
        root = tempfile.mkdtemp(prefix="wg-sync-pw-")
        self.addCleanup(shutil.rmtree, root, True)
        staged = Path(root) / "wg0.conf"
        staged.write_text("[Interface]\nListenPort = 51820\n")
        with mock.patch.object(
            wireguard_svc, "live_interface", lambda interface: ("utun8", [], "")
        ), mock.patch.object(
            wireguard_svc, "conf_path", lambda interface=None: staged
        ), mock.patch.object(
            wireguard_svc, "sh", lambda *a, **k: (1, "", "sudo: a password is required")
        ), mock.patch.object(
            wireguard_svc, "run_admin", lambda *a, **k: dict(run_admin_answer)
        ):
            return self.client.post("/api/wireguard/sync")

    def test_password_required_reaches_the_spa_dialog(self):
        resp = self._sync({"ok": False, "error": "password_required"})
        self.assertEqual(resp.status_code, 409, resp.text[:300])
        self.assertEqual(resp.json()["detail"]["code"], "admin.password_required")

    def test_password_incorrect_reaches_the_spa_dialog(self):
        resp = self._sync({"ok": False, "error": "password_incorrect"})
        self.assertEqual(resp.status_code, 403, resp.text[:300])
        self.assertEqual(resp.json()["detail"]["code"], "admin.password_incorrect")

    def test_a_cancelled_prompt_is_coded_cancelled(self):
        resp = self._sync({"ok": False, "error": "cancelled"})
        self.assertEqual(resp.json()["detail"]["code"], "admin.cancelled")

    def test_any_other_failure_keeps_wg_sync_failed(self):
        resp = self._sync({"ok": False, "error": "failed", "message": "boom"})
        self.assertEqual(resp.status_code, 500, resp.text[:300])
        self.assertEqual(resp.json()["detail"]["code"], "wg.sync_failed")

    def test_success_through_the_password_path(self):
        resp = self._sync({"ok": True})
        self.assertEqual(resp.status_code, 200, resp.text[:300])
        self.assertTrue(resp.json()["applied"])
