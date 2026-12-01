"""PhotosHub ↔ Immich / photoctl result handling.

Every Immich call is stubbed at ``_immich_api`` and every spawn at
``run_watchdog``: nothing leaves the process.
"""
from __future__ import annotations

import sys
import threading
import unittest
from pathlib import Path
from unittest import mock

from fastapi import HTTPException

BASE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE))

from hub import photoshub_svc  # noqa: E402
from tests.test_photoshub_svc import PhotosHubStatus as _Base  # noqa: E402


class PhotosHubStatus(unittest.TestCase):
    """The shared temp-tree setUp only, without inheriting its tests."""

    setUp = _Base.setUp
    _install_photoctl = _Base._install_photoctl


del _Base

A = "11111111-1111-1111-1111-111111111111"
B = "22222222-2222-2222-2222-222222222222"
ALBUM = "33333333-3333-3333-3333-333333333333"


class RemoveFromPendingReportsImmichResult(PhotosHubStatus):
    """Immich answers DELETE /api/albums/{id}/assets with one
    ``{id, success, error}`` row per asset.  The panel ignored it and
    reported every id as removed (and audited that), even when Immich
    refused all of them."""

    def setUp(self):
        super().setUp()
        self._install_photoctl()
        p = mock.patch.object(photoshub_svc, "_pending_album_id", return_value=ALBUM)
        p.start()
        self.addCleanup(p.stop)

    def _remove(self, answer):
        with mock.patch.object(photoshub_svc, "_immich_api", return_value=answer) as api:
            out = photoshub_svc.remove_from_pending([A, B])
        api.assert_called_once_with("DELETE", f"/api/albums/{ALBUM}/assets", {"ids": [A, B]})
        return out

    def test_partial_failure_counts_only_real_removals(self):
        out = self._remove([
            {"id": A, "success": True},
            {"id": B, "success": False, "error": "not_found"},
        ])
        self.assertEqual(out["removed"], 1)
        self.assertEqual(out["failed"], [{"id": B, "error": "not_found"}])

    def test_all_refused_is_a_coded_error_not_ok(self):
        with self.assertRaises(HTTPException) as raised:
            self._remove([
                {"id": A, "success": False, "error": "no_permission"},
                {"id": B, "success": False, "error": "no_permission"},
            ])
        self.assertEqual(raised.exception.detail["code"], "photoshub.remove_failed")
        self.assertIn("no_permission", str(raised.exception.detail))

    def test_full_success_and_legacy_empty_answer(self):
        out = self._remove([{"id": A, "success": True}, {"id": B, "success": True}])
        self.assertEqual((out["removed"], out["failed"]), (2, []))
        # An older Immich answered 200 with no body: trust the 2xx.
        out = self._remove(None)
        self.assertEqual((out["removed"], out["failed"]), (2, []))


class RunActionIsSingleFlight(PhotosHubStatus):
    """POST /api/photoshub/action ran a second copy of an action that was
    still running (a second tab, a double click): two ``photoctl backup`` /
    ``cleanup`` runs over the same tree at once.  A different action still
    runs; the same one is a coded 409 until the first ends."""

    def setUp(self):
        super().setUp()
        self._install_photoctl()

    def test_same_action_twice_is_refused_while_running(self):
        started, release = threading.Event(), threading.Event()
        calls = []

        def slow(cmd, **kw):
            calls.append(cmd[1:])
            if cmd[1:] == ["backup"]:
                started.set()
                release.wait(5)
            return 0

        results = {}
        with mock.patch.object(photoshub_svc, "run_watchdog", side_effect=slow), \
                mock.patch.object(photoshub_svc, "status", return_value={}):
            t = threading.Thread(target=lambda: results.setdefault("first", photoshub_svc.run_action("backup")))
            t.start()
            self.assertTrue(started.wait(5))
            with self.assertRaises(HTTPException) as raised:
                photoshub_svc.run_action("backup")
            self.assertEqual(raised.exception.status_code, 409)
            self.assertEqual(raised.exception.detail["code"], "photoshub.action_running")
            # Another action is not blocked by the running backup.
            self.assertTrue(photoshub_svc.run_action("status")["ok"])
            release.set()
            t.join(5)
            self.assertTrue(results["first"]["ok"])
            # Released afterwards, also after a failing run.
            self.assertTrue(photoshub_svc.run_action("backup")["ok"])
        self.assertEqual(calls.count(["backup"]), 2)

    def test_lock_is_released_when_the_runner_raises(self):
        with mock.patch.object(photoshub_svc, "run_watchdog", side_effect=RuntimeError("x")), \
                mock.patch.object(photoshub_svc, "status", return_value={}):
            with self.assertRaises(RuntimeError):
                photoshub_svc.run_action("sync")
        with mock.patch.object(photoshub_svc, "run_watchdog", return_value=0), \
                mock.patch.object(photoshub_svc, "status", return_value={}):
            self.assertTrue(photoshub_svc.run_action("sync")["ok"])


if __name__ == "__main__":
    unittest.main()
