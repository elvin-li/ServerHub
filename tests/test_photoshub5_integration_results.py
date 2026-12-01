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


if __name__ == "__main__":
    unittest.main()
