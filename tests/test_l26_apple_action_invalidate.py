"""L26: a failed Apple container action still drops the cached inventory.

``POST /api/containers/apple/action/{name}/restart`` runs ``stop`` then
``start``.  When the start failed the route raised before
``apple_container.invalidate()``, so the inventory (15 s TTL) and the status
feed kept showing the container running although the stop had gone through.
"""
from __future__ import annotations

import unittest
from unittest import mock

from fastapi import HTTPException

from hub.routers import containers


class AppleActionInvalidateTests(unittest.TestCase):
    def _run(self, action, codes):
        answers = iter(codes)
        with mock.patch.object(containers, "_require_apple_admin"), \
                mock.patch.object(containers.xiaomihub_svc, "is_installed", return_value=False), \
                mock.patch.object(containers.apple_container, "run",
                                  side_effect=lambda *a, **k: (next(answers), "")), \
                mock.patch.object(containers.apple_container, "invalidate") as inv, \
                mock.patch.object(containers, "invalidate_status") as inv_status, \
                mock.patch.object(containers, "_audit_mutation"):
            try:
                result = containers.apple_action(mock.Mock(), "web", action)
            except HTTPException as exc:
                result = exc
        return result, inv, inv_status

    def test_restart_whose_start_fails_invalidates(self):
        result, inv, inv_status = self._run("restart", [0, 1])
        self.assertIsInstance(result, HTTPException)
        self.assertEqual(result.detail["code"], "container.apple_action_failed")
        inv.assert_called_once()
        inv_status.assert_called_once()

    def test_failed_stop_invalidates(self):
        result, inv, _ = self._run("stop", [1])
        self.assertIsInstance(result, HTTPException)
        inv.assert_called_once()

    def test_success_still_invalidates_once(self):
        result, inv, inv_status = self._run("start", [0])
        self.assertEqual(result, {"ok": True})
        inv.assert_called_once()
        inv_status.assert_called_once()


if __name__ == "__main__":
    unittest.main()
