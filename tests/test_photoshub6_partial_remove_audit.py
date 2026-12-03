"""A partial pending-delete removal must say so in the audit log.

``remove_from_pending`` returns ``{"removed": N, "failed": [...]}`` since L21,
but the audit row recorded only ``removed=N``: an operator reading the log
could not tell that some photos were refused.  The service call and the
audit writer are stubbed: nothing reaches Immich or the audit file.
"""
from __future__ import annotations

import sys
import unittest
from pathlib import Path
from unittest import mock

BASE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE))

from hub.routers import photoshub_api  # noqa: E402

A = "11111111-1111-1111-1111-111111111111"
B = "22222222-2222-2222-2222-222222222222"


class PartialRemoveAudit(unittest.TestCase):
    def _call(self, result):
        with mock.patch.object(photoshub_api.photoshub_svc, "remove_from_pending",
                               return_value=result), \
                mock.patch.object(photoshub_api, "request_username", return_value="admin"), \
                mock.patch.object(photoshub_api, "request_client_id", return_value="c1"), \
                mock.patch.object(photoshub_api.audit, "record") as record:
            out = photoshub_api.pending_remove(photoshub_api.IdsBody(ids=[A, B]), object())
        record.assert_called_once()
        return out, record.call_args.kwargs["detail"]

    def test_partial_failure_audits_the_failed_count(self):
        out, detail = self._call({"removed": 1, "failed": [{"id": B, "error": "not_found"}],
                                  "album_id": "x"})
        self.assertEqual(detail, "removed=1 failed=1")
        self.assertEqual(out["failed"], [{"id": B, "error": "not_found"}])

    def test_full_success_audits_failed_zero(self):
        _, detail = self._call({"removed": 2, "failed": [], "album_id": "x"})
        self.assertEqual(detail, "removed=2 failed=0")

    def test_a_missing_failed_list_counts_as_zero(self):
        _, detail = self._call({"removed": 2})
        self.assertEqual(detail, "removed=2 failed=0")


if __name__ == "__main__":
    unittest.main()
