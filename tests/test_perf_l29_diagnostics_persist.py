"""L29: GET /api/diagnostics no longer rewrites an identical diagnostics-latest.json.

The bytes on disk and the response fields (``saved_path`` / ``save_error``) must stay
exactly what the old unconditional ``replace_bytes(..., fsync=True)`` produced.
"""
from __future__ import annotations

import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from hub import system_settings_svc as svc


def _old_bytes(bundle) -> bytes:
    """The serialisation the function used before L29 (verbatim)."""
    payload = svc._json_tree(bundle)
    return json.dumps(
        payload, ensure_ascii=False, indent=2, default=str, allow_nan=False,
    ).encode("utf-8")


BUNDLES = [
    {"generated_at": "2026-12-03T10:00:00+0800", "identity": {"name": "mac"}},
    {"health": {"load": float("inf"), "ok": True}, "blob": b"hello", "msg": "caf\u00e9 \u4e2d\u6587"},
    {"nested": {"a": [1, 2.5, None, "x"]}, "lone": "bad\ud800"},
    {},
]


class PersistDiagnosticsTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        patcher = mock.patch.object(svc, "DATA_DIR", self.root)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.path = self.root / "diagnostics-latest.json"

    def test_bytes_on_disk_and_result_match_the_old_writer(self):
        for bundle in BUNDLES:
            with self.subTest(bundle=list(bundle)):
                self.path.unlink(missing_ok=True)
                saved, err = svc._persist_diagnostics(bundle)
                self.assertEqual((saved, err), (str(self.path), None))
                self.assertEqual(self.path.read_bytes(), _old_bytes(bundle))
                self.assertEqual(os.stat(self.path).st_mode & 0o777, 0o644)

    def test_identical_second_call_writes_nothing_and_answers_the_same(self):
        bundle = BUNDLES[0]
        first = svc._persist_diagnostics(bundle)
        before = os.stat(self.path)
        with mock.patch.object(svc, "replace_bytes") as rb:
            second = svc._persist_diagnostics(bundle)
        rb.assert_not_called()
        self.assertEqual(first, second)
        after = os.stat(self.path)
        self.assertEqual((before.st_ino, before.st_mtime_ns), (after.st_ino, after.st_mtime_ns))
        self.assertEqual(self.path.read_bytes(), _old_bytes(bundle))

    def test_changed_content_is_rewritten_same_size_included(self):
        svc._persist_diagnostics({"n": "aaaa"})
        with mock.patch.object(svc, "replace_bytes", wraps=svc.replace_bytes) as rb:
            svc._persist_diagnostics({"n": "bbbb"})  # same length, different bytes
            svc._persist_diagnostics({"n": "bbbbbbbb"})
        self.assertEqual(rb.call_count, 2)
        self.assertEqual(self.path.read_bytes(), _old_bytes({"n": "bbbbbbbb"}))

    def test_missing_deleted_or_replaced_file_is_written_again(self):
        bundle = BUNDLES[1]
        svc._persist_diagnostics(bundle)
        self.path.unlink()
        svc._persist_diagnostics(bundle)
        self.assertEqual(self.path.read_bytes(), _old_bytes(bundle))
        # somebody truncated / edited it by hand
        self.path.write_bytes(b"{}")
        svc._persist_diagnostics(bundle)
        self.assertEqual(self.path.read_bytes(), _old_bytes(bundle))

    def test_symlink_is_replaced_not_followed_and_never_counts_as_identical(self):
        bundle = {"k": 1}
        target = self.root / "elsewhere.json"
        target.write_bytes(_old_bytes(bundle))
        self.path.symlink_to(target)
        with mock.patch.object(svc, "replace_bytes", wraps=svc.replace_bytes) as rb:
            saved, err = svc._persist_diagnostics(bundle)
        self.assertEqual(rb.call_count, 1)
        self.assertEqual((saved, err), (str(self.path), None))
        self.assertFalse(self.path.is_symlink())

    def test_write_is_atomic_rename_without_fsync(self):
        with mock.patch.object(svc, "replace_bytes", wraps=svc.replace_bytes) as rb:
            svc._persist_diagnostics({"k": 1})
        self.assertIs(rb.call_args.kwargs.get("fsync"), False)
        self.assertEqual([p.name for p in self.root.iterdir()], ["diagnostics-latest.json"])

    def test_write_failure_still_reported(self):
        with mock.patch.object(svc, "replace_bytes", side_effect=PermissionError("ro")):
            saved, err = svc._persist_diagnostics({"k": 1})
        self.assertIsNone(saved)
        self.assertIn("ro", err)

    def test_collect_diagnostics_fields_unchanged_on_repeat_calls(self):
        sections = [{"a": 1}, {"b": {"c": [1, 2]}}]
        with mock.patch.object(svc, "fan_out", return_value=sections), \
                mock.patch.object(svc, "strftime_now", return_value="2026-12-03T10:00:00+0800"):
            one = svc.collect_diagnostics()
            two = svc.collect_diagnostics()
        self.assertEqual(one, two)
        self.assertEqual(one["saved_path"], str(self.path))
        self.assertIsNone(one["save_error"])
        on_disk = json.loads(self.path.read_text())
        self.assertEqual(on_disk["a"], 1)
        self.assertEqual(on_disk["saved_path"] if "saved_path" in on_disk else None, None)


if __name__ == "__main__":
    unittest.main()
