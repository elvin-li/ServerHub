"""A broken export table is refused before it replaces /etc/exports.

The module promised ``nfsd checkexports`` runs before the file is accepted,
but save_exports installed the staged table, ran ``nfsd update`` and only
then checked the *live* file: a table nfsd rejects went live anyway, and the
working configuration it replaced was gone.  The staged file is now checked
with ``nfsd -F <stage> checkexports`` first.  nfsd and the admin runner are
stubbed; the stage file lives in a temp dir.
"""
from __future__ import annotations

import shutil
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from hub import nfs_svc


class CheckBeforeInstall(unittest.TestCase):
    def setUp(self):
        self.root = Path(tempfile.mkdtemp(prefix="serverhub-nfs-"))
        self.addCleanup(shutil.rmtree, self.root, ignore_errors=True)
        self.export_dir = self.root / "share"
        self.export_dir.mkdir()
        p = mock.patch.object(nfs_svc, "_STAGE_PATH", self.root / "exports.staged")
        p.start()
        self.addCleanup(p.stop)
        self.calls = []

        def fake_sh(argv, timeout=10, **_kw):
            self.calls.append(list(argv))
            if "checkexports" in argv:
                return self.check_rc, "", "exports:1: bad option" if self.check_rc else ""
            return 0, "", ""

        self.check_rc = 0
        p = mock.patch.object(nfs_svc, "sh", fake_sh)
        p.start()
        self.addCleanup(p.stop)
        p = mock.patch.object(nfs_svc, "run_admin_sequence", return_value={"ok": True})
        self.admin = p.start()
        self.addCleanup(p.stop)

    def _entries(self):
        return [{"path": str(self.export_dir), "clients": ["10.0.0.5"]}]

    def test_rejected_table_is_never_installed(self):
        self.check_rc = 1
        result = nfs_svc.save_exports(self._entries())
        self.assertFalse(result["ok"])
        self.assertEqual(result["error"], "invalid_exports")
        self.assertIn("bad option", result["message"])
        self.admin.assert_not_called()

    def test_check_reads_the_staged_file(self):
        nfs_svc.save_exports(self._entries())
        first = self.calls[0]
        self.assertEqual(first[:3], [nfs_svc.NFSD, "-F", str(nfs_svc._STAGE_PATH)])
        self.assertEqual(first[-1], "checkexports")

    def test_valid_table_installs(self):
        result = nfs_svc.save_exports(self._entries())
        self.assertTrue(result["ok"])
        self.admin.assert_called_once()


if __name__ == "__main__":
    unittest.main()
