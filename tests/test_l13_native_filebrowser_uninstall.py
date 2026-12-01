"""Deleting FileBrowser with its data must also remove the LaunchAgent it wrote.

The Home Assistant branch already does this.  The FileBrowser branch
``rmtree``'d ``~/Services/filebrowser`` (binary and database included) and
left ``local.filebrowser.plist`` behind, so a dead job pointing at a deleted
binary stayed on the Services page and launchd retried it at every login.
Without "remove data" the plist is kept so Start still works.
"""
from __future__ import annotations

import shutil
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from hub import native_catalog, paths

APP = {"id": "native-filebrowser", "method": "script", "script_id": "filebrowser"}


class FileBrowserUninstallTests(unittest.TestCase):
    def setUp(self):
        tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp, True)
        self.services = tmp / "Services"
        (self.services / "filebrowser").mkdir(parents=True)
        self.agents = tmp / "LaunchAgents"
        self.agents.mkdir()
        self.plist = self.agents / "local.filebrowser.plist"
        self.plist.write_bytes(b"<plist/>")
        for p in (
            mock.patch.object(native_catalog, "SERVICES_ROOT", self.services),
            mock.patch.object(paths, "AGENTS_DIR", self.agents),
            mock.patch.object(native_catalog, "user_home", return_value=tmp),
            mock.patch.object(native_catalog, "_launchctl_unload", return_value={"ok": True}),
        ):
            p.start()
            self.addCleanup(p.stop)

    def test_remove_data_also_removes_the_plist(self):
        r = native_catalog._uninstall_native(APP, APP["id"], remove_data=True)
        self.assertTrue(r["ok"], r)
        self.assertFalse((self.services / "filebrowser").exists())
        self.assertFalse(self.plist.exists())

    def test_keep_data_keeps_the_plist(self):
        r = native_catalog._uninstall_native(APP, APP["id"], remove_data=False)
        self.assertTrue(r["ok"], r)
        self.assertTrue(self.plist.exists())


if __name__ == "__main__":
    unittest.main()
