"""Delete and rename act on a symlink itself, never on what it points at.

``_resolve_safe`` resolves the whole path, the last component included, so
deleting ``latest -> photos/2024`` inside a share removed the real
``photos/2024`` tree, and renaming the link moved the target directory next
to the link under the new name.  A link pointing outside every root could not
be deleted at all.  Temp dirs only.
"""
from __future__ import annotations

import os
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from fastapi import HTTPException

from hub import files_svc


class SymlinkEntries(unittest.TestCase):
    def setUp(self):
        base = Path(tempfile.mkdtemp(prefix="serverhub-files-links-")).resolve()
        self.addCleanup(shutil.rmtree, base, ignore_errors=True)
        self.root = base / "share"
        self.outside = base / "outside"
        (self.root / "photos" / "2024").mkdir(parents=True)
        (self.root / "photos" / "2024" / "img.jpg").write_bytes(b"jpeg")
        self.outside.mkdir()
        (self.outside / "secret.txt").write_text("s")
        patch = mock.patch.object(
            files_svc, "default_roots",
            lambda: [{"id": "share", "label": "share", "path": str(self.root)}],
        )
        patch.start()
        self.addCleanup(patch.stop)

    def test_deleting_a_link_keeps_its_target_tree(self):
        link = self.root / "latest"
        link.symlink_to(self.root / "photos" / "2024")
        files_svc.delete_path(str(link), "share")
        self.assertFalse(os.path.lexists(link))
        self.assertTrue((self.root / "photos" / "2024" / "img.jpg").exists(),
                        "the link's target is user data, not the link")

    def test_deleting_a_file_link_keeps_the_file(self):
        link = self.root / "cover.jpg"
        link.symlink_to(self.root / "photos" / "2024" / "img.jpg")
        files_svc.delete_path(str(link), "share")
        self.assertFalse(os.path.lexists(link))
        self.assertTrue((self.root / "photos" / "2024" / "img.jpg").exists())

    def test_a_link_pointing_outside_can_be_deleted_without_touching_outside(self):
        link = self.root / "escape"
        link.symlink_to(self.outside)
        files_svc.delete_path(str(link), "share")
        self.assertFalse(os.path.lexists(link))
        self.assertTrue((self.outside / "secret.txt").exists())

    def test_renaming_a_link_renames_the_link(self):
        link = self.root / "latest"
        link.symlink_to(self.root / "photos" / "2024")
        out = files_svc.rename_path(str(link), "newest", "share")
        new = self.root / "newest"
        self.assertTrue(new.is_symlink())
        self.assertEqual(Path(out["path"]), new)
        self.assertTrue((self.root / "photos" / "2024" / "img.jpg").exists(),
                        "the target must stay where it was")

    def test_link_in_a_directory_outside_the_root_is_still_refused(self):
        link = self.outside / "inner"
        link.symlink_to(self.root / "photos")
        with self.assertRaises(HTTPException) as ctx:
            files_svc.delete_path(str(link), "share")
        self.assertEqual(ctx.exception.detail["code"], "files.path_outside_root")
        self.assertTrue(os.path.lexists(link))

    def test_plain_directory_delete_is_unchanged(self):
        files_svc.delete_path(str(self.root / "photos"), "share")
        self.assertFalse((self.root / "photos").exists())

    def test_root_itself_still_cannot_be_deleted(self):
        with self.assertRaises(HTTPException) as ctx:
            files_svc.delete_path(str(self.root), "share")
        self.assertEqual(ctx.exception.detail["code"], "files.cannot_delete_root")

    def test_a_link_under_the_filesystem_root_is_not_mapped_into_a_root(self):
        # /tmp, /var and /etc are symlinks on macOS.  The link branch resolved
        # the parent "/" through _resolve_safe, which maps "/" to the first
        # root, so deleting "/tmp" removed <root>/tmp (security review R1).
        same_name = self.root / "tmp"
        same_name.mkdir()
        (same_name / "keep.txt").write_text("k")
        real_is_symlink = Path.is_symlink

        def fake_is_symlink(p):
            return str(p) == "/tmp" or real_is_symlink(p)

        with mock.patch.object(Path, "is_symlink", fake_is_symlink):
            with self.assertRaises(HTTPException):
                files_svc.delete_path("/tmp")
            with self.assertRaises(HTTPException):
                files_svc.rename_path("/tmp", "moved")
        self.assertTrue((same_name / "keep.txt").exists())
        self.assertFalse((self.root / "moved").exists())

    def test_a_relative_link_name_is_not_mapped_into_a_root(self):
        # A relative name was tested for a link against the panel's working
        # directory, then applied to <root>/<name>.
        cwd = Path(tempfile.mkdtemp(prefix="serverhub-files-cwd-")).resolve()
        self.addCleanup(shutil.rmtree, cwd, ignore_errors=True)
        (cwd / "photos").symlink_to(self.outside)
        old = os.getcwd()
        os.chdir(cwd)
        self.addCleanup(os.chdir, old)
        with self.assertRaises(HTTPException):
            files_svc.delete_path("photos", "share")
        self.assertTrue((self.root / "photos" / "2024" / "img.jpg").exists())


if __name__ == "__main__":
    unittest.main()
