"""SMB / NFS protected-path checks fold case, like files_svc.is_protected.

APFS is case-insensitive, and ``Path.resolve()`` keeps the spelling it was
given (``/SYSTEM`` resolves to ``/SYSTEM``), so the deny-lists compared with
``relative_to`` / ``startswith`` let ``~/.SSH``, ``~/LIBRARY/Keychains``,
``/SYSTEM`` or a re-cased parent of the ServerHub state dir be shared or
exported.
"""
from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from hub import nfs_svc, shares_svc


class InsideFoldsCaseTests(unittest.TestCase):
    def test_inside_matches_a_re_cased_path(self):
        self.assertTrue(shares_svc._inside(Path("/Users/me/.SSH/keys"), Path("/Users/me/.ssh")))
        self.assertTrue(shares_svc._inside(Path("/SYSTEM"), Path("/System")))
        self.assertTrue(shares_svc._inside(Path("/users/me/services"), Path("/Users/me")))
        self.assertFalse(shares_svc._inside(Path("/Users/me/.sshx"), Path("/Users/me/.ssh")))
        self.assertFalse(shares_svc._inside(Path("/Volumes/Media"), Path("/System")))

    def test_re_cased_sensitive_root_is_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            secret = Path(tmp) / "Secret"
            secret.mkdir()
            # Simulate APFS: the request spells the dir in another case.
            recased = Path(str(secret).upper())
            with (
                mock.patch.object(shares_svc, "_SENSITIVE_ROOTS", (secret,)),
                mock.patch.object(Path, "resolve", lambda self, strict=False: recased),
                mock.patch.object(Path, "is_dir", lambda self: True),
            ):
                with self.assertRaises(shares_svc.ShareValidationError) as ctx:
                    shares_svc.validate_share_path(str(recased))
                self.assertEqual(ctx.exception.code, "shares.protected_path")
                # A parent spelled in another case is refused as well.
                parent = Path(str(Path(tmp)).upper())
                with mock.patch.object(Path, "resolve", lambda self, strict=False: parent):
                    with self.assertRaises(shares_svc.ShareValidationError):
                        shares_svc.validate_share_path(str(parent))

    def test_nfs_re_cased_system_root_is_refused(self):
        for real in ("/SYSTEM", "/usr/BIN", "/LIBRARY/Preferences", "/ETC"):
            with self.subTest(real=real):
                with (
                    mock.patch.object(Path, "is_dir", lambda self: True),
                    mock.patch.object(Path, "resolve", lambda self, strict=False, r=real: Path(r)),
                ):
                    with self.assertRaises(nfs_svc.NfsConfigError) as ctx:
                        nfs_svc._validate_entry({"path": real, "clients": ["everyone"]})
                self.assertEqual(ctx.exception.code, "nfs.protected_path")

    @unittest.skipUnless(sys.platform == "darwin", "APFS case-insensitivity")
    def test_real_recased_system_dir_on_macos(self):
        with self.assertRaises(shares_svc.ShareValidationError):
            shares_svc.validate_share_path("/SYSTEM")
        with self.assertRaises(nfs_svc.NfsConfigError):
            nfs_svc._validate_entry({"path": "/SYSTEM", "clients": ["everyone"]})


if __name__ == "__main__":
    unittest.main()
