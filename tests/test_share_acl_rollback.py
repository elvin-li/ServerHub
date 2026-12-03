"""A grant that fails after the removals puts the user's old entries back.

``set_user_access`` removes the user's direct entries with ``chmod -a#`` and
then adds the canonical grant with ``chmod +a``.  When the grant failed (a
timeout, a full ACL, a dying mount) the user was left with no entry at all:
the PUT answered failed, but the old access was gone and nothing restored
it.  The removed entries are now put back at their old positions and read
back; a grant that did land despite the error answer is kept.  ls/chmod and
the admin helper are in-memory fakes; nothing touches a real ACL.
"""
from __future__ import annotations

import os
import tempfile
import unittest
from unittest import mock

from hub import share_acl_svc


class _FakeAcl:
    """``ls -lde`` / ``chmod -a# | +a | +a#`` over a list of entries."""

    def __init__(self, path, entries, fail_grant=1):
        self.path = path
        self.entries = list(entries)  # (name, effect, perms)
        self.fail_grant = fail_grant  # how many plain ``+a`` calls fail
        self.calls = []

    def listing(self):
        lines = [f"drwxr-xr-x+ 3 me  staff  96 Dec  3 10:00 {self.path}"]
        for i, (name, effect, perms) in enumerate(self.entries):
            lines.append(f" {i}: user:{name} {effect} {perms}")
        return "\n".join(lines) + "\n"

    def apply(self, argv):
        self.calls.append(list(argv))
        if argv[0] == share_acl_svc.LS:
            return 0, self.listing(), ""
        if argv[0] != share_acl_svc.CHMOD:
            raise AssertionError(argv)
        if argv[1] == "-a#":
            del self.entries[int(argv[2])]
            return 0, "", ""
        if argv[1] == "+a":
            if self.fail_grant:
                self.fail_grant -= 1
                return -1, "", "timeout"
            who, effect, _perms = argv[2].split(" ", 2)
            self.entries.append((who.split(":", 1)[1], effect, "list,add_file,search"))
            return 0, "", ""
        if argv[1] == "+a#":
            who, effect, perms = argv[3].split(" ", 2)
            self.entries.insert(int(argv[2]), (who.split(":", 1)[1], effect, perms))
            return 0, "", ""
        raise AssertionError(argv)

    def sh(self, argv, timeout=None, **_kw):
        return self.apply(argv)


_BEFORE = [
    ("carol", "allow", "list,search"),
    ("alice", "deny", "delete"),
    ("dave", "allow", "list,search"),
    ("alice", "allow", "list,search,file_inherit,directory_inherit"),
]
_USERS = [{"username": u, "uid": 501 + i, "real_name": ""}
          for i, u in enumerate(("alice", "carol", "dave"))]


class GrantRollback(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory(dir=os.environ.get("TMPDIR"))
        self.path = os.path.realpath(self._tmp.name)

    def tearDown(self):
        self._tmp.cleanup()

    def _run(self, fake, level="readwrite"):
        with mock.patch.object(share_acl_svc, "sh", side_effect=fake.sh), \
                mock.patch.object(share_acl_svc, "local_users", return_value=_USERS):
            return share_acl_svc.set_user_access(self.path, "alice", level)

    def test_failed_grant_restores_the_removed_entries(self):
        fake = _FakeAcl(self.path, _BEFORE)
        result = self._run(fake)
        self.assertFalse(result["ok"])
        self.assertEqual(result["error"], "failed")
        self.assertTrue(result["restored"])
        self.assertIn("previous access restored", result["message"])
        self.assertEqual(fake.entries, _BEFORE)

    def test_grant_that_landed_despite_the_error_is_kept(self):
        fake = _FakeAcl(self.path, _BEFORE, fail_grant=0)
        real_apply = fake.apply

        def landed_then_timeout(argv):
            rc, out, err = real_apply(argv)
            if argv[:2] == [share_acl_svc.CHMOD, "+a"]:
                return -1, "", "timeout"  # chmod finished, the wait did not
            return rc, out, err

        fake.apply = landed_then_timeout
        result = self._run(fake)
        self.assertTrue(result["ok"])
        self.assertIn(("alice", "allow", "list,add_file,search"), fake.entries)
        self.assertFalse(any(c[1] == "+a#" for c in fake.calls if c[0] == share_acl_svc.CHMOD))

    def test_admin_path_rolls_back_through_the_admin_helper(self):
        fake = _FakeAcl(self.path, _BEFORE)
        sequences = []

        def admin(commands):
            sequences.append(commands)
            ok = True
            for command in commands:  # "; "-joined: later commands still run
                rc, _o, _e = fake.apply(command)
                ok = ok and rc == 0
            return {"ok": True} if ok else {"ok": False, "error": "failed", "message": "x"}

        with mock.patch.object(share_acl_svc.os, "getuid", return_value=-7), \
                mock.patch.object(share_acl_svc.macos_admin, "run_admin_sequence",
                                  side_effect=admin):
            result = self._run(fake)
        self.assertFalse(result["ok"])
        self.assertTrue(result["restored"])
        self.assertEqual(fake.entries, _BEFORE)
        self.assertEqual(len(sequences), 2)

    def test_password_required_runs_no_rollback(self):
        fake = _FakeAcl(self.path, _BEFORE)
        with mock.patch.object(share_acl_svc.os, "getuid", return_value=-7), \
                mock.patch.object(share_acl_svc.macos_admin, "run_admin_sequence",
                                  return_value={"ok": False, "error": "password_required"}):
            result = self._run(fake)
        self.assertEqual(result["error"], "password_required")
        self.assertNotIn("restored", result)
        self.assertEqual(fake.entries, _BEFORE)
        self.assertEqual([c[0] for c in fake.calls], [share_acl_svc.LS])

    def test_failed_restore_says_so(self):
        fake = _FakeAcl(self.path, _BEFORE)
        real_apply = fake.apply

        def restore_fails(argv):
            if argv[:2] == [share_acl_svc.CHMOD, "+a#"]:
                return 1, "", "chmod: Failed to set ACL"
            return real_apply(argv)

        fake.apply = restore_fails
        result = self._run(fake)
        self.assertFalse(result["ok"])
        self.assertEqual(result["error"], "failed")
        self.assertFalse(result["restored"])
        self.assertIn("NOT restored", result["message"])

    def test_removal_only_is_not_rolled_back(self):
        # "none" asks for less access: a partial removal is not undone.
        fake = _FakeAcl(self.path, _BEFORE)
        real_apply = fake.apply

        def second_removal_fails(argv):
            if argv[:2] == [share_acl_svc.CHMOD, "-a#"] and argv[2] == "1":
                return -1, "", "timeout"
            return real_apply(argv)

        fake.apply = second_removal_fails
        result = self._run(fake, level="none")
        self.assertFalse(result["ok"])
        self.assertNotIn("restored", result)
        self.assertEqual(fake.entries, _BEFORE[:3])


if __name__ == "__main__":
    unittest.main()
