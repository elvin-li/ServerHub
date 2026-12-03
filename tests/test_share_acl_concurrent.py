"""Two ACL edits on one share folder must not remove each other's entries.

``set_user_access`` reads the listing, then removes the user's old entries
with ``chmod -a# <index>``.  Two concurrent PUT /api/shares/acl for different
users on one folder (two tabs, two quick picks) both read the same indices;
the first one's removal renumbered the list, so the second removed the
first's *new* grant by its stale index and kept its own old entry.  Edits of
one folder now run one at a time.  ls/chmod are an in-memory fake.
"""
from __future__ import annotations

import os
import tempfile
import threading
import unittest
from unittest import mock

from hub import share_acl_svc


class _FakeAcl:
    def __init__(self, path, entries):
        self.path = path
        self.entries = list(entries)  # (name, perms)
        self.lock = threading.Lock()
        self.reads = 0
        self.both_read = threading.Event()
        self.first_removed = threading.Event()

    def listing(self):
        lines = [f"drwxr-xr-x+ 3 me  staff  96 Dec  3 10:00 {self.path}"]
        for i, (name, perms) in enumerate(self.entries):
            lines.append(f" {i}: user:{name} allow {perms}")
        return "\n".join(lines) + "\n"

    def sh(self, argv, timeout=None, **_kw):
        if argv[0] == share_acl_svc.LS:
            with self.lock:
                text = self.listing()
                self.reads += 1
                mine = self.reads
                if mine == 2:
                    self.both_read.set()
            if mine == 1:
                # Give a concurrent edit the chance to read the same indices.
                self.both_read.wait(0.5)
            elif mine == 2:
                # ... and let the first edit's removal land before this one acts.
                self.first_removed.wait(0.5)
            return 0, text, ""
        if argv[0] == share_acl_svc.CHMOD:
            with self.lock:
                if argv[1] == "-a#":
                    del self.entries[int(argv[2])]
                    self.first_removed.set()
                elif argv[1] == "+a":
                    spec = argv[2]
                    name = spec.split()[0].split(":", 1)[1]
                    perms = "list,search" if "write" not in spec else "list,add_file,search"
                    self.entries.append((name, perms))
            return 0, "", ""
        raise AssertionError(argv)


class ConcurrentEdits(unittest.TestCase):
    def test_parallel_grants_for_two_users_both_land(self):
        with tempfile.TemporaryDirectory(dir=os.environ.get("TMPDIR")) as tmp:
            real = os.path.realpath(tmp)
            fake = _FakeAcl(real, [("alice", "list,search"), ("bob", "list,search")])
            users = [{"username": u, "uid": 501 + i, "real_name": ""}
                     for i, u in enumerate(("alice", "bob"))]
            results = {}
            with mock.patch.object(share_acl_svc, "sh", side_effect=fake.sh), \
                    mock.patch.object(share_acl_svc, "local_users", return_value=users):
                def run(user):
                    results[user] = share_acl_svc.set_user_access(real, user, "readwrite")
                threads = [threading.Thread(target=run, args=(u,)) for u in ("alice", "bob")]
                for t in threads:
                    t.start()
                for t in threads:
                    t.join(5)
            names = sorted(fake.entries)
            self.assertEqual(
                names,
                [("alice", "list,add_file,search"), ("bob", "list,add_file,search")],
                f"results={results}",
            )


if __name__ == "__main__":
    unittest.main()
