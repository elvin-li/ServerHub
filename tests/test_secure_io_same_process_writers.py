"""Two threads of one process replacing the same file must both land.

The staging name is ``<name>.<pid>.tmp``, so two threads writing one file share
it.  The second writer's O_EXCL open failed, and its cleanup unlinked the
*first* writer's tmp -- whose ``os.replace`` then raised FileNotFoundError: one
update silently dropped and the other reported as an error.  Temp dirs only.
"""
from __future__ import annotations

import os
import shutil
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

from hub import secure_io


class SameProcessWriters(unittest.TestCase):
    def setUp(self):
        self.root = Path(tempfile.mkdtemp(prefix="serverhub-secio-"))
        self.addCleanup(shutil.rmtree, self.root, ignore_errors=True)

    def _race(self, writer):
        target = self.root / "state.json"
        first_in = threading.Event()
        release = threading.Event()
        real_fdopen = os.fdopen
        errors: list[BaseException] = []

        def slow_fdopen(fd, *args, **kwargs):
            fh = real_fdopen(fd, *args, **kwargs)
            if threading.current_thread().name == "first":
                first_in.set()
                release.wait(2)
            return fh

        def run(payload):
            try:
                writer(target, payload)
            except BaseException as exc:  # noqa: BLE001 - recorded for the assert
                errors.append(exc)

        with mock.patch.object(secure_io.os, "fdopen", slow_fdopen):
            a = threading.Thread(target=run, args=("A",), name="first")
            a.start()
            self.assertTrue(first_in.wait(2))
            b = threading.Thread(target=run, args=("B",), name="second")
            b.start()
            b.join(0.3)
            release.set()
            a.join(3)
            b.join(3)
        self.assertEqual(errors, [], "both writers must succeed")
        self.assertEqual(target.read_text(), "B", "the later write wins")
        self.assertEqual([p.name for p in self.root.iterdir()], ["state.json"])

    def test_replace_bytes(self):
        self._race(lambda p, s: secure_io.replace_bytes(p, s.encode(), fsync=False))

    def test_replace_secret_text(self):
        self._race(lambda p, s: secure_io.replace_secret_text(p, s))


if __name__ == "__main__":
    unittest.main()
