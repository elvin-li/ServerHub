"""rsync jobs refuse a source/destination on a volume that is not mounted.

An ejected disk can leave its ``/Volumes/<name>`` directory behind on the boot
volume.  The old guard only asked ``exists()``: an empty leftover source with
``--delete`` emptied the backup, and a leftover destination put the backup on
the internal disk.  rsync itself is stubbed; temp dirs only.
"""
from __future__ import annotations

import shutil
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from hub import rsync_svc

RSYNC3 = {
    "available": True, "path": "/opt/homebrew/bin/rsync",
    "variant": "rsync3", "version": "3.4.1",
    "supports": {"itemize": True, "progress2": True, "compress": True, "bwlimit": True},
}


class UnmountedVolumes(unittest.TestCase):
    def setUp(self):
        root = Path(tempfile.mkdtemp(prefix="serverhub-rsync-vol-")).resolve()
        self.addCleanup(shutil.rmtree, root, ignore_errors=True)
        self.volumes = root / "Volumes"
        self.volumes.mkdir()
        self.mounted: set[str] = set()
        for patch in (
            mock.patch.object(rsync_svc, "_VOLUMES_ROOT", str(self.volumes)),
            mock.patch.object(rsync_svc.os.path, "ismount", lambda p: str(p) in self.mounted),
            mock.patch.object(rsync_svc, "binary_info", lambda force=False: RSYNC3),
            mock.patch.object(rsync_svc, "_write_run_log", lambda *a, **k: None),
        ):
            patch.start()
            self.addCleanup(patch.stop)
        self.ran = []

        def watchdog(argv, *, timeout, log, env=None, cwd=None):
            self.ran.append(argv)
            return 0

        p = mock.patch.object(rsync_svc, "run_watchdog", watchdog)
        p.start()
        self.addCleanup(p.stop)

    def _run(self, **params):
        log: list = []
        rc = rsync_svc.run_job(dict({"direction": "push"}, **params), log=log, job_id="t")
        return rc, log

    def test_leftover_empty_source_with_delete_is_refused(self):
        src = self.volumes / "Photos"
        src.mkdir()  # left behind by an unclean eject
        rc, log = self._run(src=str(src) + "/", dest="nas@host:/backup/photos", delete=True)
        self.assertEqual(rc, -1)
        self.assertEqual(self.ran, [], "rsync --delete must not run against an empty leftover")
        self.assertTrue(any("not mounted" in ln for ln in log), log)

    def test_leftover_destination_is_refused(self):
        dest = self.volumes / "Backup"
        dest.mkdir()
        src = self.volumes.parent / "data"
        src.mkdir()
        (src / "a").write_text("a")
        rc, _log = self._run(src=str(src), dest=str(dest / "data"))
        self.assertEqual(rc, -1)
        self.assertEqual(self.ran, [])

    def test_empty_local_source_with_delete_is_refused_even_off_volumes(self):
        src = self.volumes.parent / "empty"
        src.mkdir()
        rc, log = self._run(src=str(src), dest="nas@host:/b", delete=True)
        self.assertEqual(rc, -1)
        self.assertTrue(any("empty" in ln for ln in log))

    def test_mounted_volume_runs(self):
        src = self.volumes / "Photos"
        src.mkdir()
        (src / "img.jpg").write_bytes(b"x")
        self.mounted.add(str(src))
        rc, _log = self._run(src=str(src) + "/", dest="nas@host:/backup", delete=True)
        self.assertEqual(rc, 0)
        self.assertEqual(len(self.ran), 1)

    def test_empty_source_without_delete_still_runs(self):
        src = self.volumes.parent / "empty"
        src.mkdir()
        rc, _log = self._run(src=str(src), dest="nas@host:/b")
        self.assertEqual(rc, 0)


if __name__ == "__main__":
    unittest.main()
