"""Backup rotation and restore hints keep each job's artefacts apart.

pg target ids may contain ``_``, so ``teslamate`` and ``teslamate_old`` are two
valid targets.  The rotation glob ``teslamate_*.sql.bak`` also matches every
``teslamate_old_<stamp>.sql.bak``, and a name sort ranks those (``o`` > ``2``)
above the real stamps -- so a successful dump of ``teslamate`` deleted its own
fresh file and kept the other target's.  The same overlap sent the restore hint
for a ``teslamate_old`` dump to the ``teslamate`` database, with ``--clean``.

Every subprocess is faked; only per-test temp directories are written.
"""
from __future__ import annotations

import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from hub import backups  # noqa: E402


class _Root(unittest.TestCase):
    def setUp(self):
        root = Path(tempfile.mkdtemp(prefix="serverhub-prune-lanes-"))
        self.addCleanup(shutil.rmtree, root, ignore_errors=True)
        self.root = root
        patch = mock.patch.object(backups, "BACKUP_ROOT", root)
        patch.start()
        self.addCleanup(patch.stop)

    def touch(self, name: str) -> Path:
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(b"x")
        return path


class PruneStaysInItsLane(_Root):
    def test_prefix_sharing_target_does_not_evict_the_newest_dump(self):
        for day in range(1, 4):
            self.touch(f"teslamate_old_202601{day:02d}_000000.sql.bak")
        newest = self.touch("teslamate_20261201_120000.sql.bak")
        older = self.touch("teslamate_20261130_120000.sql.bak")
        backups._prune("teslamate_*.sql.bak", retain=1)
        self.assertTrue(newest.exists(), "the fresh dump must survive its own rotation")
        self.assertFalse(older.exists())
        self.assertEqual(
            len(list(self.root.glob("teslamate_old_*.sql.bak"))), 3,
            "another target's artefacts are not this job's to prune",
        )

    def test_hand_named_copy_is_neither_pruned_nor_counted(self):
        manual = self.touch("configs_before_upgrade.tgz")
        for stamp in ("20260101_000001", "20260101_000002", "20260101_000003"):
            self.touch(f"configs_{stamp}.tgz")
        backups._prune("configs_*.tgz", retain=2)
        self.assertTrue(manual.exists(), "a hand-named file is not a rotated artefact")
        self.assertEqual(
            sorted(p.name for p in self.root.glob("configs_2*.tgz")),
            ["configs_20260101_000002.tgz", "configs_20260101_000003.tgz"],
        )

    def test_collision_suffixes_rank_after_their_base_and_numerically(self):
        base = "configs_20260101_000000"
        for name in (f"{base}.tgz", f"{base}-2.tgz", f"{base}-10.tgz"):
            self.touch(name)
        backups._prune("configs_*.tgz", retain=1)
        self.assertEqual([p.name for p in self.root.glob("configs_*.tgz")],
                         [f"{base}-10.tgz"])

    def test_stack_archive_rotation_still_works_in_its_directory(self):
        for day in range(1, 5):
            self.touch(f"appdata/photoprism/photoprism_2026010{day}_000000.tgz")
        backups._prune("appdata/photoprism/photoprism_*.tgz", retain=2)
        self.assertEqual(
            sorted(p.name for p in (self.root / "appdata" / "photoprism").iterdir()),
            ["photoprism_20260103_000000.tgz", "photoprism_20260104_000000.tgz"],
        )


class RestoreHintPicksTheRightTarget(unittest.TestCase):
    def setUp(self):
        config = {"backups": {"postgres": [
            {"id": "teslamate", "db": "teslamate"},
            {"id": "teslamate_old", "db": "legacy", "user": "legacy"},
        ]}}
        patch = mock.patch.object(backups, "cfg", lambda: config)
        patch.start()
        self.addCleanup(patch.stop)

    def test_longer_id_wins_over_its_prefix(self):
        hint = backups.restore_hint("teslamate_old_20260101_000000.sql.bak")
        self.assertIn("-d legacy", hint)
        self.assertIn("-U legacy", hint)

    def test_shorter_id_still_matches_its_own_dump(self):
        hint = backups.restore_hint("teslamate_20260101_000000.sql.bak")
        self.assertIn("-d teslamate", hint)


if __name__ == "__main__":
    unittest.main()
