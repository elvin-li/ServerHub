"""Two compose validations in the same folder must not share one temp file.

``validate_compose_text`` used to name its check file ``.compose-check.<pid>.yml``.
Every request runs in the one panel process, so two validations in the same
working directory (two ``create_stack`` calls always validate in ``~/Services``)
wrote, checked and unlinked the *same* path: one request could validate the
other's content, or find its file already deleted and report a valid stack as
invalid.  The name now carries a random suffix per call.
"""
from __future__ import annotations

import shutil
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

from hub import compose_svc

GOOD = "services:\n  good:\n    image: nginx:alpine\n"
BAD = "services:\n  bad:\n    image: nginx:alpine\n"


class ConcurrentValidateTests(unittest.TestCase):
    def setUp(self):
        self.work = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.work, True)

    def test_each_call_checks_its_own_content(self):
        # Both calls reach the CLI before either finishes, as two
        # overlapping requests would.
        barrier = threading.Barrier(2, timeout=5)
        seen_paths: list[str] = []

        def fake_run(argv, **kwargs):
            path = Path(argv[argv.index("-f") + 1])
            seen_paths.append(str(path))
            try:
                barrier.wait()
            except threading.BrokenBarrierError:
                pass
            try:
                text = path.read_text()
            except OSError:
                return 1, "no such file"
            barrier_after.wait()
            return (0, "") if "good" in text else (1, "bad content")

        barrier_after = threading.Barrier(2, timeout=5)
        results: dict[str, dict] = {}

        def call(label, content):
            results[label] = compose_svc.validate_compose_text(content, cwd=str(self.work))

        with mock.patch.object(compose_svc, "run_capped", side_effect=fake_run), \
             mock.patch.object(compose_svc, "engine_up", return_value=True):
            threads = [
                threading.Thread(target=call, args=("good", GOOD)),
                threading.Thread(target=call, args=("bad", BAD)),
            ]
            for t in threads:
                t.start()
            for t in threads:
                t.join(10)

        self.assertTrue(results["good"]["ok"], results)
        self.assertFalse(results["bad"]["ok"], results)
        self.assertEqual(len(set(seen_paths)), 2, seen_paths)
        self.assertEqual(list(self.work.glob(".compose-check.*")), [])

    def test_the_temp_name_is_not_the_bare_pid(self):
        seen: list[str] = []

        def fake_run(argv, **kwargs):
            seen.append(Path(argv[argv.index("-f") + 1]).name)
            return 0, ""

        with mock.patch.object(compose_svc, "run_capped", side_effect=fake_run):
            compose_svc.validate_compose_text(GOOD, cwd=str(self.work))
            compose_svc.validate_compose_text(GOOD, cwd=str(self.work))
        self.assertEqual(len(seen), 2)
        self.assertNotEqual(seen[0], seen[1])
        for name in seen:
            self.assertTrue(name.startswith(".compose-check.") and name.endswith(".yml"), name)


if __name__ == "__main__":
    unittest.main()
