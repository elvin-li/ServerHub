"""L35 (L26 leftover): catalog_remote state.json read-modify-write is serialised.

``check_updates`` loads state.json after the manifest fetch and saves it at
the end, and ``restore_builtin`` does the same: with no lock two admin actions
in flight interleaved and the last writer won.  A lost entry dropped the
remembered elevated-access ``warnings`` the install dialog shows, and a restore
during a check came back as a version row with no file behind it.

Fetches are the shared fake from tests.test_catalog_remote: no network.
"""
from __future__ import annotations

import threading
import unittest
from unittest.mock import patch

from hub import catalog_remote
from tests.test_catalog_remote import (
    INDEX_URL,
    SECOND_TEMPLATE,
    VALID_TEMPLATE,
    RemoteCatalogCase,
    entry,
)

INDEX2 = "https://catalog.example.com/dir/second-index.json"


class ConcurrentStateWrites(RemoteCatalogCase, unittest.TestCase):
    def _gate_fetch(self, gate_urls, wait):
        """Wrap the fake fetch so a call for one of *gate_urls* runs *wait()* first."""
        inner = catalog_remote._fetch

        def gated(url, max_bytes):
            if url in gate_urls:
                wait()
            return inner(url, max_bytes)

        p = patch.object(catalog_remote, "_fetch", gated)
        p.start()
        self.addCleanup(p.stop)

    def _run(self, *targets):
        errors = []

        def wrap(fn):
            def run():
                try:
                    fn()
                except BaseException as e:  # noqa: BLE001 - reported below
                    errors.append(e)
            return run

        threads = [threading.Thread(target=wrap(t), daemon=True) for t in targets]
        for t in threads:
            t.start()
        for t in threads:
            t.join(10)
        self.assertFalse([t for t in threads if t.is_alive()], "a sync never finished")
        self.assertEqual(errors, [])

    def test_two_checks_in_flight_keep_both_templates(self):
        self.serve_manifest([entry("demo", VALID_TEMPLATE)])
        self.serve_template("demo", VALID_TEMPLATE)
        self.responses[INDEX2] = (
            '{"version": 1, "templates": [%s]}'
            % __import__("json").dumps(entry("second", SECOND_TEMPLATE))
        ).encode()
        self.serve_template("second", SECOND_TEMPLATE)
        # Both manifest fetches meet here, so without a lock both load the
        # empty state before either saves.  With the lock the first waits out
        # the timeout alone, and the second finds the barrier broken.
        barrier = threading.Barrier(2, timeout=1.0)

        def meet():
            try:
                barrier.wait()
            except threading.BrokenBarrierError:
                pass

        self._gate_fetch({INDEX_URL, INDEX2}, meet)
        self._run(
            lambda: catalog_remote.check_updates(url=INDEX_URL, operator="a"),
            lambda: catalog_remote.check_updates(url=INDEX2, operator="b"),
        )
        self.assertEqual(sorted(catalog_remote.remote_versions()), ["demo", "second"])

    def test_restore_during_a_check_is_not_undone(self):
        self.serve_manifest([entry("demo", VALID_TEMPLATE)])
        self.serve_template("demo", VALID_TEMPLATE)
        self.sync()
        self.assertIn("demo", catalog_remote.remote_versions())
        # The next check lists demo (unchanged) and a new template; the
        # restore of demo arrives while the new template is being fetched.
        self.serve_manifest([entry("demo", VALID_TEMPLATE), entry("second", SECOND_TEMPLATE)])
        self.serve_template("second", SECOND_TEMPLATE)
        in_fetch = threading.Event()
        restored = threading.Event()

        def hold():
            in_fetch.set()
            restored.wait(1.0)

        self._gate_fetch({"https://catalog.example.com/dir/second.yml"}, hold)

        def restore():
            in_fetch.wait(5)
            try:
                catalog_remote.restore_builtin("demo", operator="b")
            finally:
                restored.set()

        self._run(self.sync, restore)
        self.assertFalse((self.remote_dir / "demo.yml").exists())
        self.assertEqual(sorted(catalog_remote.remote_versions()), ["second"])


if __name__ == "__main__":
    unittest.main()
