"""Immich's container checks read the shared ``docker ps -a`` listing.

``immich_svc.run_checks`` asked ``docker ps -a --filter name=^X$`` once for
immich_server and once for immich_redis.  ``discovery.container_states`` answers
both from the one listing that the status build, bookmarks and the container
page share: the cached copy while it is fresh, else one refresh.  Without it
(engine down per the listing, or the test bootstrap's flag) the filtered
spawns run as before, and the answer is the same either way.
"""
from __future__ import annotations

import os
import sys
import unittest
from pathlib import Path
from unittest import mock

BASE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE))

from hub import immich_svc  # noqa: E402
from hub.discovery import containers as discovery  # noqa: E402

LISTING = "\n".join([
    "immich_server\trunning\tUp 3 hours (healthy)\tghcr.io/immich-app/immich-server:v2\timmich",
    "immich_redis\texited\tExited (0) 5 minutes ago\tdocker.io/valkey/valkey:8\timmich",
    "web\trunning\tUp 1 hour (unhealthy)\tnginx:1\t",
])
ROWS = {
    "immich_server": ("running", "Up 3 hours (healthy)"),
    "immich_redis": ("exited", "Exited (0) 5 minutes ago"),
    "web": ("running", "Up 1 hour (unhealthy)"),
}


class _Shared(unittest.TestCase):
    def setUp(self):
        self.enterContext(mock.patch.dict(os.environ))
        os.environ.pop("SERVERHUB_NO_SHARED_CONTAINER_STATES", None)
        discovery.invalidate_containers()
        self.addCleanup(discovery.invalidate_containers)
        self.docker_calls = []

    def _docker(self, listing=LISTING, rc=0, hidden=()):
        """Stub discovery's ``docker ps -a`` for the rest of the test."""
        def sh(cmd, *args, **kwargs):
            self.docker_calls.append(list(cmd))
            return rc, listing, "" if rc == 0 else "Cannot connect to the Docker daemon"

        def override(name):
            return {"hide": True} if name in hidden else {}

        self.enterContext(mock.patch.object(discovery, "sh", side_effect=sh))
        self.enterContext(mock.patch.object(discovery, "override", side_effect=override))
        self.enterContext(mock.patch.object(discovery, "note_engine_up"))


class SharedListingTests(_Shared):
    def test_every_container_is_listed_hidden_ones_included(self):
        self._docker(hidden=("immich_redis",))
        items, up = discovery.discover_containers(force=True)
        self.assertTrue(up)
        self.assertNotIn("immich_redis", [item["id"] for item in items])
        self.assertEqual(dict(discovery.container_states()), ROWS)
        self.assertEqual(len(self.docker_calls), 1)  # the fresh listing was reused

    def test_no_listing_yet_costs_one_docker_ps(self):
        self._docker()
        self.assertEqual(dict(discovery.container_states()), ROWS)
        self.assertEqual(len(self.docker_calls), 1)

    def test_a_stale_listing_is_refreshed(self):
        self._docker()
        discovery.discover_containers(force=True)
        with mock.patch.object(discovery, "_TTL", 0.0):
            self.assertEqual(dict(discovery.container_states()), ROWS)
        self.assertEqual(len(self.docker_calls), 2)

    def test_a_listing_that_finds_no_engine_gives_none(self):
        self._docker(listing="", rc=1)
        self.assertIsNone(discovery.container_states())

    def test_invalidate_forgets_the_states(self):
        self._docker()
        discovery.container_states()
        discovery.invalidate_containers()
        with discovery._lock:
            self.assertIsNone(discovery._states["v"])

    def test_the_env_flag_turns_sharing_off_without_docker(self):
        self._docker()
        os.environ["SERVERHUB_NO_SHARED_CONTAINER_STATES"] = "1"
        self.assertIsNone(discovery.container_states())
        self.assertEqual(self.docker_calls, [])

    def test_a_reader_cannot_change_the_shared_listing(self):
        self._docker()
        with self.assertRaises(TypeError):
            discovery.container_states()["immich_server"] = ("exited", "")

    def test_every_name_of_a_container_is_listed(self):
        self._docker(listing="immich_server,legacy/alias\trunning\tUp 2 days\timg\t")
        states = discovery.container_states()
        self.assertEqual(states["immich_server"], ("running", "Up 2 days"))
        self.assertEqual(states["legacy/alias"], ("running", "Up 2 days"))


class SameAnswerTests(unittest.TestCase):
    def test_shared_rows_give_the_filtered_answer(self):
        for name in (*ROWS, "missing"):
            with self.subTest(name=name):
                row = ROWS.get(name)
                filtered = "" if row is None else "\t".join(row)
                with mock.patch.object(immich_svc, "sh", return_value=(0, filtered, "")):
                    spawned = immich_svc._container_state(name)
                with mock.patch.object(immich_svc, "sh", side_effect=AssertionError("spawned")):
                    shared = immich_svc._container_state(name, ROWS)
                self.assertEqual(shared, spawned)

    def test_an_unreadable_listing_falls_back_to_the_spawn(self):
        class Broken:
            def get(self, _name):
                raise RuntimeError("broken")

        with mock.patch.object(immich_svc, "sh", return_value=(0, "running\tUp 1 minute", "")) as sh:
            self.assertEqual(immich_svc._container_state("immich_server", Broken()),
                             (True, "Up 1 minute"))
        sh.assert_called_once()


class RunChecksTests(_Shared):
    def setUp(self):
        super().setUp()
        self.addCleanup(immich_svc.run_checks.invalidate)
        for name, value in (("engine_up", True), ("_http", (None, "stub")),
                            ("port_open", False), ("loaded_labels", frozenset()),
                            ("worker_pid", None)):
            self.enterContext(mock.patch.object(immich_svc, name, return_value=value))
        self.immich_calls = []
        self.enterContext(mock.patch.object(immich_svc, "sh", side_effect=self._sh))

    def _sh(self, cmd, *args, **kwargs):
        self.immich_calls.append(list(cmd))
        return 0, "running\tUp 9 minutes", ""

    def _filtered(self):
        return [cmd for cmd in self.immich_calls if cmd[1:2] == ["ps"]]

    @staticmethod
    def _containers(result):
        return {check["id"]: (check["ok"], check["detail"])
                for check in result["checks"] if check["id"].startswith("immich_ct_")}

    def test_apple_runtime_uses_its_own_listing(self):
        with (
            mock.patch.object(immich_svc, "cfg", return_value={"settings": {"container_engine": "apple"}}),
            mock.patch.object(immich_svc.apple_container, "inventory", return_value=[
                {"name": "immich_server", "state": "running"},
                {"name": "immich_redis", "state": "stopped"},
            ]) as inventory,
            mock.patch.object(immich_svc, "engine_up", side_effect=AssertionError("Docker queried")),
        ):
            result = immich_svc.run_checks(force=True)
        inventory.assert_called_once_with("containers")
        self.assertEqual(self._containers(result), {
            "immich_ct_immich_server": (True, "running"),
            "immich_ct_immich_redis": (False, "stopped"),
        })
        self.assertEqual(self._filtered(), [])

    def test_one_listing_answers_both_containers(self):
        self._docker()
        result = immich_svc.run_checks(force=True)
        self.assertEqual(len(self.docker_calls), 1)
        self.assertEqual(self._filtered(), [])
        self.assertEqual(self._containers(result), {
            "immich_ct_immich_server": (True, "Up 3 hours (healthy)"),
            "immich_ct_immich_redis": (False, "Exited (0) 5 minutes ago"),
        })

    def test_a_fresh_listing_costs_no_spawn_at_all(self):
        self._docker()
        discovery.discover_containers(force=True)
        immich_svc.run_checks(force=True)
        self.assertEqual(len(self.docker_calls), 1)
        self.assertEqual(self._filtered(), [])

    def test_without_the_shared_listing_each_container_is_asked(self):
        os.environ["SERVERHUB_NO_SHARED_CONTAINER_STATES"] = "1"
        result = immich_svc.run_checks(force=True)
        asked = self._filtered()
        self.assertEqual(len(asked), 2)
        self.assertIn("name=^immich_server$", asked[0])
        self.assertIn("name=^immich_redis$", asked[1])
        self.assertEqual(self._containers(result)["immich_ct_immich_server"],
                         (True, "Up 9 minutes"))

    def test_a_listing_that_finds_no_engine_falls_back_to_asking(self):
        self._docker(listing="", rc=1)
        immich_svc.run_checks(force=True)
        self.assertEqual(len(self._filtered()), 2)


if __name__ == "__main__":
    unittest.main()
