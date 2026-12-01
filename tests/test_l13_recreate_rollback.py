"""Recreating a container without compose must be able to go back.

``_recreate_simple`` ran ``docker stop`` + ``docker rm`` and only then
``docker run``.  When the run failed (a port taken meanwhile, a bad flag the
inspect round-trip produced, a new image that will not start) the original
container was already deleted: the operator was left with no container at
all.  It now renames the old container aside, and on a failed run removes the
half-created one, renames the original back and starts it.
"""
from __future__ import annotations

import json
import unittest
from unittest import mock

from hub import containers_svc

INSPECT = json.dumps({
    "HostConfig": {"RestartPolicy": {"Name": "no"}, "NetworkMode": "bridge",
                   "PortBindings": {}, "Binds": []},
    "Config": {"Env": [], "Cmd": None, "Image": "nginx:latest"},
})


class RecreateRollbackTests(unittest.TestCase):
    def _run(self, run_rc: int):
        calls: list[list[str]] = []

        def fake(argv, **kwargs):
            calls.append(list(argv[1:]))
            if argv[1] == "run":
                return run_rc, "" if run_rc == 0 else "port is already allocated"
            return 0, ""

        job = {"log": []}
        with mock.patch.object(containers_svc, "docker", return_value=(0, INSPECT, "")), \
             mock.patch.object(containers_svc, "run_capped", side_effect=fake), \
             mock.patch.object(containers_svc, "_job_epoch", return_value=7):
            ok = containers_svc._recreate_simple("web", "nginx:latest", job, {})
        return ok, calls, job

    def test_failed_run_restores_the_original_container(self):
        ok, calls, job = self._run(run_rc=125)
        self.assertFalse(ok)
        verbs = [c[0] for c in calls]
        self.assertNotIn(["rm", "web"], calls, "the original was deleted before the run")
        self.assertIn(["rename", "web", "web-serverhub-old-7"], calls)
        self.assertIn(["rename", "web-serverhub-old-7", "web"], calls)
        self.assertEqual(calls[-1], ["start", "web"])
        self.assertLess(verbs.index("run"), len(verbs) - 1)
        self.assertTrue(any("rolled back" in line for line in job["log"]))

    def test_successful_run_removes_the_renamed_original(self):
        ok, calls, _ = self._run(run_rc=0)
        self.assertTrue(ok)
        self.assertIn(["rename", "web", "web-serverhub-old-7"], calls)
        self.assertEqual(calls[-1], ["rm", "web-serverhub-old-7"])


if __name__ == "__main__":
    unittest.main()
