"""Immich health on a host with no Docker CLI must not blame OrbStack.

With the container engine set to Docker (the default) and the docker binary
gone from disk -- this host: a dangling /usr/local/bin/docker after OrbStack
was removed, Immich running natively -- ``run_checks`` reported an error
"Container engine: OrbStack is not running / open -a OrbStack".  No Docker
deployment of Immich can exist without the CLI, so the checks now treat the
install as native, the same as the Apple-engine branch does when its
inventory has no Immich containers.  A CLI that is present while the engine is
off still reports the engine error.
"""
from __future__ import annotations

import unittest
from unittest import mock

from hub import immich_svc


class NoDockerCliTests(unittest.TestCase):
    def _run(self, cli_present: bool):
        with (
            mock.patch.object(immich_svc, "cfg", return_value={"settings": {}}),
            mock.patch.object(immich_svc, "engine_up", return_value=False),
            mock.patch.object(immich_svc, "cli_on_disk", return_value=cli_present),
            mock.patch.object(immich_svc, "_http", return_value=(200, "pong")),
            mock.patch.object(immich_svc, "worker_pid", return_value=None),
            mock.patch.object(immich_svc, "port_open", return_value=False),
            mock.patch.object(immich_svc, "loaded_labels", return_value=frozenset()),
        ):
            return {c["id"]: c for c in immich_svc.run_checks(force=True)["checks"]}

    def test_missing_cli_is_a_native_install_not_an_engine_error(self):
        checks = self._run(cli_present=False)
        self.assertNotIn("immich_engine", checks)
        self.assertNotIn("immich_ct_immich_server", checks)
        self.assertIn("local.immich-redis", checks["immich_redis_port"]["fix"])

    def test_cli_present_engine_off_still_reports_the_engine(self):
        checks = self._run(cli_present=True)
        self.assertIn("immich_engine", checks)
        self.assertFalse(checks["immich_engine"]["ok"])


if __name__ == "__main__":
    unittest.main()
