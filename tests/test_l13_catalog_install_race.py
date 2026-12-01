"""A catalog install that loses the create race must not roll back the winner.

Two installs of the same template run at once (double-click, two tabs): both
see no ``~/Services/<id>/docker-compose.yml`` and both decide the directory is
theirs.  The second one's O_EXCL create then fails and it raised
``catalog.already_installed`` from inside the rollback ``try`` -- whose handler
``rmtree``'d ``~/Services/<id>/`` and unregistered the stack, deleting the
install that had just succeeded.
"""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from unittest import mock

from fastapi import HTTPException

from hub import catalog, secure_io

from tests.test_catalog_rollback import TEMPLATE


class InstallRaceTest(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        tmp = Path(self._tmp.name)
        self.services = tmp / "Services"
        self.services.mkdir()
        templates = tmp / "templates"
        templates.mkdir()
        self.tid = "rollback-fixture"
        (templates / f"{self.tid}.yml").write_text(TEMPLATE)
        docker = tmp / "docker"
        docker.write_text("#!/bin/sh\nexit 0\n")
        docker.chmod(0o755)
        self.registered = [{"id": self.tid, "path": str(self.services / self.tid)}]
        patches = [
            mock.patch.object(catalog, "SERVICES_ROOT", self.services),
            mock.patch.object(catalog, "TEMPLATES", templates),
            mock.patch.object(catalog, "DOCKER", str(docker)),
            mock.patch.object(catalog, "_register_stack", lambda *a: None),
            mock.patch.object(
                catalog, "_unregister_stack",
                lambda tid, dest=None: self.registered.clear(),
            ),
            mock.patch.object(catalog, "_port_is_bound", lambda port: False),
            mock.patch.object(catalog, "run_capped", return_value=(0, "ok")),
        ]
        for p in patches:
            p.start()
            self.addCleanup(p.stop)

    def test_loser_keeps_the_winners_files_and_registration(self):
        dest_dir = self.services / self.tid
        real_create = secure_io.create_secret_text

        def winner_lands_first(path, content, *args, **kwargs):
            p = Path(path)
            if p.name == "docker-compose.yml" and not p.exists():
                # The other request wins between our exists() check and create.
                real_create(p, "services: {winner: {image: x}}\n")
                (p.parent / "data").mkdir(exist_ok=True)
                (p.parent / "data" / "db").write_text("winner data")
            return real_create(path, content, *args, **kwargs)

        with mock.patch.object(
            catalog.secure_io, "create_secret_text", side_effect=winner_lands_first,
        ):
            with self.assertRaises(HTTPException) as ctx:
                catalog.install_template(self.tid, {})
        self.assertEqual(ctx.exception.detail["code"], "catalog.already_installed")
        self.assertTrue((dest_dir / "docker-compose.yml").is_file())
        self.assertIn("winner", (dest_dir / "docker-compose.yml").read_text())
        self.assertEqual((dest_dir / "data" / "db").read_text(), "winner data")
        self.assertTrue(self.registered, "the winner's stack row was unregistered")


if __name__ == "__main__":
    unittest.main()
