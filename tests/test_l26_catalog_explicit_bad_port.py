"""L26: an explicit install port outside 1-65535 is a coded 400, not a compose file.

Before: ``resolve_port`` turned "abc" into ``0`` and wrote ``"0:3001"`` (docker
then binds a random host port), and wrote ``70000`` verbatim because the bind
probe swallowed its OverflowError; ``compose up`` then failed and rolled the
install back with an untranslatable docker message.
"""
from __future__ import annotations

import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from fastapi import HTTPException

from hub import catalog

TEMPLATE = """---
name: Porty
vars:
  - name: HOST_PORT
    default: "3001"
---
services:
  app:
    image: example/app
    ports:
      - "{{HOST_PORT}}:3001"
"""


class ExplicitBadPortTests(unittest.TestCase):
    def setUp(self):
        self._tmp = TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        root = Path(self._tmp.name)
        self.templates = root / "templates"
        self.templates.mkdir()
        (self.templates / "porty.yml").write_text(TEMPLATE)
        self.services = root / "services"
        self.services.mkdir()
        for target, attr, value in (
            (catalog, "TEMPLATES", self.templates),
            (catalog, "SERVICES_ROOT", self.services),
            (catalog.catalog_remote, "remote_template_path", lambda tid: None),
            (catalog, "_port_is_bound", lambda port: False),
        ):
            p = patch.object(target, attr, value)
            p.start()
            self.addCleanup(p.stop)

    def test_out_of_range_or_junk_ports_are_refused(self):
        for port in ("abc", "0", "-5", "70000", "3001.5"):
            with self.subTest(port=port):
                with self.assertRaises(HTTPException) as caught:
                    catalog.install_template("porty", {"HOST_PORT": port})
                self.assertEqual(caught.exception.status_code, 400)
                self.assertEqual(caught.exception.detail["code"], "catalog.bad_port")
                self.assertFalse((self.services / "porty").exists())
                self.assertEqual(catalog._pending_port_claims, {})


if __name__ == "__main__":
    unittest.main()
