"""L26: two installs of DIFFERENT templates at once must not pick the same host port.

Before: ``install_template`` read the ports claimed by installed stacks once,
before either install had written its compose file, so two app-store installs
whose templates both default to 3001 each resolved 3001.  The second
``compose up`` then failed on "port is already allocated" and rolled back an
install the panel could have moved to 3002.
"""
from __future__ import annotations

import threading
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from hub import catalog

TEMPLATE = """---
name: {name}
desc: test fixture
vars:
  - name: HOST_PORT
    default: "3001"
---
services:
  app:
    image: example/{name}
    ports:
      - "{{{{HOST_PORT}}}}:3001"
"""


class ConcurrentDifferentTemplateInstallTests(unittest.TestCase):
    def setUp(self):
        self._tmp = TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        root = Path(self._tmp.name)
        self.templates = root / "templates"
        self.templates.mkdir()
        for name in ("alpha", "beta"):
            (self.templates / f"{name}.yml").write_text(TEMPLATE.format(name=name))
        self.services = root / "services"
        self.services.mkdir()
        for target, attr, value in (
            (catalog, "TEMPLATES", self.templates),
            (catalog, "SERVICES_ROOT", self.services),
            (catalog, "DOCKER", ""),
            (catalog, "_register_stack", lambda *a, **k: None),
            (catalog, "_port_is_bound", lambda port: False),
            (catalog.catalog_remote, "remote_template_path", lambda tid: None),
            (catalog.shutil, "which", lambda name, *a, **k: None),
        ):
            p = patch.object(target, attr, value)
            p.start()
            self.addCleanup(p.stop)

    def test_two_different_templates_get_different_ports(self):
        # Both installs meet here after resolving their ports and before either
        # writes its compose file: the window the old code raced in.
        barrier = threading.Barrier(2, timeout=5)
        real_render = catalog.render_template

        def render(body, values):
            try:
                barrier.wait()
            except threading.BrokenBarrierError:
                pass
            return real_render(body, values)

        results: dict[str, object] = {}

        def run(tid):
            try:
                results[tid] = catalog.install_template(tid, {})
            except BaseException as exc:  # noqa: BLE001 - reported below
                results[tid] = exc

        with patch.object(catalog, "render_template", side_effect=render):
            threads = [threading.Thread(target=run, args=(t,)) for t in ("alpha", "beta")]
            for t in threads:
                t.start()
            for t in threads:
                t.join(10)

        ports = []
        for tid in ("alpha", "beta"):
            result = results[tid]
            self.assertIsInstance(result, dict, f"{tid}: {result!r}")
            ports.append(result["variables"]["HOST_PORT"])
            self.assertTrue((self.services / tid / "docker-compose.yml").is_file())
        self.assertEqual(sorted(ports), ["3001", "3002"])
        self.assertEqual(catalog._pending_port_claims, {}, "claims must be released")

    def test_claims_are_released_after_a_failed_install(self):
        def boom(body, values):
            raise RuntimeError("render failed")

        with patch.object(catalog, "render_template", side_effect=boom):
            with self.assertRaises(RuntimeError):
                catalog.install_template("alpha", {})
        self.assertEqual(catalog._pending_port_claims, {})
        result = catalog.install_template("beta", {})
        self.assertEqual(result["variables"]["HOST_PORT"], "3001")


if __name__ == "__main__":
    unittest.main()
