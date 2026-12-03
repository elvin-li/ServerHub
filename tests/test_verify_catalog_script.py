"""deploy/verify-catalog.py reports a package whose `brew info` fails to answer.

A timeout, a spawn failure or non-JSON output used to escape as a traceback, so
the run died on the first bad package and lost every verdict after it.  `brew`
is a fake executable here: nothing reaches Homebrew or the network.
"""
from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

BASE = Path(__file__).resolve().parent.parent

_FAKE_BREW = """#!/bin/bash
# argv: info --cask|--formula --json=v2 <token>
token="$4"
case "$token" in
  hangs) sleep 30 ;;
  garbage) echo 'Warning: not json at all' ;;
  list) echo '[1, 2]' ;;
  missing) echo "Error: No available formula with the name \\"missing\\"" >&2; exit 1 ;;
  needsroot) echo '{"casks":[{"artifacts":[{"pkg":["x.pkg"]}]}]}' ;;
  *) echo '{"formulae":[{}]}' ;;
esac
"""


def load_module():
    spec = importlib.util.spec_from_file_location(
        "verify_catalog_under_test", BASE / "deploy" / "verify-catalog.py"
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class VerifyCatalogTests(unittest.TestCase):
    def setUp(self):
        root = Path(tempfile.mkdtemp(prefix="serverhub-verify-catalog-"))
        self.addCleanup(shutil.rmtree, root, ignore_errors=True)
        self.brew = root / "brew"
        self.brew.write_text(_FAKE_BREW)
        self.brew.chmod(0o755)
        self.module = load_module()
        self.module.BREW = str(self.brew)
        self.module.quiet = True

    def run_main(self, apps, timeout=None):
        if timeout is not None:
            self.module.BREW_TIMEOUT = timeout
        err = io.StringIO()
        with mock.patch.object(self.module, "NATIVE_APPS", apps), \
                contextlib.redirect_stderr(err), contextlib.redirect_stdout(io.StringIO()):
            rc = self.module.main()
        return rc, err.getvalue()

    @staticmethod
    def formula(app_id, token):
        return {"id": app_id, "method": "brew_formula", "package": token}

    def test_a_brew_timeout_is_reported_per_package_and_the_rest_still_run(self):
        rc, err = self.run_main(
            [self.formula("slow", "hangs"), self.formula("missing-one", "missing")],
            timeout=1,
        )
        self.assertEqual(rc, 1)
        self.assertIn("slow -> formula hangs: brew info timed out after 1s", err)
        self.assertIn("missing-one -> formula missing:", err,
                      "the package after the hung one must still be checked")
        self.assertNotIn("Traceback", err)

    def test_non_json_output_fails_that_package_only(self):
        rc, err = self.run_main([
            {"id": "c", "method": "brew_cask", "package": "garbage"},
            self.formula("ok-one", "fine"),
        ])
        self.assertEqual(rc, 1)
        self.assertIn("c -> cask garbage: brew info printed output that is not JSON", err)
        self.assertNotIn("ok-one", err)

    def test_unexpected_json_shape_fails_that_package(self):
        rc, err = self.run_main([{"id": "l", "method": "brew_cask", "package": "list"}])
        self.assertEqual(rc, 1)
        self.assertIn("unexpected JSON", err)

    def test_an_unspawnable_brew_is_reported_not_raised(self):
        self.module.BREW = str(self.brew)  # exists as a file ...
        self.brew.chmod(0o644)  # ... but cannot be executed
        rc, err = self.run_main([self.formula("a", "fine")])
        self.assertEqual(rc, 1)
        self.assertIn("could not run brew", err)

    def test_all_good_exits_zero_and_a_root_cask_is_only_noted(self):
        rc, err = self.run_main([
            self.formula("a", "fine"),
            {"id": "r", "method": "brew_cask", "package": "needsroot"},
        ])
        self.assertEqual(rc, 0, err)

    def test_package_tokens_are_unchanged(self):
        tokens = self.module.package_tokens
        self.assertEqual(tokens({"method": "brew_multi", "packages": ["a", "b"]}),
                         [("formula", "a"), ("formula", "b")])
        self.assertEqual(tokens({"method": "brew_cask", "package": "x"}), [("cask", "x")])
        self.assertEqual(tokens({"method": "manual"}), [])


if __name__ == "__main__":
    unittest.main()
