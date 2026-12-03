"""wg-quick and wireguard-go are found under either Homebrew prefix.

Homebrew installs to /opt/homebrew on Apple silicon and /usr/local on Intel.
WG_QUICK and WIREGUARD_GO used to name /opt/homebrew/bin only, so on an Intel
Mac the page reported WireGuard as not installed and tunnel up/down and the
boot job ran a file that does not exist.  deploy/repair-wireguard.sh already
probed both prefixes; the panel now does too.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import textwrap
import unittest
from pathlib import Path
from unittest.mock import patch

from hub import wireguard_svc

BASE = Path(__file__).resolve().parent.parent


def _installed(*paths: str):
    present = set(paths)

    def exists(self: Path) -> bool:
        return str(self) in present

    return patch.object(Path, "exists", exists)


class BrewPrefixTests(unittest.TestCase):
    def test_apple_silicon_prefix(self):
        with _installed("/opt/homebrew/bin/wg-quick", "/opt/homebrew/bin/wireguard-go"):
            self.assertEqual(wireguard_svc._brew_bin("wg-quick"), "/opt/homebrew/bin/wg-quick")
            self.assertEqual(wireguard_svc._brew_bin("wireguard-go"), "/opt/homebrew/bin/wireguard-go")

    def test_intel_prefix(self):
        with _installed("/usr/local/bin/wg-quick", "/usr/local/bin/wireguard-go"):
            self.assertEqual(wireguard_svc._brew_bin("wg-quick"), "/usr/local/bin/wg-quick")
            self.assertEqual(wireguard_svc._brew_bin("wireguard-go"), "/usr/local/bin/wireguard-go")

    def test_both_prefixes_prefer_apple_silicon(self):
        with _installed("/opt/homebrew/bin/wg-quick", "/usr/local/bin/wg-quick"):
            self.assertEqual(wireguard_svc._brew_bin("wg-quick"), "/opt/homebrew/bin/wg-quick")

    def test_neither_installed_keeps_the_apple_silicon_path(self):
        with _installed():
            self.assertEqual(wireguard_svc._brew_bin("wg-quick"), "/opt/homebrew/bin/wg-quick")
            self.assertEqual(wireguard_svc._brew_bin("wireguard-go"), "/opt/homebrew/bin/wireguard-go")

    def test_an_unreadable_prefix_falls_through_to_the_next(self):
        def exists(self: Path) -> bool:
            if str(self).startswith("/opt/homebrew/"):
                raise OSError(5, "Input/output error")
            return str(self) == "/usr/local/bin/wg-quick"

        with patch.object(Path, "exists", exists):
            self.assertEqual(wireguard_svc._brew_bin("wg-quick"), "/usr/local/bin/wg-quick")

    def test_the_module_constants_use_the_probe(self):
        self.assertIn(wireguard_svc.WG_QUICK, ("/opt/homebrew/bin/wg-quick", "/usr/local/bin/wg-quick"))
        self.assertIn(wireguard_svc.WIREGUARD_GO,
                      ("/opt/homebrew/bin/wireguard-go", "/usr/local/bin/wireguard-go"))


_IMPORT_PROBE = textwrap.dedent("""
    import json, sys
    from pathlib import Path
    present = set(json.loads(sys.argv[1]))
    real_exists = Path.exists
    def exists(self):
        s = str(self)
        if s.startswith(("/opt/homebrew/bin/", "/usr/local/bin/")):
            return s in present
        return real_exists(self)
    Path.exists = exists
    import hub.paths
    hub.paths._is_root_owned = lambda path: sys.argv[2] == "pinned"
    hub.paths.PINNED_BIN_DIR = Path("/nonexistent-pinned") if sys.argv[2] != "pinned" else Path(sys.argv[3])
    from hub import wireguard_svc
    print(json.dumps(wireguard_svc.WG))
""")


class WgBinaryPrefixTests(unittest.TestCase):
    """WG is bound at import, so each case imports the module in a fresh interpreter."""

    def _wg(self, present, pinned=None):
        args = [sys.executable, "-B", "-c", _IMPORT_PROBE, json.dumps(present),
                "pinned" if pinned else "none", pinned or ""]
        proc = subprocess.run(args, cwd=BASE, capture_output=True, text=True, timeout=60,
                              env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"})
        self.assertEqual(proc.returncode, 0, proc.stderr)
        return json.loads(proc.stdout.strip().splitlines()[-1])

    def test_wg_falls_back_to_the_apple_silicon_prefix(self):
        self.assertEqual(self._wg(["/opt/homebrew/bin/wg"]), "/opt/homebrew/bin/wg")

    def test_wg_falls_back_to_the_intel_prefix(self):
        self.assertEqual(self._wg(["/usr/local/bin/wg"]), "/usr/local/bin/wg")

    def test_wg_prefers_apple_silicon_when_both_exist(self):
        self.assertEqual(
            self._wg(["/opt/homebrew/bin/wg", "/usr/local/bin/wg"]), "/opt/homebrew/bin/wg"
        )

    def test_wg_keeps_the_apple_silicon_path_when_neither_exists(self):
        self.assertEqual(self._wg([]), "/opt/homebrew/bin/wg")

    def test_a_pinned_root_owned_wg_still_wins(self):
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            wg = Path(tmp) / "wg"
            wg.write_text("#!/bin/sh\n")
            wg.chmod(0o755)
            self.assertEqual(self._wg(["/usr/local/bin/wg"], pinned=tmp), str(wg))


if __name__ == "__main__":
    unittest.main()
