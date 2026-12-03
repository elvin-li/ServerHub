"""wg-quick and wireguard-go are found under either Homebrew prefix.

Homebrew installs to /opt/homebrew on Apple silicon and /usr/local on Intel.
WG_QUICK and WIREGUARD_GO used to name /opt/homebrew/bin only, so on an Intel
Mac the page reported WireGuard as not installed and tunnel up/down and the
boot job ran a file that does not exist.  deploy/repair-wireguard.sh already
probed both prefixes; the panel now does too.
"""
from __future__ import annotations

import unittest
from pathlib import Path
from unittest.mock import patch

from hub import wireguard_svc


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


if __name__ == "__main__":
    unittest.main()
