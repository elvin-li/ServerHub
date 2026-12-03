"""wireguard-tools installed through the panel are found without a restart.

``WG`` / ``WG_QUICK`` / ``WIREGUARD_GO`` / ``BASH`` are bound at import.  On an
Intel Mac that installs wireguard-tools from the panel the binaries land under
``/usr/local``, but the constants still named ``/opt/homebrew`` until the next
restart, so the WireGuard page kept answering "not installed".
``refresh_binaries`` (run by ``installation()``, the route guard of every
WireGuard request) resolves a missing, never-overridden path again.
"""
from __future__ import annotations

import unittest
from unittest.mock import patch

from hub import wireguard_svc

ARM = "/opt/homebrew/bin"
INTEL = "/usr/local/bin"


class RefreshBinariesTests(unittest.TestCase):
    def setUp(self):
        # Start every case from "nothing installed" with the module's own defaults.
        names = ("WG", "WG_QUICK", "WIREGUARD_GO", "BASH")
        saved = {n: getattr(wireguard_svc, n) for n in names}
        saved_resolved = dict(wireguard_svc._RESOLVED)

        def restore():
            for n, v in saved.items():
                setattr(wireguard_svc, n, v)
            wireguard_svc._RESOLVED.clear()
            wireguard_svc._RESOLVED.update(saved_resolved)

        self.addCleanup(restore)
        self._set(WG=f"{ARM}/wg", WG_QUICK=f"{ARM}/wg-quick",
                  WIREGUARD_GO=f"{ARM}/wireguard-go", BASH="/bin/bash")
        self.disk: set[str] = set()
        p = patch.object(wireguard_svc, "_exec_file", lambda path: path in self.disk)
        p.start()
        self.addCleanup(p.stop)
        q = patch.object(wireguard_svc, "pinned_or", lambda name, fallback: fallback)
        q.start()
        self.addCleanup(q.stop)

    @staticmethod
    def _set(**values):
        for name, value in values.items():
            setattr(wireguard_svc, name, value)
            wireguard_svc._RESOLVED[name] = value

    def test_intel_install_after_start_is_found(self):
        self.assertFalse(wireguard_svc.refresh_binaries())
        self.assertEqual(wireguard_svc.WG, f"{ARM}/wg")
        self.disk |= {f"{INTEL}/wg", f"{INTEL}/wg-quick", f"{INTEL}/wireguard-go", f"{INTEL}/bash"}
        self.assertTrue(wireguard_svc.refresh_binaries())
        self.assertEqual(wireguard_svc.WG, f"{INTEL}/wg")
        self.assertEqual(wireguard_svc.WG_QUICK, f"{INTEL}/wg-quick")
        self.assertEqual(wireguard_svc.WIREGUARD_GO, f"{INTEL}/wireguard-go")
        self.assertEqual(wireguard_svc.BASH, f"{INTEL}/bash")

    def test_apple_silicon_wins_when_both_prefixes_appear(self):
        self.disk |= {f"{INTEL}/wg", f"{ARM}/wg"}
        wireguard_svc.refresh_binaries()
        self.assertEqual(wireguard_svc.WG, f"{ARM}/wg")

    def test_a_present_binary_never_moves(self):
        self._set(WG=f"{INTEL}/wg")
        self.disk |= {f"{INTEL}/wg", f"{ARM}/wg"}
        self.assertFalse(wireguard_svc.refresh_binaries())
        self.assertEqual(wireguard_svc.WG, f"{INTEL}/wg")

    def test_a_patched_path_is_left_alone(self):
        wireguard_svc.WG = "/tmp/fake/wg"  # not what this module resolved
        self.disk |= {f"{INTEL}/wg"}
        wireguard_svc.refresh_binaries()
        self.assertEqual(wireguard_svc.WG, "/tmp/fake/wg")

    def test_nothing_installed_changes_nothing(self):
        self.assertFalse(wireguard_svc.refresh_binaries())
        self.assertEqual(wireguard_svc.WG_QUICK, f"{ARM}/wg-quick")
        self.assertEqual(wireguard_svc.BASH, "/bin/bash")

    def test_a_refreshed_path_is_refreshed_again_if_it_vanishes(self):
        self.disk |= {f"{INTEL}/wg"}
        wireguard_svc.refresh_binaries()
        self.assertEqual(wireguard_svc.WG, f"{INTEL}/wg")
        self.disk.clear()
        self.disk |= {f"{ARM}/wg"}
        wireguard_svc.refresh_binaries()
        self.assertEqual(wireguard_svc.WG, f"{ARM}/wg")

    def test_installation_refreshes_before_it_reports(self):
        self.disk |= {f"{INTEL}/wg", f"{INTEL}/wg-quick"}
        with patch.object(wireguard_svc, "_path_exists", lambda path: path in self.disk), \
                patch.object(wireguard_svc, "_binary_version", lambda binary: "v1"):
            info = wireguard_svc.installation()
        self.assertTrue(info["installed"])
        self.assertEqual(info["wg"], f"{INTEL}/wg")
        self.assertEqual(info["wg_quick"], f"{INTEL}/wg-quick")


if __name__ == "__main__":
    unittest.main()
