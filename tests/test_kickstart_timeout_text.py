"""A ``launchctl kickstart`` that times out says so, instead of a bare "timeout".

``hub.util.sh`` answers ``(-1, "", "timeout")`` when it gives up on a command.
``hub.actions`` already turns that into "launchctl kickstart timed out after Ns";
the same sentence now reaches the results of nginx, native catalog, autostart,
FileBrowser and cloudflared.  Every ``sh`` here is a stub: nothing reaches launchd.
"""
from __future__ import annotations

import unittest
from pathlib import Path
from unittest import mock

from hub import autostart_svc, cloudflared_svc, files_svc, native_catalog, nginx_svc
from hub.util import launchctl_timeout_text

TIMEOUT = (-1, "", "timeout")


class HelperTests(unittest.TestCase):
    def test_timeout_sentence(self):
        self.assertEqual(
            launchctl_timeout_text(-1, "timeout", "kickstart", 10),
            "launchctl kickstart timed out after 10s",
        )

    def test_other_answers_stay_silent(self):
        self.assertEqual(launchctl_timeout_text(0, "", "kickstart", 10), "")
        self.assertEqual(launchctl_timeout_text(5, "timeout", "kickstart", 10), "")
        self.assertEqual(launchctl_timeout_text(-1, "not found", "kickstart", 10), "")
        self.assertEqual(launchctl_timeout_text(None, None, "kickstart", 10), "")

    def test_subclasses_never_run_their_own_comparison(self):
        class Liar(str):
            def __eq__(self, other):  # pragma: no cover - must not be called
                raise AssertionError("subclass __eq__ ran")
            __hash__ = str.__hash__

        self.assertEqual(launchctl_timeout_text(-1, Liar("timeout"), "kickstart", 10), "")


class NginxTests(unittest.TestCase):
    def test_reload_fallback_kickstart_timeout(self):
        calls = []

        def fake_sh(cmd, timeout=10, **_kw):
            calls.append(cmd)
            if "kickstart" in cmd:
                return TIMEOUT
            return 1, "", "reload failed"

        with mock.patch.object(nginx_svc, "sh", fake_sh), \
                mock.patch.object(nginx_svc, "test_config", return_value={"ok": True, "message": ""}), \
                mock.patch.object(nginx_svc, "_raise_if_cli_vanished"), \
                mock.patch.object(nginx_svc, "_invalidate_quietly"):
            out = nginx_svc.reload_nginx()
        self.assertFalse(out["ok"])
        self.assertEqual(out["message"], "launchctl kickstart timed out after 30s")


class NativeCatalogTests(unittest.TestCase):
    def test_load_message_names_the_timeout(self):
        def fake_sh(cmd, timeout=10, **_kw):
            return TIMEOUT if "kickstart" in cmd else (0, "", "")

        with mock.patch.object(native_catalog, "sh", fake_sh), \
                mock.patch.object(native_catalog, "_exists", return_value=True), \
                mock.patch.object(native_catalog, "_launchctl_is_loaded", return_value=False), \
                mock.patch.object(native_catalog, "_forget_host_state"), \
                mock.patch.object(native_catalog, "_launchd_or_process_running", return_value=False), \
                mock.patch.object(native_catalog.time, "sleep"):
            out = native_catalog._launchctl_load("local.example", Path("/nonexistent/x.plist"))
        self.assertFalse(out["ok"])
        self.assertIn("launchctl kickstart timed out after 20s", out["message"])
        self.assertNotIn("kickstart=-1 timeout", out["message"])


class AutostartTests(unittest.TestCase):
    def test_enable_reports_the_kickstart_timeout(self):
        def fake_sh(cmd, timeout=10, **_kw):
            return TIMEOUT if "kickstart" in cmd else (0, "", "")

        with mock.patch.object(autostart_svc, "sh", fake_sh), \
                mock.patch.object(autostart_svc, "_exists", return_value=True), \
                mock.patch.object(autostart_svc, "_read_plist", return_value={"Label": "local.example"}), \
                mock.patch.object(autostart_svc, "_write_plist"), \
                mock.patch.object(autostart_svc, "invalidate_launchd"), \
                mock.patch.object(autostart_svc.overview, "invalidate"):
            out = autostart_svc.set_launchd_autostart("local.example", True)
        self.assertTrue(out["ok"])
        self.assertIn("launchctl kickstart timed out after 10s", out["message"])


class FileBrowserTests(unittest.TestCase):
    def test_ensure_mentions_the_timeout_when_it_never_comes_up(self):
        def fake_triple(cmd, timeout):
            return TIMEOUT if "kickstart" in cmd else (0, "", "")

        with mock.patch.object(files_svc, "_sh_triple", fake_triple), \
                mock.patch.object(files_svc, "_exists", return_value=True), \
                mock.patch.object(files_svc, "filebrowser_status", return_value={"running": False}), \
                mock.patch.object(files_svc.time, "sleep"):
            out = files_svc.ensure_filebrowser()
        self.assertFalse(out["ok"])
        self.assertIn("Start timed out; check the logs", out["message"])
        self.assertIn("launchctl kickstart timed out after 10s", out["message"])


class FileBrowserOndemandTests(unittest.TestCase):
    def test_resident_mode_reports_the_kickstart_timeout(self):
        import plistlib
        import tempfile

        with tempfile.TemporaryDirectory() as d:
            plist = Path(d) / "local.filebrowser.plist"
            plist.write_bytes(plistlib.dumps({"Label": "local.filebrowser", "RunAtLoad": True}))

            def fake_triple(cmd, timeout):
                return TIMEOUT if "kickstart" in cmd else (0, "", "")

            with mock.patch.object(files_svc, "FB_PLIST", plist), \
                    mock.patch.object(files_svc, "_sh_triple", fake_triple):
                resident = files_svc.set_filebrowser_ondemand(False)
                ondemand = files_svc.set_filebrowser_ondemand(True)
        self.assertIn("launchctl kickstart timed out after 8s", resident["message"])
        self.assertNotIn("timed out", ondemand["message"])


class CloudflaredTests(unittest.TestCase):
    def test_failed_start_names_the_kickstart_timeout(self):
        def fake_sh(cmd, timeout=10, **_kw):
            return TIMEOUT if "kickstart" in cmd else (0, "", "")

        with mock.patch.object(cloudflared_svc, "sh", fake_sh), \
                mock.patch.object(cloudflared_svc, "_launchctl_bootout"), \
                mock.patch.object(cloudflared_svc, "_path_is_file", return_value=True), \
                mock.patch.object(cloudflared_svc, "_forget_host_state"), \
                mock.patch.object(cloudflared_svc, "_is_running", return_value=False), \
                mock.patch.object(cloudflared_svc, "_launchd_job_info", return_value={}), \
                mock.patch.object(cloudflared_svc.time, "sleep"):
            out = cloudflared_svc._launchctl_bootstrap()
        self.assertFalse(out["ok"])
        self.assertTrue(out["message"].endswith("(launchctl kickstart timed out after 15s)"), out["message"])


if __name__ == "__main__":
    unittest.main()
