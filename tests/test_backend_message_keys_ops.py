"""``bemsg`` keys on the results of nginx reload, cloudflared and native apps.

Same contract as tests/test_backend_message_keys.py: each result keeps its
English ``message`` and gains ``message_key`` + ``params``; the English
dictionary text filled with the params equals the English message.  Everything
runs against stubs and a temp directory: no shell, no launchctl, no brew, and
``SERVICES_ROOT`` / ``user_home`` / ``AGENTS_DIR`` point into the sandbox before
any uninstall branch can delete anything.
"""
from __future__ import annotations

import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from hub import cloudflared_svc, native_catalog, nginx_svc
from tests.test_backend_message_keys import DICT, PLACEHOLDER, PREFIX, I18N, LOCALES, dictionary_group  # noqa: F401

OPS = ("nginx_", "cf_", "nc_")
REAL_LAUNCHCTL_LOAD = native_catalog._launchctl_load
SEEN: set[str] = set()


def render(template: str, params: dict) -> str:
    return PLACEHOLDER.sub(lambda m: str(params[m.group(1)]), template)


class Keyed(unittest.TestCase):
    def keyed(self, row: dict, expect: str | None = None, field: str = "message") -> str:
        key = row.get(f"{field}_key")
        self.assertIsNotNone(key, row)
        self.assertTrue(key.startswith(PREFIX), key)
        suffix = key[len(PREFIX):]
        SEEN.add(suffix)
        for name, entries in DICT.items():
            self.assertIn(suffix, entries, f"{name} lacks {suffix}")
        self.assertEqual(render(DICT["en"][suffix], row.get("params", {})), row[field], key)
        if expect is not None:
            self.assertEqual(suffix, expect)
        return suffix


class NginxReloadTests(Keyed):
    def test_invalid_config_and_reload(self):
        with mock.patch.object(nginx_svc, "test_config",
                               return_value={"ok": False, "message": "nginx: [emerg] bad"}):
            bad = nginx_svc.reload_nginx()
        self.assertEqual(bad["message"], "Invalid configuration; not reloaded\nnginx: [emerg] bad")
        self.keyed(bad, "nginx_invalid_not_reloaded")
        with (
            mock.patch.object(nginx_svc, "test_config", return_value={"ok": True, "message": "syntax ok"}),
            mock.patch.object(nginx_svc, "_sh_triple", return_value=(0, "", "")),
            mock.patch.object(nginx_svc, "_conf_arg", return_value="/x/nginx.conf"),
            mock.patch.object(nginx_svc, "_invalidate_quietly"),
        ):
            good = nginx_svc.reload_nginx()
        self.assertEqual(good["message"], "Reloaded\nsyntax ok")
        self.keyed(good, "nginx_reloaded")

    def test_empty_probe_text_keeps_the_trailing_newline(self):
        with (
            mock.patch.object(nginx_svc, "test_config", return_value={"ok": True, "message": ""}),
            mock.patch.object(nginx_svc, "_sh_triple", return_value=(0, "", "")),
            mock.patch.object(nginx_svc, "_conf_arg", return_value="/x/nginx.conf"),
            mock.patch.object(nginx_svc, "_invalidate_quietly"),
        ):
            good = nginx_svc.reload_nginx()
        self.assertEqual(good["message"], "Reloaded\n")
        self.keyed(good, "nginx_reloaded")


class FakeLogin:
    """A login child: prints *lines*, then ends (or stays up when *alive*)."""

    def __init__(self, lines=(), alive=False):
        self.pid = 4242
        self.stdout = self
        self._lines = iter(lines)
        self._alive = alive

    def readline(self, _cap=None):
        return next(self._lines, "")

    def poll(self):
        return None if self._alive else 1

    def close(self):
        pass


class Clock:
    """monotonic() advances 5 s per read so the 12 s login deadline ends fast."""

    def __init__(self):
        self.n = 0

    def monotonic(self):
        self.n += 5
        return self.n

    def sleep(self, _s):
        pass

    def time(self):
        return 1_000_000.0


class CloudflaredTests(Keyed):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        for patcher in (
            mock.patch.object(cloudflared_svc, "CF_HOME", self.root),
            mock.patch.object(cloudflared_svc, "CERT", self.root / "cert.pem"),
            mock.patch.object(cloudflared_svc, "LOGIN_PID", self.root / "login.pid"),
            mock.patch.object(cloudflared_svc, "LOGIN_LOG", self.root / "login.log"),
            mock.patch.object(cloudflared_svc, "LOGIN_URL_FILE", self.root / "login.url"),
            mock.patch.object(cloudflared_svc, "LOG_FILE", self.root / "cloudflared.log"),
            mock.patch.object(cloudflared_svc, "PLIST", self.root / "tunnel.plist"),
            mock.patch.object(cloudflared_svc, "time", Clock()),
            mock.patch.object(cloudflared_svc, "_ensure_dirs"),
            mock.patch.object(cloudflared_svc, "_close_login_proc"),
            mock.patch.object(cloudflared_svc, "_bin", return_value="/bin/true"),
            # Any command a scenario forgot to stub fails loudly instead of running.
            mock.patch.object(cloudflared_svc, "sh", side_effect=AssertionError("no real spawn")),
        ):
            patcher.start()
            self.addCleanup(patcher.stop)
        self.addCleanup(lambda: setattr(cloudflared_svc, "_login_proc", None))

    def login(self, child=None, *, logged_in=False, terminated=True, popen_error=None):
        popen = (mock.patch.object(subprocess, "Popen", side_effect=popen_error)
                 if popen_error else mock.patch.object(subprocess, "Popen", return_value=child))
        with (
            mock.patch.object(cloudflared_svc, "_logged_in", return_value=logged_in),
            mock.patch.object(cloudflared_svc, "_terminate_login_process", return_value=terminated),
            popen,
        ):
            return cloudflared_svc.login_start()

    def test_login_start_results(self):
        done = self.login(logged_in=True)
        self.assertEqual(done["message"], f"Already logged in ({self.root / 'cert.pem'})")
        self.keyed(done, "cf_login_already")
        stuck = self.login(terminated=False)
        self.keyed(stuck, "cf_login_stop_failed")
        failed = self.login(popen_error=OSError("exec format error"))
        self.assertEqual(failed["message"], "Could not start cloudflared login: exec format error")
        self.keyed(failed, "cf_login_start_failed")
        silent = FakeLogin(alive=True)
        silent.stdout = None
        self.keyed(self.login(silent), "cf_login_no_output")
        no_url = self.login(FakeLogin(["INF starting\n"], alive=True))
        self.keyed(no_url, "cf_login_no_url")
        died = self.login(FakeLogin())
        self.assertEqual(died["message"], "Login failed\n")
        self.keyed(died, "cf_login_failed")
        link = self.login(FakeLogin(["open https://dash.cloudflare.com/argotunnel?aud=x now\n"], alive=True))
        self.keyed(link, "cf_login_open_link")

    def test_login_failed_carries_the_tool_output_as_a_param(self):
        child = FakeLogin(["Error: no browser\n"])
        child.poll = mock.Mock(side_effect=[None, 1, 1, 1])
        result = self.login(child)
        self.assertEqual(result["message"], "Login failed\nError: no browser\n")
        self.assertEqual(result["params"], {"output": "Error: no browser\n"})
        self.keyed(result, "cf_login_failed")

    def test_login_poll_results(self):
        with (
            mock.patch.object(cloudflared_svc, "_logged_in", return_value=True),
            mock.patch.object(cloudflared_svc, "_terminate_login_process", return_value=True),
        ):
            self.keyed(cloudflared_svc.login_poll(), "cf_login_ok")
        with (
            mock.patch.object(cloudflared_svc, "_logged_in", return_value=True),
            mock.patch.object(cloudflared_svc, "_terminate_login_process", return_value=False),
        ):
            self.keyed(cloudflared_svc.login_poll(), "cf_login_ok_cleanup_failed")
        with (
            mock.patch.object(cloudflared_svc, "_logged_in", return_value=False),
            mock.patch.object(cloudflared_svc, "_read_login_url", return_value=None),
            mock.patch.object(cloudflared_svc, "_login_process_pending", return_value=True),
        ):
            self.keyed(cloudflared_svc.login_poll(), "cf_login_waiting")

    def bootstrap(self, *, plist: bool, running: bool, info: dict | None = None):
        with (
            mock.patch.object(cloudflared_svc, "_launchctl_bootout"),
            mock.patch.object(cloudflared_svc, "_forget_host_state"),
            mock.patch.object(cloudflared_svc, "_path_is_file", return_value=plist),
            mock.patch.object(cloudflared_svc, "sh", return_value=(0, "", "")),
            mock.patch.object(cloudflared_svc, "_is_running", return_value=running),
            mock.patch.object(cloudflared_svc, "_launchd_job_info", return_value=info or {}),
        ):
            return cloudflared_svc._launchctl_bootstrap()

    def test_start_results(self):
        missing = self.bootstrap(plist=False, running=False)
        self.assertEqual(missing["message"], f"Missing {self.root / 'tunnel.plist'}")
        self.keyed(missing, "cf_plist_missing")
        started = self.bootstrap(plist=True, running=True)
        self.assertEqual(started["message"], "Started")
        self.keyed(started, "cf_started")
        silent = self.bootstrap(plist=True, running=False, info={"answered": False})
        self.assertTrue(silent["unconfirmed"])
        self.keyed(silent, "cf_launchd_no_answer")

    def test_a_tool_answer_has_no_key(self):
        with (
            mock.patch.object(cloudflared_svc, "_launchctl_bootout"),
            mock.patch.object(cloudflared_svc, "_forget_host_state"),
            mock.patch.object(cloudflared_svc, "_path_is_file", return_value=True),
            mock.patch.object(cloudflared_svc, "sh", return_value=(0, "Bootstrap ok", "")),
            mock.patch.object(cloudflared_svc, "_is_running", return_value=True),
        ):
            result = cloudflared_svc._launchctl_bootstrap()
        self.assertEqual(result["message"], "Bootstrap ok")
        self.assertNotIn("message_key", result)

    def test_a_token_note_replaces_the_message_and_drops_its_key(self):
        failed = {"ok": False, "message": "Missing x", "message_key": "bemsg.cf_plist_missing",
                  "params": {"plist": "x"}}
        with (
            mock.patch.object(cloudflared_svc, "_read_saved_token", return_value="old-token"),
            mock.patch.object(cloudflared_svc, "_write_token"),
            mock.patch.object(cloudflared_svc, "_write_launchagent_token"),
            mock.patch.object(cloudflared_svc, "_launchctl_bootstrap", return_value=failed),
            mock.patch.object(cloudflared_svc, "_normalize_token", side_effect=lambda t: t),
            mock.patch.object(cloudflared_svc.secure_io, "replace_secret_text"),
        ):
            result = cloudflared_svc._start_new_token("new-token")
        self.assertIn("the previous token was kept", result["message"])
        self.assertNotIn("message_key", result)
        self.assertNotIn("params", result)

    def test_stop_restart_and_uninstall_results(self):
        for running, expect in ((False, "cf_stopped"), (True, "cf_stop_signal_sent")):
            with (
                mock.patch.object(cloudflared_svc, "_launchctl_bootout"),
                mock.patch.object(cloudflared_svc, "ps_pid_commands", return_value=[]),
                mock.patch.object(cloudflared_svc, "_is_running", return_value=running),
            ):
                self.keyed(cloudflared_svc.stop(), expect)
        with (
            mock.patch.object(cloudflared_svc, "_load_state", return_value={}),
            mock.patch.object(cloudflared_svc, "_path_is_file", return_value=False),
        ):
            self.keyed(cloudflared_svc.restart(), "cf_nothing_to_restart")
        with mock.patch.object(cloudflared_svc, "stop", return_value={"ok": False}):
            self.keyed(cloudflared_svc.uninstall_service(), "cf_still_running")


class NativeSandbox(Keyed):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.services = self.root / "Services"
        self.services.mkdir()
        self.plist = self.root / "x.plist"
        self.loaded = {"ok": True, "message": "loaded", "rc": 0}
        for patcher in (
            mock.patch.object(native_catalog, "SERVICES_ROOT", self.services),
            mock.patch.object(native_catalog, "user_home", return_value=self.root),
            mock.patch("hub.paths.AGENTS_DIR", self.root / "LaunchAgents"),
            mock.patch.object(native_catalog, "_write_launchagent", return_value=self.plist),
            mock.patch.object(native_catalog, "_launchctl_load", return_value=self.loaded),
            mock.patch.object(native_catalog, "_launchctl_unload", return_value=self.loaded),
            mock.patch.object(native_catalog, "_launchd_or_process_running", return_value=False),
            mock.patch.object(native_catalog, "_host_for_url", return_value="127.0.0.1"),
            mock.patch.object(native_catalog, "_app_url", return_value=None),
            # Any command a scenario forgot to stub fails loudly instead of running.
            mock.patch.object(native_catalog, "_run", side_effect=AssertionError("no real spawn")),
            mock.patch.object(native_catalog, "sh", side_effect=AssertionError("no real spawn")),
        ):
            patcher.start()
            self.addCleanup(patcher.stop)
        # Nothing below may delete outside the sandbox.
        self.assertTrue(str(native_catalog.SERVICES_ROOT).startswith(str(self.root)))


class NativeLaunchctlTests(NativeSandbox):
    def test_plist_missing_and_kickstart(self):
        with mock.patch.object(native_catalog, "_exists", return_value=False):
            missing = REAL_LAUNCHCTL_LOAD("local.x", self.plist)
        self.assertEqual(missing["message"], f"plist not found: {self.plist}")
        self.keyed(missing, "nc_plist_not_found")
        with (
            mock.patch.object(native_catalog, "_exists", return_value=True),
            mock.patch.object(native_catalog, "_launchctl_is_loaded", return_value=True),
            mock.patch.object(native_catalog, "sh", return_value=(0, "", "")),
        ):
            kicked = REAL_LAUNCHCTL_LOAD("local.x", self.plist)
        self.assertEqual(kicked["message"], "kickstart ok · local.x")
        self.keyed(kicked, "nc_kickstart_ok")


class NativeScreenSharingTests(NativeSandbox):
    def test_enable_and_disable(self):
        run_ok = {"ok": True, "message": "done", "rc": 0}
        with (
            mock.patch.object(native_catalog, "_exists", return_value=True),
            mock.patch.object(native_catalog, "_run", return_value=run_ok),
            mock.patch.object(native_catalog, "_screen_sharing_on", return_value=True),
        ):
            on = native_catalog._enable_screen_sharing()
        self.assertTrue(on["message"].startswith("Screen Sharing enabled (or already running)\n"))
        self.keyed(on, "nc_screen_sharing_on")
        run_bad = {"ok": False, "message": "denied", "rc": 1}
        with (
            mock.patch.object(native_catalog, "_exists", return_value=True),
            mock.patch.object(native_catalog, "_run", return_value=run_bad),
            mock.patch.object(native_catalog, "_screen_sharing_on", return_value=False),
        ):
            failed = native_catalog._enable_screen_sharing()
        self.assertFalse(failed["ok"])
        self.keyed(failed, "nc_screen_sharing_enable_failed")
        with (
            mock.patch.object(native_catalog, "_run", return_value=run_ok),
            mock.patch.object(native_catalog, "_screen_sharing_on", return_value=False),
        ):
            off = native_catalog._disable_screen_sharing()
        self.keyed(off, "nc_screen_sharing_off")
        with (
            mock.patch.object(native_catalog, "_run", return_value=run_bad),
            mock.patch.object(native_catalog, "_screen_sharing_on", return_value=True),
        ):
            bad = native_catalog._disable_screen_sharing()
        self.assertFalse(bad["ok"])
        self.keyed(bad, "nc_screen_sharing_disable_failed")


class NativeInstallTests(NativeSandbox):
    FB = {"id": "filebrowser"}

    def test_filebrowser_results(self):
        # binary already present -> ready
        dest = self.services / "filebrowser"
        dest.mkdir()
        (dest / "filebrowser-bin").write_text("x")
        ready = native_catalog._install_filebrowser(self.FB, "filebrowser", [])
        self.assertTrue(ready["message"].startswith("FileBrowser is ready\n"))
        self.keyed(ready, "nc_filebrowser_ready")
        (dest / "filebrowser-bin").unlink()
        brew_failed = {"ok": False, "message": "brew boom", "rc": 1}
        with (
            mock.patch.object(native_catalog, "_run", return_value=brew_failed),
            mock.patch.object(native_catalog, "_which", return_value=None),
            mock.patch.object(native_catalog, "_is_file", return_value=False),
            mock.patch.object(native_catalog, "_brew_install_ok", return_value=False),
        ):
            failed = native_catalog._install_filebrowser(self.FB, "filebrowser", [])
        self.assertTrue(failed["message"].startswith("FileBrowser installation failed.\n"))
        self.keyed(failed, "nc_filebrowser_install_failed")
        with (
            mock.patch.object(native_catalog, "_run", return_value=brew_failed),
            mock.patch.object(native_catalog, "_which", return_value=None),
            mock.patch.object(native_catalog, "_is_file", return_value=False),
            mock.patch.object(native_catalog, "_brew_install_ok", return_value=True),
        ):
            missing = native_catalog._install_filebrowser(self.FB, "filebrowser", [])
        self.assertTrue(missing["message"].startswith("filebrowser binary not found.\n"))
        self.keyed(missing, "nc_filebrowser_binary_missing")

    def test_home_unavailable(self):
        dest = self.services / "filebrowser"
        dest.mkdir()
        (dest / "filebrowser-bin").write_text("x")
        with mock.patch.object(native_catalog, "user_home", return_value=None):
            fb = native_catalog._install_filebrowser(self.FB, "filebrowser", [])
            ha = native_catalog._install_homeassistant({"id": "homeassistant"}, "homeassistant", [])
        for result in (fb, ha):
            self.assertEqual(result["message"], "home directory is unavailable")
            self.keyed(result, "nc_home_unavailable")

    def ha(self, *, run, py="/usr/bin/python3", is_file=lambda p: False, exists=lambda p: False):
        with (
            mock.patch.object(native_catalog, "_run", side_effect=run if callable(run) else None,
                              return_value=None if callable(run) else run),
            mock.patch.object(native_catalog, "_pick_python", return_value=py),
            mock.patch.object(native_catalog, "_is_file", side_effect=is_file),
            mock.patch.object(native_catalog, "_exists", side_effect=exists),
        ):
            return native_catalog._install_homeassistant({"id": "homeassistant"}, "homeassistant", [])

    def test_homeassistant_results(self):
        ok = {"ok": True, "message": "fine", "rc": 0}
        bad = {"ok": False, "message": "nope", "rc": 1}
        no_python = self.ha(run=ok, py="")
        self.assertTrue(no_python["message"].startswith("No Python interpreter was found"))
        self.keyed(no_python, "nc_ha_no_python")
        venv = self.ha(run=ok, is_file=lambda p: str(p) == "/usr/bin/python3")
        self.assertTrue(venv["message"].startswith("Failed to create venv\n"))
        self.keyed(venv, "nc_ha_venv_failed")
        pip = self.ha(run=lambda args, timeout=0, **kw: bad if "homeassistant" in " ".join(args) else ok,
                      is_file=lambda p: str(p) == "/usr/bin/python3",
                      exists=lambda p: str(p).endswith("bin/pip"))
        self.assertTrue(pip["message"].startswith("pip install homeassistant failed\n"))
        self.keyed(pip, "nc_ha_pip_failed")
        hass = self.ha(run=ok, is_file=lambda p: str(p) == "/usr/bin/python3",
                       exists=lambda p: str(p).endswith("bin/pip"))
        self.assertTrue(hass["message"].startswith("hass executable not found after install\n"))
        self.keyed(hass, "nc_ha_hass_missing")
        ready = self.ha(run=ok, is_file=lambda p: str(p).endswith("bin/hass"))
        self.assertTrue(ready["message"].startswith("Home Assistant Core is ready\n"))
        self.keyed(ready, "nc_ha_ready")


class NativeUninstallTests(NativeSandbox):
    FB = {"method": "script", "script_id": "filebrowser"}
    HA = {"method": "script", "script_id": "homeassistant"}

    def test_filebrowser_results(self):
        gone = native_catalog._uninstall_native(self.FB, "filebrowser")
        self.assertEqual(gone["message"], "~/Services/filebrowser not found")
        self.keyed(gone, "nc_filebrowser_dir_missing")
        dest = self.services / "filebrowser"
        dest.mkdir()
        kept = native_catalog._uninstall_native(self.FB, "filebrowser")
        self.assertTrue(dest.is_dir())
        self.keyed(kept, "nc_filebrowser_stopped_kept")
        deleted = native_catalog._uninstall_native(self.FB, "filebrowser", remove_data=True)
        self.assertFalse(dest.exists())
        self.assertEqual(deleted["message"], f"deleted {dest}")
        self.keyed(deleted, "nc_filebrowser_deleted")

    def test_homeassistant_results(self):
        (self.services / "homeassistant").mkdir()
        kept = native_catalog._uninstall_native(self.HA, "homeassistant")
        self.keyed(kept, "nc_ha_stopped_kept")
        self.assertTrue((self.services / "homeassistant").is_dir())
        deleted = native_catalog._uninstall_native(self.HA, "homeassistant", remove_data=True)
        self.assertTrue(deleted["message"].startswith("Stopped Home Assistant and deleted its data directory\n"))
        self.keyed(deleted, "nc_ha_deleted")
        self.assertFalse((self.services / "homeassistant").exists())


class ZzOpsEntriesAreRendered(unittest.TestCase):
    def test_zz_every_ops_entry_is_rendered_by_a_scenario(self):
        ops = {k for k in DICT["en"] if k.startswith(OPS)}
        self.assertGreater(len(ops), 30)
        if len(SEEN) < 20:
            self.skipTest("run the whole module: the scenarios did not all execute")
        self.assertEqual(sorted(ops - SEEN), [])


if __name__ == "__main__":
    unittest.main()
