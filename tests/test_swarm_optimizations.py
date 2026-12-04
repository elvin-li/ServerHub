"""Regression tests for multi-track swarm optimizations across hub/."""
from __future__ import annotations

import io
import plistlib
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from fastapi import HTTPException

from hub import (
    actions,
    apple_container,
    containers_svc,
    docker_info_svc,
    files_svc,
    health_svc,
    http_guard,
    tools_svc,
)
from hub.paths import UID


class LaunchdStopStartLifecycleTests(unittest.TestCase):
    def test_stop_persists_disabled_true_in_plist(self):
        with tempfile.TemporaryDirectory() as tmp:
            plist_path = str(Path(tmp) / "local.demo.plist")
            Path(plist_path).write_bytes(plistlib.dumps({"Label": "local.demo", "RunAtLoad": True}))
            reg = {"local.demo": ("launchd", {"label": "local.demo", "path": plist_path})}
            with (
                mock.patch.object(actions, "registry", return_value=reg),
                mock.patch.object(actions, "_launchctl", return_value=(0, "", "")) as lctl,
            ):
                rc, _, _ = actions.run_action("local.demo", "stop")
            self.assertEqual(rc, 0)
            self.assertTrue(plistlib.loads(Path(plist_path).read_bytes()).get("Disabled"))
            lctl.assert_called_once_with(["bootout", f"gui/{UID}/local.demo"])

    def test_start_recovers_launchdb_disabled_job_on_bootstrap_rc5(self):
        with tempfile.TemporaryDirectory() as tmp:
            plist_path = str(Path(tmp) / "local.demo.plist")
            Path(plist_path).write_bytes(plistlib.dumps({"Label": "local.demo", "Disabled": False}))
            reg = {"local.demo": ("launchd", {"label": "local.demo", "path": plist_path})}
            with (
                mock.patch.object(actions, "registry", return_value=reg),
                mock.patch.object(
                    actions,
                    "_launchctl",
                    side_effect=[
                        (5, "", "Bootstrap failed: 5: Input/output error"),
                        (0, "", ""),
                        (0, "", ""),
                        (0, "", ""),
                    ],
                ) as lctl,
                mock.patch.object(
                    actions,
                    "_job_pid_and_status",
                    side_effect=[None, ("4321", "0")],
                ),
            ):
                rc, _, _ = actions.run_action("local.demo", "start")
            self.assertEqual(rc, 0)
            self.assertEqual(
                lctl.call_args_list,
                [
                    mock.call(["bootstrap", f"gui/{UID}", plist_path]),
                    mock.call(["enable", f"gui/{UID}/local.demo"]),
                    mock.call(["bootstrap", f"gui/{UID}", plist_path]),
                    mock.call(["kickstart", f"gui/{UID}/local.demo"]),
                ],
            )


class AppleContainerParityTests(unittest.TestCase):
    APPLE_CFG = {"settings": {"container_engine": "apple"}}

    def test_list_containers_and_stats_use_apple_container(self):
        inv = [{"name": "teslamate", "image": "teslamate:latest", "state": "running", "memory": 536870912}]
        stats_raw = [{"id": "teslamate", "cpuUtilization": 0.025, "memoryUsageBytes": 268435456, "memoryLimitBytes": 536870912}]
        with (
            mock.patch.object(containers_svc, "cfg", return_value=self.APPLE_CFG),
            mock.patch.object(apple_container, "inventory", return_value=inv),
            mock.patch.object(apple_container, "read", return_value=stats_raw),
        ):
            res = containers_svc.list_containers(with_stats=True)
        self.assertTrue(res["engine_up"])
        self.assertEqual(len(res["containers"]), 1)
        self.assertEqual(res["containers"][0]["id"], "teslamate")
        self.assertEqual(res["containers"][0]["state"], "ok")
        self.assertEqual(res["stats"]["teslamate"]["cpu"], "2.5%")
        self.assertEqual(res["stats"]["teslamate"]["mem_pct"], "50.0%")

    def test_tools_df_prune_and_engine_info_support_apple_container(self):
        df_raw = {
            "images": {"total": 4, "active": 3, "sizeInBytes": 2 * 1024 ** 3, "reclaimable": 0},
            "containers": {"total": 3, "active": 3, "sizeInBytes": 1024 ** 3, "reclaimable": 0},
            "volumes": {"total": 0, "active": 0, "sizeInBytes": 0, "reclaimable": 0},
        }
        status_raw = {
            "status": "running",
            "client": {"version": "1.7.1"},
            "server": {"version": "1.7.1"},
            "host": {"architecture": "arm64", "cpus": 10, "operatingSystem": "macOS"},
            "paths": {"appRoot": "/tmp/apple-container"},
            "resources": {"containersRunning": 3, "containersTotal": 3, "images": 4},
        }
        tools_svc.docker_disk_usage.invalidate()
        self.addCleanup(tools_svc.docker_disk_usage.invalidate)
        with (
            mock.patch("hub.config.cfg", return_value=self.APPLE_CFG),
            mock.patch.object(apple_container, "inventory", return_value=[{"name": "xh", "state": "running"}]),
            mock.patch.object(apple_container, "read", side_effect=lambda *a: df_raw if a == ("system", "df") else status_raw),
            mock.patch.object(apple_container, "run", return_value=(0, "pruned")) as run_mock,
        ):
            df = tools_svc.docker_disk_usage()
            self.assertTrue(df["engine_up"])
            self.assertEqual([r["type"] for r in df["lines"]], ["Images", "Containers", "Local Volumes"])

            pruned = tools_svc.docker_prune("dangling", confirm=True)
            self.assertTrue(pruned["ok"])
            run_mock.assert_called_once_with("image", "prune", timeout=180)

            info = docker_info_svc.engine_info()
            self.assertTrue(info["engine_up"])
            self.assertEqual(info["info"]["Name"], "Apple Container")
            self.assertEqual(info["info"]["ContainersRunning"], 3)

    def test_health_engine_up_uses_apple_container(self):
        with (
            mock.patch.object(health_svc, "cfg", return_value=self.APPLE_CFG),
            mock.patch.object(apple_container, "inventory", return_value=[]),
            mock.patch.object(health_svc, "engine_up", side_effect=AssertionError("Docker engine_up must not run")),
        ):
            self.assertTrue(health_svc._engine_up())

    def test_apple_inventory_generation_drops_stale_inflight_read(self):
        apple_container.invalidate()
        self.addCleanup(apple_container.invalidate)

        def stale_read(*_args):
            apple_container.invalidate()
            return [{"id": "old", "configuration": {}, "status": {"state": "running"}}]

        with mock.patch.object(apple_container, "read", side_effect=stale_read):
            rows = apple_container.inventory("containers", force=True)
        self.assertEqual(len(rows), 1)
        self.assertNotIn("containers", apple_container._snap_cache)


class SecurityAndResourceHygieneTests(unittest.TestCase):
    def test_backups_and_filebrowser_db_are_protected(self):
        self.assertTrue(files_svc.is_protected(files_svc.SERVICES_ROOT / "backups" / "configs_20261204.tgz"))
        self.assertTrue(files_svc.is_protected(files_svc.SERVICES_ROOT / "teslamate" / "backups" / "tm.bak"))
        self.assertTrue(files_svc.is_protected(files_svc.SERVICES_ROOT / "filebrowser" / "filebrowser.db"))

    def test_dangling_symlink_cannot_bypass_protected_name_on_rename(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            src = root / "plain.txt"
            src.write_text("secret=1", encoding="utf-8")
            (root / "target.txt").unlink(missing_ok=True)
            (root / ".env").symlink_to(root / "target.txt")
            with mock.patch.object(
                files_svc, "default_roots",
                return_value=[{"id": "r", "label": "r", "path": str(root)}],
            ):
                with self.assertRaises(HTTPException) as ctx:
                    files_svc.rename_path(str(src), ".env", "r")
                self.assertEqual(ctx.exception.detail["code"], "files.path_protected")
            self.assertFalse((root / "target.txt").exists())

    def test_out_of_range_hex_numeric_hosts_rejected_by_http_guard(self):
        # 0x1a9fea9fe wraps mod 2^32 to 169.254.169.254 in macOS getaddrinfo.
        self.assertFalse(http_guard.is_allowed_notify_host("0x1a9fea9fe", resolve_required=False))
        self.assertIsNone(http_guard.local_connect_peer("0x1a9fea9fe"))
        self.assertIsNone(http_guard.notify_connect_peer("0x1a9fea9fe"))

    def test_no_redirect_closes_response_fp(self):
        buf = io.BytesIO(b"redirect body")
        with self.assertRaises(http_guard.RedirectRefused):
            http_guard.NoRedirect().redirect_request(None, buf, 302, "Found", {}, "http://127.0.0.1/")
        self.assertTrue(buf.closed)


class Round2OptimizationRegressionTests(unittest.TestCase):
    def test_persistent_token_caches_and_skips_chmod_when_0600(self):
        import os
        from hub import auth

        with tempfile.TemporaryDirectory() as tmp:
            tok_path = Path(tmp) / ".local-client-token"
            tok_path.write_text("tok-alpha\n", encoding="utf-8")
            os.chmod(tok_path, 0o600)
            with auth._token_cache_lock:
                auth._token_cache.pop(str(tok_path), None)

            with mock.patch.object(Path, "chmod", side_effect=AssertionError("chmod must not run when already 0600")):
                self.assertEqual(auth._persistent_token(tok_path), "tok-alpha")
                # Second read must hit stat cache (no read_text_capped).
                with mock.patch.object(auth, "read_text_capped", side_effect=AssertionError("stat cache missed")):
                    self.assertEqual(auth._persistent_token(tok_path), "tok-alpha")

            # Replacing the file (new size/inode) invalidates cache cleanly.
            tok_path.unlink()
            tok_path.write_text("tok-beta-replaced\n", encoding="utf-8")
            os.chmod(tok_path, 0o600)
            self.assertEqual(auth._persistent_token(tok_path), "tok-beta-replaced")

    def test_request_session_verified_memoizes_per_request_state(self):
        from starlette.datastructures import State
        from hub import auth

        class DummyReq:
            def __init__(self, tok: str):
                self.cookies = {auth.COOKIE_NAME: tok}
                self.state = State()

        req = DummyReq("session-cookie-1")
        with mock.patch.object(auth, "verify_session", return_value=True) as ver:
            self.assertTrue(auth.browser_authenticated(req))
            self.assertTrue(auth._request_session_verified(req, "session-cookie-1"))
            self.assertEqual(ver.call_count, 1)

    def test_ups_policy_sweep_fast_returns_when_disabled_and_no_state(self):
        from hub import ups_policy

        with tempfile.TemporaryDirectory() as tmp:
            missing_state = Path(tmp) / "ups-policy-state.json"
            with (
                mock.patch.object(ups_policy, "STATE_FILE", missing_state),
                mock.patch.object(ups_policy, "shutdown_settings", return_value={"enabled": False}),
                mock.patch.object(ups_policy, "_ups_status", side_effect=AssertionError("_ups_status must not run")),
            ):
                self.assertEqual(ups_policy.sweep(1700000000), [])

    def test_config_save_full_skips_backup_on_noop_save(self):
        import os
        from hub import config

        with tempfile.TemporaryDirectory() as tmp:
            data_dir = Path(tmp)
            cfg_path = data_dir / "services.yaml"
            payload = {"settings": {"port": 8086}, "services": []}
            text = config._dump(payload)
            cfg_path.write_text(text, encoding="utf-8")
            os.chmod(cfg_path, 0o600)
            with (
                mock.patch.object(config, "DATA_DIR", data_dir),
                mock.patch.object(config, "YAML_PATH", cfg_path),
            ):
                config._save_full_locked(payload)
                baks = list(data_dir.glob("services.yaml.bak.*"))
                self.assertEqual(baks, [])

    def test_api_keys_verify_caches_and_preserves_revoke_safety(self):
        from hub import api_keys

        with tempfile.TemporaryDirectory() as tmp:
            store = Path(tmp) / "api-keys.json"
            api_keys._invalidate_store_cache()
            with mock.patch.object(api_keys, "STORE_FILE", store):
                created, token = api_keys.create("monitor", "member")
                # Warm cache on first verify (updates last_used from None -> now).
                self.assertIsNotNone(api_keys.verify(token))
                # Subsequent verifies within LAST_USED_PERSIST_SECONDS skip _file_lock().
                with mock.patch.object(api_keys, "_file_lock", side_effect=AssertionError("cache should avoid flock")):
                    hit = api_keys.verify(token)
                    self.assertIsNotNone(hit)
                    self.assertEqual(hit["id"], created["id"])
                # Revoking invalidates cache immediately.
                self.assertIsNotNone(api_keys.revoke(created["id"]))
                self.assertIsNone(api_keys.verify(token))

    def test_jobs_history_evicts_finished_without_dropping_running(self):
        from hub import jobs

        saved = dict(jobs._jobs)
        try:
            with jobs._jobs_lock:
                jobs._jobs.clear()
                jobs._store_job_row("active-job", {"running": True, "rc": None, "log": []})
                for i in range(jobs.JOB_HISTORY_MAX + 5):
                    jobs._store_job_row(f"done-{i}", {"running": False, "rc": 0, "log": []})
                self.assertIn("active-job", jobs._jobs)
                self.assertLessEqual(len(jobs._jobs), jobs.JOB_HISTORY_MAX)
        finally:
            with jobs._jobs_lock:
                jobs._jobs.clear()
                jobs._jobs.update(saved)

    def test_launchd_cache_read_plist_cached_hits_and_invalidates(self):
        import plistlib as _plistlib
        from hub import launchd_cache

        with tempfile.TemporaryDirectory() as tmp:
            plist_p = Path(tmp) / "local.demo.plist"
            plist_p.write_bytes(_plistlib.dumps({"Label": "local.demo", "KeepAlive": True}))
            with launchd_cache._plist_stat_lock:
                launchd_cache._plist_stat_cache.pop(str(plist_p), None)

            first = launchd_cache.read_plist_cached(plist_p)
            self.assertEqual(first["Label"], "local.demo")
            with mock.patch.object(launchd_cache, "read_bytes_capped", side_effect=AssertionError("plist cache missed")):
                second = launchd_cache.read_plist_cached(plist_p)
                self.assertEqual(second["Label"], "local.demo")

            plist_p.write_bytes(_plistlib.dumps({"Label": "local.demo.v2", "KeepAlive": False}))
            third = launchd_cache.read_plist_cached(plist_p)
            self.assertEqual(third["Label"], "local.demo.v2")


if __name__ == "__main__":
    unittest.main()
