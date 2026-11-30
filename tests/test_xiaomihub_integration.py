"""Tests for XiaomiHub Apple Container integration and LAN-bound port probing."""
from __future__ import annotations

import json
import os
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

BASE = Path(__file__).resolve().parent.parent
if str(BASE) not in sys.path:
    sys.path.insert(0, str(BASE))

from hub import actions, apple_container, xiaomihub_svc  # noqa: E402
from hub.discovery import launchd as launchd_disc  # noqa: E402


class XiaomiHubServiceTests(unittest.TestCase):
    def _make_root(self, tmp: str, *, with_hostd_alive: bool = True) -> Path:
        root = Path(tmp) / "xiaomihub"
        (root / "scripts").mkdir(parents=True)
        (root / "scripts" / "apple-up.sh").write_text("#!/bin/sh\necho ok\n", encoding="utf-8")
        local = root / "data" / "local"
        local.mkdir(parents=True)
        logs = root / "data" / "log"
        logs.mkdir(parents=True)
        if with_hostd_alive:
            (local / "apple-hostd.pid").write_text(f"{os.getpid()}\n", encoding="utf-8")
        else:
            (local / "apple-hostd.pid").write_text("999999\n", encoding="utf-8")
        (local / "gw_role").write_text("secondary\n", encoding="utf-8")
        (local / "live-primary.json").write_text(
            json.dumps({
                "ip": "192.168.1.129",
                "port": 18883,
                "did": 1177280306,
                "priority": "209.0.0",
                "role": "primary",
            }),
            encoding="utf-8",
        )
        (local / "production-central.seen").write_text(
            f"{int(time.time()) - 5} 192.168.1.202\n", encoding="utf-8"
        )
        (local / "role-policy").write_text(
            "PROD_HOST=192.168.1.202\nALLOW_SECONDARY=1\nALLOW_PRIMARY=0\n",
            encoding="utf-8",
        )
        (logs / "apple-hostd.log").write_text(
            "[apple-hostd] started\nmiot_key=TOPSECRET\n[apple-hostd] negotiated primary\n",
            encoding="utf-8",
        )
        return root

    def test_status_healthy_when_container_and_hostd_running(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = self._make_root(tmp, with_hostd_alive=True)
            inv = [{"name": "xiaomihub", "state": "running", "image": "xiaomihub-apple:local", "cpus": 2, "memory": 805306368, "addresses": ["192.168.64.47/24"]}]
            with (
                mock.patch.dict(os.environ, {"SERVERHUB_XIAOMIHUB_DIR": str(root)}),
                mock.patch.object(apple_container, "inventory", return_value=inv),
                mock.patch.object(xiaomihub_svc, "port_open", return_value=True),
                mock.patch.object(xiaomihub_svc, "host_ip", return_value="192.168.1.206"),
                mock.patch.object(
                    xiaomihub_svc,
                    "resolve_value",
                    side_effect=lambda s: s.replace("{host}", "192.168.1.206"),
                ),
            ):
                st = xiaomihub_svc.status(force=True)
            self.assertTrue(st["installed"])
            self.assertEqual(st["state"], "ok")
            self.assertIn("secondary", st["detail"])
            self.assertIn("192.168.1.129", st["detail"])
            self.assertTrue(st["hostd"]["running"])
            self.assertEqual(st["policy"]["ALLOW_SECONDARY"], "1")
            self.assertEqual(st["urls"]["geek_ui"], "http://192.168.1.206:18086")
            self.assertEqual(st["urls"]["identity"], "http://192.168.1.206:18088/identity")

    def test_status_warns_when_hostd_stopped(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = self._make_root(tmp, with_hostd_alive=False)
            inv = [{"name": "xiaomihub", "state": "running"}]
            with (
                mock.patch.dict(os.environ, {"SERVERHUB_XIAOMIHUB_DIR": str(root)}),
                mock.patch.object(apple_container, "inventory", return_value=inv),
                mock.patch.object(xiaomihub_svc, "port_open", return_value=True),
                mock.patch.object(xiaomihub_svc, "_pid_alive", return_value=False),
            ):
                st = xiaomihub_svc.status(force=True)
            self.assertEqual(st["state"], "warn")
            self.assertIn("apple-hostd stopped", st["detail"])

    def test_read_logs_redacts_secrets(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = self._make_root(tmp)
            with (
                mock.patch.dict(os.environ, {"SERVERHUB_XIAOMIHUB_DIR": str(root)}),
                mock.patch.object(apple_container, "run", return_value=(0, "boot ok\nbind_key=SECRET123\n")),
            ):
                out = xiaomihub_svc.read_logs(tail=50)["logs"]
            self.assertIn("boot ok", out)
            self.assertIn("negotiated primary", out)
            self.assertNotIn("TOPSECRET", out)
            self.assertNotIn("SECRET123", out)

    def test_run_action_maps_subcommands(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = self._make_root(tmp)
            with (
                mock.patch.dict(os.environ, {"SERVERHUB_XIAOMIHUB_DIR": str(root)}),
                mock.patch.object(xiaomihub_svc, "run_capped", return_value=(0, "done\ntoken=abc\n")) as run_mock,
            ):
                rc, msg = xiaomihub_svc.run_action("restart")
            self.assertEqual(rc, 0)
            self.assertEqual(msg, "done")
            argv = run_mock.call_args[0][0]
            self.assertEqual(argv[-1], "up")

            rc_bad, _ = xiaomihub_svc.run_action("invalid")
            self.assertNotEqual(rc_bad, 0)


class AppleContainerActionDispatchTests(unittest.TestCase):
    def test_script_apple_container_restart_dispatches_cleanly(self):
        fake_reg = {
            "apple-teslamate": ("script", {"id": "apple-teslamate", "apple_container": "teslamate"}),
            "apple-xiaomihub": ("script", {"id": "apple-xiaomihub", "apple_container": "xiaomihub"}),
        }
        with (
            mock.patch.object(actions, "registry", return_value=fake_reg),
            mock.patch.object(apple_container, "run", return_value=(0, "ok")) as ac_run,
        ):
            rc, out, err = actions.run_action("apple-teslamate", "restart")
        self.assertEqual((rc, err), (0, ""))
        self.assertEqual([c[0][:2] for c in ac_run.call_args_list], [("stop", "teslamate"), ("start", "teslamate")])

        with (
            mock.patch.object(actions, "registry", return_value=fake_reg),
            mock.patch.object(xiaomihub_svc, "is_installed", return_value=True),
            mock.patch.object(xiaomihub_svc, "run_action", return_value=(0, "restarted")) as xh_run,
        ):
            rc, out, err = actions.run_action("apple-xiaomihub", "restart")
        self.assertEqual((rc, out, err), (0, "restarted", ""))
        xh_run.assert_called_once_with("restart")


class LanBoundPortProbeTests(unittest.TestCase):
    def test_probe_port_falls_back_to_lan_ip(self):
        calls = []

        def fake_port_open(port, host="localhost", timeout=0.6):
            calls.append((port, host))
            return host == "192.168.1.206"

        with (
            mock.patch.object(launchd_disc, "port_open", fake_port_open),
            mock.patch.object(launchd_disc, "_ORIG_PORT_OPEN", fake_port_open),
            mock.patch.object(launchd_disc, "_lan_fallback_host", return_value="192.168.1.206"),
        ):
            self.assertTrue(launchd_disc._probe_port(8000))
        self.assertEqual(calls, [(8000, "localhost"), (8000, "192.168.1.206")])


if __name__ == "__main__":
    unittest.main()
