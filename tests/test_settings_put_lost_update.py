"""PUT /api/settings must not revert a sibling key another writer just saved.

The ui / thresholds / ip_aliases branches used to copy this process's cached
section (``dict(settings_section(...))``), lay the request over it and write
the whole section back.  ``update_settings`` already deep-merges onto the
on-disk config under the write lock, so that copy only added harm: any key
another save had changed since the snapshot was read (a second tab, PUT
/api/system/network/alias/auto, another ServerHub process) was rewritten
with its stale value.  The stale snapshot is modelled by patching
``settings_api.settings_section``; the disk holds the newer value.

The ip_aliases branch also stored ``ips`` / ``netmask`` unchecked, while the
dedicated alias route keeps only dotted-quad IPv4 literals.
"""
from __future__ import annotations

import sys
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import mock

import yaml

BASE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE))

from hub import config  # noqa: E402
from hub.routers import settings_api  # noqa: E402


class _Sandbox(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        data = root / "data"
        data.mkdir()
        self.yaml_path = root / "services.yaml"
        for target, attr, value in (
            (config, "YAML_PATH", self.yaml_path),
            (config, "DATA_DIR", data),
            (config, "BASE", root),
            (config, "_LOCK_PATH", data / ".services.yaml.lock"),
        ):
            patcher = mock.patch.object(target, attr, value)
            patcher.start()
            self.addCleanup(patcher.stop)
        self.addCleanup(config.reload_cfg)
        self.yaml_path.write_text(
            "settings:\n"
            "  auth:\n"
            "    password_hash: sentinel-hash\n"
            "  ui:\n"
            "    locale: en\n"
            "    theme: nord\n"
            "  thresholds:\n"
            "    cpu_pct: 90\n"
            "    mem_pct: 70\n"
            "  ip_aliases:\n"
            "    auto_bind: true\n"
            "    ips: [192.168.1.50]\n"
        )
        config.reload_cfg()

    def stored(self) -> dict:
        return yaml.safe_load(self.yaml_path.read_text())["settings"]

    def put(self, stale: dict, **body):
        with (
            mock.patch.object(settings_api, "settings_section",
                              lambda name: dict(stale.get(name, {}))),
            mock.patch.object(settings_api, "_public_settings", lambda: {}),
        ):
            return settings_api.put_settings(settings_api.SettingsPatch(**body))


class SiblingKeysSurviveTests(_Sandbox):
    def test_thresholds_save_keeps_a_newer_sibling(self):
        self.put({"thresholds": {"cpu_pct": 90, "mem_pct": 90}},
                 thresholds={"cpu_pct": 80})
        th = self.stored()["thresholds"]
        self.assertEqual(th["cpu_pct"], 80)
        self.assertEqual(th["mem_pct"], 70)

    def test_ui_save_keeps_a_newer_sibling(self):
        self.put({"ui": {"locale": "zh-CN", "theme": "nord"}}, ui={"theme": "mono"})
        ui = self.stored()["ui"]
        self.assertEqual(ui["theme"], "mono")
        self.assertEqual(ui["locale"], "en")

    def test_ip_aliases_save_keeps_a_newer_sibling(self):
        self.put({"ip_aliases": {"auto_bind": False}}, ip_aliases={"interval": 120})
        al = self.stored()["ip_aliases"]
        self.assertEqual(al["interval"], 120)
        self.assertIs(al["auto_bind"], True)
        self.assertEqual(al["ips"], ["192.168.1.50"])
        self.assertEqual(self.stored()["auth"]["password_hash"], "sentinel-hash")


class IpAliasValidationTests(_Sandbox):
    def test_junk_ips_and_netmask_are_not_stored(self):
        self.put({}, ip_aliases={
            "ips": [" 10.0.0.7 ", "abc", "-1.2.3.4", "300.1.1.1"],
            "netmask": "not-a-mask",
        })
        al = self.stored()["ip_aliases"]
        self.assertEqual(al["ips"], ["10.0.0.7"])
        self.assertNotIn("netmask", al)

    def test_valid_netmask_is_stored(self):
        self.put({}, ip_aliases={"netmask": "255.255.255.0"})
        self.assertEqual(self.stored()["ip_aliases"]["netmask"], "255.255.255.0")


if __name__ == "__main__":
    unittest.main()
