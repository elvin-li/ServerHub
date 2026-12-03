"""Network results carry a dictionary key beside their English ``message``.

``{"ok": false, "message": "No Wi-Fi adapter found"}`` reached the Network page
as English for every language.  The results now also carry ``message_key`` (and
``params`` for the variable parts); the page shows ``t(message_key, params)``
and falls back to ``message``.  Text a tool printed gets no key.

This module renders each result's key from the English dictionary and compares
it with the English ``message`` of the same result, so the English page does not
change, and checks every key exists in zh-CN, en and ja with the same
placeholders.  Nothing runs on the host: ``_sh`` and the listings are stubbed.
"""
from __future__ import annotations

import re
import unittest
from pathlib import Path
from unittest.mock import patch

from hub import network_svc

BASE = Path(__file__).resolve().parent.parent
I18N = BASE / "web" / "src" / "i18n"
LOCALES = {"zh-CN": "zh-CN.js", "en": "en.js", "ja": "ja.js"}
PLACEHOLDER = re.compile(r"\{(\w+)\}")


def dictionary_group(filename: str, group: str) -> dict[str, str]:
    lines = (I18N / filename).read_text(encoding="utf-8").split("\n")
    start = lines.index(f"  {group}: {{")
    out: dict[str, str] = {}
    for line in lines[start + 1:]:
        if line == "  },":
            return out
        m = re.fullmatch(r"    (\w+): '((?:[^'\\]|\\.)*)',", line)
        if not m:
            raise AssertionError(f"{filename}: not a one-line entry in {group}: {line!r}")
        out[m.group(1)] = re.sub(r"\\(.)", r"\1", m.group(2))
    raise AssertionError(f"{filename}: {group} is not closed")


DICT = {name: dictionary_group(f, "netmsg") for name, f in LOCALES.items()}
SEEN: set[str] = set()


def render(template: str, params: dict) -> str:
    return PLACEHOLDER.sub(lambda m: str(params[m.group(1)]), template)


class DictionaryTests(unittest.TestCase):
    def test_locales_define_the_same_keys_and_placeholders(self):
        base = DICT["en"]
        self.assertGreater(len(base), 20)
        for name in ("zh-CN", "ja"):
            self.assertEqual(set(DICT[name]), set(base), name)
            for key, text in base.items():
                self.assertEqual(set(PLACEHOLDER.findall(DICT[name][key])),
                                 set(PLACEHOLDER.findall(text)), f"{name}.{key}")
                self.assertRegex(DICT[name][key], r"[\u3040-\u30ff\u3400-\u9fff]", f"{name}.{key}")

    def test_helper_shape(self):
        from hub.msg_i18n import message_keys
        self.assertEqual(message_keys("no_wifi"), {"message_key": "netmsg.no_wifi"})
        self.assertEqual(
            message_keys("exit_code", code=3),
            {"message_key": "netmsg.exit_code", "params": {"code": "3"}},
        )


class RenderedResultTests(unittest.TestCase):
    def setUp(self):
        for target, kwargs in (
            ("_validate_service", {"side_effect": lambda s: s}),
            ("network_services", {"return_value": [{"name": "Wi-Fi"}, {"name": "LAN"}]}),
            ("_bust", {}),
            ("_wifi_devices", {"return_value": ["en0"]}),
        ):
            p = patch.object(network_svc, target, **kwargs)
            p.start()
            self.addCleanup(p.stop)

    def keyed(self, result, *, expect_key=True):
        """The English dictionary text of the result's key == its English message."""
        if not expect_key:
            self.assertNotIn("message_key", result, result)
            return
        key = result["message_key"]
        self.assertTrue(key.startswith("netmsg."), key)
        suffix = key[len("netmsg."):]
        params = result.get("params") or {}
        for locale, entries in DICT.items():
            self.assertIn(suffix, entries, f"{locale} lacks {suffix}")
            for ph in PLACEHOLDER.findall(entries[suffix]):
                self.assertIn(ph, params, f"{locale}.{suffix} wants {{{ph}}}")
        self.assertEqual(render(DICT["en"][suffix], params), result["message"])
        SEEN.add(suffix)

    def test_writes_with_no_output(self):
        with patch.object(network_svc, "_sh", return_value=(0, "", "")):
            for result in (
                network_svc.set_service_dhcp("LAN"),
                network_svc.set_service_manual("LAN", "192.168.1.9", "255.255.255.0"),
                network_svc.set_service_dns("LAN", ["1.1.1.1"]),
                network_svc.set_service_dns("LAN", []),
                network_svc.set_service_enabled("LAN", True),
                network_svc.set_service_enabled("LAN", False),
                network_svc.set_service_order(["LAN", "Wi-Fi"]),
                network_svc.set_wifi_power(True),
                network_svc.set_wifi_power(False),
            ):
                self.assertTrue(result["ok"])
                self.keyed(result)

    def test_enabled_text_names_the_service(self):
        with patch.object(network_svc, "_sh", return_value=(0, "", "")):
            result = network_svc.set_service_enabled("LAN", False)
        self.assertEqual(result["message"], "Disabled LAN")
        self.assertEqual(result["params"], {"service": "LAN"})

    def test_timeout_and_bare_failure(self):
        with patch.object(network_svc, "_sh", return_value=(-1, "", "timeout")):
            result = network_svc.set_service_dns("LAN", ["1.1.1.1"])
        self.assertFalse(result["ok"])
        self.keyed(result)
        self.assertEqual(result["params"], {"timeout": "10"})
        with patch.object(network_svc, "_sh", return_value=(3, "", "")):
            result = network_svc.set_service_dhcp("LAN")
        self.assertEqual(result["message"], "exit 3")
        self.keyed(result)

    def test_text_the_tool_printed_has_no_key(self):
        with patch.object(network_svc, "_sh", return_value=(4, "", "** Error: bad service")):
            result = network_svc.set_service_dns("LAN", ["1.1.1.1"])
        self.assertEqual(result["message"], "** Error: bad service")
        self.keyed(result, expect_key=False)
        self.assertNotIn("params", result)
        with patch.object(network_svc, "_sh", return_value=(0, "Set DHCP", "")):
            self.keyed(network_svc.set_service_dhcp("LAN"), expect_key=False)

    def test_no_wifi_adapter(self):
        with patch.object(network_svc, "_wifi_devices", return_value=[]), \
             patch.object(network_svc, "hardware_ports", return_value=[{"port": "Ethernet"}]):
            result = network_svc.set_wifi_power(True)
            self.assertEqual(result["message"], "No Wi-Fi adapter found")
            self.keyed(result)
            self.keyed(network_svc.wifi_power_status())

    def test_wifi_power_status(self):
        for native in (True, False):
            with patch.object(network_svc.wifi_native, "airport_power", return_value=native):
                self.keyed(network_svc.wifi_power_status())
        with patch.object(network_svc.wifi_native, "airport_power", return_value=None), \
             patch.object(network_svc, "_sh", return_value=(0, "Wi-Fi Power (en0): On", "")):
            result = network_svc.wifi_power_status()
        self.assertTrue(result["on"])
        self.keyed(result, expect_key=False)  # networksetup's own sentence
        with patch.object(network_svc.wifi_native, "airport_power", return_value=None), \
             patch.object(network_svc, "_sh", return_value=(2, "", "")):
            result = network_svc.wifi_power_status()
        self.assertEqual(result["message"], "exit 2")
        self.keyed(result)

    def test_ip_alias_results(self):
        with patch.object(network_svc, "_validate_device", side_effect=lambda d: d), \
             patch.object(network_svc, "_sh", return_value=(0, "", "")):
            self.keyed(network_svc.add_ip_alias("en0", "192.168.1.204"))
            self.keyed(network_svc.remove_ip_alias("en0", "192.168.1.204"))
        with patch.object(network_svc, "_validate_device", side_effect=lambda d: d), \
             patch.object(network_svc, "_sh", return_value=(1, "", "ifconfig: bad")):
            self.keyed(network_svc.add_ip_alias("en0", "192.168.1.204"), expect_key=False)

    def test_profile_switch(self):
        services = [
            {"name": "Wi-Fi", "hardware_port": "Wi-Fi", "device": "en0"},
            {"name": "LAN", "hardware_port": "USB 10/100/1000 LAN", "device": "en7"},
        ]
        with patch.object(network_svc, "network_services", return_value=services), \
             patch.object(network_svc, "_sh", return_value=(0, "", "")), \
             patch.object(network_svc.time, "sleep"), \
             patch.object(network_svc, "ensure_aliases_on_preferred", return_value={
                 "ok": True, "message": "Preferred interface en7 (LAN) · done",
                 "message_key": "netmsg.autobind_done", "params": {"target": "en7", "service": "LAN"},
             }):
            result = network_svc.switch_profile("wifi_only")
        self.assertTrue(result["ok"])
        lines = []
        for step in result["steps"]:
            label_key = step["step_key"][len("netmsg."):]
            params = step["params"]
            self.assertIn(label_key, DICT["en"])
            lines.append(f"{render(DICT['en'][label_key], params)}: "
                         f"{render(DICT['en'][step['message_key'][len('netmsg.'):]], params)}".rstrip())
            SEEN.add(label_key)
            SEEN.add(step["message_key"][len("netmsg."):])
        # Re-assembled from the keys, the lines are the backend's own joined message.
        self.assertEqual("; ".join(lines), result["message"])
        labels = {s["step_key"] for s in result["steps"]}
        self.assertEqual(
            labels,
            {"netmsg.step_enable", "netmsg.step_wifi_radio", "netmsg.step_disable",
             "netmsg.step_order", "netmsg.step_rebind"},
        )

    def test_profile_that_strands_nothing_when_the_kept_link_failed(self):
        services = [
            {"name": "Wi-Fi", "hardware_port": "Wi-Fi", "device": "en0"},
            {"name": "LAN", "hardware_port": "USB 10/100/1000 LAN", "device": "en7"},
        ]

        def enable(name, on):
            if on and name == "Wi-Fi":
                return {"ok": False, "message": "boom"}
            return {"ok": True, "message": ("Enabled " if on else "Disabled ") + name}

        with patch.object(network_svc, "network_services", return_value=services), \
             patch.object(network_svc, "set_service_enabled", side_effect=enable), \
             patch.object(network_svc, "set_wifi_power", return_value={"ok": True, "message": "Wi-Fi on"}), \
             patch.object(network_svc, "set_service_order", return_value={"ok": True, "message": "x"}), \
             patch.object(network_svc.time, "sleep"), \
             patch.object(network_svc, "ensure_aliases_on_preferred", return_value={"ok": True, "message": ""}):
            result = network_svc.switch_profile("wifi_only")
        skipped = [s for s in result["steps"] if s.get("message_key") == "netmsg.skipped_link"]
        self.assertEqual(len(skipped), 1)
        self.assertEqual(skipped[0]["step"], "disable LAN")
        self.assertEqual(skipped[0]["params"], {"name": "LAN"})
        self.keyed({"message": skipped[0]["message"], "message_key": skipped[0]["message_key"]})

    def test_profile_without_a_usable_service(self):
        for profile, services, suffix in (
            ("ethernet_only", [{"name": "Wi-Fi", "hardware_port": "Wi-Fi", "device": "en0"}], "no_usable_wired"),
            ("wifi_only", [{"name": "LAN", "hardware_port": "LAN", "device": "en7"}], "no_usable_wifi"),
        ):
            with patch.object(network_svc, "network_services", return_value=services):
                result = network_svc.switch_profile(profile)
            self.assertFalse(result["ok"])
            self.assertEqual(result["message_key"], f"netmsg.{suffix}")
            self.keyed(result)

    def test_auto_bind(self):
        base = {"auto_bind": False, "ips": [], "netmask": "255.255.255.255"}
        with patch.object(network_svc, "_alias_settings", return_value=base), \
             patch.object(network_svc, "preferred_active_device", return_value=None):
            self.keyed(network_svc._ensure_aliases_on_preferred(force=False))
        with patch.object(network_svc, "_alias_settings", return_value={**base, "auto_bind": True}), \
             patch.object(network_svc, "preferred_active_device", return_value=None):
            self.keyed(network_svc._ensure_aliases_on_preferred(force=False))
        ips = {**base, "auto_bind": True, "ips": ["192.168.1.204"]}
        with patch.object(network_svc, "_alias_settings", return_value=ips), \
             patch.object(network_svc, "preferred_active_device", return_value=None), \
             patch.object(network_svc, "interfaces", return_value=[{"name": "en0"}]), \
             patch.object(network_svc, "_network_service_order_entries", return_value=["LAN"]):
            self.keyed(network_svc._ensure_aliases_on_preferred(force=False))
        preferred = {"device": "en7", "service": "LAN"}
        with patch.object(network_svc, "_alias_settings", return_value=ips), \
             patch.object(network_svc, "preferred_active_device", return_value=preferred), \
             patch.object(network_svc, "find_ip_locations", return_value=[]), \
             patch.object(network_svc, "add_ip_alias", return_value={"ok": True, "message": "Alias added"}), \
             patch.object(network_svc, "_alias_local_route", return_value={"ok": True}):
            done = network_svc._ensure_aliases_on_preferred(force=False)
        self.assertTrue(done["ok"])
        self.keyed(done)
        with patch.object(network_svc, "_alias_settings", return_value=ips), \
             patch.object(network_svc, "preferred_active_device", return_value=preferred), \
             patch.object(network_svc, "find_ip_locations", return_value=[]), \
             patch.object(network_svc, "add_ip_alias", return_value={"ok": False, "message": "no"}), \
             patch.object(network_svc, "_alias_local_route", return_value={"ok": False}):
            partial = network_svc._ensure_aliases_on_preferred(force=False)
        self.assertFalse(partial["ok"])
        self.keyed(partial)

    def test_zz_every_entry_is_rendered_by_a_scenario(self):
        if len(SEEN) < 15:
            self.skipTest("run the whole class: the scenarios did not all execute")
        self.assertEqual(sorted(set(DICT["en"]) - SEEN), [])


if __name__ == "__main__":
    unittest.main()
