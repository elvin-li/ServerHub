"""Results and rows from several pages carry a ``bemsg`` dictionary key.

``message`` / ``detail`` stay as the English text (an older SPA, scripts and the
audit trail read it); ``message_key`` / ``detail_key`` and ``params`` are added
beside it (``hub.msg_i18n.text_keys``).  The SPA shows ``t(key, params)`` and
falls back to the English text.

Each producer below runs against stubbed probes.  The English dictionary text,
filled with the row's ``params``, must equal the English the row carries, so the
English page does not change.  Every key must exist in en, zh-CN and ja with the
same placeholders, and every dictionary entry must be rendered by a scenario.
Nothing runs on the host.
"""
from __future__ import annotations

import os
import re
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from hub import msg_i18n, shares_svc, sites_svc

BASE = Path(__file__).resolve().parent.parent
I18N = BASE / "web" / "src" / "i18n"
LOCALES = {"zh-CN": "zh-CN.js", "en": "en.js", "ja": "ja.js"}
PLACEHOLDER = re.compile(r"\{(\w+)\}")
PREFIX = "bemsg."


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
        out[m.group(1)] = re.sub(
            r"\\(.)", lambda e: "\n" if e.group(1) == "n" else e.group(1), m.group(2))
    raise AssertionError(f"{filename}: {group} is not closed")


DICT = {name: dictionary_group(f, "bemsg") for name, f in LOCALES.items()}
SEEN: set[str] = set()


def render(template: str, params: dict) -> str:
    return PLACEHOLDER.sub(lambda m: str(params[m.group(1)]), template)


class KeyedCase(unittest.TestCase):
    def keyed(self, row: dict, field: str = "message") -> str:
        """The key in *row* exists everywhere and renders the row's English."""
        key = row.get(f"{field}_key")
        self.assertIsNotNone(key, row)
        self.assertTrue(key.startswith(PREFIX), key)
        suffix = key[len(PREFIX):]
        SEEN.add(suffix)
        params = row.get("params", {})
        for name, entries in DICT.items():
            self.assertIn(suffix, entries, f"{name} lacks {suffix}")
        self.assertEqual(render(DICT["en"][suffix], params), row[field], key)
        for name in ("zh-CN", "ja"):
            self.assertEqual(set(PLACEHOLDER.findall(DICT[name][suffix])),
                             set(PLACEHOLDER.findall(DICT["en"][suffix])), f"{name}.{suffix}")
        return suffix


class DictionaryTests(unittest.TestCase):
    def test_locales_define_the_same_keys_and_placeholders(self):
        base = DICT["en"]
        self.assertGreater(len(base), 5)
        for name in ("zh-CN", "ja"):
            self.assertEqual(set(DICT[name]), set(base), name)
            for key, text in base.items():
                self.assertEqual(set(PLACEHOLDER.findall(DICT[name][key])),
                                 set(PLACEHOLDER.findall(text)), f"{name}.{key}")
                self.assertRegex(DICT[name][key], r"[\u3040-\u30ff\u3400-\u9fff]", f"{name}.{key}")

    def test_helper_shape(self):
        self.assertEqual(
            msg_i18n.text_keys("port_reachable", field="detail", port=8125),
            {"detail_key": "bemsg.port_reachable", "params": {"port": "8125"}},
        )
        self.assertEqual(msg_i18n.text_keys("x"), {"message_key": "bemsg.x"})

    def test_helper_survives_a_value_that_cannot_render(self):
        class Bomb:
            def __str__(self):
                raise RuntimeError("no")

        self.assertEqual(msg_i18n.text_keys("x", n=Bomb())["params"], {"n": ""})


class SharesAndSitesTests(KeyedCase):
    def test_file_service_port_detail(self):
        with (
            mock.patch.object(shares_svc, "port_open", lambda port, **kw: port == 8125),
            mock.patch.object(shares_svc, "host_ip", lambda: "192.168.1.9"),
            mock.patch.object(shares_svc, "cfg", lambda: {}),
            mock.patch.object(shares_svc, "resolve_value", lambda v: v),
        ):
            services = shares_svc.file_services()
        by = {s["id"]: s for s in services}
        self.assertEqual(by["filebrowser"]["detail"], "port :8125 reachable")
        self.assertEqual(self.keyed(by["filebrowser"], "detail"), "port_reachable")
        self.assertEqual(by["onedrive-share"]["detail"], "port :8281 unreachable")
        self.assertEqual(self.keyed(by["onedrive-share"], "detail"), "port_unreachable")

    def _cloudflared(self, text: str) -> dict:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "config.yml"
            path.write_text(text, encoding="utf-8")
            return {s["host"]: s for s in sites_svc.parse_cloudflared_config(path)}

    def test_unix_socket_origin_detail(self):
        with tempfile.TemporaryDirectory() as tmp:
            missing = os.path.join(tmp, "gone.sock")
            sites = self._cloudflared(
                "ingress:\n"
                f"  - hostname: gone.example.com\n    service: unix:{missing}\n"
                "  - hostname: hello.example.com\n    service: hello_world\n"
                f"  - hostname: '*.wild.example.com'\n    service: unix:{missing}\n"
                "  - hostname: '*.hello.example.com'\n    service: hello_world\n"
                "  - service: http_status:404\n"
            )
        gone = sites["gone.example.com"]
        self.assertEqual(gone["detail"], f"service unix:{missing} · socket missing")
        self.assertEqual(self.keyed(gone, "detail"), "service_socket_missing")
        hello = sites["hello.example.com"]
        self.assertEqual(hello["detail"], "service hello_world")
        self.assertEqual(self.keyed(hello, "detail"), "service")
        wild = sites["*.wild.example.com"]
        self.assertEqual(wild["detail"], f"wildcard hostname · service unix:{missing} · socket missing")
        self.assertEqual(self.keyed(wild, "detail"), "wildcard_service_socket_missing")
        wild_hello = sites["*.hello.example.com"]
        self.assertEqual(self.keyed(wild_hello, "detail"), "wildcard_service")

    def test_existing_socket_has_no_suffix(self):
        import socket
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "s.sock")
            srv = socket.socket(socket.AF_UNIX)
            self.addCleanup(srv.close)
            srv.bind(path)
            sites = self._cloudflared(f"ingress:\n  - hostname: up.example.com\n    service: unix:{path}\n")
        up = sites["up.example.com"]
        self.assertEqual(up["detail"], f"service unix:{path}")
        self.assertEqual(self.keyed(up, "detail"), "service")

    def test_rows_whose_detail_has_no_key_never_carry_a_stale_one(self):
        sites = self._cloudflared(
            "ingress:\n"
            "  - hostname: app.example.com\n    service: http://localhost:8080\n"
            "  - hostname: '*.wild.example.com'\n    service: http://localhost:8080\n"
            "  - service: http_status:404\n"
            "  - hostname: after.example.com\n    service: hello_world\n"
        )
        for host, site in sites.items():
            with self.subTest(host=host):
                self.assertNotIn("detail_key", site)
                self.assertNotIn("params", site)
        self.assertEqual(sites["after.example.com"]["detail"],
                         "listed after the catch-all rule; cloudflared never routes it")


class ZzEveryEntryIsRendered(unittest.TestCase):
    def test_zz_every_entry_is_rendered_by_a_scenario(self):
        if len(SEEN) < 4:
            self.skipTest("run the whole module: the scenarios did not all execute")
        shared = {k for k in DICT["en"] if not k.startswith(("nginx_", "cf_", "nc_"))}
        self.assertEqual(sorted(shared - SEEN), [])


if __name__ == "__main__":
    unittest.main()
