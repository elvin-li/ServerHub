"""PUT /api/settings and PUT /api/identity gate ``host_ip``.

Both routes stored any string.  ``host_ip`` becomes ``{host}`` in bookmark
and compose URLs (hub.host_address.host_ip / template_variables), so a value
such as ``nas.local:8086``, ``http://nas`` or ``a b`` produced links that no
browser can open, and the only sign was a broken link somewhere else.
A write now has to be an automatic selector, an IP literal or a DNS hostname;
anything else is the coded 400 ``settings.invalid_host_ip`` before any write.
"""
from __future__ import annotations

import sys
import unittest
from pathlib import Path
from unittest import mock

from fastapi import HTTPException

BASE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE))

from hub import identity_svc  # noqa: E402
from hub.routers import settings_api  # noqa: E402

_GOOD = (
    "", "auto", "AUTO", "dhcp", "192.168.1.20", "10.0.0.9", "fd00::20",
    "[fd00::20]", "nas", "nas.local", "mac-mini.lan", "server1.example.com",
    "xn--bcher-kva.example", "fe80::1%en0", "[fe80::1%en0]", "fe80::1%utun3.v-1_",
)
_BAD = (
    "nas.local:8086", "192.168.1.20:8086", "http://nas", "nas/path", "a b",
    "na\ts", "-nas", "nas-", "nas..local", ".nas", "nas_box", "999.1.1.1",
    "1.2.3", "a" * 64 + ".lan", "user@nas", "nas?x", "[nas]", "[10.0.0.1]",
    "na\x00s", "nas\ud800",
    # RSEC2 T1: ``ipaddress`` takes any scope id text after ``%``.
    'fe80::1%x"><img src=x onerror=alert(1)>', "fe80::1%a b", "fe80::1%a\r\nHost: evil",
    "fe80::1%@evil.com", "[fe80::1%@evil.com]", "fe80::1%" + "a" * 16,
)


class ValidatorTests(unittest.TestCase):
    def test_accepts_selectors_addresses_and_hostnames(self):
        for value in _GOOD:
            with self.subTest(value=value):
                self.assertEqual(identity_svc.validate_host_ip(value), value.strip())

    def test_strips_surrounding_whitespace(self):
        self.assertEqual(identity_svc.validate_host_ip("  10.0.0.9 \n"), "10.0.0.9")

    def test_refuses_what_cannot_be_a_url_host(self):
        for value in _BAD:
            with self.subTest(value=value):
                with self.assertRaises(HTTPException) as raised:
                    identity_svc.validate_host_ip(value)
                self.assertEqual(raised.exception.status_code, 400)
                self.assertEqual(raised.exception.detail["code"], "settings.invalid_host_ip")

    def test_overlong_hostname_is_refused(self):
        name = ".".join(["a" * 63] * 4)  # 255 chars
        with self.assertRaises(HTTPException):
            identity_svc.validate_host_ip(name)


class SettingsPutTests(unittest.TestCase):
    def _put(self, host):
        with (
            mock.patch.object(settings_api, "update_settings") as saved,
            mock.patch.object(settings_api, "_public_settings", lambda: {}),
        ):
            try:
                settings_api.put_settings(settings_api.SettingsPatch(host_ip=host))
            except HTTPException as exc:
                return exc, saved
        return None, saved

    def test_bad_host_is_refused_before_the_write(self):
        exc, saved = self._put("nas.local:8086")
        self.assertIsNotNone(exc)
        self.assertEqual(exc.detail["code"], "settings.invalid_host_ip")
        saved.assert_not_called()

    def test_scope_id_that_steers_a_link_is_refused_before_the_write(self):
        exc, saved = self._put("fe80::1%@evil.com")
        self.assertEqual(exc.detail["code"], "settings.invalid_host_ip")
        saved.assert_not_called()

    def test_good_host_is_saved_stripped(self):
        exc, saved = self._put(" 192.168.1.20 ")
        self.assertIsNone(exc)
        saved.assert_called_once()
        self.assertEqual(saved.call_args[0][0]["host_ip"], "192.168.1.20")


class IdentityPutTests(unittest.TestCase):
    def _set(self, host):
        with (
            mock.patch.object(identity_svc, "update_settings") as saved,
            mock.patch.object(identity_svc, "get_identity", return_value={}),
        ):
            try:
                identity_svc.set_identity(host_ip=host)
            except HTTPException as exc:
                return exc, saved
        return None, saved

    def test_bad_host_is_refused_before_the_write(self):
        exc, saved = self._set("http://nas")
        self.assertIsNotNone(exc)
        self.assertEqual(exc.detail["code"], "settings.invalid_host_ip")
        saved.assert_not_called()

    def test_scope_id_that_steers_a_link_is_refused_before_the_write(self):
        exc, saved = self._set("fe80::1%a\r\nHost: evil")
        self.assertEqual(exc.detail["code"], "settings.invalid_host_ip")
        saved.assert_not_called()

    def test_interface_scope_id_is_saved(self):
        exc, saved = self._set("fe80::1%en0")
        self.assertIsNone(exc)
        saved.assert_called_once_with({"host_ip": "fe80::1%en0"})

    def test_good_host_is_saved(self):
        exc, saved = self._set("nas.local")
        self.assertIsNone(exc)
        saved.assert_called_once_with({"host_ip": "nas.local"})

    def test_length_cap_still_answers_first(self):
        exc, _saved = self._set("9" * (identity_svc.MAX_HOST_IP + 1))
        self.assertEqual(exc.detail["code"], "identity.value_too_long")


if __name__ == "__main__":
    unittest.main()
