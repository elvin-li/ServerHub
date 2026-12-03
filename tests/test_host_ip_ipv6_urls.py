"""URLs built from ``host_ip`` put an IPv6 address in brackets.

``host_ip`` accepts IPv6, bare or bracketed (L34), but every consumer wrote
``http://{host}:{port}``: a bare ``fd00::20`` made links no browser opens,
and a bracketed ``[fd00::20]`` reached the compose ``HOST_IP`` env with its
brackets.  ``host_ip()`` now answers the bare address (env values, socket
probes, displays) and URL builders wrap it with ``url_host``.
"""
from __future__ import annotations

import unittest
from unittest import mock

from hub import (
    adaptive,
    apps_manage_svc,
    catalog,
    host_address,
    native_catalog,
    power_svc,
    services_manage_svc,
    shares_svc,
)

#: configured host_ip -> (bare address, URL host)
_CASES = {
    "192.168.1.20": ("192.168.1.20", "192.168.1.20"),
    "nas.local": ("nas.local", "nas.local"),
    "fd00::20": ("fd00::20", "[fd00::20]"),
    "[fd00::20]": ("fd00::20", "[fd00::20]"),
    "fe80::1%en0": ("fe80::1%en0", "[fe80::1%25en0]"),
}


def _configured(value):
    return mock.patch.object(host_address, "configured_host", return_value=value)


class HelperTests(unittest.TestCase):
    def test_bare_and_url_host(self):
        for value, (bare, url) in _CASES.items():
            with self.subTest(value=value):
                self.assertEqual(host_address.bare_host(value), bare)
                self.assertEqual(host_address.url_host(value), url)

    def test_url_host_is_idempotent(self):
        for value in _CASES:
            with self.subTest(value=value):
                once = host_address.url_host(value)
                self.assertEqual(host_address.url_host(once), once)

    def test_non_ipv6_and_non_str_pass_through(self):
        for value in ("", "localhost", "[nas]", "[10.0.0.1]", "::zz", None, b"fd00::20"):
            with self.subTest(value=value):
                self.assertIs(host_address.url_host(value), value)
                self.assertIs(host_address.bare_host(value), value)

    def test_host_ip_answers_the_bare_address(self):
        for value, (bare, _url) in _CASES.items():
            with self.subTest(value=value), _configured(value):
                self.assertEqual(host_address.host_ip(), bare)


class TemplateTests(unittest.TestCase):
    def _resolve(self, value, template):
        with _configured(value):
            return host_address.resolve_template(template)

    def test_url_host_position_is_bracketed_env_stays_bare(self):
        for value, (bare, url) in _CASES.items():
            with self.subTest(value=value):
                self.assertEqual(self._resolve(value, "http://{host}:8080/x"), f"http://{url}:8080/x")
                self.assertEqual(self._resolve(value, "http://admin@{host_ip}:81"), f"http://admin@{url}:81")
                self.assertEqual(self._resolve(value, "HOST_IP={host}"), f"HOST_IP={bare}")
                self.assertEqual(self._resolve(value, "{host}"), bare)

    def test_a_template_that_brackets_itself_is_left_alone(self):
        self.assertEqual(self._resolve("fd00::20", "http://[{host}]:8080"), "http://[fd00::20]:8080")

    def test_unknown_variables_stay(self):
        self.assertEqual(self._resolve("fd00::20", "http://{nope}:1"), "http://{nope}:1")


class ConsumerTests(unittest.TestCase):
    def test_catalog_url_template_and_env(self):
        meta = {"url_template": "http://{{HOST_IP}}:{{HOST_PORT}}/?h={{HOST_IP}}"}
        for value, (bare, url) in _CASES.items():
            with self.subTest(value=value), _configured(value):
                env = catalog.auto_var_values()["HOST_IP"]
                self.assertEqual(env, bare)
                self.assertEqual(
                    catalog._suggest_url(meta, {"HOST_IP": env, "HOST_PORT": "8080"}),
                    f"http://{url}:8080/?h={bare}",
                )

    def test_adaptive_guess_http_url(self):
        for value, (_bare, url) in _CASES.items():
            with (
                self.subTest(value=value),
                _configured(value),
                mock.patch.object(adaptive, "port_open", return_value=True),
                mock.patch.object(adaptive, "_recently_not_http", return_value=False),
                mock.patch.object(adaptive, "_probe_protocol", return_value=("http", b"HTTP/1.1 200 OK\r\n")),
            ):
                self.assertEqual(adaptive.guess_http_url(8765), f"http://{url}:8765")

    def test_native_catalog_resolve_url(self):
        for value, (bare, url) in _CASES.items():
            with self.subTest(value=value):
                self.assertEqual(native_catalog._resolve_url("", bare, [8384]), f"http://{url}:8384")
                self.assertEqual(native_catalog._resolve_url("vnc://{{HOST}}", bare, []), f"vnc://{url}")
                with _configured(value):
                    self.assertEqual(native_catalog._host_for_url(), url)

    def test_apps_known_stack_url(self):
        for value, (_bare, url) in _CASES.items():
            with self.subTest(value=value), _configured(value):
                self.assertEqual(apps_manage_svc._url_from_known_stack("grafana"), f"http://{url}:3000")

    def test_services_url_from_inspect(self):
        insp = {"NetworkSettings": {"Ports": {"80/tcp": [{"HostIp": "0.0.0.0", "HostPort": "8080"}]}}}
        for value, (_bare, url) in _CASES.items():
            with self.subTest(value=value), _configured(value):
                self.assertEqual(services_manage_svc._url_from_inspect(insp), f"http://{url}:8080")

    def test_shares_connection_url(self):
        for value, (_bare, url) in _CASES.items():
            with self.subTest(value=value), _configured(value):
                self.assertEqual(shares_svc._connection_url("Media"), f"smb://{url}/Media")

    def test_screen_sharing_url_and_display(self):
        for value, (bare, url) in _CASES.items():
            with (
                self.subTest(value=value),
                _configured(value),
                mock.patch.object(power_svc, "_screensharing_running", return_value=True),
            ):
                answer = power_svc.screensharing_status()
                self.assertEqual(answer["host"], bare)
                self.assertEqual(answer["vnc_url"], f"vnc://{url}:{power_svc.VNC_PORT}")


if __name__ == "__main__":
    unittest.main()
