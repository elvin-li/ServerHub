"""The bookmark probe checks the address it dials, not only the typed name.

``_is_blocked_probe_host`` decides from the literal hostname, so any DNS name
that resolves to 127.0.0.1 or 169.254.169.254 (``127.0.0.1.nip.io``, a
container label pointing at a rebinding domain) used to be probed anyway and
its status shown on the dashboard.  The probe connection now resolves once,
skips loopback / link-local / unspecified / multicast answers and dials the
checked address itself, so a second lookup cannot rebind it.
"""
from __future__ import annotations

import socket
import unittest
from unittest import mock

from hub import bookmarks_svc


def _ai(*ips):
    out = []
    for ip in ips:
        fam = socket.AF_INET6 if ":" in ip else socket.AF_INET
        sa = (ip, 443, 0, 0) if fam == socket.AF_INET6 else (ip, 443)
        out.append((fam, socket.SOCK_STREAM, 6, "", sa))
    return out


class ProbeDnsPinTests(unittest.TestCase):
    def _probe(self, url, answers):
        dialed = []

        def fake_connect(address, timeout=None, *a, **k):
            dialed.append(address[0])
            raise ConnectionRefusedError(61, "refused")

        with (
            mock.patch.object(socket, "getaddrinfo", return_value=answers) as gai,
            mock.patch.object(socket, "create_connection", side_effect=fake_connect),
        ):
            result = bookmarks_svc._probe(url, timeout=0.5)
        return result, dialed, gai

    def test_name_resolving_to_loopback_or_metadata_is_not_dialed(self):
        for ips in (("127.0.0.1",), ("169.254.169.254",), ("::1",), ("0.0.0.0",),
                    ("::ffff:127.0.0.1",), ("fe80::1",), ("127.0.0.1", "169.254.169.254")):
            for scheme in ("http", "https"):
                with self.subTest(ips=ips, scheme=scheme):
                    result, dialed, _ = self._probe(f"{scheme}://rebind.example/", _ai(*ips))
                    self.assertEqual(dialed, [])
                    self.assertFalse(result["ok"])
                    self.assertIn("blocked host", result["error"])

    def test_dials_the_checked_address_and_skips_blocked_answers(self):
        result, dialed, gai = self._probe(
            "https://mac.local:8443/", _ai("fe80::1", "127.0.0.1", "192.168.1.5")
        )
        self.assertEqual(dialed, ["192.168.1.5"])
        self.assertFalse(result["ok"])
        self.assertEqual(gai.call_count, 1)

    def test_public_and_lan_answers_still_probe(self):
        for ips in (("93.184.216.34",), ("10.0.0.7",), ("198.18.0.5",)):
            with self.subTest(ips=ips):
                _, dialed, _ = self._probe("http://svc.example/", _ai(*ips))
                self.assertEqual(dialed, [ips[0]])

    def test_https_keeps_sni_and_verification_on_the_hostname(self):
        seen = {}

        class Ctx:
            def wrap_socket(self, sock, server_hostname=None):
                seen["sni"] = server_hostname
                raise OSError("stop")

        sock = mock.MagicMock()
        with (
            mock.patch.object(socket, "getaddrinfo", return_value=_ai("93.184.216.34")),
            mock.patch.object(socket, "create_connection", return_value=sock),
            mock.patch.object(bookmarks_svc.ssl, "create_default_context", return_value=Ctx()),
        ):
            bookmarks_svc._probe("https://svc.example/", timeout=0.5)
        self.assertEqual(seen["sni"], "svc.example")


if __name__ == "__main__":
    unittest.main()
