"""Number-shaped hosts that are not valid IPs are neither LAN names nor probe targets.

macOS ``getaddrinfo`` wraps an over-range hex/decimal host to its low 32 bits
(``0x1a9fea9fe`` -> 169.254.169.254, ``6425673729`` -> 127.0.0.1) or clamps it
(``0x1ffffffff`` -> 255.255.255.255).  ``_ip_from_host`` refuses those
spellings, so the bookmark probe used to call ``0x1ffffffff`` a dotless LAN
name (TLS verification off) and never blocked ``0x1a9fea9fe`` before the
connect.  A host made only of number parts that we cannot classify is now
blocked, and never a LAN name.
"""
from __future__ import annotations

import unittest
import urllib.request
from unittest import mock

from hub import bookmarks_svc, http_guard

_UNCLASSIFIED = (
    "0x1ffffffff",            # hex past the dword (clamped by macOS)
    "0x1a9fea9fe",            # hex, wraps to 169.254.169.254 on macOS
    "0x17f000001",            # hex, wraps to 127.0.0.1
    "0xffffffffff7f000001",   # long hex, wraps to 127.0.0.1
    "6425673729",             # decimal, wraps to 127.0.0.1
    "4294967296",             # decimal 2**32 -> 0.0.0.0
    "037777777777777",        # octal past the dword
    "0x17f.1",                # mixed dotted, over-range first part
    "127.0x1000001",          # mixed dotted, over-range last part
    "0x10000007f.0.0.1",      # dotted, over-range hex part
    "0X1FFFFFFFF",            # upper case
)


class NumericHostShapeTests(unittest.TestCase):
    def test_unclassified_numbers_are_not_lan_names(self):
        for host in _UNCLASSIFIED:
            with self.subTest(host=host):
                self.assertFalse(bookmarks_svc._is_private_host(host))

    def test_unclassified_numbers_are_blocked_before_connect(self):
        for host in _UNCLASSIFIED:
            with self.subTest(host=host):
                self.assertTrue(bookmarks_svc._is_blocked_probe_host(host))
                with mock.patch.object(
                    urllib.request, "build_opener", side_effect=AssertionError("opened")
                ):
                    result = bookmarks_svc._probe(f"https://{host}/")
                self.assertEqual(result["error"], "blocked host")

    def test_valid_number_spellings_keep_their_address_class(self):
        # Private (LAN, TLS off) in every valid spelling.
        for host in ("0xc0a80001", "3232235521", "030052000001", "192.168.0x1", "0xc0.0xa8.0.1"):
            with self.subTest(host=host):
                self.assertTrue(bookmarks_svc._is_private_host(host))
                self.assertFalse(bookmarks_svc._is_blocked_probe_host(host))
        # Public: verified, not blocked.
        for host in ("0x08080808", "134744072", "8.0x80808", "010.010.010.010"):
            with self.subTest(host=host):
                self.assertFalse(bookmarks_svc._is_private_host(host))
                self.assertFalse(bookmarks_svc._is_blocked_probe_host(host))
        # Loopback / metadata: blocked.
        for host in ("0x7f000001", "2130706433", "017700000001", "127.1", "0xa9.254.0xa9.254"):
            with self.subTest(host=host):
                self.assertTrue(bookmarks_svc._is_blocked_probe_host(host))

    def test_letter_lan_names_stay_lan(self):
        for host in ("nas", "pi4", "0xnas", "x0", "beef", "deadbeef", "box-0x1"):
            with self.subTest(host=host):
                self.assertTrue(bookmarks_svc._is_private_host(host))
                self.assertFalse(bookmarks_svc._is_blocked_probe_host(host))

    def test_local_http_origin_refuses_unclassified_numbers(self):
        for host in _UNCLASSIFIED:
            with self.subTest(host=host):
                self.assertIsNone(http_guard.local_http_origin(f"http://{host}:2283"))
        self.assertEqual(http_guard.local_http_origin("http://nas:2283"), "http://nas:2283")
        self.assertEqual(
            http_guard.local_http_origin("http://0xc0a80001:2283"), "http://0xc0a80001:2283"
        )

    def test_is_numeric_host(self):
        for host in _UNCLASSIFIED + ("0x7f000001", "127.0.0.1", "1", "0x", "0", "127.0.0.1."):
            with self.subTest(host=host):
                self.assertTrue(http_guard.is_numeric_host(host))
        for host in ("nas", "deadbeef", "0xg", "1.2.3.4.5", "", "::1", "1..2", "١٢٣", None, 5):
            with self.subTest(host=host):
                self.assertFalse(http_guard.is_numeric_host(host))


if __name__ == "__main__":
    unittest.main()
