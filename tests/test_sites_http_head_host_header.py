"""L25 S19: the Sites probe never writes a header-breaking ``Host:`` value.

``_http_head`` builds the request line by line from a discovered server name
(nginx ``server_name``, cloudflared ``hostname``, an lsof bind address).  The
parsers limit those names today, but the probe is where the bytes hit the
wire, so it validates the value itself: a CR/LF, space or other byte outside a
host name means no request is sent (and no connection made).
"""
from __future__ import annotations

import unittest
from unittest import mock

from hub import sites_svc


class _Sock:
    def __init__(self):
        self.sent = b""

    def settimeout(self, _t):
        pass

    def sendall(self, data):
        self.sent += data

    def recv(self, _n):
        return b"HTTP/1.1 200 OK\r\n"

    def close(self):
        pass


class HttpHeadHostHeaderTests(unittest.TestCase):
    def _probe(self, host, host_header):
        sock = _Sock()
        with mock.patch.object(sites_svc.socket, "create_connection", return_value=sock) as conn:
            result = sites_svc._http_head(host, 8080, False, host_header, timeout=0.1)
        return result, sock, conn

    def test_crlf_in_host_header_sends_nothing(self):
        for bad in ("a.example\r\nX-Evil: 1", "a.example\nb", "a b.example", "a\x00b"):
            with self.subTest(bad=bad):
                (status, _detail), sock, conn = self._probe("127.0.0.1", bad)
                self.assertEqual(sock.sent, b"")
                conn.assert_not_called()
                self.assertEqual(status, "warn")

    def test_crlf_in_target_host_sends_nothing(self):
        (status, _detail), sock, conn = self._probe("10.0.0.5\r\nX: y", None)
        self.assertEqual(sock.sent, b"")
        conn.assert_not_called()
        self.assertEqual(status, "warn")

    def test_ordinary_names_still_probe(self):
        for host, hh, expect in (
            ("127.0.0.1", "photos.example.com", b"Host: photos.example.com\r\n"),
            ("127.0.0.1", None, b"Host: localhost\r\n"),
            ("192.168.1.20", None, b"Host: 192.168.1.20\r\n"),
            ("127.0.0.1", "nas.lan:8443", b"Host: nas.lan:8443\r\n"),
            ("fe80::1", None, b"Host: fe80::1\r\n"),
        ):
            with self.subTest(host=host, hh=hh):
                (status, detail), sock, _conn = self._probe(host, hh)
                self.assertEqual((status, detail), ("ok", "HTTP 200"))
                self.assertIn(expect, sock.sent)


if __name__ == "__main__":
    unittest.main()
