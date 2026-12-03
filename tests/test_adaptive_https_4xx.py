"""An HTTPS port that answers GET / with any 4xx still gets its link.

The plaintext branch of ``guess_http_url`` treats every 2xx-4xx status as
"a web server is here" (5xx means broken).  ``_https_url`` only accepted
301/302/401/403/404/421 from an HTTPError, so an HTTPS UI or API whose root
answers 400, 405, 406, 410 or 429 after a completed TLS handshake got no URL
while the same answer over plain HTTP got one.
"""
from __future__ import annotations

import io
import sys
import unittest
import urllib.error
from pathlib import Path
from unittest import mock

BASE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE))

from hub import adaptive  # noqa: E402


class _Opener:
    def __init__(self, code):
        self.code = code

    def open(self, req, timeout=None):
        raise urllib.error.HTTPError(req.full_url, self.code, "x", {}, io.BytesIO(b""))


class HttpsStatusTests(unittest.TestCase):
    def _url(self, code):
        with mock.patch("urllib.request.build_opener", return_value=_Opener(code)):
            return adaptive._https_url(8443, "10.0.0.9")

    def test_every_4xx_means_a_web_server(self):
        for code in (400, 401, 403, 404, 405, 406, 410, 421, 429):
            with self.subTest(code=code):
                self.assertEqual(self._url(code), "https://10.0.0.9:8443")

    def test_5xx_is_still_no_link(self):
        for code in (500, 502, 503):
            with self.subTest(code=code):
                self.assertIsNone(self._url(code))


if __name__ == "__main__":
    unittest.main()
