"""``adaptive.nginx_sites`` ignores commented-out ``server_name`` and ``proxy_pass``.

The ``server_name`` regex ran on the raw file, so ``# server_name old.example;``
and a trailing ``# was: legacy.example;`` showed up as names the site answers to.
Comments are dropped the way nginx's tokenizer reads them: ``#`` at the start of
a token, to the end of the line.  ``proxy_pass`` upstreams get the same treatment:
a ``# proxy_pass http://old:3000;`` line is not an upstream the site uses.
"""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from unittest import mock

from hub import adaptive

_CONF = """\
server {
    listen 443 ssl;
    # server_name old.example;
  #server_name older.example;
    server_name nas.example www.nas.example;  # was: legacy.example;
    server_name  api.example;#trailing.example;
    location / { proxy_pass http://127.0.0.1:8080; }  # proxy_pass x;
    add_header X-Tag "a#b";
}
"""


class NginxSitesCommentTests(unittest.TestCase):
    def _sites(self, text):
        with tempfile.TemporaryDirectory() as tmp:
            conf_d = Path(tmp) / "Services" / "nginx" / "conf.d"
            conf_d.mkdir(parents=True)
            (conf_d / "site.conf").write_text(text)
            with mock.patch.object(Path, "home", return_value=Path(tmp)):
                return adaptive.nginx_sites()

    def test_commented_server_names_are_ignored(self):
        (site,) = self._sites(_CONF)
        self.assertEqual(site["server_names"], ["nas.example www.nas.example", "api.example"])
        self.assertEqual(site["listens"], [443])

    def test_hash_inside_a_token_is_not_a_comment(self):
        (site,) = self._sites("server_name a#b.example;\n")
        self.assertEqual(site["server_names"], ["a#b.example"])

    def test_plain_file_is_unchanged(self):
        (site,) = self._sites("server_name one.example two.example;\nserver_name three.example;\n")
        self.assertEqual(site["server_names"], ["one.example two.example", "three.example"])

    def test_commented_proxy_pass_upstreams_are_ignored(self):
        (site,) = self._sites(_CONF)
        self.assertEqual(site["upstreams"], ["http://127.0.0.1:8080"])

    def test_commented_out_location_block_leaves_no_upstream(self):
        text = (
            "server {\n"
            "    # location /old { proxy_pass http://127.0.0.1:3000; }\n"
            "    location /new { proxy_pass http://127.0.0.1:4000; } # proxy_pass http://gone:1;\n"
            "    #proxy_pass http://nospace:2;\n"
            "}\n"
        )
        (site,) = self._sites(text)
        self.assertEqual(site["upstreams"], ["http://127.0.0.1:4000"])

    def test_hash_inside_an_upstream_url_is_not_a_comment(self):
        (site,) = self._sites("location / { proxy_pass http://127.0.0.1:9000/a#b; }\n")
        self.assertEqual(site["upstreams"], ["http://127.0.0.1:9000/a#b"])

    def test_plain_upstreams_are_unchanged_and_still_capped_at_eight(self):
        text = "".join(f"proxy_pass http://127.0.0.1:{9000 + i};\n" for i in range(10))
        (site,) = self._sites(text)
        self.assertEqual(len(site["upstreams"]), 8)
        self.assertEqual(site["upstreams"][0], "http://127.0.0.1:9000")


if __name__ == "__main__":
    unittest.main()
