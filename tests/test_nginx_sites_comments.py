"""``adaptive.nginx_sites`` ignores commented-out ``server_name`` directives.

The ``server_name`` regex ran on the raw file, so ``# server_name old.example;``
and a trailing ``# was: legacy.example;`` showed up as names the site answers to.
Comments are dropped the way nginx's tokenizer reads them: ``#`` at the start of
a token, to the end of the line.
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


if __name__ == "__main__":
    unittest.main()
