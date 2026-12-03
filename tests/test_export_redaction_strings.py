"""services.yaml export redacts credentials inside free text (RSEC2 T2).

After R5 the export still wrote these in clear: a URL inside a longer
string (``urlsplit`` of the whole string finds no netloc), every URL after
the first, a scalar ``MYSQL_PWD=pw`` (the ``KEY=value`` rule was list-only),
``export DB_PASSWORD=pw``, token-only userinfo (``https://ghp_…@github.com``),
the keys ``webhook``/``authorization``/``auth``/``credentials``/``cookie``,
and curl ``-u user:pw`` / ``Authorization:`` headers in a healthcheck.
Values that carry no secret must come out unchanged.
"""
from __future__ import annotations

import unittest

from hub.routers import settings_api

R = "***redacted***"


def _export_scalar(key: str, value: str) -> str:
    return settings_api._redact_export({"svc": {key: value}})["svc"][key]


class StringSecretTests(unittest.TestCase):
    def test_rsec2_probe_strings_are_redacted(self):
        cases = {
            ("DSN", "pg_dump postgres://u:pw@h/db"): f"pg_dump postgres://u:{R}@h/db",
            ("command", "psql postgres://u:p%40ss@h/db"): f"psql postgres://u:{R}@h/db",
            ("command", "a postgres://u:pw1@h/db b mysql://r:pw2@h2/x"):
                f"a postgres://u:{R}@h/db b mysql://r:{R}@h2/x",
            ("env2", "MYSQL_PWD=pw"): f"MYSQL_PWD={R}",
            ("command", "export DB_PASSWORD=pw"): f"export DB_PASSWORD={R}",
            ("repo", "https://ghp_abc@github.com/x"): f"https://{R}@github.com/x",
            ("repo", "https://" + "a" * 40 + "@git.lan/x"): f"https://{R}@git.lan/x",
            ("healthcheck", "curl -u admin:hunter2 http://x"):
                f"curl -u admin:{R} http://x",
            ("healthcheck", "curl --user admin:hunter2 http://x"):
                f"curl --user admin:{R} http://x",
            ("healthcheck", "curl --user=admin:hunter2 http://x"):
                f"curl --user=admin:{R} http://x",
            ("healthcheck", "curl -H 'Authorization: Bearer abc' http://x"):
                f"curl -H 'Authorization: Bearer {R}' http://x",
            ("healthcheck", 'curl -H "Cookie: sid=abc" http://x'):
                f'curl -H "Cookie: {R}" http://x',
            ("command", "PGPASSWORD=pw pg_dump -h db"): f"PGPASSWORD={R} pg_dump -h db",
            ("url", "https://h/x?access_token=abc&x=1"): f"https://h/x?access_token={R}&x=1",
            ("url", "postgres://u:p@ss@h/db"): f"postgres://u:{R}@h/db",
        }
        for (key, value), want in cases.items():
            with self.subTest(value=value):
                got = _export_scalar(key, value)
                self.assertEqual(got, want)

    def test_secret_key_names(self):
        for key in ("webhook", "webhook_url", "slack_webhook", "discord_webhook_url",
                    "authorization", "Authorization", "auth", "credentials", "cookie"):
            with self.subTest(key=key):
                self.assertEqual(_export_scalar(key, "Bearer abc"), R)

    def test_auth_mapping_still_recurses(self):
        data = {"settings": {"auth": {"enabled": True, "username": "admin",
                                      "password_hash": "x"}}}
        out = settings_api._redact_export(data)["settings"]["auth"]
        self.assertIs(out["enabled"], True)
        self.assertEqual(out["username"], "admin")
        self.assertEqual(out["password_hash"], R)

    def test_list_items(self):
        data = {"env": ["export DB_PASSWORD=pw", "export TZ=UTC", "MYSQL_PWD=my pw",
                        "CMD=pg_dump postgres://u:pw@h/db"]}
        out = settings_api._redact_export(data)["env"]
        self.assertEqual(out, [f"export DB_PASSWORD={R}", "export TZ=UTC",
                               f"MYSQL_PWD={R}", f"CMD=pg_dump postgres://u:{R}@h/db"])

    def test_non_secret_strings_unchanged(self):
        for value in (
            "ssh://git@host/repo", "https://git@github.com/x", "user@example.com",
            "docker run -u 1000:1000 img", "curl -u 1000:1000 http://x",
            "docker run -u app:app img",  # no curl: -u is not a credential
            "https://example.com/a?b=c@d", "TZ=UTC run", "time: 12:30",
            "MYAPP_PGPASSWORD", "https://example.com:8443/x", "a=b c=d",
            "postgres://u@h/db", "Authorization required",
        ):
            with self.subTest(value=value):
                self.assertEqual(_export_scalar("command", value), value)


if __name__ == "__main__":
    unittest.main()
