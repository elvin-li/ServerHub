"""services.yaml export redacts env-style secret names, URL credentials and
``KEY=value`` list items (security review R5).

The L05 name list covered ``*_PASSWORD``/``*_TOKEN``/``*_SECRET`` but not
``PGPASSWORD``, ``MYSQL_PWD``, ``AWS_SECRET_ACCESS_KEY``, ``SECRET_KEY`` or
``*_KEY``; a ``postgres://u:pw@host`` or ``https://user:pw@proxy`` value went
out whole under any key; and a list-shaped env (``- PGPASSWORD=x``) was never
name-checked at all.
"""
from __future__ import annotations

import unittest

from hub.routers import settings_api

R = "***redacted***"


class EnvShapeTests(unittest.TestCase):
    def test_env_secret_names(self):
        env = {
            "PGPASSWORD": "pg", "MYSQL_PWD": "my", "AWS_SECRET_ACCESS_KEY": "aws",
            "AWS_ACCESS_KEY_ID": "AKIA", "SECRET_KEY": "dj", "STRIPE_KEY": "sk",
            "MINIO_ACCESS_KEY": "mk", "REDIS_PWD": "r", "ACCESS_KEY": "a",
            "TZ": "Asia/Shanghai", "PATH": "/usr/bin", "KEYBOARD": "us",
        }
        red = settings_api._redact_export({"settings": {"maintenance_env": env}})
        out = red["settings"]["maintenance_env"]
        for key in ("PGPASSWORD", "MYSQL_PWD", "AWS_SECRET_ACCESS_KEY", "SECRET_KEY",
                    "STRIPE_KEY", "MINIO_ACCESS_KEY", "REDIS_PWD", "ACCESS_KEY"):
            self.assertEqual(out[key], R, key)
        self.assertEqual(out["TZ"], "Asia/Shanghai")
        self.assertEqual(out["PATH"], "/usr/bin")
        self.assertEqual(out["KEYBOARD"], "us")

    def test_url_userinfo_password_is_redacted_under_any_key(self):
        data = {"settings": {"maintenance_env": {
            "DATABASE_URL": "postgres://u:pw@db.lan:5432/app",
            "HTTPS_PROXY": "https://user:pw@proxy.lan:3128",
            "PLAIN": "https://example.com/x",
            "USER_ONLY": "ssh://git@host/repo",
        }}}
        out = settings_api._redact_export(data)["settings"]["maintenance_env"]
        self.assertEqual(out["DATABASE_URL"], f"postgres://u:{R}@db.lan:5432/app")
        self.assertEqual(out["HTTPS_PROXY"], f"https://user:{R}@proxy.lan:3128")
        self.assertNotIn("pw@", repr(out))
        self.assertEqual(out["PLAIN"], "https://example.com/x")
        self.assertEqual(out["USER_ONLY"], "ssh://git@host/repo")

    def test_list_shaped_env_items(self):
        data = {"services": [{"env": [
            "PGPASSWORD=pg", "AWS_SECRET_ACCESS_KEY=aws", "TZ=UTC",
            "DATABASE_URL=postgres://u:pw@db/app", "no-equals-here",
        ]}]}
        out = settings_api._redact_export(data)["services"][0]["env"]
        self.assertEqual(out[0], f"PGPASSWORD={R}")
        self.assertEqual(out[1], f"AWS_SECRET_ACCESS_KEY={R}")
        self.assertEqual(out[2], "TZ=UTC")
        self.assertEqual(out[3], f"DATABASE_URL=postgres://u:{R}@db/app")
        self.assertEqual(out[4], "no-equals-here")

    def test_existing_lookalikes_still_kept(self):
        data = {"backup": {"password_env": "MYAPP_PGPASSWORD"}, "token_ttl": 30}
        red = settings_api._redact_export(data)
        self.assertEqual(red["backup"]["password_env"], "MYAPP_PGPASSWORD")
        self.assertEqual(red["token_ttl"], 30)


if __name__ == "__main__":
    unittest.main()
