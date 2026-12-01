"""services.yaml export redacts secrets by key shape, not a five-name list."""
from __future__ import annotations

import unittest

from hub.routers import settings_api

R = "***redacted***"


class ExportRedactionByNameTests(unittest.TestCase):
    def test_legacy_plaintext_password_and_other_secret_names(self):
        data = {
            "settings": {"auth": {"username": "admin", "password": "hunter2-plain"}},
            "services": [{
                "id": "db",
                "env": {"POSTGRES_PASSWORD": "pg-secret", "TZ": "Asia/Shanghai"},
                "api_key": "abc123",
                "bot_token": "123:xyz",
                "client_secret": "s3",
                "preshared_key": "psk==",
                "smtp_pass": "mailpw",
            }],
        }
        red = settings_api._redact_export(data)
        self.assertEqual(red["settings"]["auth"]["password"], R)
        svc = red["services"][0]
        for key in ("api_key", "bot_token", "client_secret", "preshared_key", "smtp_pass"):
            self.assertEqual(svc[key], R, key)
        self.assertEqual(svc["env"]["POSTGRES_PASSWORD"], R)
        self.assertEqual(svc["env"]["TZ"], "Asia/Shanghai")
        self.assertEqual(svc["id"], "db")

    def test_non_secret_lookalikes_are_kept(self):
        data = {
            "auth": {"setup_token_mode": "auto", "username": "admin"},
            "backup": {"password_env": "MYAPP_PGPASSWORD"},
            "vars": {"DB_PASSWORD": {"secret": True, "default": "__RANDOM__"}},
            "keyboard": "us",
            "token_ttl": 30,
        }
        red = settings_api._redact_export(data)
        self.assertEqual(red["auth"]["setup_token_mode"], "auto")
        self.assertEqual(red["backup"]["password_env"], "MYAPP_PGPASSWORD")
        self.assertIs(red["vars"]["DB_PASSWORD"]["secret"], True)
        self.assertEqual(red["vars"]["DB_PASSWORD"]["default"], "__RANDOM__")
        self.assertEqual(red["keyboard"], "us")
        self.assertEqual(red["token_ttl"], 30)


if __name__ == "__main__":
    unittest.main()
