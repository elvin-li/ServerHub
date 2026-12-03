"""PUT /api/alerts/channels/{id} is all-or-nothing.

The edit wrote the new secrets first and the services.yaml row second.  When
the row write failed (``config.mutate`` refuses an unreadable services.yaml
with a coded 503) the API answered an error while the channel already used
the new credential beside its old settings.  And an edit that raced a delete
appended the deleted row straight back (``save_channel`` was an upsert) and
re-created its secrets.
"""
from __future__ import annotations

import sys
import unittest
from pathlib import Path
from unittest import mock

BASE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE))

from hub import notify_channels  # noqa: E402
from hub.errors import api_error  # noqa: E402
from tests.test_notify_channels import _Sandbox  # noqa: E402

_BODY = {
    "type": "telegram",
    "name": "Family bot",
    "min_level": "down",
    "config": {"chat_id": "-100200"},
}


class UpdateIsAtomicTests(_Sandbox, unittest.TestCase):
    def setUp(self):
        super().setUp()
        from fastapi.testclient import TestClient
        from hub import audit
        from hub.app_factory import create_app
        from hub.auth import require_auth

        app = create_app()
        app.dependency_overrides[require_auth] = lambda: True
        self.addCleanup(app.dependency_overrides.clear)
        self.client = TestClient(app)
        recorder = mock.patch.object(audit, "record", lambda event, **fields: {})
        recorder.start()
        self.addCleanup(recorder.stop)

    def _create(self) -> str:
        r = self.client.post("/api/alerts/channels", json={
            **_BODY, "secrets": {"bot_token": "111:OLD"},
        })
        self.assertEqual(r.status_code, 200, r.text)
        return r.json()["channel"]["id"]

    def test_failed_row_write_restores_the_old_secret(self):
        cid = self._create()
        real = notify_channels.save_channel

        def refuse(ch, **kw):
            raise api_error("settings.config_unreadable")

        with mock.patch.object(notify_channels, "save_channel", side_effect=refuse):
            r = self.client.put(f"/api/alerts/channels/{cid}", json={
                **_BODY, "min_level": "warn", "secrets": {"bot_token": "222:NEW"},
            })
        self.assertEqual(r.status_code, 503, r.text)
        self.assertEqual(notify_channels.channel_secrets(cid)["bot_token"], "111:OLD")
        self.assertEqual(notify_channels.get_channel(cid)["min_level"], "down")
        self.assertIs(notify_channels.save_channel, real)

    def test_edit_racing_a_delete_does_not_resurrect_the_channel(self):
        cid = self._create()
        real_set = notify_channels.set_channel_secrets

        def delete_then_set(c, values, **kw):
            # The delete lands between the route's existence check and its
            # writes.
            notify_channels.delete_channel(c)
            return real_set(c, values, **kw)

        with mock.patch.object(notify_channels, "set_channel_secrets",
                               side_effect=delete_then_set):
            r = self.client.put(f"/api/alerts/channels/{cid}", json={
                **_BODY, "secrets": {"bot_token": "222:NEW"},
            })
        self.assertEqual(r.status_code, 404, r.text)
        self.assertEqual(r.json()["detail"]["code"], "notify.not_found")
        self.assertIsNone(notify_channels.get_channel(cid))
        self.assertEqual(notify_channels.channel_secrets(cid), {})

    def test_plain_edit_still_lands(self):
        cid = self._create()
        r = self.client.put(f"/api/alerts/channels/{cid}", json={
            **_BODY, "min_level": "warn", "secrets": {"bot_token": "222:NEW"},
        })
        self.assertEqual(r.status_code, 200, r.text)
        self.assertEqual(notify_channels.channel_secrets(cid)["bot_token"], "222:NEW")
        self.assertEqual(notify_channels.get_channel(cid)["min_level"], "warn")
        self.assertEqual(len(notify_channels.channels()), 1)


if __name__ == "__main__":
    unittest.main()
