"""Docker autostart toggles on the Apps page touch only that stack's containers.

``POST /api/apps/managed/action`` with ``autostart_on`` / ``autostart_off`` on
``docker:<stack>`` picked containers with ``id.startswith(stack)``.  Stack
``app`` therefore also rewrote the restart policy of ``apple-tv`` (project
``apple``) and every other container whose name merely began with those
letters.  A container now belongs when its compose project is the stack, its
name is the stack, or -- for an unlabelled container -- its name is the stack
followed by a ``-``/``_``/``.`` separator.
"""
from __future__ import annotations

import unittest
from unittest import mock

from hub import apps_manage_svc, autostart_svc, containers_svc

LISTING = {"containers": [
    {"id": "app-web-1", "project": "app"},
    {"id": "app_db", "project": None},
    {"id": "apple-tv", "project": "apple"},
    {"id": "appliance", "project": None},
    {"id": "app-other-web-1", "project": "app-other"},
]}


class DockerAutostartScopeTests(unittest.TestCase):
    def test_only_the_stacks_containers_are_toggled(self):
        touched: list[str] = []

        def toggle(ident, enabled):
            touched.append(ident)
            return {"ok": True, "message": "ok"}

        with mock.patch.object(containers_svc, "list_containers", return_value=LISTING), \
             mock.patch.object(autostart_svc, "set_docker_autostart", side_effect=toggle):
            r = apps_manage_svc._action("docker:app", "autostart_on")
        self.assertTrue(r["ok"], r)
        self.assertEqual(sorted(touched), ["app-web-1", "app_db"])


if __name__ == "__main__":
    unittest.main()
