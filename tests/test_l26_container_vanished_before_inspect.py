"""L26: a container that disappears between ``docker ps`` and ``docker inspect``.

``docker inspect a b`` with ``b`` gone exits 1 but still prints the JSON list
of the containers it found.  ``_build_container_list`` used to drop the whole
batch on ``rc != 0``, so one container removed mid-poll blanked the network,
IP, mounts, restart policy and autostart flag of every other container.
"""
from __future__ import annotations

import json
import unittest
from unittest import mock

from hub import containers_svc, docker_api

PS = "\n".join([
    "aaa111\tweb\tnginx:1\trunning\tUp 2 hours\t\tapp\tweb\t0B",
    "bbb222\tgone\tredis:7\texited\tExited (0)\t\t\t\t0B",
])
DOC = {
    "Name": "/web",
    "HostConfig": {"NetworkMode": "app_default", "RestartPolicy": {"Name": "unless-stopped"}},
    "NetworkSettings": {"Networks": {"app_default": {"IPAddress": "172.18.0.2"}}},
    "Mounts": [],
    "Config": {"Image": "nginx:1"},
}


class VanishedContainerTests(unittest.TestCase):
    def _run(self, inspect_answer):
        def fake_docker(*args, timeout=30):
            if args[0] == "ps":
                return 0, PS, ""
            if args[0] == "inspect":
                return inspect_answer
            raise AssertionError(args)

        with mock.patch.object(containers_svc, "engine_up", return_value=True), \
                mock.patch.object(containers_svc, "docker", side_effect=fake_docker), \
                mock.patch.object(docker_api, "inspect_containers", return_value=None), \
                mock.patch.object(containers_svc, "_load_update_status", return_value={}), \
                mock.patch.object(containers_svc, "override", return_value={}):
            up, items = containers_svc._build_container_list()
        self.assertTrue(up)
        return {item["id"]: item for item in items}

    def test_the_surviving_container_keeps_its_enrichment(self):
        items = self._run((1, json.dumps([DOC]), "Error: No such object: gone"))
        self.assertEqual(items["web"]["network"], "app_default")
        self.assertEqual(items["web"]["ip"], "172.18.0.2")
        self.assertEqual(items["web"]["restart_policy"], "unless-stopped")
        self.assertTrue(items["web"]["autostart"])
        self.assertIsNone(items["gone"]["network"])

    def test_a_failed_inspect_with_no_documents_still_lists(self):
        items = self._run((1, "", "Cannot connect to the Docker daemon"))
        self.assertEqual(sorted(items), ["gone", "web"])
        self.assertIsNone(items["web"]["network"])


if __name__ == "__main__":
    unittest.main()
