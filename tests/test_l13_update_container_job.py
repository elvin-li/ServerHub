"""POST /api/containers/{name}/update: compose service name and update badge.

* The compose branch ran ``docker compose pull <container name>``.  Compose
  addresses *services*, and a container is usually named differently from its
  service (``immich_server`` vs ``immich-server``, ``media-web-1`` vs ``web``),
  so the pull failed with "no such service" and the update never happened.
* The image was marked "no update" after every run, failed ones included, so
  a pull that failed cleared the update badge while the container kept the
  old image.
"""
from __future__ import annotations

import unittest
from unittest import mock

from hub import containers_svc

from tests.test_engine_down_compose_jobs_503 import _JobSandbox

INSPECT = (
    '[{"Id": "abc123", "Name": "/media-web-1", "Config": {"Image": "nginx", '
    '"Labels": {"com.docker.compose.project": "media", '
    '"com.docker.compose.project.working_dir": "/tmp/media", '
    '"com.docker.compose.project.config_files": '
    '"/tmp/media/docker-compose.yml", '
    '"com.docker.compose.service": "web"}}}]'
)


class UpdateContainerJobTests(_JobSandbox, unittest.TestCase):
    def _run(self, rc_for):
        cmds: list[list[str]] = []
        saved: list[dict] = []

        def stream(cmd, j, **kwargs):
            cmds.append(list(cmd))
            return rc_for(cmd)

        with (
            mock.patch.object(containers_svc, "docker", return_value=(0, INSPECT, "")),
            mock.patch.object(containers_svc, "_stream_job_command", side_effect=stream),
            mock.patch.object(containers_svc, "engine_up", return_value=True),
            mock.patch.object(containers_svc, "_load_update_status",
                              return_value={"nginx": {"update": True}}),
            mock.patch.object(containers_svc, "_save_update_status",
                              side_effect=lambda s: saved.append(dict(s))),
        ):
            r = containers_svc.start_update_container_job("media-web-1")
        return containers_svc.stack_job_log(r["job_id"]), cmds, saved

    def test_compose_pull_names_the_service_not_the_container(self):
        job, cmds, _ = self._run(lambda cmd: 0)
        self.assertEqual(job["rc"], 0)
        pull = next(c for c in cmds if "pull" in c)
        self.assertEqual(pull[-1], "web")
        self.assertNotIn("media-web-1", pull)

    def test_a_failed_update_keeps_the_update_badge(self):
        job, _, saved = self._run(lambda cmd: 1 if "pull" in cmd else 0)
        self.assertNotEqual(job["rc"], 0)
        self.assertEqual(saved, [], "a failed update marked the image current")

    def test_a_successful_update_clears_the_badge(self):
        _, _, saved = self._run(lambda cmd: 0)
        self.assertEqual(saved[-1]["nginx"]["update"], False)


if __name__ == "__main__":
    unittest.main()
