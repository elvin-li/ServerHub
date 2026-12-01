"""The Engine API client answers exactly what the docker CLI prints, or None.

hub/docker_api.py reads the container listing over the local unix socket so the
panel stops paying the docker CLI's ~30 ms of Go startup per poll.  Its rows
must be indistinguishable from
``docker ps -a --format '{{.Names}}\t{{.State}}\t{{.Status}}\t{{.Image}}\t{{.Label "com.docker.compose.project"}}'``,
and everything it is not sure about must answer None so the caller spawns the
CLI as before.  The image column is the fiddly one: ``docker ps`` prints
docker's *familiar* reference with the digest dropped, where the API hands over
the fully qualified one.
"""
from __future__ import annotations

import errno
import json
import os
import socket
import subprocess
import sys
import threading
import unittest
from pathlib import Path
from unittest import mock

BASE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE))

from hub import docker_api  # noqa: E402

FMT = ('{{.Names}}\t{{.State}}\t{{.Status}}\t{{.Image}}'
       '\t{{.Label "com.docker.compose.project"}}')


class _ApiOn(unittest.TestCase):
    def setUp(self):
        self.enterContext(mock.patch.dict(os.environ))
        os.environ.pop("SERVERHUB_NO_DOCKER_API", None)
        os.environ.pop("DOCKER_HOST", None)
        os.environ.pop("DOCKER_CONTEXT", None)
        docker_api.forget_endpoint()
        self.addCleanup(docker_api.forget_endpoint)


class FamiliarImageTests(unittest.TestCase):
    def test_it_prints_what_the_cli_prints(self):
        cases = [
            # (API image, API image id) -> what `docker ps` shows
            (("docker.io/valkey/valkey:9@sha256:" + "4" * 64, ""), "valkey/valkey:9"),
            (("docker.io/library/redis:7@sha256:" + "a" * 64, ""), "redis:7"),
            (("docker.io/library/redis:7", ""), "redis:7"),
            (("index.docker.io/library/redis:7", ""), "redis:7"),
            (("docker.io/valkey/valkey:9", ""), "valkey/valkey:9"),
            (("ghcr.io/immich-app/immich-server:v3.0.3", ""), "ghcr.io/immich-app/immich-server:v3.0.3"),
            (("teslamate/teslamate:latest", ""), "teslamate/teslamate:latest"),
            (("redis:7", ""), "redis:7"),
            (("localhost:5000/my/app:dev", ""), "localhost:5000/my/app:dev"),
            (("registry.example.com:5000/team/app:1.2", ""), "registry.example.com:5000/team/app:1.2"),
            (("nested/a/b/c:tag", ""), "nested/a/b/c:tag"),
            # Docker's domain grammar allows upper case, so this parses with
            # UPPER as the registry and is printed unchanged.
            (("UPPER/case:1", ""), "UPPER/case:1"),
            # No tag: docker trims nothing and prints the reference as it is.
            (("docker.io/library/redis@sha256:" + "b" * 64, ""), "docker.io/library/redis@sha256:" + "b" * 64),
            (("redis", ""), "redis"),
            # The image *is* the id: the short id is printed.
            (("sha256:" + "c" * 64, "sha256:" + "c" * 64), "c" * 12),
            (("c" * 64, "sha256:" + "c" * 64), "c" * 12),
            (("c" * 12, "sha256:" + "c" * 64), "c" * 12),
            # No image at all.
            (("", "sha256:" + "d" * 64), "<no image>"),
        ]
        for (image, image_id), expected in cases:
            with self.subTest(image=image):
                self.assertEqual(docker_api.familiar_image(image, image_id), expected)

    def test_references_it_cannot_be_sure_about_answer_none(self):
        # Each of these is one docker itself refuses to parse, so the CLI
        # prints it verbatim; answering None spawns the CLI to do exactly that.
        for image in ("Docker.IO/library/Redis:7", "docker.io/library/Redis:7",
                      "docker.io//redis:7", "redis:" + "x" * 200, "a@b@c",
                      "redis@notadigest", "docker.io/library/redis:tag@sha256:short"):
            with self.subTest(image=image):
                self.assertIsNone(docker_api.familiar_image(image, ""))

    def test_odd_types_answer_none(self):
        for image, image_id in ((None, ""), (b"redis:7", ""), ("redis:7", None), (7, "")):
            with self.subTest(image=repr(image), image_id=repr(image_id)):
                self.assertIsNone(docker_api.familiar_image(image, image_id))


class NameColumnTests(unittest.TestCase):
    def test_it_prints_what_the_cli_prints(self):
        self.assertEqual(docker_api._names(["/immich_server"]), "immich_server")
        # Only the first unlinked name, as `docker ps` shows it.
        self.assertEqual(docker_api._names(["/other/alias", "/plain"]), "plain")
        # Links only: every name, comma separated.
        self.assertEqual(docker_api._names(["/a/alias", "/b/alias"]), "a/alias,b/alias")

    def test_odd_payloads_answer_none(self):
        for raw in ([], None, "x", ["/ok", 7], ["/ok", ""], {}):
            with self.subTest(raw=repr(raw)):
                self.assertIsNone(docker_api._names(raw))


class EndpointTests(_ApiOn):
    def test_a_unix_docker_host_is_used(self):
        with mock.patch.object(docker_api, "_is_socket", return_value=True):
            os.environ["DOCKER_HOST"] = "unix:///tmp/some-docker.sock"
            self.assertEqual(docker_api.endpoint(), "/tmp/some-docker.sock")

    def test_another_engine_or_context_leaves_it_to_the_cli(self):
        cases = ({"DOCKER_HOST": "tcp://10.0.0.5:2375"},
                 {"DOCKER_HOST": "ssh://host"},
                 {"DOCKER_CONTEXT": "remote-prod"})
        for env in cases:
            with self.subTest(**env):
                docker_api.forget_endpoint()
                with mock.patch.dict(os.environ, env), \
                        mock.patch.object(docker_api, "_is_socket", return_value=True):
                    self.assertIsNone(docker_api.endpoint())

    def test_a_selected_context_in_the_config_leaves_it_to_the_cli(self):
        for current, used in (("default", True), ("orbstack", True), (None, True),
                              ("remote-prod", False), (7, False)):
            with self.subTest(currentContext=current):
                docker_api.forget_endpoint()
                body = json.dumps({} if current is None else {"currentContext": current})
                with mock.patch("builtins.open", mock.mock_open(read_data=body.encode())), \
                        mock.patch.object(docker_api.os.path, "exists", return_value=True), \
                        mock.patch.object(docker_api, "_is_socket", return_value=True):
                    self.assertEqual(docker_api.endpoint() is not None, used)

    def test_an_unreadable_config_leaves_it_to_the_cli(self):
        with mock.patch.object(docker_api.os.path, "exists", return_value=True), \
                mock.patch("builtins.open", side_effect=PermissionError), \
                mock.patch.object(docker_api, "_is_socket", return_value=True):
            self.assertIsNone(docker_api.endpoint())

    def test_the_env_flag_turns_it_off(self):
        os.environ["SERVERHUB_NO_DOCKER_API"] = "1"
        with mock.patch.object(docker_api, "_is_socket", return_value=True):
            self.assertIsNone(docker_api.endpoint())

    def test_no_socket_on_disk_leaves_it_to_the_cli(self):
        with mock.patch.object(docker_api, "_is_socket", return_value=False):
            self.assertIsNone(docker_api.endpoint())


class _FakeEngine:
    """A unix socket that answers one canned HTTP response."""

    def __init__(self, tmp_dir, responder):
        self.path = os.path.join(tmp_dir, "engine.sock")
        self._responder = responder
        self._server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self._server.bind(self.path)
        self._server.listen(4)
        self.requests = []
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def _serve(self):
        while True:
            try:
                conn, _ = self._server.accept()
            except OSError:
                return
            with conn:
                try:
                    request = conn.recv(65536).decode("utf-8", "replace")
                    self.requests.append(request.splitlines()[0] if request else "")
                    conn.sendall(self._responder())
                except OSError:
                    pass

    def close(self):
        self._server.close()


class GetJsonTests(_ApiOn):
    def _engine(self, responder):
        tmp = self.enterContext(__import__("tempfile").TemporaryDirectory())
        engine = _FakeEngine(tmp, responder)
        self.addCleanup(engine.close)
        os.environ["DOCKER_HOST"] = "unix://" + engine.path
        docker_api.forget_endpoint()
        return engine

    @staticmethod
    def _response(status: int, body: bytes) -> bytes:
        head = (f"HTTP/1.1 {status} X\r\nContent-Type: application/json\r\n"
                f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n")
        return head.encode() + body

    def test_a_200_body_is_parsed(self):
        engine = self._engine(lambda: self._response(200, b'[{"Names":["/a"]}]'))
        self.assertEqual(docker_api.get_json("/containers/json?all=1"), [{"Names": ["/a"]}])
        self.assertIn("GET /containers/json?all=1", engine.requests[0])

    def test_a_failure_answers_none(self):
        for status, body in ((500, b'{"message":"boom"}'), (404, b""), (200, b"not json")):
            with self.subTest(status=status):
                self._engine(lambda: self._response(status, body))
                self.assertIsNone(docker_api.get_json("/containers/json"))

    def test_a_socket_that_refuses_answers_none(self):
        engine = self._engine(lambda: b"")
        engine.close()
        self.assertIsNone(docker_api.get_json("/containers/json"))

    def test_no_endpoint_means_no_request(self):
        os.environ["SERVERHUB_NO_DOCKER_API"] = "1"
        docker_api.forget_endpoint()
        self.assertIsNone(docker_api.get_json("/containers/json"))


class ContainerRowTests(_ApiOn):
    PAYLOAD = [{
        "Names": ["/immich_redis"], "State": "running", "Status": "Up 3 days (healthy)",
        "Image": "docker.io/valkey/valkey:9@sha256:" + "4" * 64,
        "ImageID": "sha256:" + "e" * 64,
        "Labels": {"com.docker.compose.project": "immich", "other": "x"},
    }]

    def _rows(self, payload):
        with mock.patch.object(docker_api, "get_json", return_value=payload):
            return docker_api.container_rows()

    def test_a_row_carries_the_cli_columns(self):
        self.assertEqual(self._rows(self.PAYLOAD),
                         [("immich_redis", "running", "Up 3 days (healthy)",
                           "valkey/valkey:9", "immich")])

    def test_a_container_outside_compose_has_an_empty_project(self):
        payload = [dict(self.PAYLOAD[0], Labels={})]
        self.assertEqual(self._rows(payload)[0][4], "")
        payload = [dict(self.PAYLOAD[0], Labels=None)]
        self.assertEqual(self._rows(payload)[0][4], "")

    def test_an_empty_engine_is_an_empty_listing_not_a_failure(self):
        self.assertEqual(self._rows([]), [])

    def test_any_unexpected_payload_answers_none(self):
        odd = [
            None, {}, "x", [None], [7],
            [dict(self.PAYLOAD[0], State=None)],
            [dict(self.PAYLOAD[0], Status=7)],
            [dict(self.PAYLOAD[0], Names=[])],
            [dict(self.PAYLOAD[0], Labels=[("a", "b")])],
            [dict(self.PAYLOAD[0], Labels={"com.docker.compose.project": 7})],
            [dict(self.PAYLOAD[0], Image="docker.io/library/Redis:7")],
            [dict(self.PAYLOAD[0], Image=None)],
        ]
        for payload in odd:
            with self.subTest(payload=repr(payload)[:70]):
                self.assertIsNone(self._rows(payload))


def _cli_rows():
    from hub.paths import DOCKER

    try:
        done = subprocess.run([DOCKER, "ps", "-a", "--format", FMT],
                              capture_output=True, text=True, timeout=30, check=False)
    except (OSError, subprocess.SubprocessError):
        return None
    if done.returncode != 0:
        return None
    return sorted(line for line in done.stdout.splitlines() if line)


class LiveParityTests(_ApiOn):
    """Against the engine on this host, when there is one."""

    def test_the_api_rows_match_the_cli_rows(self):
        if docker_api.endpoint() is None:
            self.skipTest("no local docker socket")
        cli = _cli_rows()
        if cli is None:
            self.skipTest("docker CLI cannot list containers here")
        rows = docker_api.container_rows()
        self.assertIsNotNone(rows)
        self.assertEqual(sorted("\t".join(row) for row in rows), cli)

    def test_the_socket_answers_a_version(self):
        if docker_api.endpoint() is None:
            self.skipTest("no local docker socket")
        version = docker_api.get_json("/version")
        self.assertIsInstance(version, dict)
        self.assertTrue(version.get("ApiVersion"))


if __name__ == "__main__":
    unittest.main()


class DiscoveryUsesTheSocketTests(_ApiOn):
    """hub/discovery/containers.py prefers the socket and keeps the CLI ready."""

    ROWS = [("immich_redis", "running", "Up 3 days (healthy)", "valkey/valkey:9", "immich")]

    def setUp(self):
        super().setUp()
        from hub.discovery import containers

        self.containers = containers
        containers.invalidate_containers()
        self.addCleanup(containers.invalidate_containers)
        self.spawns = []
        self.enterContext(mock.patch.object(containers, "sh", side_effect=self._sh))
        self.enterContext(mock.patch.object(containers, "note_engine_up"))
        self.enterContext(mock.patch.object(containers, "override", return_value={}))

    def _sh(self, cmd, *args, **kwargs):
        self.spawns.append(list(cmd))
        return 0, "web\trunning\tUp 1 hour\tnginx:1\t", ""

    def test_a_socket_answer_costs_no_spawn(self):
        with mock.patch.object(docker_api, "container_rows", return_value=self.ROWS):
            items, up = self.containers.discover_containers(force=True)
        self.assertTrue(up)
        self.assertEqual([item["id"] for item in items], ["immich_redis"])
        self.assertEqual(items[0]["detail"], "Up 3 days (healthy)")
        self.assertEqual(items[0]["image"], "valkey/valkey:9")
        self.assertEqual(items[0]["compose_project"], "immich")
        self.assertEqual(self.spawns, [])

    def test_an_empty_engine_still_counts_as_up(self):
        with mock.patch.object(docker_api, "container_rows", return_value=[]):
            items, up = self.containers.discover_containers(force=True)
        self.assertEqual((items, up), ([], True))
        self.assertEqual(self.spawns, [])

    def test_without_the_socket_the_cli_answers(self):
        for answer in (None, AssertionError("no socket")):
            with self.subTest(answer=repr(answer)):
                self.containers.invalidate_containers()
                self.spawns.clear()
                patch = (mock.patch.object(docker_api, "container_rows", side_effect=answer)
                         if isinstance(answer, BaseException)
                         else mock.patch.object(docker_api, "container_rows", return_value=answer))
                with patch:
                    items, up = self.containers.discover_containers(force=True)
                self.assertTrue(up)
                self.assertEqual([item["id"] for item in items], ["web"])
                self.assertEqual(len(self.spawns), 1)
                self.assertEqual(self.spawns[0][1:3], ["ps", "-a"])

    def test_the_socket_and_the_cli_are_parsed_by_the_same_code(self):
        line = "\t".join(self.ROWS[0])
        with mock.patch.object(docker_api, "container_rows", return_value=self.ROWS):
            from_socket, _ = self.containers.discover_containers(force=True)
        self.containers.invalidate_containers()
        with mock.patch.object(docker_api, "container_rows", return_value=None), \
                mock.patch.object(self.containers, "sh", return_value=(0, line, "")):
            from_cli, _ = self.containers.discover_containers(force=True)
        self.assertEqual(from_socket, from_cli)


class InspectTests(_ApiOn):
    def test_one_document_per_name_in_order(self):
        docs = {"a": {"Name": "/a"}, "b": {"Name": "/b"}}
        with mock.patch.object(docker_api, "get_json",
                               side_effect=lambda path, _t=None: docs[path.split("/")[2]]) as get:
            self.assertEqual(docker_api.inspect_containers(["a", "b"]),
                             [{"Name": "/a"}, {"Name": "/b"}])
        self.assertEqual([call.args[0] for call in get.call_args_list],
                         ["/containers/a/json", "/containers/b/json"])

    def test_a_name_that_is_not_a_container_name_is_never_requested(self):
        for name in ("../images/json", "a/b", "a b", "-leading", "", "a" * 200,
                     "a?b", "a%2fb", None, 7):
            with self.subTest(name=repr(name)):
                with mock.patch.object(docker_api, "get_json") as get:
                    self.assertIsNone(docker_api.inspect_containers([name]))
                get.assert_not_called()

    def test_an_unreadable_name_drops_the_whole_batch(self):
        for answer in (None, [], "x", 7):
            with self.subTest(answer=repr(answer)):
                with mock.patch.object(docker_api, "get_json",
                                       side_effect=[{"Name": "/a"}, answer]):
                    self.assertIsNone(docker_api.inspect_containers(["a", "b"]))

    def test_odd_name_lists_answer_none(self):
        for names in (None, "abc", (), [], {}):
            with self.subTest(names=repr(names)):
                self.assertIsNone(docker_api.inspect_containers(names))

    def test_it_matches_the_cli_on_this_host(self):
        if docker_api.endpoint() is None:
            self.skipTest("no local docker socket")
        rows = docker_api.container_rows()
        if not rows:
            self.skipTest("no containers to inspect")
        names = [row[0] for row in rows if "," not in row[0]]
        from hub.paths import DOCKER

        try:
            done = subprocess.run([DOCKER, "inspect", *names], capture_output=True,
                                  text=True, timeout=60, check=False)
        except (OSError, subprocess.SubprocessError):
            self.skipTest("docker CLI cannot inspect here")
        if done.returncode != 0:
            self.skipTest("docker CLI cannot inspect here")
        self.assertEqual(docker_api.inspect_containers(names), json.loads(done.stdout))


class ContainersSvcInspectTests(_ApiOn):
    """hub/containers_svc.py hands the socket's documents to its own decoder."""

    DOCS = [{"Name": "/immich_redis", "HostConfig": {"NetworkMode": "bridge"}}]

    def setUp(self):
        super().setUp()
        from hub import containers_svc

        self.svc = containers_svc

    def test_a_socket_answer_costs_no_spawn(self):
        with mock.patch.object(docker_api, "inspect_containers", return_value=self.DOCS), \
                mock.patch.object(self.svc, "docker", side_effect=AssertionError("spawned")):
            rc, text, err = self.svc._inspect(["immich_redis"])
        self.assertEqual((rc, err), (0, ""))
        self.assertEqual(json.loads(text), self.DOCS)

    def test_without_the_socket_the_cli_answers(self):
        for answer in (None, AssertionError("no socket")):
            with self.subTest(answer=repr(answer)):
                patch = (mock.patch.object(docker_api, "inspect_containers", side_effect=answer)
                         if isinstance(answer, BaseException)
                         else mock.patch.object(docker_api, "inspect_containers", return_value=answer))
                with patch, mock.patch.object(self.svc, "docker",
                                              return_value=(0, "[]", "")) as cli:
                    self.assertEqual(self.svc._inspect(["a"]), (0, "[]", ""))
                cli.assert_called_once_with("inspect", "a", timeout=15)

    def test_documents_json_cannot_render_fall_back_to_the_cli(self):
        with mock.patch.object(docker_api, "inspect_containers",
                               return_value=[{"n": float("inf")}]), \
                mock.patch.object(self.svc, "docker", return_value=(0, "[]", "")) as cli:
            self.assertEqual(self.svc._inspect(["a"]), (0, "[]", ""))
        cli.assert_called_once()


class PingTests(_ApiOn):
    def setUp(self):
        super().setUp()
        os.environ["DOCKER_HOST"] = "unix:///tmp/serverhub-ping-test.sock"
        self.enterContext(mock.patch.object(docker_api, "_is_socket", return_value=True))
        docker_api.forget_endpoint()

    def _raising(self, exc):
        class Conn:
            def __init__(self, *_a, **_k):
                pass

            def request(self, *_a, **_k):
                raise exc

            def close(self):
                pass

        return mock.patch.object(docker_api, "_UnixConnection", Conn)

    def _answering(self, status):
        class Conn:
            def __init__(self, *_a, **_k):
                pass

            def request(self, *_a, **_k):
                pass

            def getresponse(self):
                return mock.Mock(status=status, read=lambda _n=0: b"OK")

            def close(self):
                pass

        return mock.patch.object(docker_api, "_UnixConnection", Conn)

    def test_a_200_means_the_engine_is_up(self):
        with self._answering(200):
            self.assertIs(docker_api.ping(), True)

    def test_nothing_listening_means_the_engine_is_down(self):
        for exc in (ConnectionRefusedError(), FileNotFoundError(),
                    OSError(errno.ECONNREFUSED, "refused"),
                    OSError(errno.ENOENT, "no such file")):
            with self.subTest(exc=repr(exc)), self._raising(exc):
                self.assertIs(docker_api.ping(), False)

    def test_anything_else_is_no_evidence(self):
        for exc in (socket.timeout(), TimeoutError(), OSError(errno.EPIPE, "pipe"),
                    OSError(errno.EACCES, "denied"), ValueError("odd")):
            with self.subTest(exc=repr(exc)), self._raising(exc):
                self.assertIsNone(docker_api.ping())
        for status in (500, 404, 401):
            with self.subTest(status=status), self._answering(status):
                self.assertIsNone(docker_api.ping())

    def test_no_endpoint_means_no_evidence(self):
        os.environ["SERVERHUB_NO_DOCKER_API"] = "1"
        docker_api.forget_endpoint()
        self.assertIsNone(docker_api.ping())

    def test_the_live_engine_answers_up(self):
        docker_api.forget_endpoint()
        os.environ.pop("DOCKER_HOST", None)
        mock.patch.stopall()
        path = docker_api.endpoint()
        if path is None:
            self.skipTest("no local docker socket")
        # A socket file can outlive its engine (OrbStack or Docker Desktop
        # stopped leaves the symlink/socket behind): nobody listening is not
        # an engine that answers down, so there is nothing live to check.
        probe = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            probe.settimeout(2)
            probe.connect(path)
        except OSError:
            self.skipTest("docker socket exists but no engine is listening")
        finally:
            probe.close()
        self.assertIs(docker_api.ping(), True)


class EndpointRecheckTests(_ApiOn):
    def test_a_socket_that_appears_later_is_picked_up(self):
        os.environ["DOCKER_HOST"] = "unix:///tmp/serverhub-late.sock"
        docker_api.forget_endpoint()
        with mock.patch.object(docker_api, "_is_socket", return_value=False):
            self.assertIsNone(docker_api.endpoint())
        with mock.patch.object(docker_api, "_is_socket", return_value=True):
            self.assertEqual(docker_api.endpoint(), "/tmp/serverhub-late.sock")

    def test_the_configuration_is_only_read_once(self):
        with mock.patch.object(docker_api, "_context_is_local", return_value=True) as ctx, \
                mock.patch.object(docker_api, "_is_socket", return_value=True):
            for _ in range(3):
                self.assertIsNotNone(docker_api.endpoint())
        ctx.assert_called_once()


class EngineUpUsesThePingTests(_ApiOn):
    def setUp(self):
        super().setUp()
        from hub import docker_cli

        self.cli = docker_cli
        docker_cli._engine_cache.update(t=0.0, v=None)
        self.addCleanup(docker_cli._engine_cache.update, t=0.0, v=None)

    def test_the_ping_answers_without_a_spawn(self):
        for answer in (True, False):
            with self.subTest(ping=answer):
                self.cli._engine_cache.update(t=0.0, v=None)
                with mock.patch.object(docker_api, "ping", return_value=answer), \
                        mock.patch.object(self.cli, "docker",
                                          side_effect=AssertionError("spawned")):
                    self.assertIs(self.cli.engine_up(force=True), answer)
                # and the answer is cached for the next caller
                with mock.patch.object(docker_api, "ping",
                                       side_effect=AssertionError("probed again")), \
                        mock.patch.object(self.cli, "docker",
                                          side_effect=AssertionError("spawned")):
                    self.assertIs(self.cli.engine_up(), answer)

    def test_no_evidence_falls_back_to_docker_info(self):
        for rc, expected in ((0, True), (1, False)):
            with self.subTest(rc=rc):
                self.cli._engine_cache.update(t=0.0, v=None)
                with mock.patch.object(docker_api, "ping", return_value=None), \
                        mock.patch.object(self.cli, "docker",
                                          return_value=(rc, "", "")) as spawn:
                    self.assertIs(self.cli.engine_up(force=True), expected)
                spawn.assert_called_once_with("info", timeout=8)

    def test_a_raising_ping_falls_back_to_docker_info(self):
        with mock.patch.object(docker_api, "ping", side_effect=RuntimeError("boom")), \
                mock.patch.object(self.cli, "docker", return_value=(0, "", "")) as spawn:
            self.assertIs(self.cli.engine_up(force=True), True)
        spawn.assert_called_once()
