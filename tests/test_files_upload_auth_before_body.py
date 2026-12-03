"""L25 S17: POST /api/files/upload checks the caller before it reads the body.

FastAPI parses a route's declared ``Form``/``File`` parameters *before* it
solves the route's dependencies, so ``require_auth`` ran only after Starlette
had spooled the whole multipart upload to a temp file (files have no size cap
in the parser; the 512 MB cap sits in files_svc, after auth).  Any client on
the network, signed in or not, could make the panel write gigabytes to its temp
disk and get a 401 at the end.  The route now takes the raw request and parses
the form only after authentication.
"""
from __future__ import annotations

import shutil
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from starlette import formparsers

from hub import files_svc
from tests.test_twofa_login import _AppSandbox


def _multipart(fields: dict[str, str], filename: str | None, payload: bytes):
    boundary = "L25boundary"
    out = b""
    for name, value in fields.items():
        out += (
            f"--{boundary}\r\nContent-Disposition: form-data; name=\"{name}\"\r\n\r\n"
            f"{value}\r\n"
        ).encode()
    if filename is not None:
        out += (
            f"--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; "
            f"filename=\"{filename}\"\r\nContent-Type: application/octet-stream\r\n\r\n"
        ).encode() + payload + b"\r\n"
    out += f"--{boundary}--\r\n".encode()
    return out, f"multipart/form-data; boundary={boundary}"


class UploadAuthBeforeBodyTests(_AppSandbox, unittest.TestCase):
    def setUp(self):
        super().setUp()
        self.root = Path(tempfile.mkdtemp(dir=self.data))
        self.addCleanup(shutil.rmtree, self.root, True)
        patcher = mock.patch.object(
            files_svc, "default_roots",
            return_value=[{"id": "r", "name": "R", "path": str(self.root.resolve())}],
        )
        patcher.start()
        self.addCleanup(patcher.stop)

    def _post(self, fields, filename="a.bin", payload=b"hello"):
        body, ctype = _multipart(fields, filename, payload)
        return self.client.post(
            "/api/files/upload", content=body, headers={"content-type": ctype}
        )

    def test_anonymous_upload_is_refused_before_the_multipart_is_parsed(self):
        real_parse = formparsers.MultiPartParser.parse
        calls = []

        async def spy(parser):
            calls.append(1)
            return await real_parse(parser)

        with mock.patch.object(formparsers.MultiPartParser, "parse", spy):
            r = self._post({"path": str(self.root), "root_id": "r"}, payload=b"A" * 65536)
        self.assertEqual(r.status_code, 401, r.text)
        self.assertEqual(r.json()["detail"]["code"], "auth.login_required")
        self.assertEqual(calls, [], "multipart body was parsed before authentication")
        self.assertEqual(list(self.root.iterdir()), [])

    def test_signed_in_upload_still_works(self):
        self.assertEqual(self.login().status_code, 200)
        r = self._post({"path": str(self.root), "root_id": "r"})
        self.assertEqual(r.status_code, 200, r.text)
        self.assertEqual(r.json()["size"], 5)
        self.assertEqual((self.root / "a.bin").read_bytes(), b"hello")

    def test_signed_in_upload_without_file_is_a_422(self):
        self.assertEqual(self.login().status_code, 200)
        r = self._post({"path": str(self.root)}, filename=None)
        self.assertEqual(r.status_code, 422, r.text)

    def test_signed_in_upload_without_path_is_a_422(self):
        self.assertEqual(self.login().status_code, 200)
        r = self._post({}, filename="a.bin")
        self.assertEqual(r.status_code, 422, r.text)
        self.assertEqual(list(self.root.iterdir()), [])

    def test_path_given_as_a_file_part_is_a_422(self):
        self.assertEqual(self.login().status_code, 200)
        boundary = "B"
        body = (
            f"--{boundary}\r\nContent-Disposition: form-data; name=\"path\"; "
            f"filename=\"x\"\r\n\r\nzzz\r\n--{boundary}--\r\n"
        ).encode()
        r = self.client.post(
            "/api/files/upload", content=body,
            headers={"content-type": f"multipart/form-data; boundary={boundary}"},
        )
        self.assertEqual(r.status_code, 422, r.text)


if __name__ == "__main__":
    unittest.main()
