"""The host PTY shell follows the rules ``terminal_svc.run_host`` uses.

Fake PTYs only: ``_argv`` is pure path logic and the audit test stubs
``_spawn_pty``, so no shell is ever started here.
"""
from __future__ import annotations

import asyncio
import os
import shutil
import stat
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from hub import terminal_pty, terminal_svc


class _Ws:
    def __init__(self, query):
        self.query_params = query
        self.sent = []
        self.closed = None

    async def accept(self):
        return None

    async def send_json(self, payload):
        self.sent.append(payload)

    async def close(self, code=1000):
        self.closed = code


class HostShellChoiceTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="pty-shell-"))
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.good = self._exe("good-sh")
        self.other = self._exe("other-sh")
        self.plain = self.tmp / "not-exec"
        self.plain.write_text("x")
        self.plain.chmod(0o600)
        self.cfg = {}
        for patched in (
            mock.patch.object(terminal_svc, "host_enabled", return_value=True),
            mock.patch.object(terminal_svc, "_terminal_cfg", side_effect=lambda: dict(self.cfg)),
            mock.patch.object(terminal_svc, "_default_shell", return_value=str(self.good)),
            mock.patch.object(terminal_svc, "_resolve_cwd", return_value=str(self.tmp)),
        ):
            patched.start()
            self.addCleanup(patched.stop)

    def _exe(self, name):
        path = self.tmp / name
        path.write_text("#!/bin/sh\n")
        path.chmod(path.stat().st_mode | stat.S_IXUSR)
        return path

    def _shell(self, requested=""):
        argv, cwd = terminal_pty._argv("host", "", requested)
        self.assertEqual(argv[1:], ["-l"])
        self.assertEqual(cwd, str(self.tmp))
        return argv[0]

    def test_absolute_client_shell_is_used_when_nothing_is_configured(self):
        self.assertEqual(self._shell(str(self.other)), str(self.other))

    def test_default_shell_when_the_client_names_none(self):
        self.assertEqual(self._shell(""), str(self.good))

    def test_relative_client_shell_is_refused(self):
        # Resolved against the panel's cwd it would run an arbitrary file there.
        cwd = os.getcwd()
        os.chdir(self.tmp)
        self.addCleanup(os.chdir, cwd)
        for name in ("other-sh", "./other-sh", "../" + self.tmp.name + "/other-sh", "bash"):
            with self.subTest(name=name):
                self.assertEqual(self._shell(name), str(self.good))

    def test_configured_shell_wins_over_the_client_choice(self):
        self.cfg = {"shell": str(self.other)}
        self.assertEqual(self._shell(str(self.good)), str(self.other))
        self.assertEqual(self._shell(""), str(self.other))

    def test_unusable_configured_shell_falls_back_not_to_the_client(self):
        for bad in ("relative-sh", str(self.tmp / "missing"), str(self.tmp)):
            with self.subTest(bad=bad):
                self.cfg = {"shell": bad}
                self.assertEqual(self._shell(str(self.other)), str(self.good))

    def test_directory_and_missing_client_shells_are_refused(self):
        for bad in (str(self.tmp), str(self.tmp / "missing")):
            with self.subTest(bad=bad):
                self.assertEqual(self._shell(bad), str(self.good))

    def test_non_executable_file_is_left_to_the_spawn(self):
        # The spawn answers it with the coded runtime_not_found frame
        # (tests/test_term5_leftover_http_ws_stays_immune.py).
        self.assertEqual(self._shell(str(self.plain)), str(self.plain))

    def test_relative_default_shell_falls_back_to_bin_sh(self):
        with mock.patch.object(terminal_svc, "_default_shell", return_value="zsh"):
            self.assertEqual(self._shell(""), "/bin/sh")

    def test_hex_int_configured_shell_does_not_raise(self):
        self.cfg = {"shell": int("f" * 5000, 16)}
        self.assertEqual(self._shell(""), str(self.good))

    def test_host_disabled_still_refuses(self):
        with mock.patch.object(terminal_svc, "host_enabled", return_value=False):
            with self.assertRaises(PermissionError):
                terminal_pty._argv("host", "", str(self.other))

    def test_container_shell_is_untouched(self):
        argv, cwd = terminal_pty._argv("container", "web_1", "bash")
        self.assertEqual(argv[-2:], ["web_1", "bash"])
        self.assertIsNone(cwd)


class PtyStartAuditTests(unittest.TestCase):
    def _run(self, query, argv):
        ws = _Ws(query)
        seen = {}

        def fake_spawn(argv_, cwd, cols, rows, entry):
            seen["entry"] = entry
            raise OSError("fake pty: no spawn in tests")

        async def fake_auth(_ws):
            return ("tok", "admin")

        async def go():
            with (
                mock.patch.object(terminal_pty, "authenticate_websocket", fake_auth),
                mock.patch.object(terminal_pty, "_argv", return_value=argv),
                mock.patch.object(terminal_pty, "_spawn_pty", side_effect=fake_spawn),
            ):
                await terminal_pty.terminal_websocket(ws)

        try:
            asyncio.run(go())
        finally:
            with terminal_pty._sessions_lock:
                terminal_pty._sessions.clear()
        return seen["entry"]

    def test_host_pty_start_names_the_program(self):
        entry = self._run({"target": "host"}, (["/opt/homebrew/bin/fish", "-l"], "/"))
        self.assertEqual(entry["event"], "pty_start")
        self.assertEqual(entry["target"], "host")
        self.assertEqual(entry["shell"], "/opt/homebrew/bin/fish")

    def test_container_pty_start_names_the_container_shell(self):
        entry = self._run(
            {"target": "container", "container": "web_1", "shell": "bash"},
            (["docker", "exec", "-it", "web_1", "bash"], None),
        )
        self.assertEqual(entry["container"], "web_1")
        self.assertEqual(entry["shell"], "bash")


if __name__ == "__main__":
    unittest.main(verbosity=2)
