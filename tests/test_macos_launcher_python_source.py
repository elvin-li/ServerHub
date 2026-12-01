"""The Python source the native launcher hands to ``python -I -B -c``.

An older launcher build interpolated the runtime path into that source unquoted
(SyntaxError), and the quoted successor used Swift's ``String(reflecting:)``,
which is not a Python literal: a control character in the path becomes
``\\u{7F}`` and Python refuses the whole script.  The scripts are constants now
and read the runtime directory from ``SERVERHUB_RUNTIME_DIR``.  These tests run
the very strings that ship in ``macos/ServerHubLauncher.swift`` against
directories whose names are hostile to string interpolation.
"""
from __future__ import annotations

import os
import re
import subprocess
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SOURCE = (ROOT / "macos" / "ServerHubLauncher.swift").read_text(encoding="utf-8")

HOSTILE_NAMES = (
    "plain",
    "with space",
    "it's",
    'dou"ble',
    "back\\slash",
    "中文 目录",
    "zero\u200bwidth",
    "del\x7fchar",
    "ctrl\x01char",
    "curly{brace}",
    "dollar$HOME",
)


def _launch_script() -> str:
    match = re.search(r'static let launch = "(.*)"\n', SOURCE)
    assert match, "PythonScripts.launch not found"
    # The Swift string has no escapes; if one is added this test must learn it.
    assert "\\" not in match.group(1)
    return match.group(1)


def _bootstrap_script() -> str:
    match = re.search(r'static let bootstrap = """\n(.*?)\n    """', SOURCE, re.S)
    assert match, "PythonScripts.bootstrap not found"
    return textwrap.dedent(match.group(1))


def _run(script: str, runtime: Path) -> subprocess.CompletedProcess:
    env = {
        "PATH": os.environ.get("PATH", ""),
        "SERVERHUB_RUNTIME_DIR": str(runtime),
        "LC_ALL": "C",
    }
    return subprocess.run(
        [sys.executable, "-I", "-B", "-c", script],
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=30,
    )


class LauncherPythonSourceTests(unittest.TestCase):
    def test_scripts_never_embed_a_path(self):
        for script in (_launch_script(), _bootstrap_script()):
            self.assertNotIn("/Users", script)
            self.assertIn("SERVERHUB_RUNTIME_DIR", script)
        self.assertNotIn("String(reflecting:", SOURCE)
        self.assertNotIn("\\(root", _launch_script())
        self.assertNotIn("\\(root", _bootstrap_script())

    def test_launch_runs_app_py_from_any_directory_name(self):
        for name in HOSTILE_NAMES:
            with self.subTest(name=name), tempfile.TemporaryDirectory() as tmp:
                runtime = Path(tmp) / name
                runtime.mkdir()
                (runtime / "app.py").write_text(
                    "import os, sys\n"
                    "print('name=' + __name__)\n"
                    "print('file=' + os.path.basename(__file__))\n"
                    "print('first=' + str(sys.path[0] == os.environ['SERVERHUB_RUNTIME_DIR']))\n",
                    encoding="utf-8",
                )
                result = _run(_launch_script(), runtime)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn("name=__main__", result.stdout)
                self.assertIn("file=app.py", result.stdout)
                self.assertIn("first=True", result.stdout)

    def test_bootstrap_imports_hub_from_any_directory_name(self):
        for name in HOSTILE_NAMES:
            with self.subTest(name=name), tempfile.TemporaryDirectory() as tmp:
                runtime = Path(tmp) / name
                hub = runtime / "hub"
                hub.mkdir(parents=True)
                (hub / "__init__.py").write_text("", encoding="utf-8")
                (hub / "config.py").write_text(
                    "def cfg():\n    print('cfg')\n", encoding="utf-8")
                (hub / "auth.py").write_text(
                    "def local_client_token():\n    print('token')\n"
                    "def setup_required():\n    return True\n"
                    "def setup_token():\n    print('setup')\n",
                    encoding="utf-8",
                )
                result = _run(_bootstrap_script(), runtime)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stdout.split(), ["cfg", "token", "setup"])

    def test_swift_debug_description_is_not_a_python_literal(self):
        """Pins why interpolation was replaced: ``\\u{7F}`` is a SyntaxError."""
        literal = '"/x/\\u{7F}"'
        with self.assertRaises(SyntaxError):
            compile(f"p = {literal}", "<swift>", "exec")


if __name__ == "__main__":
    unittest.main()
