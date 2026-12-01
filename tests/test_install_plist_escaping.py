"""install.sh writes launchd plists from filesystem paths: they must be XML."""
from __future__ import annotations

import plistlib
import re
import shlex
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
INSTALL = (ROOT / "install.sh").read_text(encoding="utf-8")


def _function(name: str) -> str:
    match = re.search(rf"^{name}\(\) \{{.*?^\}}\n", INSTALL, re.S | re.M)
    assert match, f"{name} not found in install.sh"
    return match.group(0)


@unittest.skipUnless(shutil.which("bash") and shutil.which("sed"), "needs bash and sed")
class InstallPlistEscapingTests(unittest.TestCase):
    def _write(self, base_name: str) -> dict:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp) / base_name
            agents = Path(tmp) / "agents & co"
            logs = Path(tmp) / "logs <x>"
            for directory in (base, agents, logs):
                directory.mkdir()
            script = (
                "set -euo pipefail\n"
                f"{_function('xml_escape')}\n{_function('write_plist')}\n"
                f"AGENTS={shlex.quote(str(agents))}; LOGS={shlex.quote(str(logs))}\n"
                f"VENV={shlex.quote(str(base / '.venv'))}; BASE={shlex.quote(str(base))}\n"
                "PORT=8086\n"
                "write_plist local.serverhub.panel app.py serverhub\n"
            )
            subprocess.run(["bash", "-c", script], check=True, timeout=30)
            with open(agents / "local.serverhub.panel.plist", "rb") as fh:
                data = plistlib.load(fh)
            data["_expected"] = dict(base=str(base), logs=str(logs))
            return data

    def test_plain_paths_round_trip(self):
        data = self._write("checkout")
        expected = data["_expected"]
        self.assertEqual(data["WorkingDirectory"], expected["base"])
        self.assertEqual(data["ProgramArguments"][1], expected["base"] + "/app.py")
        self.assertEqual(data["StandardOutPath"], expected["logs"] + "/serverhub.out.log")

    def test_ampersand_and_angle_brackets_survive(self):
        for name in ("R&D", "a<b>c", "x &amp; y", "it's \"q\""):
            with self.subTest(name=name):
                data = self._write(name)
                expected = data["_expected"]
                self.assertEqual(data["WorkingDirectory"], expected["base"])
                self.assertEqual(
                    data["ProgramArguments"],
                    [expected["base"] + "/.venv/bin/python", expected["base"] + "/app.py"],
                )
                self.assertEqual(data["StandardErrorPath"], expected["logs"] + "/serverhub.err.log")


if __name__ == "__main__":
    unittest.main()
