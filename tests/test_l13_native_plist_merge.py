"""Native app (re)install must not drop keys an operator added to its plist.

``_write_launchagent`` rebuilt the LaunchAgent from scratch every time, so
re-running "Install" on Home Assistant (the adopt path: hass already exists)
or FileBrowser threw away keys added by hand -- ``ThrottleInterval``,
``Nice``, extra ``EnvironmentVariables`` -- and the next start ran without
them.  Managed keys are still rewritten; everything else is kept.
"""
from __future__ import annotations

import plistlib
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from hub import native_catalog, paths


class PlistMergeTests(unittest.TestCase):
    def setUp(self):
        self.agents = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.agents, True)
        p = mock.patch.object(paths, "AGENTS_DIR", self.agents)
        p.start()
        self.addCleanup(p.stop)
        self.plist = self.agents / "com.homeassistant.core.plist"

    def _write(self):
        return native_catalog._write_launchagent(
            "com.homeassistant.core", ["/new/hass", "--config", "/cfg"],
            working_dir="/ha", run_at_load=True, keep_alive=True,
            env={"PATH": "/new/bin", "HOME": "/h"},
        )

    def test_operator_keys_survive_a_rewrite(self):
        self.plist.write_bytes(plistlib.dumps({
            "Label": "com.homeassistant.core",
            "ProgramArguments": ["/old/hass"],
            "ThrottleInterval": 30,
            "Nice": 5,
            "EnvironmentVariables": {"PATH": "/old/bin", "TZ": "Asia/Shanghai"},
        }))
        self._write()
        data = plistlib.loads(self.plist.read_bytes())
        self.assertEqual(data["ProgramArguments"], ["/new/hass", "--config", "/cfg"])
        self.assertEqual(data["ThrottleInterval"], 30)
        self.assertEqual(data["Nice"], 5)
        self.assertEqual(data["EnvironmentVariables"]["PATH"], "/new/bin")
        self.assertEqual(data["EnvironmentVariables"]["TZ"], "Asia/Shanghai")
        self.assertEqual(data["WorkingDirectory"], "/ha")

    def test_a_plist_for_another_label_or_junk_is_not_merged(self):
        self.plist.write_bytes(plistlib.dumps({"Label": "other.job", "Nice": 5}))
        self._write()
        data = plistlib.loads(self.plist.read_bytes())
        self.assertEqual(data["Label"], "com.homeassistant.core")
        self.assertNotIn("Nice", data)
        self.plist.write_bytes(b"not a plist")
        self._write()
        data = plistlib.loads(self.plist.read_bytes())
        self.assertEqual(data["Label"], "com.homeassistant.core")

    def test_fresh_write_is_unchanged(self):
        self._write()
        data = plistlib.loads(self.plist.read_bytes())
        self.assertEqual(set(data), {
            "Label", "ProgramArguments", "RunAtLoad", "KeepAlive",
            "WorkingDirectory", "EnvironmentVariables",
        })


if __name__ == "__main__":
    unittest.main()
