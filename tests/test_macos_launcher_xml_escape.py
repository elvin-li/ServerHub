"""ServerHubLauncher.swift ``xmlEscaped`` must emit only XML 1.0 legal text.

The launcher writes its LaunchAgent plists by string interpolation.  XML 1.0
cannot carry C0 controls other than tab/LF/CR, even as character references, so
one stray control byte in an environment value made launchd reject the plist.

The function is lifted out of the Swift source and compiled on its own (macOS
with swiftc only; the module cache and binary stay in a scratch directory).
"""
from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path

SOURCE = Path(__file__).resolve().parent.parent / "macos" / "ServerHubLauncher.swift"

_HARNESS = """\
import Foundation

struct Probe {{
{function}
}}

let input = String(decoding: FileHandle.standardInput.readDataToEndOfFile(), as: UTF8.self)
print(Probe().xmlEscaped(input), terminator: "")
"""


def _lift_function() -> str:
    text = SOURCE.read_text(encoding="utf-8")
    match = re.search(
        r"^    private func xmlEscaped\(.*?^    \}\n", text, re.M | re.S
    )
    if not match:
        raise AssertionError("xmlEscaped not found in ServerHubLauncher.swift")
    return match.group(0).replace("private func", "func", 1)


@unittest.skipUnless(
    sys.platform == "darwin" and shutil.which("swiftc"), "needs macOS swiftc"
)
class XmlEscapedTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dir = tempfile.mkdtemp(prefix="serverhub-xmlescape-")
        main = Path(cls.dir, "main.swift")
        main.write_text(_HARNESS.format(function=_lift_function()), encoding="utf-8")
        cls.binary = Path(cls.dir, "probe")
        proc = subprocess.run(
            ["swiftc", "-module-cache-path", str(Path(cls.dir, "mc")),
             "-o", str(cls.binary), str(main)],
            capture_output=True, text=True, timeout=300,
            env={**os.environ, "TMPDIR": cls.dir},
        )
        if proc.returncode != 0:
            raise unittest.SkipTest(f"swiftc unusable here: {proc.stderr[:300]}")

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.dir, ignore_errors=True)

    def escape(self, value: str) -> str:
        proc = subprocess.run(
            [str(self.binary)], input=value.encode("utf-8"),
            capture_output=True, timeout=30,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        return proc.stdout.decode("utf-8")

    def test_markup_is_escaped(self):
        self.assertEqual(self.escape("a&b<c>d"), "a&amp;b&lt;c&gt;d")

    def test_control_characters_are_dropped_and_whitespace_kept(self):
        got = self.escape("a\x00b\x01c\x08d\x0be\x0cf\x1fg\ufffeh\uffffi\tj\nk\rl")
        self.assertEqual(got, "abcdefghi\tj\nk\rl")

    def test_non_ascii_text_survives(self):
        self.assertEqual(self.escape("路径/é/😀"), "路径/é/😀")

    def test_result_parses_as_xml(self):
        value = "x\x00&<\x1b>\x7f/ok"
        ET.fromstring(f"<string>{self.escape(value)}</string>")


if __name__ == "__main__":
    unittest.main()
