"""XiaomiHub log/action output redaction covers the usual credential spellings.

The filter knew ``token``/``password``/``secret`` and a few MIoT names, but a
log line carrying ``api_key=``, ``apikey``, an ``Authorization: Bearer``
header, a ``Cookie``/``Set-Cookie`` header or ``passwd`` went to the panel
verbatim (GET logs and the action reply).  Stubbed: nothing is spawned.
"""
from __future__ import annotations

import sys
import unittest
from pathlib import Path

BASE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE))

from hub import xiaomihub_svc  # noqa: E402


class RedactionCoversCommonSecretSpellings(unittest.TestCase):
    LEAKS = (
        "cloud api_key=AKIAEXAMPLE1",
        "X-Api-Key: AKIAEXAMPLE2",
        "sending apikey AKIAEXAMPLE3",
        "GET /v2 Authorization: Bearer AKIAEXAMPLE4",
        "header bearer AKIAEXAMPLE5",
        "Set-Cookie: sid=AKIAEXAMPLE6",
        "mqtt passwd=AKIAEXAMPLE7",
        "client_credential: AKIAEXAMPLE8",
        "private_key=AKIAEXAMPLE9",
    )

    def test_each_spelling_is_dropped(self):
        text = "\n".join(("boot ok",) + self.LEAKS + ("primary negotiated",))
        out = xiaomihub_svc._redact_lines(text)
        self.assertIn("boot ok", out)
        self.assertIn("primary negotiated", out)
        self.assertNotIn("AKIAEXAMPLE", out)

    def test_ordinary_lines_are_kept(self):
        text = "keyboard attached\nmonkey patch loaded\nkeepalive ok"
        self.assertEqual(xiaomihub_svc._redact_lines(text), text)


if __name__ == "__main__":
    unittest.main()
