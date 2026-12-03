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

    def test_spaced_spellings_are_dropped(self):
        text = "\n".join((
            "boot ok",
            "API key: AKIAEXAMPLE10",
            "using access key AKIAEXAMPLE11",
            "aws_access_key_id=AKIAEXAMPLE12",
            "primary negotiated",
        ))
        out = xiaomihub_svc._redact_lines(text)
        self.assertIn("boot ok", out)
        self.assertIn("primary negotiated", out)
        self.assertNotIn("AKIAEXAMPLE", out)

    def test_a_pem_private_key_block_is_dropped_whole(self):
        # Only the BEGIN/END lines name the key; the base64 body between
        # them used to pass the line filter.
        text = "\n".join((
            "generating tls key",
            "-----BEGIN PRIVATE KEY-----",
            "MIIEvQIBADANBgkqhkiG9w0BAQEFAASC",
            "AKIAEXAMPLEBODY0123456789abcdef",
            "-----END PRIVATE KEY-----",
            "-----BEGIN OPENSSH PRIVATE KEY-----",
            "b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAEXAMPLEBODY",
            "-----END OPENSSH PRIVATE KEY-----",
            "tls ready",
        ))
        out = xiaomihub_svc._redact_lines(text)
        self.assertEqual(out, "generating tls key\ntls ready")

    def test_an_unterminated_pem_block_drops_the_rest(self):
        text = "start\n-----BEGIN EC PRIVATE KEY-----\nAKIAEXAMPLEBODY\nmore"
        self.assertEqual(xiaomihub_svc._redact_lines(text), "start")


if __name__ == "__main__":
    unittest.main()
