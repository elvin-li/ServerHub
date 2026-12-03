"""Renaming the Mac also sets a LocalHostName macOS accepts.

LocalHostName (the Bonjour ``.local`` name) must be a DNS label: ASCII
letters, digits and hyphens.  ``set_identity`` only swapped spaces for
hyphens, so ``Elvin's Mac mini`` or a CJK name went to
``scutil --set LocalHostName`` as an invalid label; scutil refused it, the
answer was discarded, and the reply still said only "ComputerName set"
while ``<old-name>.local`` stayed in use.  ``sh`` is stubbed: nothing runs.
"""
from __future__ import annotations

import sys
import unittest
from pathlib import Path
from unittest import mock

BASE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE))

from hub import identity_svc  # noqa: E402


class LocalHostNameIsADnsLabel(unittest.TestCase):
    def _rename(self, name, local_rc=0):
        calls = []

        def fake_sh(argv, **kw):
            calls.append(list(argv))
            if argv[1:3] == ["--set", "LocalHostName"]:
                return local_rc, "", "" if local_rc == 0 else "SCPreferencesSetLocalHostName() failed"
            return 0, "", ""

        with mock.patch.object(identity_svc, "sh", side_effect=fake_sh), \
                mock.patch.object(identity_svc, "get_identity", return_value={}):
            out = identity_svc.set_identity(computer_name=name)
        local = [c[3] for c in calls if c[1:3] == ["--set", "LocalHostName"]]
        return out, local

    def test_apostrophe_and_spaces(self):
        _out, local = self._rename("Elvin's Mac mini")
        self.assertEqual(local, ["Elvins-Mac-mini"])

    def test_dots_underscores_and_runs_collapse(self):
        _out, local = self._rename("  nas_box.home  -- 2 ")
        self.assertEqual(local, ["nas-box-home-2"])

    def test_name_with_no_ascii_label_skips_and_says_so(self):
        out, local = self._rename("元宝的电脑")
        self.assertEqual(local, [])
        self.assertIn("LocalHostName", out["message"])

    def test_refused_local_hostname_is_reported(self):
        out, local = self._rename("NAS Box", local_rc=1)
        self.assertEqual(local, ["NAS-Box"])
        self.assertIn("ComputerName set", out["message"])
        self.assertIn("LocalHostName", out["message"])

    def test_plain_name_unchanged(self):
        out, local = self._rename("nas-box")
        self.assertEqual(local, ["nas-box"])
        self.assertEqual(out["message"], "ComputerName set")


if __name__ == "__main__":
    unittest.main()
