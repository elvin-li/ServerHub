"""A transient read error on services.yaml must not blank the live config.

``cfg()`` reloads when the file's mtime changes.  An ``OSError`` from that read
(EIO / ESTALE on a dying mount, EMFILE under fd pressure) published ``{}`` *and*
recorded the new mtime, so every reader saw an empty config -- no notify
channels, no overrides, no scheduled jobs -- until the next write changed the
mtime again.  The last good config is now kept and the read retried.
"""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from unittest import mock

from hub import config


class TransientReadTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / "services.yaml"
        self.path.write_text("settings:\n  locale: en\n")
        for p in (
            mock.patch.object(config, "YAML_PATH", self.path),
            mock.patch.dict(config._cfg, {"mtime": 0.0, "data": {}}),
        ):
            p.start()
            self.addCleanup(p.stop)

    def test_oserror_on_reload_keeps_last_good_and_retries(self):
        self.assertEqual(config.cfg()["settings"]["locale"], "en")
        self.path.write_text("settings:\n  locale: zh\n")
        import os
        st = self.path.stat()
        os.utime(self.path, ns=(st.st_atime_ns, st.st_mtime_ns + 5_000_000))
        with mock.patch.object(config, "read_text_capped", side_effect=OSError(5, "EIO")):
            self.assertEqual(config.cfg()["settings"]["locale"], "en")
        self.assertEqual(config.cfg()["settings"]["locale"], "zh")

    def test_unparseable_yaml_still_reads_as_empty(self):
        config.cfg()
        self.path.write_text("settings: [unclosed\n")
        import os
        st = self.path.stat()
        os.utime(self.path, ns=(st.st_atime_ns, st.st_mtime_ns + 5_000_000))
        self.assertEqual(config.cfg(), {})


if __name__ == "__main__":
    unittest.main()
