"""Every panel log line starts with a compact local timestamp."""
from __future__ import annotations

import io
import logging
import sys
import unittest
from pathlib import Path

BASE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE))

from hub import app_factory, log_format  # noqa: E402

STAMP = r"\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}"


class AppLoggerTests(unittest.TestCase):
    def test_serverhub_handler_format(self):
        app_factory._configure_logging()
        logger = logging.getLogger("serverhub")
        handler = next(h for h in logger.handlers if getattr(h, "_serverhub", False))
        stream = io.StringIO()
        old, handler.stream = handler.stream, stream
        self.addCleanup(setattr, handler, "stream", old)
        logging.getLogger("serverhub.util").warning("command timed out: %s", ["ps"])
        self.assertRegex(
            stream.getvalue().rstrip("\n"),
            rf"^{STAMP} WARNING:    serverhub\.util: \[-\] command timed out: \['ps'\]$",
        )
        self.assertEqual(len(stream.getvalue().splitlines()), 1)


class UvicornConfigTests(unittest.TestCase):
    def test_default_and_access_formatters_carry_the_timestamp(self):
        from uvicorn.config import LOGGING_CONFIG

        config = log_format.uvicorn_log_config()
        for name in ("default", "access"):
            self.assertTrue(config["formatters"][name]["fmt"].startswith("%(asctime)s "))
            self.assertEqual(config["formatters"][name]["datefmt"], log_format.DATEFMT)
            self.assertIn(LOGGING_CONFIG["formatters"][name]["fmt"],
                          config["formatters"][name]["fmt"])
        # The stock config is not mutated.
        self.assertNotIn("asctime", LOGGING_CONFIG["formatters"]["default"]["fmt"])

    def test_formatted_uvicorn_line(self):
        from uvicorn.logging import DefaultFormatter

        fmt = log_format.uvicorn_log_config()["formatters"]["default"]
        formatter = DefaultFormatter(fmt=fmt["fmt"], datefmt=fmt["datefmt"], use_colors=False)
        record = logging.LogRecord("uvicorn.error", logging.WARNING, "x", 1, "boom", (), None)
        self.assertRegex(formatter.format(record), rf"^{STAMP} WARNING:\s+boom$")

    def test_level_and_handler_layout_unchanged(self):
        from uvicorn.config import LOGGING_CONFIG

        config = log_format.uvicorn_log_config()
        self.assertEqual(config["handlers"], LOGGING_CONFIG["handlers"])
        self.assertEqual(config["loggers"], LOGGING_CONFIG["loggers"])

    def test_app_entrypoint_passes_the_config(self):
        self.assertIn("log_config=_log_config()", (BASE / "app.py").read_text())


if __name__ == "__main__":
    unittest.main()
