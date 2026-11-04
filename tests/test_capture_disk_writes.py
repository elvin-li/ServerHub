"""Captured command output is emptied before its temp file is closed.

hub.util's capture helpers (``sh``, ``run_capped``, ``run_bytes``) send a
child's stdout and stderr into ``tempfile.TemporaryFile`` rather than a pipe, so
a chatty command cannot grow the panel's memory.  On APFS, closing an unlinked
temp file that a child wrote into still pushes its dirty pages to the disk:
4 KiB per command with output, charged to the panel.  ``discard_on_exit``
truncates the files once their answer has been read, and nothing is written.
"""
from __future__ import annotations

import ctypes
import io
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

BASE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE))

from hub import sensors_svc, util  # noqa: E402

_SPAWNS = 24
_ECHO = ["/bin/echo", "x" * 1500]


def _disk_written() -> int | None:
    """Bytes this process has written to disk so far, or None when unknown."""
    libc = sensors_svc._libc
    if libc is None:
        return None
    info = sensors_svc._RusageInfoV2()
    try:
        rc = libc.proc_pid_rusage(ctypes.c_int(os.getpid()), ctypes.c_int(2), ctypes.byref(info))
    except (AttributeError, OSError):
        return None
    return int(info.ri_diskio_byteswritten) if rc == 0 else None


def _written_by(call) -> int:
    call()  # warm up: a first call may import or compile something
    before = _disk_written()
    for _ in range(_SPAWNS):
        call()
    return _disk_written() - before


def _plain_capture():
    """What the helpers did before: read the answer, then close the files."""
    with tempfile.TemporaryFile() as out, tempfile.TemporaryFile() as err:
        subprocess.run(_ECHO, stdout=out, stderr=err, check=False)
        out.seek(0)
        out.read()


@unittest.skipUnless(sys.platform == "darwin" and os.path.exists(_ECHO[0]),
                     "macOS disk accounting")
class DiskWriteTests(unittest.TestCase):
    def setUp(self):
        if _disk_written() is None:
            self.skipTest("proc_pid_rusage is not available")
        # The cost only exists where closing a written temp file writes it out.
        if _written_by(_plain_capture) < _SPAWNS * 2048:
            self.skipTest(f"closed temp files are not written under {tempfile.gettempdir()}")

    def test_the_capture_helpers_write_nothing_to_disk(self):
        helpers = {
            "sh": lambda: util._sh_spawn(_ECHO, timeout=10),
            "run_capped": lambda: util.run_capped(_ECHO, timeout=10),
            "run_bytes": lambda: util.run_bytes(_ECHO, timeout=10),
        }
        for name, call in helpers.items():
            with self.subTest(helper=name):
                self.assertLess(_written_by(call), 8192)


@unittest.skipUnless(os.path.exists("/bin/sh"), "needs /bin/sh")
class AnswerTests(unittest.TestCase):
    def test_answers_are_read_before_the_files_are_emptied(self):
        script = ["/bin/sh", "-c", "echo out; echo err >&2; exit 3"]
        self.assertEqual(util._sh_spawn(script, timeout=10), (3, "out", "err"))
        rc, text = util.run_capped(script, timeout=10)
        self.assertEqual((rc, sorted(text.split())), (3, ["err", "out"]))
        self.assertEqual(util.run_bytes(["/bin/sh", "-c", "printf abc"], timeout=10),
                         (0, b"abc", b""))


class DiscardOnExitTests(unittest.TestCase):
    def test_empties_the_files_even_when_the_body_raises(self):
        with tempfile.TemporaryFile() as first, tempfile.TemporaryFile() as second:
            for fh in (first, second):
                fh.write(b"answer")
                fh.flush()
            with self.assertRaises(ValueError):
                with util.discard_on_exit(first, second):
                    raise ValueError("boom")
            self.assertEqual(os.fstat(first.fileno()).st_size, 0)
            self.assertEqual(os.fstat(second.fileno()).st_size, 0)

    def test_files_it_cannot_truncate_are_left_alone(self):
        odd = io.BytesIO(b"kept")
        with tempfile.TemporaryFile() as real:
            real.write(b"x")
            real.flush()
            with util.discard_on_exit(object(), odd, real):
                pass
            self.assertEqual(odd.getvalue(), b"kept")
            self.assertEqual(os.fstat(real.fileno()).st_size, 0)


if __name__ == "__main__":
    unittest.main()
