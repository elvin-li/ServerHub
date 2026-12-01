"""Filesystem capability probes shared by the hermetic tests.

Linux (CI) accepts any byte in a file name.  APFS (and HFS+) refuse a name that
is not valid UTF-8 with ``OSError: [Errno 92] Illegal byte sequence``, so a test
that plants an undecodable (``surrogateescape``) name cannot even set its case
up on a Mac.  These helpers probe the temp directory itself, so the case keeps
running wherever the filesystem takes the name and is skipped only where it
really refuses it.
"""
from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path

_UNDECODABLE = b"probe-\xff\xfe"
_cache: dict[int, bool] = {}


def fs_accepts_undecodable_names(directory=None) -> bool:
    """Whether *directory*'s filesystem accepts a file name that is not UTF-8."""
    base = os.fsencode(directory if directory is not None else tempfile.gettempdir())
    try:
        dev = os.stat(base).st_dev
    except OSError:
        return False
    if dev in _cache:
        return _cache[dev]
    probe = base + b"/" + _UNDECODABLE
    try:
        os.close(os.open(probe, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600))
    except OSError:
        ok = False
    else:
        ok = True
        try:
            os.unlink(probe)
        except OSError:
            pass
    _cache[dev] = ok
    return ok


def skip_unless_undecodable_names(test: unittest.TestCase, directory=None) -> None:
    """``test.skipTest`` when the filesystem refuses non-UTF-8 file names."""
    if not fs_accepts_undecodable_names(directory):
        test.skipTest("filesystem refuses undecodable (non-UTF-8) file names")


def long_paths_accepted(directory, depth: int, step: str = "a") -> bool:
    """Whether a path *depth* components deep fits this OS (PATH_MAX differs)."""
    return len(os.fsencode(str(Path(directory) / "/".join([step] * depth)))) < _path_max()


def _path_max() -> int:
    try:
        return os.pathconf("/", "PC_PATH_MAX")
    except (OSError, ValueError, AttributeError):
        return 4096
