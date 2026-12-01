"""Helpers that keep tests independent of the machine they run on (group B).

Kept in its own module so it does not collide with other shared test helpers.
"""
from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock


def isolate_usage_volumes() -> None:
    """Make ``usage_svc.scan_roots`` see no mounted volumes and no host shares.

    A Mac always has real entries under ``/Volumes`` (the boot volume link,
    external disks), which would leak into the roots a test expects to be
    exactly the temp roots it built.  Call from ``setUpModule``; the patch is
    undone at module teardown.
    """
    from hub import shares_svc, usage_svc

    missing = Path(tempfile.gettempdir()) / "serverhub-tests-no-volumes-dir"
    patcher = mock.patch.object(usage_svc, "_VOLUMES_DIR", missing)
    patcher.start()
    unittest.addModuleCleanup(patcher.stop)
    # The real ``sharing -l`` would list the host's exported shares (the
    # user's Public folder on a Mac); tests that want shares patch their own.
    shares = mock.patch.object(
        shares_svc, "list_smb_shares", lambda *a, **k: [],
    )
    shares.start()
    unittest.addModuleCleanup(shares.stop)


def fs_accepts_undecodable_names(directory) -> bool:
    """True when *directory*'s filesystem stores non-UTF-8 file names.

    Linux filesystems do; APFS refuses them with ``EILSEQ`` (errno 92).  The
    probe creates and removes a file named with a raw ``\\xff`` byte, so tests
    keep running on Linux CI and skip only where the filesystem really refuses.
    """
    probe = os.path.join(os.fsencode(os.fspath(directory)), b"probe-\xff")
    try:
        fd = os.open(probe, os.O_CREAT | os.O_WRONLY, 0o600)
    except OSError:
        return False
    os.close(fd)
    try:
        os.unlink(probe)
    except OSError:
        pass
    return True


def skip_unless_undecodable_names(directory=None):
    """``unittest.skipUnless`` decorator probing *directory* (default tempdir)."""
    base = directory if directory is not None else tempfile.gettempdir()
    return unittest.skipUnless(
        fs_accepts_undecodable_names(base),
        "this filesystem refuses undecodable (non-UTF-8) file names (APFS EILSEQ)",
    )


def require_undecodable_names(testcase: unittest.TestCase, directory) -> None:
    """Skip *testcase* when *directory*'s filesystem refuses undecodable names."""
    if not fs_accepts_undecodable_names(directory):
        testcase.skipTest(
            "this filesystem refuses undecodable (non-UTF-8) file names (APFS EILSEQ)"
        )


def no_host_syslog_file(testcase: unittest.TestCase) -> None:
    """Point ``tools_svc``'s plain-text syslog fallback at a missing file.

    A Mac has a real ``/var/log/system.log``; tests that make ``log show``
    fail expect the "no fallback" failure shape, not the host's log lines.
    """
    from hub import tools_svc

    missing = os.path.join(tempfile.gettempdir(), "serverhub-tests-no-system.log")
    patcher = mock.patch.object(tools_svc, "_SYSLOG_FALLBACK", missing)
    patcher.start()
    testcase.addCleanup(patcher.stop)
