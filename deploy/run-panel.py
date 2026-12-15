"""Start the ServerHub panel, following ~/Library/Logs symlinks when present.

launchd itself cannot open StandardOutPath on external volumes lacking launchd
TCC access (exit 78), whereas the Python interpreter spawned by launchd can.
If the target log directory is temporarily unavailable (e.g. external volume
unmounted at boot), fall back to TMPDIR so the panel stays reachable.
"""
from __future__ import annotations

import os
import stat
import sys
import tempfile
from pathlib import Path

APP = str(Path(__file__).resolve().parent.parent / "app.py")


def _append(name: str) -> int:
    log_dir = os.environ.get("SERVERHUB_LOG_DIR")
    if log_dir:
        candidate = os.path.join(log_dir, name)
    else:
        candidate = os.path.realpath(os.path.expanduser(f"~/Library/Logs/{name}"))
    try:
        parent = os.path.dirname(candidate)
        if parent:
            os.makedirs(parent, mode=0o755, exist_ok=True)
        return os.open(candidate, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o644)
    except OSError:
        fallback = os.path.join(tempfile.gettempdir(), name)
        # The fallback name is predictable, so never write *through* a
        # symlink someone planted there (O_NOFOLLOW).  If even this cannot be
        # opened, drop the log rather than refuse to start the panel.
        fd = -1
        try:
            fd = os.open(
                fallback,
                os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW | getattr(os, "O_NONBLOCK", 0),
                0o600,
            )
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode) or st.st_uid != os.getuid():
                os.close(fd)
                fd = -1
                return os.open(os.devnull, os.O_WRONLY)
            if hasattr(os, "set_blocking"):
                os.set_blocking(fd, True)
            res = fd
            fd = -1
            return res
        except OSError:
            if fd >= 0:
                try:
                    os.close(fd)
                except OSError:
                    pass
            return os.open(os.devnull, os.O_WRONLY)


def main() -> None:
    out = _append("serverhub.out.log")
    err = _append("serverhub.err.log")
    if out == 2 and err == 1:
        tmp = os.dup(err)
        os.dup2(out, 1)
        os.dup2(tmp, 2)
        os.close(tmp)
    elif out == 2:
        os.dup2(out, 1)
        os.dup2(err, 2)
    else:
        if out != 1:
            os.dup2(out, 1)
        if err != 2:
            os.dup2(err, 2)
    if out > 2:
        os.close(out)
    if err > 2 and err != out:
        os.close(err)
    os.execv(sys.executable, [sys.executable, "-B", APP])


if __name__ == "__main__":
    main()
