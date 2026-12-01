"""Refuse host-mutating commands for the whole backend suite.

The suite runs on the operator's Mac as well as on CI, and a test that reaches a
real ``sh(...)`` without stubbing it acts on the live host.  That happened: the
cloudflared uninstall/stop tests ran ``launchctl bootout
gui/<uid>/local.cloudflared-tunnel`` and ``brew services stop cloudflared``, and
the FileBrowser host-seam tests ran ``pkill -x filebrowser-bin``.  Every suite
run unloaded the live Cloudflare tunnel, and the panel then (correctly) alerted
"Cloudflare Tunnel changed to down: Not loaded".

An audit hook sees every ``subprocess.Popen``, ``os.system``, ``os.posix_spawn``
and ``os.exec*`` call, whatever the test patched, and cannot be removed once
added.  A refused spawn raises :class:`PermissionError` (an ``OSError``), which
every runner in ``hub/`` already reports as a failed command, so the code under
test sees the same answer as a host where the command failed.

Read probes (``launchctl list/print``, ``brew services list``, ``pmset -g``)
stay allowed.  Fake executables a test writes under the temp directory are
allowed by path.  ``SERVERHUB_TESTS_ALLOW_HOST_MUTATION=1`` turns the guard off.
"""
from __future__ import annotations

import os
import re
import sys
import tempfile

#: launchctl verbs that read only.  Everything else (bootout, bootstrap,
#: kickstart, kill, load, unload, enable, disable, remove, submit, start, stop,
#: setenv ...) changes the session.
_LAUNCHCTL_READ = frozenset({
    "list", "print", "print-disabled", "print-cache", "blame", "dumpstate",
    "examine", "error", "version", "help", "procinfo", "hostinfo", "getenv",
    "managerpid", "manageruid", "managername", "dumpjpcategory",
})
#: Commands that only ever act on the host (signal, power, UI notification).
_ALWAYS = frozenset({
    "pkill", "killall", "kill", "shutdown", "reboot", "halt", "osascript",
    "terminal-notifier",
})
#: ``brew services`` sub-verbs that read only.
_BREW_SERVICES_READ = frozenset({"list", "info"})

refused: list[tuple[str, ...]] = []


def _text(value) -> str:
    if isinstance(value, bytes):
        return value.decode("utf-8", "replace")
    if isinstance(value, os.PathLike):
        return _text(os.fspath(value))
    return value if isinstance(value, str) else ""


def _safe_roots() -> tuple[str, ...]:
    roots = {os.path.realpath(tempfile.gettempdir())}
    for env in ("SERVERHUB_STATE_DIR", "TMPDIR"):
        raw = os.environ.get(env)
        if raw:
            roots.add(os.path.realpath(raw))
    return tuple(sorted(roots))


def mutates_host(argv) -> bool:
    """True when *argv* (list or shell string) would change the real host."""
    if isinstance(argv, (str, bytes)):
        segments = re.split(r"[;&|\n()`]+", _text(argv))
        return any(mutates_host(seg.split()) for seg in segments if seg.strip())
    else:
        try:
            words = [_text(part) for part in argv]
        except TypeError:
            return False
    if not words or not words[0]:
        return False
    exe = words[0]
    # A test's own fake binary (written under the temp dir) is harmless.
    if os.sep in exe:
        real = os.path.realpath(exe)
        if any(real == root or real.startswith(root + os.sep) for root in _safe_roots()):
            return False
    base = os.path.basename(exe)
    if base == "sudo":
        # ``sudo -n <helper> ...``: judge the command sudo would run.
        rest = [w for w in words[1:] if not w.startswith("-")]
        return mutates_host(rest) if rest else False
    if base in ("sh", "bash", "zsh") and len(words) > 2 and words[1] == "-c":
        return mutates_host(words[2])
    if base in _ALWAYS:
        return True
    if base == "launchctl":
        return len(words) > 1 and words[1] not in _LAUNCHCTL_READ
    if base == "brew":
        return (len(words) > 2 and words[1] == "services"
                and words[2] not in _BREW_SERVICES_READ)
    if base == "pmset":
        return len(words) > 1 and words[1] != "-g"
    return False


def _hook(event: str, args) -> None:
    if event == "subprocess.Popen":
        argv = args[1]
    elif event == "os.system":
        argv = args[0]
    elif event in ("os.posix_spawn", "os.exec"):
        argv = args[1]
    else:
        return
    try:
        bad = mutates_host(argv)
    except Exception:  # never let the guard itself break a spawn
        return
    if bad:
        if isinstance(argv, (str, bytes)):
            shown: tuple[str, ...] = (_text(argv),)
        else:
            shown = tuple(_text(a) for a in argv)
        refused.append(shown)
        raise PermissionError(
            f"tests: refused host-mutating command {list(shown)!r}; "
            "stub hub.util.sh / subprocess in the test"
        )


_installed = False


def install() -> None:
    global _installed
    if _installed or os.environ.get("SERVERHUB_TESTS_ALLOW_HOST_MUTATION") == "1":
        return
    sys.addaudithook(_hook)
    _installed = True
