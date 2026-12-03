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

Report mode (``SERVERHUB_TESTS_HOST_REPORT=<file>``, off by default) refuses
nothing.  It appends one tab-separated line per real host contact to that file,
from every process of the run: ``spawn``  (``argv[0..2]``), ``dns`` (the name
asked of the host resolver) and ``connect`` (loopback / LAN / unix-socket
connects, ``host:port``), each with the ``module.Class.test`` that was running.
Calls a test stubbed never reach the audit hook, so every line is a real one.
``python -m tests._host_guard_report <file>`` prints the per-module table.
"""
from __future__ import annotations

import os
import re
import sys
import tempfile
import unittest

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

#: Report mode: ``module.Class.test`` that is running in this process ("?" when
#: a library thread calls outside any test).  Tests run one at a time per shard.
REPORT_ENV = "SERVERHUB_TESTS_HOST_REPORT"
_current_test = "?"
_report_path = ""


def _test_name() -> str:
    """The running test; in setUpClass / module code, the nearest test class."""
    if _current_test != "?":
        return _current_test
    frame = sys._getframe(2)
    for _ in range(60):
        if frame is None:
            break
        for key in ("self", "cls"):
            obj = frame.f_locals.get(key)
            if isinstance(obj, unittest.TestCase):
                return f"{type(obj).__module__}.{type(obj).__qualname__}.<setup>"
            if isinstance(obj, type) and issubclass(obj, unittest.TestCase):
                return f"{obj.__module__}.{obj.__qualname__}.<setup>"
        frame = frame.f_back
    return "?"


def _report(kind: str, detail: str) -> None:
    try:
        line = f"{kind}\t{_test_name()}\t{detail}\n"
        fd = os.open(_report_path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o644)
        try:
            os.write(fd, line.encode("utf-8", "replace"))  # one write: atomic append
        finally:
            os.close(fd)
    except Exception:  # reporting must never break a test
        pass


def _is_local_address(host: str) -> bool:
    """Loopback, link-local, RFC 1918 and ``.local`` names: services on this LAN."""
    if not host:
        return False
    if host in ("localhost", "::1", "::") or host.endswith(".local"):
        return True
    if host.startswith(("127.", "10.", "192.168.", "169.254.", "0.")):
        return True
    m = re.match(r"172\.(\d+)\.", host)
    return bool(m and 16 <= int(m.group(1)) <= 31)


def _report_hook(event: str, args) -> None:
    try:
        if event in ("subprocess.Popen", "os.system", "os.posix_spawn", "os.exec"):
            argv = args[0] if event == "os.system" else args[1]
            if isinstance(argv, (str, bytes)):
                words = [_text(argv)[:60]]
            else:
                words = [_text(a) for a in argv][:3]
            if words and words[0]:
                if os.sep in words[0] and any(
                        os.path.realpath(words[0]).startswith(r + os.sep)
                        for r in _safe_roots()):
                    return  # a test's own fake binary under the temp dir
                _report("spawn", " ".join(words))
        elif event in ("socket.getaddrinfo", "socket.gethostbyname",
                       "socket.gethostbyaddr", "socket.gethostbyname_ex"):
            host = _text(args[0])
            if host:
                _report("dns", host)
        elif event == "socket.connect":
            addr = args[1]
            if isinstance(addr, tuple) and addr:
                host = _text(addr[0])
                if _is_local_address(host):
                    _report("connect", f"{host}:{addr[1] if len(addr) > 1 else ''}")
            elif isinstance(addr, (str, bytes)):
                _report("connect", f"unix:{_text(addr)}")
    except Exception:
        return


def _install_report(path: str) -> None:
    global _report_path
    _report_path = path
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    real_run = unittest.TestCase.run

    def run(self, *a, **kw):
        global _current_test
        _current_test = self.id()
        try:
            return real_run(self, *a, **kw)
        finally:
            _current_test = "?"

    unittest.TestCase.run = run  # type: ignore[method-assign]
    sys.addaudithook(_report_hook)


def install() -> None:
    global _installed
    if _installed:
        return
    report = os.environ.get(REPORT_ENV)
    if report:
        _install_report(report)
    if os.environ.get("SERVERHUB_TESTS_ALLOW_HOST_MUTATION") == "1":
        return
    sys.addaudithook(_hook)
    _installed = True
