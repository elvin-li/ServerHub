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

Host *probes* are refused too, as "executable not found" (``FileNotFoundError``,
the answer a Linux CI host gives): ``launchctl list``, ``ps``, ``brew``, ``route``,
``ipconfig``, ``wg`` and the other tools in ``_PROBES``.  A test that reaches one
unstubbed would otherwise read this Mac, hang for the 15 s watchdog when the host is
loaded, and give a different answer on CI.  A test that exists to compare with the
real tool opts in with ``allow_real("pgrep")`` (context manager, also usable as a
decorator on a test or a TestCase class).  ``SERVERHUB_TESTS_REAL_PROBES=1`` lets
every probe run.

The host resolver and the host's own services are cut off the same way
(``SERVERHUB_TESTS_REAL_NETWORK=1`` lifts both).  ``socket.getaddrinfo`` is replaced by
a fixed table (``_PUBLIC``: the public names the tests mention, the machine's own
hostname, ``*.lan``); any other name is "not known", as on an offline CI host, and
literals / ``localhost`` still go to the real call.  A connect to a loopback or LAN
address on a port below 32768 that the test run did not bind itself (Ollama 11434,
the panel 8086, Home Assistant 8123, Immich 2283, SMB 445, ...) is refused with
ECONNREFUSED: nothing may reach a service that happens to run on the operator's Mac.

Report mode (``SERVERHUB_TESTS_HOST_REPORT=<file>``, off by default) refuses
nothing.  It appends one tab-separated line per real host contact to that file,
from every process of the run: ``spawn``  (``argv[0..2]``), ``dns`` (the name
asked of the host resolver) and ``connect`` (loopback / LAN / unix-socket
connects, ``host:port``), and ``which`` / ``exists`` / ``isfile`` / ``isdir`` / ``access`` /
``listdir`` / ``open`` (an "is it installed?" read of /opt/homebrew, /Applications, /usr/local,
/usr/bin ... that found something on this host), each with the ``module.Class.test`` that was running.
Calls a test stubbed never reach the audit hook, so every line is a real one.  The
"installed?" paths of Homebrew, ``/Applications`` and the launchd directories are answered
by ``tests/_host_view.py`` (nothing installed unless ``SERVERHUB_TESTS_HOST_VIEW`` says
otherwise), so they no longer show up here.
``python -m tests._host_guard_report <file>`` prints the per-module table.
``SERVERHUB_TESTS_HOST_REPORT_PREFIXES=/etc:/var/run`` adds roots to that list.
"""
from __future__ import annotations

import os
import re
import shutil
import sys
import tempfile
import unittest

from tests import _host_view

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
#: ``brew`` verbs that change installed packages, taps or the Homebrew tree.
_BREW_MUTATING = frozenset({
    "install", "uninstall", "remove", "rm", "reinstall", "upgrade", "link", "unlink",
    "tap", "untap", "pin", "unpin", "cleanup", "autoremove", "update", "bundle",
})
#: ``brew services`` sub-verbs that read only.
_BREW_SERVICES_READ = frozenset({"list", "info"})

#: Read-only host tools whose answer describes this machine.  They never change
#: the host, so ``mutates_host`` lets them through; ``is_host_probe`` names the
#: ones a test must stub (or opt into with ``allow_real``).
_PROBES = frozenset({
    "launchctl", "ps", "pgrep", "brew", "sysctl", "memory_pressure", "ipconfig",
    "ifconfig", "route", "netstat", "lsof", "scutil", "hostname", "dscl",
    "diskutil", "df", "du", "mdutil", "smartctl", "wg", "wireguard-go", "pfctl",
    "ioreg", "pmset", "systemsetup", "networksetup", "sharing",
    "AssetCacheManagerUtil", "top", "ping", "dig", "dns-sd", "nfsd", "docker",
    "utmctl", "orbctl", "orb", "sw_vers", "system_profiler", "arp", "vm_stat",
})

refused: list[tuple[str, ...]] = []
#: Probe names a test opted into (``allow_real``); counts nest.
_allowed: dict[str, int] = {}
#: Probe attempts the guard answered with "not found", for the guard's own tests.
probes_refused: list[tuple[str, ...]] = []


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
        verbs = [w for w in words[1:] if not w.startswith("-")]
        if not verbs:
            return False
        if verbs[0] == "services":
            return len(verbs) > 1 and verbs[1] not in _BREW_SERVICES_READ
        return verbs[0] in _BREW_MUTATING
    if base == "pmset":
        return len(words) > 1 and words[1] != "-g"
    return False


def is_host_probe(argv) -> bool:
    """True when *argv* runs a read-only host tool the test did not opt into."""
    if os.environ.get("SERVERHUB_TESTS_REAL_PROBES") == "1":
        return False
    if isinstance(argv, (str, bytes)):
        segments = re.split(r"[;&|\n()`]+", _text(argv))
        return any(is_host_probe(seg.split()) for seg in segments if seg.strip())
    try:
        words = [_text(part) for part in argv]
    except TypeError:
        return False
    if not words or not words[0]:
        return False
    exe = words[0]
    if os.sep in exe:
        real = os.path.realpath(exe)
        if any(real == root or real.startswith(root + os.sep) for root in _safe_roots()):
            return False
    base = os.path.basename(exe)
    if base == "sudo":
        rest = [w for w in words[1:] if not w.startswith("-")]
        return is_host_probe(rest) if rest else False
    if base in ("sh", "bash", "zsh") and len(words) > 2 and words[1] == "-c":
        return is_host_probe(words[2])
    return base in _PROBES and not _allowed.get(base)


class allow_real:
    """Let the named host tools run for real: ``with allow_real("pgrep", "ps"):``.

    Also a decorator for a test method or a whole TestCase class.  For tests whose
    point is to compare with the real tool; they should skip when it is missing.
    """

    def __init__(self, *names: str):
        self.names = names

    def __enter__(self):
        for n in self.names:
            _allowed[n] = _allowed.get(n, 0) + 1
        return self

    def __exit__(self, *exc):
        for n in self.names:
            _allowed[n] = _allowed.get(n, 1) - 1
        return False

    def __call__(self, target):
        if isinstance(target, type):
            names = self.names

            def setUp(case, _orig=target.setUp):
                ctx = allow_real(*names)
                ctx.__enter__()
                case.addCleanup(ctx.__exit__, None, None, None)
                return _orig(case)

            target.setUp = setUp
            return target
        import functools

        @functools.wraps(target)
        def wrapper(*a, **kw):
            with allow_real(*self.names):
                return target(*a, **kw)
        return wrapper


#: Fixed answers for the names the suite mentions.  Public names get public
#: addresses (the SSRF guards refuse private ones), ``*.lan`` and the machine's
#: own name get RFC 1918 ones.  Every other name is "not known".
_PUBLIC = {
    "example.com": "93.184.216.34", "www.example.com": "93.184.216.34",
    "ntfy.sh": "159.203.148.75", "hooks.slack.com": "52.85.132.100",
    "discord.com": "162.159.135.232", "api.github.com": "140.82.112.5",
    "github.com": "140.82.112.3", "region1.v2.argotunnel.com": "198.41.192.7",
    "region2.v2.argotunnel.com": "198.41.200.7",
}
_LAN_ADDRESS = "192.168.1.50"
_OWN_ADDRESS = "192.168.1.10"
_real_getaddrinfo = None
#: Loopback/LAN ports this run bound itself (``socket.bind`` audit events).
_bound_ports: set[int] = set()
#: Ports a test opted into with ``allow_ports``.
_allowed_ports: dict[int, int] = {}
#: Connects refused / names refused, for the guard's own tests.
connects_refused: list[tuple[str, int]] = []
names_refused: list[str] = []


def _network_is_real() -> bool:
    return os.environ.get("SERVERHUB_TESTS_REAL_NETWORK") == "1"


def _table_address(name: str) -> str | None:
    import socket
    low = name.lower().rstrip(".")
    if low in _PUBLIC:
        return _PUBLIC[low]
    if low.endswith(".example.com"):
        return _PUBLIC["example.com"]
    try:
        own = socket.gethostname().lower()
    except OSError:
        own = ""
    if low in (own, own + ".local", own.split(".")[0] + ".local"):
        return _OWN_ADDRESS
    if low.endswith(".lan"):
        return _LAN_ADDRESS
    return None


def _hermetic_getaddrinfo(host, port, family=0, type=0, proto=0, flags=0):
    import socket
    if _network_is_real() or host is None or host == "" or isinstance(host, (int, float)):
        return _real_getaddrinfo(host, port, family, type, proto, flags)
    if isinstance(host, (bytes, bytearray)):
        try:
            host = bytes(host).decode("ascii")
        except UnicodeDecodeError:
            return _real_getaddrinfo(host, port, family, type, proto, flags)
    if not isinstance(host, str):
        return _real_getaddrinfo(host, port, family, type, proto, flags)
    if host == "localhost" or _is_ip_literal(host):
        return _real_getaddrinfo(host, port, family, type, proto, flags)
    if not host.isascii() or len(host) > 253 or "\x00" in host:
        # Hostile spellings fail inside the real call before any lookup (idna /
        # embedded NUL / label length) and raise the very error a test pins.
        host.encode("idna")
        return _real_getaddrinfo(host, port, family, type, proto, flags)
    address = _table_address(host)
    if _report_path:
        _report("dns-canned" if address else "dns-unknown", host)
    if address is None:
        names_refused.append(host)
        raise socket.gaierror(socket.EAI_NONAME, "nodename nor servname provided, or not known")
    if family not in (0, socket.AF_INET):
        raise socket.gaierror(socket.EAI_ADDRFAMILY, "address family for hostname not supported")
    try:
        port_n = 0 if port in (None, "") else int(port)
    except (TypeError, ValueError):
        return _real_getaddrinfo(address, port, family, type, proto, flags)
    kinds = [(socket.SOCK_STREAM, socket.IPPROTO_TCP), (socket.SOCK_DGRAM, socket.IPPROTO_UDP),
             (socket.SOCK_RAW, 0)]
    return [(socket.AF_INET, k, p, "", (address, port_n)) for k, p in kinds
            if type in (0, k) and proto in (0, p)]


def _hermetic_gethostbyname(host):
    import socket
    return _hermetic_getaddrinfo(host, None, socket.AF_INET, socket.SOCK_STREAM)[0][4][0]


def allow_ports(*ports: int):
    """``with allow_ports(11434):`` lets a test dial that local port for real."""
    import contextlib

    @contextlib.contextmanager
    def cm():
        for n in ports:
            _allowed_ports[n] = _allowed_ports.get(n, 0) + 1
        try:
            yield
        finally:
            for n in ports:
                _allowed_ports[n] = _allowed_ports.get(n, 1) - 1
    return cm()


def _refuses_connect(addr) -> bool:
    """A loopback / LAN connect to a service port this run did not bind."""
    if _network_is_real() or not (isinstance(addr, tuple) and len(addr) >= 2):
        return False
    try:
        host, port = _text(addr[0]), int(addr[1])
    except (TypeError, ValueError):
        return False
    return (_is_local_address(host) and 0 < port < 32768
            and port not in _bound_ports and not _allowed_ports.get(port))


def _parent_of(pid: int) -> int | None:
    """Parent pid of *pid*, or None when this platform cannot say."""
    try:
        with open(f"/proc/{pid}/stat", "rb") as fh:  # Linux
            # "pid (comm) state ppid ...": comm may hold spaces/parens.
            return int(fh.read().rsplit(b")", 1)[1].split()[1])
    except FileNotFoundError:
        if os.path.isdir("/proc/self"):
            raise ProcessLookupError(pid)
    except (OSError, ValueError, IndexError):
        pass
    if sys.platform != "darwin":
        return None
    try:
        import ctypes
        import ctypes.util

        libc = ctypes.CDLL(ctypes.util.find_library("proc") or "libproc.dylib")
        buf = ctypes.create_string_buffer(136)  # struct proc_bsdinfo
        # PROC_PIDTBSDINFO = 3; pbi_ppid is the fifth uint32.
        got = libc.proc_pidinfo(int(pid), 3, ctypes.c_uint64(0), buf, 136)
    except Exception:
        return None
    if got < 20:
        raise ProcessLookupError(pid)
    return int.from_bytes(buf.raw[16:20], sys.byteorder)


def _ours(pid: int) -> bool:
    """True when *pid* is this test process, a descendant of it, or gone.

    A signal to anything else (the live cloudflared tunnel that
    ``cloudflared_svc.stop`` finds in the real ``ps`` table, say) acts on the
    host.  When the platform cannot name a parent the signal is allowed: the
    guard must not break process tests it cannot judge.
    """
    me = os.getpid()
    if pid == me:
        return True
    try:
        os.kill(pid, 0)  # signal 0 passes this hook untouched
    except ProcessLookupError:
        return True
    except PermissionError:
        # The kernel lets a user signal its own processes; EPERM means the
        # target belongs to someone else, so it is certainly not our child.
        return False
    except OSError:
        pass
    try:
        if os.getpgid(pid) == os.getpgrp():
            return True
    except ProcessLookupError:
        return True
    except OSError:
        pass
    current = pid
    for _ in range(64):
        try:
            parent = _parent_of(current)
        except ProcessLookupError:
            return True  # gone mid-walk: nothing left to protect
        if parent is None:
            return True
        if parent == me:
            return True
        if parent <= 1:
            return False
        current = parent
    return False


def _signal_refused(event: str, args) -> tuple[str, ...] | None:
    """The refused call for an ``os.kill`` / ``os.killpg`` event, else None."""
    try:
        target, sig = int(args[0]), int(args[1])
    except Exception:
        return None
    if sig == 0:  # existence probe
        return None
    if event == "os.kill":
        if target == -1:
            return ("os.kill", str(target), str(sig))
        if target < -1:
            event, target = "os.killpg", -target
        elif target == 0:
            return None  # own process group
    if event == "os.killpg":
        if target == os.getpgrp():
            return None
        return None if _ours(target) else ("os.killpg", str(target), str(sig))
    return None if _ours(target) else ("os.kill", str(target), str(sig))


def _hook(event: str, args) -> None:
    if event in ("os.kill", "os.killpg"):
        try:
            shown = _signal_refused(event, args)
        except Exception:  # never let the guard itself break a signal
            return
        if shown:
            refused.append(shown)
            raise PermissionError(
                f"tests: refused host-mutating signal {list(shown)!r}; "
                "the target is not a process this test started: stub "
                "os.kill / the process listing in the test"
            )
        return
    if event == "socket.bind":
        try:
            if isinstance(args[1], tuple) and int(args[1][1]) > 0:
                _bound_ports.add(int(args[1][1]))
        except Exception:
            pass
        return
    if event == "socket.connect":
        try:
            refuse = _refuses_connect(args[1])
        except Exception:
            return
        if refuse:
            import errno
            connects_refused.append((_text(args[1][0]), int(args[1][1])))
            if _report_path:
                _report("connect-refused", f"{_text(args[1][0])}:{args[1][1]}")
            raise ConnectionRefusedError(
                errno.ECONNREFUSED, "tests: connect to a local service refused "
                "(use tests._host_guard.allow_ports, or run a server in the test)")
        return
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
    try:
        probe = is_host_probe(argv)
    except Exception:
        return
    if probe:
        probes_refused.append(
            (_text(argv),) if isinstance(argv, (str, bytes)) else tuple(_text(a) for a in argv))
        raise FileNotFoundError(
            2, "tests: host probe not run (stub it in the test, or use "
               "tests._host_guard.allow_real)", _text(argv if isinstance(argv, (str, bytes)) else argv[0]))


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
        detail = re.sub(r"[\t\r\n]+", " ", detail)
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


def _is_ip_literal(host: str) -> bool:
    import ipaddress
    try:
        ipaddress.ip_address(host.split("%", 1)[0])
    except ValueError:
        return False
    return True


def _report_hook(event: str, args) -> None:
    try:
        if event in ("subprocess.Popen", "os.system", "os.posix_spawn", "os.exec"):
            argv = args[0] if event == "os.system" else args[1]
            if isinstance(argv, (str, bytes)):
                words = [_text(argv)[:60]]
            else:
                words = [_text(a)[:60] for a in argv][:3]
            if words and words[0]:
                exe = words[0].split()[0] if isinstance(argv, (str, bytes)) else words[0]
                if os.sep in exe and any(
                        os.path.realpath(exe).startswith(r + os.sep)
                        for r in _safe_roots()):
                    return  # a test's own fake binary under the temp dir
                # "missing": the spawn was attempted but this host has no such
                # executable (nothing real ran); "real": it exists here.
                found = os.path.exists(exe) if os.sep in exe else shutil.which(exe)
                kind = "spawn" if found else "spawn-missing"
                if found and is_host_probe(argv):
                    kind = "spawn-refused"  # the guard answers "not found"
                _report(kind, " ".join(words))
        elif event in ("socket.getaddrinfo", "socket.gethostbyname",
                       "socket.gethostbyaddr", "socket.gethostbyname_ex"):
            host = _text(args[0])
            # An address literal or localhost never asks the resolver anything.
            if host and host != "localhost" and not _is_ip_literal(host):
                _report("dns", host)
        elif event == "open":
            # A read of a file that belongs to the host (not the interpreter's own tree).
            path = args[0]
            if (isinstance(path, (str, bytes)) and _host_path(path)
                    and not _text(path).endswith((".py", ".pyc", ".so", ".dylib", ".pth"))
                    and not _text(path).startswith(_PYTHON_ROOTS)
                    and _host_view.real_exists(path)):
                _report("open", _text(path))
        elif event == "socket.connect":
            addr = args[1]
            if isinstance(addr, tuple) and addr:
                host = _text(addr[0])
                # Refused ones are reported by the guard hook; the test's own
                # servers (ports it bound, or ephemeral ones) are not a finding.
                if (_is_local_address(host) and not _refuses_connect(addr)
                        and len(addr) > 1 and 0 < int(addr[1]) < 32768
                        and int(addr[1]) not in _bound_ports):
                    _report("connect", f"{host}:{addr[1]}")
            elif isinstance(addr, (str, bytes)):
                _report("connect", f"unix:{_text(addr)}")
    except Exception:
        return


#: Where an "is it installed?" answer comes from the real host.
_HOST_PREFIXES = ("/opt/homebrew", "/Applications", "/usr/local", "/usr/bin", "/usr/sbin",
                  "/sbin", "/bin", "/Library", "/System", "/opt/local")


_PYTHON_ROOTS = tuple({os.path.realpath(sys.prefix), os.path.realpath(sys.base_prefix),
                       sys.prefix, sys.base_prefix})


#: More roots to report ("a:b:c"), to look for a host read the default list misses.
_extra_prefixes = tuple(p for p in os.environ.get("SERVERHUB_TESTS_HOST_REPORT_PREFIXES", "").split(":") if p)


def _host_path(path) -> bool:
    try:
        text = _text(path)
    except Exception:
        return False
    if _host_view.current_mode() != "real" and _host_view.is_virtual(text):
        return False  # answered by tests/_host_view.py, not by this Mac
    return text.startswith(_HOST_PREFIXES + _extra_prefixes)


def _wrap_installed_reads() -> None:
    """Report mode only: list the "installed?" reads (``shutil.which``, ``exists``,
    ``isfile``, ``isdir``, ``os.access``, ``os.listdir``) that answer from the real
    host and found something.  Reads of absent paths cannot leak and are not listed."""
    real_which, real_exists = shutil.which, os.path.exists
    real_isfile, real_isdir = os.path.isfile, os.path.isdir
    real_access, real_listdir = os.access, os.listdir

    def which(cmd, *a, **kw):
        found = real_which(cmd, *a, **kw)
        if found and _host_path(found):
            _report("which", f"{cmd} -> {found}")
        return found

    def make(real, kind):
        def wrapper(path, *a, **kw):
            found = real(path, *a, **kw)
            if found and _host_path(path):
                _report(kind, _text(path))
            return found
        return wrapper

    shutil.which = which
    os.path.exists = make(real_exists, "exists")
    os.path.isfile = make(real_isfile, "isfile")
    os.path.isdir = make(real_isdir, "isdir")
    os.access = make(real_access, "access")
    os.listdir = make(real_listdir, "listdir")


def _install_report(path: str) -> None:
    global _report_path
    _report_path = path
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    _wrap_installed_reads()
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


def _install_network() -> None:
    global _real_getaddrinfo
    import socket
    if _real_getaddrinfo is None:
        _real_getaddrinfo = socket.getaddrinfo
        socket.getaddrinfo = _hermetic_getaddrinfo
        socket.gethostbyname = _hermetic_gethostbyname


def install() -> None:
    global _installed
    if _installed:
        return
    _host_view.install()
    report = os.environ.get(REPORT_ENV)
    if report:
        _install_report(report)
    _install_network()
    if os.environ.get("SERVERHUB_TESTS_ALLOW_HOST_MUTATION") == "1":
        return
    sys.addaudithook(_hook)
    _installed = True
