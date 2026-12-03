"""Cloudflare Tunnel (cloudflared) management for ServerHub web panel.

Allows login / create / start / stop / logs without Remote Desktop.
Uses a dedicated LaunchAgent (local.cloudflared-tunnel) with token file so the
broken bare `brew services cloudflared` (no args / no config) is avoided.
"""
from __future__ import annotations

_CONTROL_FLOW = (KeyboardInterrupt, SystemExit)

import base64
import json
import os
import plistlib
import re
import signal
import stat
import subprocess
import threading
import time
from pathlib import Path

from hub import cli_args, secure_io
from hub.errors import api_error
from hub.msg_i18n import text_keys
from hub.paths import AGENTS_DIR, BREW, user_home
from hub.launchd_cache import invalidate_launchd, listing as launchd_listing
from hub.proc_cache import invalidate_processes, ps_lines, ps_pid_commands
from hub.util import (
    fan_out, launchctl_timeout_text, read_text_capped, safe_json_loads, sh, tail_file_lines,
    utf8_env,
)

def _probe_cf_bin() -> str:
    """First cloudflared path that is readable.  ``is_file`` EIO used to 500 import."""
    preferred = "/opt/homebrew/bin/cloudflared"
    try:
        if Path(preferred).is_file():
            return preferred
    except (OSError, ValueError, TypeError):
        pass
    return "/usr/local/bin/cloudflared"


def _home_dir() -> Path:
    """Best-effort HOME.  ``Path.home()`` leftover used to 500 import."""
    return user_home() or Path("/var/empty/serverhub-cloudflared")


CF_BIN = _probe_cf_bin()
_HOME = _home_dir()
CF_HOME = _HOME / ".cloudflared"
CERT = CF_HOME / "cert.pem"
STATE_DIR = _HOME / "Services" / "cloudflared"
STATE_FILE = STATE_DIR / "serverhub-state.json"
#: Leftover multi-MB serverhub-state.json used to OOM GET /api/cloudflared/status.
_STATE_CAP = 256 * 1024
#: Leftover huge ``tunnel login`` stdout line used to RSS-bomb POST /login.
_LOGIN_LINE_CAP = 4096
TOKEN_FILE = STATE_DIR / "tunnel.token"
LOG_FILE = STATE_DIR / "tunnel.log"
CONFIG_YML = CF_HOME / "config.yml"
LABEL = "local.cloudflared-tunnel"
PLIST = Path(AGENTS_DIR) / f"{LABEL}.plist"
LOGIN_PID = STATE_DIR / "login.pid"
LOGIN_LOG = STATE_DIR / "login.log"
LOGIN_URL_FILE = STATE_DIR / "login.url"
#: Held so login_start can close the text pipes.  Discarding the Popen
#: after reading the URL left an unclosed TextIOWrapper (ResourceWarning
#: in the suite, leaked fd in the panel until GC).
_login_proc: subprocess.Popen | None = None


def _safe_isinstance(value, classinfo) -> bool:
    """``isinstance`` that survives a raising ``__class__`` property.

    When the real type check misses, ``isinstance`` consults
    ``value.__class__`` — and a property (or ``__getattr__``) that raises
    propagates out of the probe itself, so a leftover wearing one used to
    500 every scrub that typed it.  Only the AttributeError CPython already
    swallows is free; everything else lands here.
    """
    try:
        return isinstance(value, classinfo)
    except _CONTROL_FLOW:
        raise
    except BaseException:
        return False


def _decode_bytes(value) -> str:
    """Unbound base decode: a leftover subclass ``.decode`` bomb cannot 500."""
    base = bytes if _safe_isinstance(value, bytes) else bytearray
    try:
        return base.decode(value, "utf-8", "replace")
    except _CONTROL_FLOW:
        raise
    except BaseException:
        # A lying ``__class__`` property that merely *claims* bytes reaches
        # here as a non-bytes object, so the unbound descriptor TypeErrors.
        # bytes(value) gives its ``__bytes__`` one guarded chance (a bomb
        # there is caught too) before the field drops to empty.
        try:
            return bytes(value).decode("utf-8", "replace")
        except _CONTROL_FLOW:
            raise
        except BaseException:
            return ""


def _as_text(value) -> str:
    """Drop leftover ``\\ud800`` so cloudflared JSON cannot UTF-8 500."""
    if _safe_isinstance(value, (bytes, bytearray)):
        return _decode_bytes(value)
    if value is None:
        return ""
    try:
        value = str(value)
    except RecursionError:
        try:
            return type(value).__name__
        except _CONTROL_FLOW:
            raise
        except BaseException:
            return ""
    except _CONTROL_FLOW:
        raise
    except BaseException:
        return ""
    # Unbound base encode: ``str()`` of a subclass whose ``__str__`` answers
    # *self* skips CPython's exact-str copy, so a leftover bound ``encode``
    # bomb rode this line into a 500 (the tunnels_error arm of GET /status
    # and login_start's failure message were the live carriers).
    return str.encode(value, "utf-8", "replace").decode("utf-8")


#: Cloudflare connector tokens always start with ``eyJ`` (base64 of ``{"``).
#: The Zero Trust dashboard pastes a three-segment JWT; ``cloudflared tunnel
#: token`` returns a single-segment JSON blob ``{"a","s","t"}``.  A 40-character
#: placeholder still passed the old ``len < 40`` gate; KeepAlive then respawned
#: forever on "Provided Tunnel token is not valid."
_TOKEN_MIN = 80
_TOKEN_FILE_CAP = 8192
_TOKEN_B64_RE = re.compile(r"^[A-Za-z0-9_-]+$")
_TOKEN_JWT_RE = re.compile(
    r"^eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$"
)


def _normalize_token(token) -> str:
    return _as_text(token).strip().strip("\"'")


def _compact_token_payload(text: str) -> dict | None:
    """Decode a one-segment ``{"a","s","t"}`` connector token, or None."""
    if not text.startswith("eyJ") or not _TOKEN_B64_RE.fullmatch(text):
        return None
    try:
        raw = text + "=" * (-len(text) % 4)
        data = base64.urlsafe_b64decode(raw.encode("ascii"))
        obj = safe_json_loads(data)
    except (ValueError, TypeError, RecursionError, OverflowError):
        return None
    if not _safe_isinstance(obj, dict):
        return None
    account, tunnel = obj.get("a"), obj.get("t")
    if not _safe_isinstance(account, str) or not _safe_isinstance(tunnel, str):
        return None
    if len(account) < 8 or len(tunnel) < 8:
        return None
    return obj


def token_looks_valid(token) -> bool:
    """True when *token* is a Cloudflare connector JWT or compact token."""
    text = _normalize_token(token)
    if len(text) < _TOKEN_MIN:
        return False
    if _TOKEN_JWT_RE.fullmatch(text):
        return True
    return _compact_token_payload(text) is not None


def _read_saved_token() -> str:
    if not _path_is_file(TOKEN_FILE):
        return ""
    try:
        return _normalize_token(read_text_capped(TOKEN_FILE, _TOKEN_FILE_CAP))
    except (OSError, ValueError, TypeError):
        return ""


def _path_is_file(path: Path) -> bool:
    """``Path.is_file()`` raises on EACCES/EIO; a dying mount used to 500 status/logs."""
    try:
        return path.is_file()
    except (OSError, ValueError, TypeError):
        return False


def _path_is_dir(path: Path) -> bool:
    try:
        return path.is_dir()
    except (OSError, ValueError, TypeError):
        return False


#: login.url holds one short https URL; anything longer is junk.
_LOGIN_URL_CAP = 4096


def _read_login_url() -> str | None:
    """Login URL from ``LOGIN_URL_FILE`` without ever blocking the request.

    ``open()`` of a FIFO planted at login.url parks the caller until a writer
    appears, and ``read()`` parks it while the writer stays silent, so a swap
    between the ``is_file`` check and the open hung GET /api/cloudflared/status
    (and login poll) forever.  ``O_NONBLOCK`` makes the FIFO open return at
    once, ``fstat`` rejects anything that is not a regular file, ``O_NOFOLLOW``
    refuses a planted symlink, and the read itself is capped.
    """
    if not _path_is_file(LOGIN_URL_FILE):
        return None
    flags = os.O_RDONLY
    flags |= getattr(os, "O_NONBLOCK", 0)
    flags |= getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(str(LOGIN_URL_FILE), flags)
    except (OSError, ValueError, TypeError):
        return None
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return None
        data = os.read(fd, _LOGIN_URL_CAP)
    except OSError:
        return None
    finally:
        try:
            os.close(fd)
        except OSError:
            pass
    return data.decode("utf-8", "replace").strip() or None


#: Cloudflare's documented tunnel edge range (198.41.192.0/20).  A subset is
#: pinned when DNS is untrustworthy — see _edge_workaround_args().
EDGE_NETWORK = "198.41.192.0/20"
FALLBACK_EDGE_IPS = (
    "198.41.192.7",
    "198.41.192.27",
    "198.41.200.13",
    "198.41.200.43",
)
EDGE_PORT = 7844


def _ip_in_edge_range(ip: str) -> bool:
    import ipaddress

    try:
        return ipaddress.ip_address(ip) in ipaddress.ip_network(EDGE_NETWORK)
    except ValueError:
        return False


def resolve_edge_ips() -> list[str]:
    """IPs the system resolver returns for the tunnel edge hostnames."""
    import socket

    out: list[str] = []
    for host in ("region1.v2.argotunnel.com", "region2.v2.argotunnel.com"):
        try:
            for info in socket.getaddrinfo(host, EDGE_PORT, socket.AF_INET,
                                           socket.SOCK_STREAM):
                addr = info[4][0]
                if addr not in out:
                    out.append(addr)
        except (OSError, UnicodeError, ValueError):
            continue
    return out


def dns_diagnosis() -> dict:
    """Detect the DNS-hijack failure mode behind 'TLS handshake with edge: EOF'.

    A transparent proxy / fake-ip resolver (Clash, mihomo, some routers) answers
    ``*.argotunnel.com`` with an address outside Cloudflare's range.  TCP to that
    address connects — the proxy accepts it — but the proxy will not carry
    cloudflared's non-HTTP protocol, so the TLS handshake dies with EOF and the
    tunnel retries forever.  The symptom looks like a cloudflared bug; it is not.
    """
    resolved = resolve_edge_ips()
    bogus = [ip for ip in resolved if not _ip_in_edge_range(ip)]
    return {
        "resolved": resolved,
        "bogus": bogus,
        "hijacked": bool(resolved) and not any(_ip_in_edge_range(i) for i in resolved),
        "edge_network": EDGE_NETWORK,
    }


def _edge_workaround_args() -> list[str]:
    """Extra `tunnel run` args needed when DNS for the edge is hijacked.

    Two flags, both required, verified against a hijacked network:
      * ``--edge`` pins real edge addresses, bypassing the poisoned lookup.
        Without it cloudflared dials the fake IP and gets a TLS EOF.
      * ``--protocol http2`` moves off QUIC.  The same proxy also drops
        UDP/7844, so with ``--edge`` alone the handshake succeeds but every
        connection times out with "no recent network activity".
    On a healthy network this returns nothing, so normal installs keep
    Cloudflare's own edge selection and QUIC.
    """
    diag = dns_diagnosis()
    if not diag["hijacked"]:
        return []
    args: list[str] = []
    for ip in FALLBACK_EDGE_IPS:
        args += ["--edge", f"{ip}:{EDGE_PORT}"]
    args += ["--protocol", "http2"]
    return args


def _ensure_dirs() -> None:
    for path in (CF_HOME, STATE_DIR):
        try:
            path.mkdir(parents=True, exist_ok=True)
        except OSError:
            # A file occupying ~/.cloudflared used to FileExistsError and
            # 500 GET /api/cloudflared/status on every poll.
            continue
        try:
            path.chmod(0o700)
        except OSError:
            pass


def _bin() -> str:
    if _path_is_file(Path(CF_BIN)):
        return CF_BIN
    w = _as_text(sh(["/usr/bin/which", "cloudflared"], timeout=5)[1]).strip()
    if w and _path_is_file(Path(w)):
        return w
    raise api_error("cloudflared.not_installed")


def _rc_int(rc) -> int:
    """Exact-int exit status for the ``sh()`` seam.

    Every rc consumer here compares (``rc != -1``, ``rc == 0``); an
    int-subclass whose ``__eq__``/``__ne__`` raises — handed over by a
    poisoned in-process sh seam — used to blow the comparison itself and
    500 GET /status (via ``_launchd_job_info``), POST /create,
    POST /route-dns and POST /start (via ``fetch_token``).
    ``int.__index__`` is the base coercion, so the subclass dunders never
    run; junk that cannot coerce becomes -255, which is nonzero (a
    failure) and never -1 (never misread as a vanished CLI).
    """
    if type(rc) is int:
        return rc
    try:
        return int.__index__(rc)
    except _CONTROL_FLOW:
        raise
    except BaseException:
        pass
    try:
        return int(rc)
    except _CONTROL_FLOW:
        raise
    except BaseException:
        return -255


def _cli_vanished(rc, err, binary) -> bool:
    """Whether an ``sh()`` result means cloudflared itself vanished mid-request.

    ``sh`` reports a FileNotFoundError spawn as ``(-1, "", "not found")`` — a
    sentinel, never a real cloudflared exit.  ``_bin()`` probes before the
    spawn, so an uninstall in between used to answer POST /token as a 400
    blaming the pasted token and POST /create / /route-dns as an uncoded
    ``{ok: false, message: "not found"}`` the SPA cannot map, instead of the
    same coded 503 the up-front probe raises.  A timeout keeps its own
    sentinel and is deliberately not classified: a slow CLI is not a missing
    one.  rc -1 is also what a signal-killed run reports, so the disk
    re-check confirms the binary is actually gone before classifying — a
    *still-present* cloudflared that printed exactly ``not found`` and died
    keeps its raw result.  The re-check runs only on this failure path.
    """
    if _rc_int(rc) != -1 or _as_text(err).strip() != "not found":
        return False
    return not _path_is_file(Path(_as_text(binary)))


def _jsonable_state(value, depth: int = 0):
    """Coerce leftovers so Starlette's allow_nan=False encoder cannot 500.

    Infinity in serverhub-state.json was already dropped; leftover
    ``name: 2026-08-19`` / ``!!binary`` / ``!!set`` still leaked
    ``datetime.date`` / bytes / set into GET /api/cloudflared/status
    (``active_tunnel`` / ``mode``) because this walker returned them as-is.
    A *subclass* leftover from an in-process caller still ran its own
    dunders through these probes (the modules5 unbound-base rule this
    walker never got): a dict ``items()`` bomb or a triples ``items()``,
    an int ``__str__`` bomb, a float ``__eq__`` bomb, a bytes ``decode``
    bomb, a str ``encode`` bomb (value or key), a sequence ``__iter__``
    bomb, and an ``isoformat`` property / ``__getattr__`` bomb each used
    to raise out of the scrub and 500 GET /api/cloudflared/status,
    POST /restart and POST /uninstall-service.
    """
    if depth > 16:
        return None
    if value is None:
        return None
    # _safe_isinstance throughout: a leftover whose ``__class__`` is a
    # raising property blew the *first* isinstance probe below and 500'd
    # GET /api/cloudflared/status (and every scrubbed mutation) before any
    # branch ran.  With the guard it types as nothing and salvages as text.
    if _safe_isinstance(value, bool):
        if type(value) is bool:
            return value
        # Only a lying ``__class__`` property lands here (bool is final).
        # It used to ride through as-is and 500 the encoder.
        try:
            return bool(value)
        except _CONTROL_FLOW:
            raise
        except BaseException:
            return None
    if _safe_isinstance(value, int):
        if type(value) is not int:
            try:
                # Base coercion to an exact int: a subclass ``__str__``
                # bomb used to blow the digit-cap probe below.
                value = int.__index__(value)
            except _CONTROL_FLOW:
                raise
            except BaseException:
                return None
        try:
            str(value)
        except ValueError:
            # Over the int→str digit cap (sys.get_int_max_str_digits):
            # json.dumps of such a leftover ValueError'd, which silently
            # dropped the whole _save_state write and would 500 any
            # encoder the value reached.  Drop it like non-finite floats.
            return None
        return value
    if _safe_isinstance(value, float):
        if type(value) is not float:
            try:
                # Base coercion to an exact float: a subclass ``__eq__``
                # bomb used to blow the NaN/inf probes below.
                value = float.__float__(value)
            except _CONTROL_FLOW:
                raise
            except BaseException:
                return None
        if value != value or value in (float("inf"), float("-inf")):
            return None
        return value
    if _safe_isinstance(value, str):
        # str() then unbound base encode: a str-subclass ``encode`` bomb
        # used to raise out of the surrogate laundering itself.
        try:
            value = str(value)
        except _CONTROL_FLOW:
            raise
        except BaseException:
            return None
        return str.encode(value, "utf-8", "replace").decode("utf-8")
    if _safe_isinstance(value, (bytes, bytearray)):
        return _decode_bytes(value)
    if _safe_isinstance(value, dict):
        # Unbound base view: a dict subclass whose ``items()`` raises or
        # yields non-pairs cannot 500, and the real entries still survive.
        # The view call itself is guarded: a lying ``__class__`` property
        # claiming dict is not one, so the unbound descriptor TypeError'd
        # out of the old bare call — such a leftover falls through to the
        # text salvage instead.
        try:
            rows = dict.items(value)
        except _CONTROL_FLOW:
            raise
        except BaseException:
            rows = None
        if rows is not None:
            out = {}
            for k, v in rows:
                if _safe_isinstance(k, (bytes, bytearray)):
                    k = _decode_bytes(k)
                elif not _safe_isinstance(k, str):
                    try:
                        k = str(k)
                    except _CONTROL_FLOW:
                        raise
                    except BaseException:
                        continue
                # Leftover ``\\ud800`` keys used to 500 GET /api/cloudflared/status
                # — and a str-subclass key whose ``encode`` raises blew the
                # laundering itself, so both go through str() + the unbound
                # base encode.
                try:
                    k = str(k)
                except _CONTROL_FLOW:
                    raise
                except BaseException:
                    continue
                k = str.encode(k, "utf-8", "replace").decode("utf-8")
                out[k] = _jsonable_state(v, depth + 1)
            return out
    if _safe_isinstance(value, (list, tuple, set, frozenset)):
        for base in (list, tuple, set, frozenset):
            if not _safe_isinstance(value, base):
                continue
            # Unbound base iteration: a subclass ``__iter__`` bomb
            # cannot 500 and the real elements still survive.  Guarded
            # like the dict view: a lying ``__class__`` claiming the base
            # TypeErrors the unbound call and salvages as text instead.
            try:
                elems = list(base.__iter__(value))
            except _CONTROL_FLOW:
                raise
            except BaseException:
                break
            return [_jsonable_state(v, depth + 1) for v in elems]
    try:
        iso = getattr(value, "isoformat", None)
    except _CONTROL_FLOW:
        raise
    except BaseException:
        # getattr's default only swallows AttributeError; a property or
        # ``__getattr__`` bomb still raised out of the probe itself.
        iso = None
    if callable(iso):
        try:
            # isoformat() is usually a str; a leftover that returns inf
            # used to skip the float sanitizer and 500 GET /api/cloudflared/status.
            return _jsonable_state(iso(), depth + 1)
        except _CONTROL_FLOW:
            raise
        except BaseException:
            pass
    try:
        return _as_text(value)
    except _CONTROL_FLOW:
        raise
    except BaseException:
        return None


def _json_int(digits: str) -> int | None:
    """``json.loads`` int hook: null the one number the encoder cannot hold.

    Past CPython's ~4300-digit int<->str cap the decoder's own ``int()``
    conversion raises *bare ValueError* — not JSONDecodeError — and the
    except-ValueError fallback in :func:`_load_state` read that as a corrupt
    document.  One over-cap counter written by an operator script silently
    wiped the whole serverhub-state.json to ``{}``: GET /api/cloudflared/status
    (and the Apps page) lost ``active_tunnel`` / ``mode``, restart reported
    "Nothing to restart", and the next read-modify-write (start / uninstall)
    persisted the wipe to disk.  A ``str()``-probe-style guard, not an
    isinstance gate: every renderable numeric id still parses as an int.
    """
    try:
        return int(digits)
    except ValueError:
        return None


def _load_state() -> dict:
    _ensure_dirs()
    if _path_is_file(STATE_FILE):
        try:
            data = safe_json_loads(
                read_text_capped(STATE_FILE, _STATE_CAP) or "{}",
                parse_int=_json_int,
            )
        except (OSError, ValueError, RecursionError):
            # RecursionError: leftover deeply-nested tunnel state is not ValueError.
            return {}
        data = _jsonable_state(data)
        return data if _safe_isinstance(data, dict) else {}
    return {}


def _save_state(data: dict) -> None:
    _ensure_dirs()
    # Created 0600 through the open() mode: write-then-chmod left the state
    # readable by every local user for the duration of the write.
    try:
        secure_io.replace_secret_text(
            STATE_FILE,
            json.dumps(
                _jsonable_state(data), ensure_ascii=False, indent=2, allow_nan=False,
            ),
        )
    except (OSError, ValueError, TypeError, RecursionError):
        # A file occupying STATE_DIR or a directory occupying STATE_FILE
        # used to 500 POST /start after the tunnel itself was already up.
        # RecursionError: leftover nested tunnel state after _jsonable_state
        # is not ValueError.
        pass


def _logged_in() -> bool:
    try:
        # is_file then stat raced: a vanished cert raised FileNotFoundError
        # and 500'd every cloudflared status/action that gates on login.
        return _path_is_file(CERT) and CERT.stat().st_size > 20
    except (OSError, ValueError):
        return False


def _forget_login_pid() -> None:
    try:
        LOGIN_PID.unlink(missing_ok=True)
    except OSError:
        pass


def _read_login_pid() -> int | None:
    """Return the recorded login PID, discarding malformed/stale metadata."""
    if not _path_is_file(LOGIN_PID):
        return None
    try:
        with open(LOGIN_PID, encoding="utf-8", errors="replace") as fh:
            raw = fh.read(32)
        pid = int(raw.strip())
        # pid_t is signed 32-bit; os.kill/waitpid OverflowError above that
        # and 500'd every cloudflared status poll.
        if pid <= 1 or pid > 2**31 - 1:
            raise ValueError("unsafe pid")
        return pid
    except (OSError, ValueError, OverflowError):
        _forget_login_pid()
        return None


def _wait_login_pid(pid: int, timeout: float) -> bool:
    """Wait up to *timeout* for a login process and reap it when it is ours.

    A PID file can survive a panel restart.  In that case the process is no
    longer our child and ``waitpid`` raises ``ChildProcessError``; poll it with
    signal 0 instead.  Direct children are always reaped here, which is the
    distinction between a stopped process and a zombie.
    """
    deadline = time.monotonic() + max(0.0, timeout)
    while True:
        try:
            waited, _ = os.waitpid(pid, os.WNOHANG)
            if waited == pid:
                return True
        except OverflowError:
            return True
        except ChildProcessError:
            try:
                os.kill(pid, 0)
            except ProcessLookupError:
                return True
            except (PermissionError, OverflowError):
                return False

        if time.monotonic() >= deadline:
            return False
        time.sleep(0.05)


def _login_process_pending() -> bool:
    """Whether the recorded login waiter is alive, reaping it if it exited."""
    pid = _read_login_pid()
    if pid is None:
        return False
    try:
        waited, _ = os.waitpid(pid, os.WNOHANG)
        if waited == pid:
            _forget_login_pid()
            return False
    except OverflowError:
        _forget_login_pid()
        return False
    except ChildProcessError:
        pass
    try:
        os.kill(pid, 0)
        return True
    except (ProcessLookupError, PermissionError, OverflowError):
        _forget_login_pid()
        return False


def _close_login_proc() -> None:
    """Drop the Popen held by :func:`login_start` and close its pipes."""
    global _login_proc
    proc = _login_proc
    _login_proc = None
    if proc is None:
        return
    for stream in (proc.stdout, proc.stderr):
        if stream is None:
            continue
        try:
            stream.close()
        except OSError:
            pass


def _signal_login(pid: int, sig: int) -> None:
    """Signal the login waiter, and its group only when we own the group.

    ``login_start`` uses ``start_new_session``, so the child is a group
    leader (pgid == pid) and ``killpg`` takes browser helpers with it.
    A leftover PID from an older panel (or a test child) often shares
    *this* process group; ``killpg`` there would take the panel down.
    """
    try:
        pgid = os.getpgid(pid)
    except (ProcessLookupError, PermissionError, OSError, OverflowError):
        pgid = None
    try:
        if pgid is not None and pgid == pid and pgid != os.getpgrp():
            os.killpg(pgid, sig)
            return
        os.kill(pid, sig)
    except OverflowError as exc:
        raise ProcessLookupError from exc


def _terminate_login_process(*, term_timeout: float = 2.0,
                             kill_timeout: float = 1.0) -> bool:
    """Stop and reap the login waiter recorded in ``LOGIN_PID``.

    ``cloudflared tunnel login`` is spawned directly by this panel, so sending
    a signal without ``waitpid`` leaves a zombie until ServerHub exits.  Give it
    a short graceful window, escalate to SIGKILL, and remove the PID file only
    after the process is confirmed gone.  No disk, tunnel, or certificate data
    is modified.
    """
    pid = _read_login_pid()
    if pid is None:
        _close_login_proc()
        return True

    try:
        _signal_login(pid, signal.SIGTERM)
    except ProcessLookupError:
        # It may already be an exited, waitable child.
        pass
    except (PermissionError, OSError):
        return False

    stopped = _wait_login_pid(pid, term_timeout)
    if not stopped:
        try:
            _signal_login(pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        except (PermissionError, OSError):
            return False
        stopped = _wait_login_pid(pid, kill_timeout)

    if stopped:
        _forget_login_pid()
        _close_login_proc()
    return stopped


def _process_running() -> bool:
    # The shared table (hub/proc_cache.py), not this module's own `ps aux`: the Apps
    # page walks the native catalog -- which scans the same table for every app that
    # has no launchd label -- and then lands here for the tunnel, so one request read
    # the process table twice.  The match below stays local because it is not a plain
    # substring test; it distinguishes a real `tunnel run` from any stray cloudflared.
    for line in ps_lines():
        low = _as_text(line).lower()
        if "cloudflared" not in low:
            continue
        if "tunnel run" in low or "tunnel --config" in low:
            return True
        # token-mode service often shows just cloudflared with token-file
        if "cloudflared" in low and ("token" in low or "config" in low) and "grep" not in low:
            return True
    return False


def _parse_launchctl_print(out) -> dict:
    """Pull state / runs / last exit from ``launchctl print`` text."""
    text = _as_text(out)
    state = ""
    m = re.search(r"(?m)^\s*state\s*=\s*(.+?)\s*$", text)
    if m:
        state = m.group(1).strip()
    runs = None
    m = re.search(r"runs\s*=\s*(\d+)", text)
    if m:
        try:
            runs = int(m.group(1))
        except (TypeError, ValueError, OverflowError):
            runs = None
    last_exit = None
    m = re.search(r"last exit code\s*=\s*(-?\d+)", text)
    if m:
        try:
            last_exit = int(m.group(1))
        except (TypeError, ValueError, OverflowError):
            last_exit = None
    return {"state": state, "runs": runs, "last_exit": last_exit}


def _launchd_job_info(label: str = LABEL) -> dict:
    empty = {
        "loaded": False,
        "running": False,
        "state": "",
        "runs": None,
        "last_exit": None,
        # False when launchctl itself did not answer (sh's -1: timeout, spawn
        # error, refused).  Under load ``launchctl print`` times out, and that
        # is "unknown", not "not loaded": see _launchd_running and the start
        # poll in _launchctl_bootstrap.
        "answered": False,
    }
    try:
        uid = os.getuid()
        rc, out, _ = sh(["/bin/launchctl", "print", f"gui/{uid}/{label}"], timeout=5)
    except _CONTROL_FLOW:
        raise
    except BaseException:
        return empty
    # _rc_int: this compare sits *outside* the try, so an rc-subclass
    # ``__ne__`` bomb from a poisoned sh seam used to ride _is_running
    # into a 500 on GET /api/cloudflared/status.
    rc_n = _rc_int(rc)
    if rc_n == -1:
        return empty
    if rc_n != 0:
        return dict(empty, answered=True)
    parsed = _parse_launchctl_print(out)
    parsed["answered"] = True
    parsed["loaded"] = True
    parsed["running"] = parsed.get("state") == "running"
    return parsed


def _launchd_running() -> bool:
    # Only the token LaunchAgent.  Bare `brew services cloudflared` has no
    # config, crash-loops on exit 1, and used to count as "the tunnel is up"
    # for one poll — which is the recover/crash flap on the Apps Cloudflared
    # row.
    info = _launchd_job_info()
    if info.get("running"):
        return True
    if info.get("answered"):
        return False
    # `launchctl print` timed out (a loaded host; `ps aux` has usually timed out
    # just before, so _process_running already said no).  The shared
    # `launchctl list` has a longer timeout and is usually already cached by the
    # status page; a live pid there is the same answer as `state = running`.
    try:
        return LABEL in launchd_listing().running
    except _CONTROL_FLOW:
        raise
    except BaseException:
        return False


def _is_running() -> bool:
    return _process_running() or _launchd_running()


#: Cached tunnel list.
#:
#: `cloudflared tunnel list` is a round trip to Cloudflare's API, and it was the
#: single most expensive thing in the Apps page payload at ~1.6s of its ~4.5s.
#: It had no cache at all, while the inventory around it caches for only 8s, so a
#: browser sitting on that page re-queried a remote service every few seconds --
#: and the 30s timeout meant an unreachable Cloudflare could hang the page for
#: half a minute.
#:
#: The account's tunnel list changes when an operator creates or deletes a tunnel,
#: which is minutes-to-days apart, not seconds. Five minutes is generous for
#: freshness and removes the remote dependency from the page path entirely; the
#: mutating paths below invalidate it so a newly created tunnel appears at once.
_TUNNELS_TTL = 300.0
_tunnels_cache: dict = {"t": 0.0, "v": None}
#: One lock, so a second reader arriving mid-request waits for that answer rather
#: than opening its own connection to Cloudflare.
_tunnels_lock = threading.Lock()


def invalidate_tunnels() -> None:
    """Drop the cached tunnel list after creating or deleting a tunnel."""
    with _tunnels_lock:
        _tunnels_cache.update(t=0.0, v=None)


def list_tunnels(force: bool = False) -> list[dict]:
    """Return tunnels from account (requires cert.pem)."""
    if not force:
        cached = _tunnels_cache["v"]
        if cached is not None and time.time() - _tunnels_cache["t"] < _TUNNELS_TTL:
            return list(cached)

    with _tunnels_lock:
        cached = _tunnels_cache["v"]
        if not force and cached is not None and time.time() - _tunnels_cache["t"] < _TUNNELS_TTL:
            return list(cached)
        result = _list_tunnels_uncached()
        if result is None:
            # Could not reach Cloudflare. Serve the previous answer if there is
            # one -- a stale tunnel list beats an empty page -- and do not cache
            # the failure. Treating "empty" as failure here was the first attempt
            # and it meant an account with no tunnels never cached at all, so the
            # remote call ran on every single poll.
            return list(cached) if cached is not None else []
        _tunnels_cache.update(t=time.time(), v=list(result))
        return result


def _list_tunnels_uncached() -> list[dict] | None:
    """Tunnels for the account, or None when the answer is unknown.

    The distinction matters for caching. "This account has no tunnels" is a real,
    cacheable answer; "cloudflared could not reach Cloudflare" is not, and caching
    it would hide every tunnel for the whole TTL.
    """
    if not _logged_in():
        # Not an error and not transient: without a cert there is nothing to list.
        return []
    # 10s, not 30: this sits on a page load, and a Cloudflare that has not
    # answered in ten seconds is not going to make the page useful.
    rc, out, err = sh([_bin(), "tunnel", "list"], timeout=10)
    if _rc_int(rc) != 0:
        return None
    text = _as_text(out) + "\n" + _as_text(err)
    tunnels: list[dict] = []
    # ID NAME CREATED CONNECTIONS
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("You can") or line.startswith("ID "):
            continue
        # uuid name date... connections
        m = re.match(
            r"^([0-9a-f-]{36})\s+(\S+)\s+(\S+)\s*(.*)$",
            line,
            re.I,
        )
        if not m:
            continue
        rest = (m.group(4) or "").strip()
        tunnels.append({
            "id": m.group(1),
            "name": m.group(2),
            "created": m.group(3),
            "connections": rest,
            "active": bool(rest and rest not in ("", "-")),
        })
    return tunnels


def _tunnel_argv(value: str, *, empty_code: str = "cloudflared.tunnel_required") -> str:
    """Tunnel name/UUID that cannot be read as a cloudflared option."""
    # Nested non-strings in serverhub-state.json used to raise ``.strip``.
    # _safe_isinstance: a leftover whose ``__class__`` is a raising property
    # blew this typing probe itself instead of the coded 400.
    if _safe_isinstance(value, int) and not _safe_isinstance(value, bool):
        if type(value) is not int:
            try:
                # Base coercion to an exact int: an int-subclass ``__str__``
                # bomb from an in-process caller used to raise a
                # non-ValueError past the digit-cap net below and 500.
                value = int.__index__(value)
            except _CONTROL_FLOW:
                raise
            except BaseException:
                raise api_error("cloudflared.invalid_name")
        # ``tunnel_name: 123`` written unquoted by an operator script parses
        # as an int; the plain isinstance gate below silently refused to
        # restart tunnel "123".  str() probe, so an over-cap leftover stays a
        # coded 400 (ValueError under the digit cap) instead of a 500.
        try:
            value = str(value)
        except ValueError:
            raise api_error("cloudflared.invalid_name")
    if not _safe_isinstance(value, str):
        try:
            empty = value in (None, "")
        except _CONTROL_FLOW:
            raise
        except BaseException:
            # A leftover ``__eq__`` bomb on a non-string used to raise out
            # of this emptiness probe itself instead of the coded 400.
            empty = False
        if empty:
            raise api_error(empty_code)
        raise api_error("cloudflared.invalid_name")
    # Unbound base strip: a str-subclass ``strip`` bomb cannot 500, and the
    # result is an exact str for the safety gates below.
    text = str.strip(value)
    if not text:
        raise api_error(empty_code)
    if not cli_args.is_safe_positional(text):
        raise api_error("cloudflared.invalid_name")
    return text


def fetch_token(tunnel: str) -> str:
    """Fetch run token for named tunnel (requires cert.pem)."""
    tunnel = _tunnel_argv(tunnel)
    if not _logged_in():
        raise api_error("cloudflared.not_logged_in")
    bin_path = _bin()
    rc, out, err = sh([bin_path, "tunnel", "token", tunnel], timeout=45)
    rc = _rc_int(rc)
    if _cli_vanished(rc, err, bin_path):
        raise api_error("cloudflared.not_installed")
    token = _as_text(out).strip().splitlines()
    token = _normalize_token(token[-1] if token else "")
    if rc != 0 or not token_looks_valid(token):
        raise api_error(
            "cloudflared.token_fetch_failed",
            error=(_as_text(err) or _as_text(out) or "unknown")[-500:],
        )
    return token


def _write_token(token: str) -> Path:
    _ensure_dirs()
    token = _normalize_token(token)
    if not token_looks_valid(token):
        raise api_error("cloudflared.invalid_token")
    # The tunnel token grants ingress to this LAN, so it must never exist with
    # default permissions, not even for the moment before a chmod.
    try:
        secure_io.replace_secret_text(TOKEN_FILE, token + "\n")
    except OSError:
        # A directory occupying tunnel.token, or a file occupying STATE_DIR,
        # used to 500 POST /start-token; then it answered the 400 "no token
        # saved yet", which blamed the operator for a disk problem.
        raise api_error("cloudflared.token_write_failed", path=str(TOKEN_FILE))
    return TOKEN_FILE


def _start_new_token(token: str) -> dict:
    """Write *token*, load the agent, and put the previous token back on failure.

    The token file used to be overwritten before the bootstrap, so a new
    connector token that then died (revoked, other account) booted the job
    out *and* destroyed the only copy of the token that worked: Restart had
    nothing to bring back.  On a confirmed failed start the previous token is
    restored (the job stays unloaded, as before); an unconfirmed start leaves
    the new job loaded and keeps its token.
    """
    previous = _read_saved_token()
    _write_token(token)
    _write_launchagent_token()
    r = _launchctl_bootstrap()
    if (r.get("ok") or r.get("unconfirmed") or not previous
            or previous == _normalize_token(token)):
        return r
    try:
        secure_io.replace_secret_text(TOKEN_FILE, previous + "\n")
    except OSError:
        return r
    note = "the previous token was kept; Restart brings the previous tunnel back"
    msg = _as_text(r.get("message") or "")
    # The key described the old text; this message is a different one.
    kept = {k: v for k, v in r.items() if k not in ("message_key", "params")}
    return {**kept, "message": f"{msg} ({note})" if msg else note}


def _launch_env() -> dict[str, str]:
    """Launchd/login env.  ``Path.home()`` RuntimeError used to 500 POST /start."""
    env = {"PATH": "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin"}
    home = user_home()
    if home is not None:
        env["HOME"] = str(home)
    return env


def _write_launchagent_token() -> Path:
    """LaunchAgent: cloudflared tunnel run --token-file ..."""
    _ensure_dirs()
    saved = _read_saved_token()
    if not saved:
        raise api_error("cloudflared.no_token")
    if not token_looks_valid(saved):
        raise api_error("cloudflared.invalid_token")
    bin_path = _bin()
    # Rendered one <string> per argv element, so the workaround flags land as
    # real separate arguments (launchd does no word splitting).
    #
    # Position matters: --edge / --protocol belong to the `tunnel` command, so
    # they must appear BEFORE the `run` subcommand.  Placed after it, cloudflared
    # exits immediately with "flag provided but not defined: -edge" and dumps its
    # help text into the log, which under KeepAlive becomes a silent respawn loop.
    extra = _edge_workaround_args()
    # Serialised with plistlib rather than an f-string template.  Hand-built XML
    # has to escape every interpolated value itself, and none of these were
    # escaped: a path or flag containing &, < or " produced either a corrupt
    # plist that launchd silently refuses, or -- given a value that ever becomes
    # attacker-influenced -- injected extra <string> elements into
    # ProgramArguments, which is arbitrary command execution at login.  plistlib
    # escapes correctly by construction, and it is already what every other
    # plist writer in this codebase uses (native_catalog, launcher_svc).
    payload = {
        "Label": LABEL,
        # Position matters: --edge / --protocol belong to the `tunnel` command, so
        # they must appear BEFORE the `run` subcommand.  Placed after it,
        # cloudflared exits immediately with "flag provided but not defined:
        # -edge" and dumps its help text into the log, which under KeepAlive
        # becomes a silent respawn loop.  One list element per argv element, so
        # launchd never word-splits them.
        "ProgramArguments": [
            str(bin_path),
            "tunnel",
            "--no-autoupdate",
            *[str(a) for a in extra],
            "run",
            "--token-file",
            str(TOKEN_FILE),
        ],
        "RunAtLoad": True,
        "KeepAlive": True,
        "StandardOutPath": str(LOG_FILE),
        "StandardErrorPath": str(LOG_FILE),
        "WorkingDirectory": str(STATE_DIR),
        "EnvironmentVariables": _launch_env(),
    }
    # A leftover directory occupying the plist path made os.replace raise
    # IsADirectoryError out of replace_bytes and 500 POST /start,
    # /start-token and /restart (and the Apps autostart toggle).  Drop an
    # empty leftover so the start self-heals; anything the drop cannot
    # remove (a non-empty directory) stays a coded 503.
    secure_io.drop_leftover_nonfile(PLIST)
    try:
        secure_io.replace_bytes(
            PLIST, plistlib.dumps(payload, fmt=plistlib.FMT_XML, sort_keys=False)
        )
    except (OSError, ValueError) as e:
        # ValueError: a leftover surrogateescape HOME (a non-UTF-8 home
        # directory decoded by os.environ) reaches this payload through
        # _launch_env / the HOME-derived paths, and plistlib.dumps raises
        # UnicodeEncodeError — not OSError — which used to 500 POST /start,
        # /start-token, /restart and the Apps autostart toggle.  launchd
        # could never load such a plist anyway, so it is the same coded 503
        # as any other unwritable-plist state.
        raise api_error(
            "cloudflared.plist_write_failed", error=_as_text(e) or "error"
        )
    return PLIST


def _forget_host_state() -> None:
    """Drop the shared launchd listing and process table after changing either.

    Both are cached briefly so that concurrent page readers share one spawn.  Every
    caller here mutates the state and then immediately reads it back to report what
    happened, which is exactly the case a TTL answers wrongly.
    """
    invalidate_launchd()
    invalidate_processes()


def _launchctl_bootout() -> None:
    uid = os.getuid()
    sh(["/bin/launchctl", "bootout", f"gui/{uid}/{LABEL}"], timeout=15)
    # also stop bare brew agent so it doesn't fight us
    sh(["/bin/launchctl", "bootout", f"gui/{uid}/homebrew.mxcl.cloudflared"], timeout=10)
    # BREW, not a literal: hub.paths resolves it through `which` and both standard
    # prefixes, so this still stops the agent on a host where Homebrew is not in
    # /opt/homebrew. With the literal the call just failed silently and the brew
    # agent kept competing with ours for the tunnel.
    sh([BREW, "services", "stop", "cloudflared"], timeout=30)
    _forget_host_state()


def _recent_tunnel_error() -> str:
    """Human reason from the last log lines, or empty when nothing matches."""
    try:
        lines = tail_file_lines(LOG_FILE, 40)
    except _CONTROL_FLOW:
        raise
    except BaseException:
        return ""
    text = _as_text("\n".join(lines)).lower()
    if "token is not valid" in text:
        return (
            "Provided tunnel token is not valid. "
            "Paste a Zero Trust tunnel token (it starts with eyJ)."
        )
    if "flag provided but not defined" in text:
        return (
            "cloudflared rejected a LaunchAgent flag "
            "(often --edge placed after the `run` subcommand)."
        )
    if "tls handshake with edge: eof" in text:
        return (
            "TLS handshake with the Cloudflare edge failed "
            "(DNS hijack or a local proxy intercepting the tunnel)."
        )
    return ""


def _start_failure_reason(info: dict | None = None) -> str:
    hint = _recent_tunnel_error()
    if hint:
        return hint
    info = info if _safe_isinstance(info, dict) else {}
    last_exit = info.get("last_exit")
    state = _as_text(info.get("state") or "") or "not running"
    if last_exit not in (None, 0):
        return (
            f"cloudflared exited with code {last_exit} ({state}). "
            f"Check {LOG_FILE}."
        )
    return f"Start command issued but cloudflared is not running. Check {LOG_FILE}."


def _raise_if_start_failed(result: dict) -> None:
    if result.get("ok"):
        return
    msg = _as_text(result.get("message") or "")
    low = msg.lower()
    if "token is not valid" in low or "starts with eyj" in low:
        raise api_error("cloudflared.invalid_token")
    if result.get("unconfirmed"):
        raise api_error("cloudflared.start_unconfirmed", error=msg[-500:] or "no answer")
    raise api_error("cloudflared.start_failed", error=msg[-500:] or "not running")


def _launchctl_bootstrap() -> dict:
    uid = os.getuid()
    _launchctl_bootout()
    time.sleep(0.4)
    if not _path_is_file(PLIST):
        return {"ok": False, "message": f"Missing {PLIST}",
                **text_keys("cf_plist_missing", plist=PLIST)}
    rc, out, err = sh(
        ["/bin/launchctl", "bootstrap", f"gui/{uid}", str(PLIST)],
        timeout=20,
    )
    # enable for future logins
    sh(["/bin/launchctl", "enable", f"gui/{uid}/{LABEL}"], timeout=10)
    rc_k, _out_k, err_k = sh(["/bin/launchctl", "kickstart", "-k", f"gui/{uid}/{LABEL}"], timeout=15)
    kick_note = launchctl_timeout_text(rc_k, err_k, "kickstart", 15)
    _forget_host_state()
    msg = (_as_text(out) + _as_text(err)).strip()
    running = False
    info: dict = {}
    # The point of this loop is to observe a change, so each pass needs its
    # own reading.  The process table and the launchd listing are both cached
    # for a few seconds to collapse concurrent page readers, and a cached
    # answer here would mean polling the same pre-start snapshot eight times
    # and reporting a successful start as "check the log".
    for i in range(8):
        _forget_host_state()
        running = _is_running()
        if running:
            break
        info = _launchd_job_info()
        # Invalid token (and similar) exits in milliseconds.  Do not wait the
        # full poll window, and do not leave KeepAlive loaded — that is the
        # silent crash loop the Services page then reports as "won't start".
        if i >= 1 and info.get("last_exit") not in (None, 0) and not info.get("running"):
            break
        time.sleep(0.4)
    if running:
        return {"ok": True, "message": msg or "Started",
                **({} if msg else text_keys("cf_started"))}
    if _safe_isinstance(info, dict) and info.get("answered") is False:
        # launchd never answered the poll (every `launchctl print` timed out),
        # so nothing says the job failed.  Booting it out here unloaded tunnels
        # that were starting fine on a loaded host; KeepAlive keeps a real
        # crash loop visible on the status page instead.
        return {
            "ok": False,
            "unconfirmed": True,
            "message": (
                "launchd did not answer while the tunnel was starting; it was left "
                f"loaded. Check the status again in a moment, or {LOG_FILE}."
            ),
            **text_keys("cf_launchd_no_answer", log_file=LOG_FILE),
        }
    reason = _start_failure_reason(info)
    _launchctl_bootout()
    return {"ok": False, "message": f"{reason} ({kick_note})" if kick_note else reason}


def status() -> dict:
    """Panel snapshot for Cloudflared."""
    _ensure_dirs()
    st = _jsonable_state(_load_state())
    if not _safe_isinstance(st, dict):
        st = {}

    def _tunnels() -> tuple[list, str | None]:
        """The tunnel list, or the reason it could not be fetched.

        Absorbs its own failure so it can share a wave with the liveness check.
        """
        if not _logged_in():
            return [], None
        try:
            return list_tunnels(), None
        except _CONTROL_FLOW:
            raise
        except BaseException as e:
            return [], _as_text(e)

    # The liveness check is local and the tunnel list is a round-trip to
    # Cloudflare; neither reads the other's answer, and this endpoint is polled, so
    # the page used to wait for a remote API call before it could say whether the
    # daemon is even up. `_logged_in` is a file check, so gating the fetch costs
    # nothing inside the worker.
    #
    # `_is_running` is left as it is: it short-circuits on `ps` before touching
    # launchctl, and `_launchd_running` tries its second label only when the first
    # misses. Fanning those out would add a spawn to the healthy path to save one on
    # the broken path.
    running, (tunnels, tunnels_err) = fan_out(
        lambda probe: probe(), [_is_running, _tunnels], max_workers=2
    )

    # Never a plain open()+read(): a FIFO planted at login.url used to park
    # this poll endpoint forever (see _read_login_url).
    login_url = _read_login_url()
    # Reap a login child that exited between polls instead of retaining a zombie.
    login_pending = _login_process_pending()

    bin_path = None
    try:
        bin_path = _bin()
    except _CONTROL_FLOW:
        raise
    except BaseException:
        bin_path = None
    has_token = _path_is_file(TOKEN_FILE)
    token_ok = token_looks_valid(_read_saved_token()) if has_token else False
    crash_loop = False
    last_exit = None
    status_text = "Running" if running else "Stopped"
    if not running and _path_is_file(PLIST):
        info = _launchd_job_info()
        last_exit = info.get("last_exit")
        if info.get("loaded") and last_exit not in (None, 0):
            crash_loop = True
            status_text = _recent_tunnel_error() or (
                f"Crash-looping · last exit {last_exit}"
            )
        elif has_token and not token_ok:
            status_text = "Saved token is not a valid Cloudflare connector token"
    return _jsonable_state({
        "ok": True,
        "installed": bool(bin_path and _path_is_file(Path(bin_path))),
        "bin": bin_path,
        "logged_in": _logged_in(),
        "cert_path": str(CERT) if _path_is_file(CERT) else None,
        "running": running,
        "state": "ok" if running else "down",
        "status_text": status_text,
        "crash_loop": crash_loop,
        "last_exit": last_exit,
        "token_ok": token_ok,
        "active_tunnel": st.get("tunnel_name") or st.get("tunnel_id"),
        "mode": st.get("mode") or ("token" if has_token else None),
        "has_token": has_token,
        "tunnels": tunnels,
        "tunnels_error": tunnels_err,
        "login_url": login_url if login_pending or not _logged_in() else None,
        "login_pending": login_pending,
        "plist": str(PLIST) if _path_is_file(PLIST) else None,
        "log_path": str(LOG_FILE),
        "config_path": str(CONFIG_YML) if _path_is_file(CONFIG_YML) else None,
        "notes": (
            "Pick an existing tunnel or paste a Zero Trust token to start/stop. "
            "Configure routes/subdomains in the Cloudflare Zero Trust dashboard "
            "(recommended); no Remote Desktop needed."
        ),
    })


def login_start() -> dict:
    """Start `cloudflared tunnel login` and return the browser URL for the user."""
    if _logged_in():
        return {
            "ok": True,
            "already": True,
            "message": f"Already logged in ({CERT})",
            **text_keys("cf_login_already", cert=CERT),
            "logged_in": True,
        }
    _ensure_dirs()
    # Stop and reap the previous direct child before replacing its PID file.
    if not _terminate_login_process():
        return {
            "ok": False,
            "message": "Could not stop the previous login process; try again later",
            **text_keys("cf_login_stop_failed"),
            "logged_in": False,
            "login_pending": True,
        }
    try:
        LOGIN_URL_FILE.unlink(missing_ok=True)
    except OSError:
        # A directory occupying login.url used to 500 POST /login.
        pass
    try:
        # write_text follows a planted symlink and O_TRUNCs the target.
        # LOGIN_URL already uses replace_secret_text (O_EXCL|O_NOFOLLOW tmp).
        secure_io.replace_secret_text(LOGIN_LOG, "")
    except OSError:
        pass
    # Run login; cloudflared prints a URL then waits for callback.
    # cwd must be a directory: a file occupying ~/.cloudflared used to
    # NotADirectoryError after _ensure_dirs started swallowing that collision.
    cwd = str(CF_HOME) if _path_is_dir(CF_HOME) else None
    global _login_proc
    _close_login_proc()
    bin_path = _bin()
    try:
        proc = subprocess.Popen(
            [bin_path, "tunnel", "login"],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            errors="replace",
            cwd=cwd,
            env=utf8_env({**os.environ, **_launch_env()}),
            start_new_session=True,
            stdin=subprocess.DEVNULL,
        )
    except (OSError, ValueError, TypeError, RecursionError) as e:
        # Same class _cli_vanished handles for sh(): _bin() probed the disk,
        # so a cloudflared uninstalled between that probe and the spawn is
        # FileNotFoundError here, and the uncoded ok:false message blamed
        # "the login" instead of the missing binary.  The disk re-check runs
        # only on this failure path and keeps every other spawn failure —
        # including a FileNotFoundError for a vanished cwd while the binary
        # is still present — as the raw result rather than inventing a lie.
        if _safe_isinstance(e, FileNotFoundError) and not _path_is_file(Path(bin_path)):
            raise api_error("cloudflared.not_installed")
        return {
            "ok": False,
            "message": "Could not start cloudflared login: " + (_as_text(e) or "error"),
            **text_keys("cf_login_start_failed", error=_as_text(e) or "error"),
            "logged_in": False,
        }
    _login_proc = proc
    try:
        secure_io.replace_secret_text(LOGIN_PID, str(proc.pid))
    except OSError:
        pass
    url = None
    # Read up to 12s for the URL line.  monotonic, not time.time(), for the
    # same reason _wait_login_pid uses it: this loop runs on a request
    # thread, and the wall clock can step under it -- NTP corrects it, and
    # the panel's own date & time settings set it outright.  A backwards
    # step would park the request here for the length of the correction.
    deadline = time.monotonic() + 12
    buf = ""
    if proc.stdout is None:
        return {
            "ok": False,
            "message": "Login process started but no output was captured",
            **text_keys("cf_login_no_output"),
            "login_pending": True,
        }
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            break
        try:
            line = proc.stdout.readline(_LOGIN_LINE_CAP)
        except (OSError, UnicodeDecodeError, ValueError, TypeError):
            break
        if not line:
            time.sleep(0.15)
            continue
        if len(line) >= _LOGIN_LINE_CAP and not line.endswith("\n"):
            try:
                while True:
                    rest = proc.stdout.readline(_LOGIN_LINE_CAP)
                    if rest == "" or rest.endswith("\n"):
                        break
            except (OSError, UnicodeDecodeError, ValueError, TypeError):
                break
        buf += line
        if len(buf) > 16_000:
            buf = buf[-8000:]
        try:
            secure_io.replace_secret_text(LOGIN_LOG, buf[-8000:])
        except OSError:
            pass
        m = re.search(r"https://[^\s]+", line)
        if m:
            url = m.group(0).rstrip(").,]")
            try:
                secure_io.replace_secret_text(LOGIN_URL_FILE, url)
            except OSError:
                pass
            break
    if not url and buf:
        m2 = re.search(r"https://[^\s]+", buf)
        if m2:
            url = m2.group(0).rstrip(").,]")
            try:
                secure_io.replace_secret_text(LOGIN_URL_FILE, url)
            except OSError:
                pass
    if not url:
        # still running? keep process
        if proc.poll() is None:
            return {
                "ok": False,
                "message": "Login process started but no URL was found; check the login log or run cloudflared tunnel login in a local browser session",
                **text_keys("cf_login_no_url"),
                "login_pending": True,
                "log": buf[-1500:],
            }
        _close_login_proc()
        return {"ok": False, "message": "Login failed\n" + buf[-1500:],
                **text_keys("cf_login_failed", output=buf[-1500:])}
    return {
        "ok": True,
        "message": "Open the link below in a browser and authorize with your Cloudflare account (a phone or another computer works too)",
        **text_keys("cf_login_open_link"),
        "login_url": url,
        "login_pending": True,
        "logged_in": False,
    }


def login_poll() -> dict:
    """Check if cert.pem appeared after login_start."""
    if _logged_in():
        # A successful callback leaves the directly-spawned login waiter alive;
        # stop and reap it rather than only sending a signal and leaking a zombie.
        stopped = _terminate_login_process()
        try:
            LOGIN_URL_FILE.unlink(missing_ok=True)
        except OSError:
            pass
        return {
            "ok": stopped,
            "logged_in": True,
            "message": "Login successful" if stopped else "Login successful, but cleaning up the login process failed; try again later",
            **text_keys("cf_login_ok" if stopped else "cf_login_ok_cleanup_failed"),
        }
    # Never a plain open()+read(): a FIFO planted at login.url used to park
    # this poll endpoint forever (see _read_login_url).
    url = _read_login_url()
    return {
        "ok": True,
        "logged_in": False,
        "login_pending": _login_process_pending(),
        "login_url": url,
        "message": "Waiting for the browser to finish authorization…",
        **text_keys("cf_login_waiting"),
    }


def create_tunnel(name: str) -> dict:
    # _as_text + unbound strip: ``(name or "").strip()`` ran a str-subclass
    # ``__bool__`` / ``strip`` bomb from an in-process caller (the HTTP route
    # is pydantic-typed) and raised past the sanitize into a 500.
    name = re.sub(r"[^a-zA-Z0-9._-]", "", str.strip(_as_text(name)))
    # The charset class includes ``-``, so ``--help`` survived the strip and
    # became ``cloudflared tunnel create --help``.
    if not name or not cli_args.is_safe_positional(name):
        raise api_error("cloudflared.invalid_name")
    if not _logged_in():
        raise api_error("cloudflared.login_required")
    bin_path = _bin()
    rc, out, err = sh([bin_path, "tunnel", "create", name], timeout=60)
    rc = _rc_int(rc)
    if _cli_vanished(rc, err, bin_path):
        raise api_error("cloudflared.not_installed")
    # The account list just changed; do not let the page show the old one.
    invalidate_tunnels()
    ok = rc == 0
    msg = (_as_text(out) + "\n" + _as_text(err)).strip()
    tunnels = list_tunnels() if ok or _logged_in() else []
    return {"ok": ok, "message": msg[-2000:], "tunnels": tunnels}


def start_with_tunnel(tunnel: str) -> dict:
    """Fetch token for tunnel name/uuid and start LaunchAgent."""
    tunnel = _tunnel_argv(tunnel)
    token = fetch_token(tunnel)
    r = _start_new_token(token)
    _raise_if_start_failed(r)
    # Scrub before the read-modify-write: a dict-subclass ``update`` bomb
    # from the _load_state seam used to 500 POST /start after the tunnel
    # itself was already up.  The scrub answers an exact dict.
    st = _jsonable_state(_load_state())
    if not _safe_isinstance(st, dict):
        st = {}
    st.update({"mode": "token", "tunnel_name": tunnel, "updated": time.time()})
    _save_state(st)
    return {
        "ok": True,
        "message": f"Tunnel \"{tunnel}\" configured and started\n" + (r.get("message") or ""),
        "running": True,
        "active_tunnel": tunnel,
    }


def start_with_token(token: str, label: str | None = None) -> dict:
    """Start using a pasted Zero Trust token."""
    token = _normalize_token(token)
    if not token_looks_valid(token):
        raise api_error("cloudflared.invalid_token")
    # _as_text + unbound strip: ``(label or "").strip()`` ran a str-subclass
    # ``__bool__`` / ``strip`` bomb from an in-process caller (the HTTP route
    # is pydantic-typed) and 500'd after the tunnel was already up.
    label_text = str.strip(_as_text(label))
    r = _start_new_token(token)
    _raise_if_start_failed(r)
    # Scrub before the read-modify-write: a dict-subclass ``update`` bomb
    # from the _load_state seam used to 500 POST /start-token after the
    # tunnel itself was already up.  The scrub answers an exact dict.
    st = _jsonable_state(_load_state())
    if not _safe_isinstance(st, dict):
        st = {}
    st.update({
        "mode": "token",
        "tunnel_name": label_text or "token",
        "updated": time.time(),
    })
    _save_state(st)
    return {
        "ok": True,
        "message": "Tunnel started with the token\n" + (r.get("message") or ""),
        "running": True,
    }


def stop() -> dict:
    _launchctl_bootout()
    # kill leftover tunnel processes (not ddns scripts)
    for pid, cmd in ps_pid_commands(force=True):
        low = cmd.lower()
        if "cloudflared" in low and ("tunnel" in low or "token" in low):
            try:
                os.kill(pid, signal.SIGTERM)
            except _CONTROL_FLOW:
                raise
            except BaseException:
                pass
    time.sleep(0.5)
    # One liveness read for the whole answer: three separate probes could
    # disagree under load and answer ok=true beside running=true.
    running = _is_running()
    return {
        "ok": not running,
        "message": "Stopped" if not running else "Stop signal sent; the process may still be exiting",
        **text_keys("cf_stopped" if not running else "cf_stop_signal_sent"),
        "running": running,
    }


def restart() -> dict:
    st = _jsonable_state(_load_state())
    if not _safe_isinstance(st, dict):
        st = {}
    name = st.get("tunnel_name")
    if _path_is_file(TOKEN_FILE):
        if not token_looks_valid(_read_saved_token()):
            _launchctl_bootout()
            raise api_error("cloudflared.invalid_token")
        _write_launchagent_token()
        r = _launchctl_bootstrap()
        _raise_if_start_failed(r)
        return _jsonable_state({
            "ok": True,
            "message": "Restarted\n" + (r.get("message") or ""),
            "running": True,
            "active_tunnel": name,
        })
    if name and _logged_in():
        return start_with_tunnel(name)
    return {"ok": False, "message": "Nothing to restart: pick a tunnel or paste a token and start it first",
            **text_keys("cf_nothing_to_restart")}


def route_dns(tunnel: str, hostname: str) -> dict:
    """cloudflared tunnel route dns <tunnel> <hostname>"""
    tunnel = _tunnel_argv(tunnel, empty_code="cloudflared.route_args_required")
    # _as_text + unbound strip: ``(hostname or "").strip()`` ran a
    # str-subclass ``__bool__`` / ``strip`` bomb from an in-process caller
    # (the HTTP route is pydantic-typed) and raised into a 500.  ``lower``
    # was already safe — strip answers an exact str — and stays bound.
    hostname = str.strip(_as_text(hostname)).lower()
    if not hostname or not cli_args.is_safe_hostname(hostname):
        raise api_error("cloudflared.route_args_required")
    if not _logged_in():
        raise api_error("cloudflared.login_required")
    bin_path = _bin()
    rc, out, err = sh(
        [bin_path, "tunnel", "route", "dns", tunnel, hostname],
        timeout=60,
    )
    rc = _rc_int(rc)
    if _cli_vanished(rc, err, bin_path):
        raise api_error("cloudflared.not_installed")
    msg = (_as_text(out) + "\n" + _as_text(err)).strip()
    return {"ok": rc == 0, "message": msg[-2000:]}


def logs(lines: int = 120) -> dict:
    # Base coercions ahead of the probes: an int-subclass ``__bool__`` bomb
    # (the ``or`` below) or a float-subclass ``__eq__`` bomb (the NaN/inf
    # probe) passed by an in-process caller used to raise past the numeric
    # except net and 500.  The HTTP route is pydantic-typed, so this only
    # guards direct calls.
    if _safe_isinstance(lines, int) and not _safe_isinstance(lines, bool) and type(lines) is not int:
        try:
            lines = int.__index__(lines)
        except _CONTROL_FLOW:
            raise
        except BaseException:
            lines = 120
    elif _safe_isinstance(lines, float) and type(lines) is not float:
        try:
            lines = float.__float__(lines)
        except _CONTROL_FLOW:
            raise
        except BaseException:
            lines = 120
    try:
        n = int(lines or 120)
    except (TypeError, ValueError, OverflowError):
        n = 120
    except _CONTROL_FLOW:
        raise
    except BaseException:
        # A junk ``__bool__``/``__int__`` bomb on a non-numeric leftover is
        # not one of the numeric conversion errors.
        n = 120
    if _safe_isinstance(lines, float) and (
        lines != lines or lines in (float("inf"), float("-inf"))
    ):
        n = 120
    lines = max(20, min(n, 500))
    chunks: list[str] = []
    for p in (LOG_FILE, Path("/opt/homebrew/var/log/cloudflared.log"), LOGIN_LOG):
        # is_file() on the brew log path used to PermissionError and 500
        # GET /api/cloudflared/logs even when our own tunnel.log was fine.
        try:
            present = p.is_file()
        except (OSError, ValueError):
            continue
        if not present:
            continue
        try:
            tail = "\n".join(tail_file_lines(p, lines))
            chunks.append(f"===== {p} =====\n{tail}")
        except _CONTROL_FLOW:
            raise
        except BaseException as e:
            chunks.append(
                f"===== {p} =====\n(read error: {_as_text(e) or 'error'})"
            )
    if not chunks:
        return {"ok": True, "log": "No logs yet (the tunnel writes to ~/Services/cloudflared/tunnel.log once started)"}
    return {"ok": True, "log": "\n\n".join(chunks), "source": "cloudflared"}


def uninstall_service() -> dict:
    """Stop agent and remove ServerHub-managed plist/token (keep cert & brew)."""
    stopped = stop()
    if not (_safe_isinstance(stopped, dict) and dict.get(stopped, "ok") is True):
        # The tunnel is still up.  Removing its plist and token now used to
        # answer ok "Stopped and removed" while the tunnel kept serving, with
        # no plist left for the panel to stop or restart it through.  Nothing
        # is removed; the caller can retry once the process has exited.
        return {
            "ok": False,
            "message": "The tunnel is still running; nothing was removed. Stop it and retry.",
            **text_keys("cf_still_running"),
            "running": True,
        }
    login_stopped = _terminate_login_process()
    removed = []
    for p in (PLIST, TOKEN_FILE, LOGIN_URL_FILE):
        try:
            if _path_is_file(p):
                p.unlink()
                removed.append(str(p))
        except _CONTROL_FLOW:
            raise
        except BaseException:
            pass
    # Scrub before the read-modify-write: a dict-subclass ``pop`` bomb from
    # the _load_state seam used to 500 POST /uninstall-service after the
    # agent was already stopped and the plist/token already removed.  The
    # scrub answers an exact dict, so the pops and the persisted journal
    # keep every sane sibling.
    st = _jsonable_state(_load_state())
    if not _safe_isinstance(st, dict):
        st = {}
    st.pop("tunnel_name", None)
    st.pop("mode", None)
    _save_state(st)
    message = "Stopped and removed the panel-managed tunnel service\n" + "\n".join(removed)
    if not login_stopped:
        message += "\nLogin process cleanup failed; the PID record was kept for a later retry"
    return {"ok": login_stopped, "message": message}
