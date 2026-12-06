"""Terminal: run a command in a container, or on the host behind two gates.

A host shell is remote code execution on the whole machine, so it is *off* by
default and stays off until the operator makes two separate, deliberate choices:

  1. an administrator password exists (``require_auth`` already refuses every
     privileged route with ``auth.setup_required`` until then), and
  2. ``settings.terminal.host_enabled`` is turned on in Settings.

Container exec only needs the usual panel auth: the blast radius is one
container, and ``docker exec`` was already reachable from the Containers page.

Every accepted one-shot command is appended to ``data/terminal-audit.jsonl``.
The interactive PTY transport in :mod:`hub.terminal_pty` uses the same policy
switch and audit file, but deliberately has stricter browser-session and Origin
checks because a persistent WebSocket shell is a higher-risk capability.
"""
from __future__ import annotations

import json
import os
import signal
import subprocess
import threading
import time
from pathlib import Path
from typing import Any

from fastapi import HTTPException

from hub import cli_args, secure_io
from hub.config import settings_section
from hub.docker_cli import engine_up, looks_engine_down
from hub.errors import CODES, api_error
from hub.paths import DATA_DIR, DOCKER, user_home
from hub.util import iter_capped_lines, safe_json_loads, tail_file_lines, utf8_env
from hub import _safe

_CONTROL_FLOW = (KeyboardInterrupt, SystemExit)

AUDIT_PATH = DATA_DIR / "terminal-audit.jsonl"

#: Hard ceiling on a single command.  Long jobs belong in Maintenance tasks.
DEFAULT_TIMEOUT = 30
MAX_TIMEOUT = 120

#: Truncate captured output so one `cat` of a huge file cannot blow up the
#: response (or the browser).
MAX_OUTPUT = 200_000

CODES.setdefault("terminal.host_disabled", (
    403,
    "the host terminal is disabled: enable it in Settings -> Terminal, and note "
    "that it grants full command access to this machine",
))
CODES.setdefault("terminal.empty_command", (400, "command is empty"))
CODES.setdefault("terminal.bad_command", (400, "command contains invalid characters"))
CODES.setdefault("terminal.no_container", (400, "no container selected"))
CODES.setdefault("terminal.bad_target", (400, "unknown target: {target}"))
CODES.setdefault("terminal.timeout", (504, "command timed out after {seconds}s"))
CODES.setdefault("terminal.command_too_long", (400, "command exceeds {max} characters"))
CODES.setdefault("terminal.too_many_sessions", (429, "too many interactive terminal sessions"))
CODES.setdefault("terminal.runtime_not_found", (503, "terminal runtime is unavailable"))
CODES.setdefault("terminal.too_many_runs", (429, "too many terminal commands are running"))

#: Concurrent POST /api/terminal/run calls.  Each holds one of the 40 worker
#: threads every sync route shares, for up to MAX_TIMEOUT seconds, so without
#: a ceiling a burst of slow commands froze the whole panel.
MAX_CONCURRENT_RUNS = 8
_run_slots = threading.BoundedSemaphore(MAX_CONCURRENT_RUNS)

MAX_COMMAND_LEN = 8000

#: Sentinel can otherwise read the shell's final working directory out of
#: stdout.
_CWD_MARKER = "__serverhub_cwd_" + os.urandom(8).hex() + "__"


def _color_env() -> dict[str, str]:
    """Environment that convinces CLI tools to emit ANSI colour.

    Output is a pipe, not a tty, so ``ls``/``grep``/``git`` all disable colour
    by default.  The UI renders ANSI, so ask for it: BSD tools honour
    ``CLICOLOR_FORCE``, GNU/most others honour ``FORCE_COLOR``.
    """
    env = dict(os.environ)
    env.update({
        "CLICOLOR_FORCE": "1",
        "FORCE_COLOR": "1",
        "TERM": "xterm-256color",
        # Stop pagers from hanging forever waiting for a keypress that a
        # request/response console can never deliver.
        "PAGER": "cat",
        "GIT_PAGER": "cat",
        "LESS": "FRX",
    })
    return utf8_env(env)


def _sh_quote(value: str) -> str:
    """POSIX single-quote *value* for safe interpolation into a shell string.

    Used only for the container cwd, which arrives from the browser and is
    spliced into a ``cd ...`` prefix; without quoting, a directory name
    containing ``;`` or ``$(...)`` would be executed as a command.
    """
    return "'" + str(value).replace("'", "'\\''") + "'"


def _wrap_with_cwd(command: str) -> str:
    """Run *command*, then report the directory it finished in.

    ``cd /tmp`` in a one-shot shell is normally lost the moment the process
    exits, which makes a request/response console feel broken.  Appending
    ``pwd`` behind a marker lets the caller carry the new cwd into the next
    command, so ``cd`` appears to persist.  ``$?`` is captured before the extra
    commands run and re-raised as the exit status, so the reported rc stays the
    user's, not ``pwd``'s.
    """
    return (
        f"{command}\n"
        "__sh_rc=$?\n"
        f"printf '\\n%s' '{_CWD_MARKER}'\n"
        "pwd\n"
        "exit $__sh_rc\n"
    )


def _split_cwd(stdout: str, fallback: str) -> tuple[str, str]:
    """Peel the trailing cwd marker off *stdout* -> (clean stdout, cwd)."""
    idx = stdout.rfind(_CWD_MARKER)
    if idx < 0:
        # Command killed by a signal, or it exec'd something that replaced the
        # shell: no marker, so keep the output verbatim and the old cwd.
        return stdout, fallback
    tail = stdout[idx + len(_CWD_MARKER):].strip()
    body = stdout[:idx]
    # The marker is printed after a leading \n we added; drop just that one.
    if body.endswith("\n"):
        body = body[:-1]
    return body, (tail or fallback)


def _home_dir() -> str:
    """Best-effort home.  ``Path.home()`` RuntimeError must not 500 the terminal."""
    try:
        home = user_home()
    except _CONTROL_FLOW:
        raise
    except BaseException:
        home = None
    if home is not None:
        if _isa(home, (bytes, bytearray)):
            text = _decode_bytes(home).strip()
        else:
            text = _config_text(home).strip()
        if text:
            return text
    # HOME unset: expanduser raises RuntimeError, not OSError.
    return _config_text(os.environ.get("HOME")).strip() or "/"


def _resolve_cwd(requested: str | None) -> str:
    """Pick a working directory: caller's, then configured, then $HOME.

    The requested value comes from the browser, so it is only ever used when it
    is an existing directory.  This is not a sandbox — the shell it feeds can
    ``cd`` anywhere the user can — it just keeps a stale tab from failing every
    command against a directory that has since been deleted.
    """
    # _cfg_value, not ``candidate or ""``: a malformed configured cwd with a
    # bombing ``__bool__`` can otherwise raise out of the bare truthiness
    # probe — a 500 on POST /api/terminal/run and an unhandled exception out
    # of the PTY handshake before the session was even reserved.
    for candidate in (requested, _cfg_value(_terminal_cfg(), "cwd"), _home_dir()):
        # _config_text: a malformed hex-int cwd from YAML can otherwise
        # ValueError the bare str() here (POST /api/terminal/run and the PTY
        # handshake); it also returns an *exact* str, so a malformed subclass
        # ``.strip()`` bomb cannot raise here either.
        value = _config_text(candidate).strip()
        if not value:
            continue
        try:
            resolved = Path(value).expanduser()
            if resolved.is_dir():
                return str(resolved)
        except (OSError, ValueError, RuntimeError):
            # is_dir() raises EIO/ESTALE on a dying mount; expanduser("~")
            # RuntimeError's when HOME cannot be resolved.
            continue
    return _home_dir()


_isa = _safe.safe_isinstance


_mapping_get = _safe.mapping_get


def _terminal_cfg() -> dict:
    # The dict() launder itself in a try: settings_section already refuses
    # bombing containers, but tests and tooling patch the name, and a section
    # whose ``keys()``/``__iter__`` bombs can otherwise raise out of the copy
    # — the same union guard config.settings_section applies.
    try:
        return dict(settings_section("terminal"))
    except _CONTROL_FLOW:
        raise
    except BaseException:
        return {}


def _cfg_truthy(value) -> bool:
    """``bool(value)`` that a malformed ``__bool__``/``__len__`` bomb cannot raise
    through.
    """
    try:
        return bool(value)
    except _CONTROL_FLOW:
        raise
    except BaseException:
        return False


def _cfg_value(section: dict, key: str):
    """``section.get(key) or None`` without a bare truthiness probe.

    ``_mapping_get``, not the bare unbound ``dict.get``: the hash probe
    still runs hostile stored keys' own ``__eq__`` (see ``_mapping_get``).
    """
    value = _mapping_get(section, key)
    return value if _cfg_truthy(value) else None


def _config_text(value) -> str:
    """``str(value)`` for a config scalar, or "" when it cannot be rendered.

    YAML ``0xFFF…`` loads as an int past CPython's 4300-digit str cap (hex
    parsing has no digit limit), so a bare ``str()`` on a malformed
    ``settings.terminal.cwd``/``shell`` raised ValueError before any sanitizer
    ran — a 500 on GET /api/terminal and POST /api/terminal/run.
    """
    if value is None:
        return ""
    # _isa: a malformed whose ``__class__`` is a raising property can
    # otherwise detonate this bare gate itself — a 500 on GET /api/terminal
    # and POST /api/terminal/run one line ahead of the laundering below.
    if _isa(value, str):
        try:
            if type(value) is str:
                return value
            # Unbound base copy: drops the subclass (and its method bombs).
            return str.__str__(value)
        except _CONTROL_FLOW:
            raise
        except BaseException:
            # A lying ``__class__`` (claims str, is not) TypeErrors the
            # unbound copy: unreadable, same "" as any unrenderable scalar.
            return ""
    try:
        text = str(value)
    except _CONTROL_FLOW:
        raise
    except BaseException:
        # ValueError past the digit cap; RecursionError from a malformed
        # self-referencing __str__. Either way the scalar is unusable.
        return ""
    # A subclass ``__str__`` may hand back another subclass instance.
    return text if type(text) is str else str.__str__(text)


def host_enabled() -> bool:
    """True when the operator has explicitly switched the host shell on."""
    return _cfg_truthy(_mapping_get(_terminal_cfg(), "host_enabled", False))


def status() -> dict:
    """What the Terminal page needs to render its target picker."""
    tc = _terminal_cfg()
    # _config_text: a malformed YAML ``cwd: 0xFFF…`` is an int past the 4300
    # digit str cap — the bare str() would otherwise trigger HTTP 500 on GET
    # /api/terminal before the payload ever reached the sanitizer.
    # Unrenderable values fall back. _cfg_value, not ``tc.get(...) or ""``: a
    # malformed value with a bombing ``__bool__`` can otherwise raise out of
    # the bare truthiness probe — a 500.
    cwd = _config_text(_cfg_value(tc, "cwd"))
    payload = {
        "host_enabled": host_enabled(),
        "shell": _config_text(_cfg_value(tc, "shell")) or _default_shell(),
        "cwd": cwd or _home_dir(),
        "default_timeout": DEFAULT_TIMEOUT,
        "max_timeout": MAX_TIMEOUT,
        # Advertised so the UI can explain *why* the host tab is locked without
        # hardcoding the policy in JS.
        "host_requires": ["admin password", "settings.terminal.host_enabled"],
        # The PTY endpoint still performs its own strict session and Origin
        # checks; this flag only advertises transport availability to the UI.
        "interactive": True,
        "max_output": MAX_OUTPUT,
    }
    # Malformed YAML ``cwd: "\\ud800"`` / ``shell: .inf`` can otherwise
    # trigger HTTP 500 GET /api/terminal.
    cleaned = _jsonable(payload)
    return cleaned if _isa(cleaned, dict) else payload


def _default_shell() -> str:
    shell = os.environ.get("SHELL") or "/bin/zsh"
    try:
        ok = Path(shell).exists()
    except (OSError, ValueError):
        # exists() still raises EIO/ESTALE on a dying mount; pathlib only
        # swallows ENOENT/ELOOP.
        ok = False
    return shell if ok else "/bin/sh"


#: Rotation bounds for the audit trail.  Append-only with no trim, the log grew
#: without limit (every alerts/metrics file here is bounded; this one was not),
#: and recent_audit() reads the whole file per history request.
_AUDIT_MAX_BYTES = 512 * 1024
_AUDIT_KEEP_LINES = 1000
#: Serialises append + trim.  The trim is a read-tail-then-rename; a command
#: audited by another request thread inside that window vanished with the
#: temp-file swap, and this trail is the only record of what was typed into
#: a root-capable shell.
_AUDIT_LOCK = threading.Lock()
#: Longest string one field may contribute to a trail line.
_AUDIT_STR_CAP = 64 * 1024


def _now() -> int:
    """Finite unix timestamp. Malformed ``time.time() = inf`` would otherwise raise
    OverflowError on run/audit.
    """
    try:
        return int(time.time())
    except (TypeError, ValueError, OverflowError):
        return 0


def _duration_ms(started, ended) -> int:
    """Finite non-negative milliseconds between two clock reads."""
    try:
        ms = int((ended - started) * 1000)
    except (TypeError, ValueError, OverflowError):
        return 0
    return ms if ms >= 0 else 0


_decode_bytes = _safe.decode_bytes_or_str


_utf8_text = _safe.as_text


_jsonable = _safe.jsonable


def _response(result: dict) -> dict:
    """JSON-safe run payload. Malformed ``cwd: \\ud800`` can otherwise trigger HTTP
    500 the encoder.
    """
    cleaned = _jsonable(result)
    return cleaned if _isa(cleaned, dict) else result


#: Every field ``run_host``/``run_container`` reads or mutates on a run
#: receipt.  ``-255`` is the same no-honest-exit-status junk sentinel
#: ``_rc_int`` answers, so an unreadable receipt reads as one failed
#: command, never a crash.
_RECEIPT_DEFAULTS = {
    "ok": False,
    "rc": -255,
    "stdout": "",
    "stderr": "",
    "truncated": False,
    "duration_ms": 0,
}

#: Fields ``run_host``/``run_container`` *write* onto the receipt after the
#: command ran.
_MUTATED_FIELDS = ("target", "container", "cwd")
_UNSET = object()


def _receipt_map(result) -> dict:
    """Plain-dict copy of a ``_run`` receipt with every transport field present.

    each a raw 500 on POST /api/terminal/run *after* the command had already
    executed.  The unbound ``dict.items`` view bypasses subclass overrides; a
    lying ``__class__`` (claims dict, is not) TypeErrors it and the whole
    receipt degrades to the failed-command stub.  Each insert is guarded on
    its own: a hostile key that collides with a seeded field runs its *own*
    ``__eq__`` inside the probe, and only that key's entry drops.
    
    """
    out = dict(_RECEIPT_DEFAULTS)
    # Placeholders for the post-run mutation fields: a collider key whose
    # hash lands on ``target``/``container``/``cwd`` now meets a seeded
    # exact-str key at insert time and drops here, instead of detonating
    # the later bare ``result[...] = ...`` writes (see _MUTATED_FIELDS).
    for field in _MUTATED_FIELDS:
        out[field] = _UNSET
    if _isa(result, dict):
        try:
            items = list(dict.items(result))
        except _CONTROL_FLOW:
            raise
        except BaseException:
            items = []
        for key, val in items:
            try:
                out[key] = val
            except _CONTROL_FLOW:
                raise
            except BaseException:
                # Unhashable key, or a hash-shadowing key whose __eq__
                # raised against the seeded exact-str field: the seeded
                # default stays and only this entry degrades.
                continue
    # Strip the placeholders the receipt did not overwrite, so a host run's
    # payload still has no ``container`` key and the response shape is
    # byte-for-byte what it was before the seeding.
    for field in _MUTATED_FIELDS:
        if out.get(field) is _UNSET:
            del out[field]
    return out


def _clip_audit_text(text: str) -> str:
    """One audit field, bounded.  Same marker shape as util.py's log tailer;
    slicing is by code point, so the clip cannot mint a torn surrogate."""
    if len(text) > _AUDIT_STR_CAP:
        return text[:_AUDIT_STR_CAP] + " …[truncated]"
    return text


def _clip_audit(value):
    """Bound every string in an already-``_jsonable`` audit payload.

    Runs on write (so a runaway field can never mint a trail line wider than
    the tail windows) and on read (so a malformed fat field already on disk is
    bounded on its way to the browser). The input is post-shaping plain JSON
    types, so plain bound calls are safe here.
    """
    if _isa(value, str):
        return _clip_audit_text(value)
    if _isa(value, dict):
        return {_clip_audit_text(k): _clip_audit(v) for k, v in value.items()}
    if _isa(value, list):
        return [_clip_audit(v) for v in value]
    return value


def _audit(entry: dict[str, Any]) -> None:
    """Append one line to the audit log; never let logging break the request."""
    try:
        payload = _jsonable(entry)
        if not _isa(payload, dict):
            return
        # Clip after shaping: a malformed unbounded field (the auth trail's
        # found case was a 300 KB command) can otherwise write a line wider
        # than the trim's own 512 KB tail window, turning the next trim into a
        # rewrite that kept nothing.
        payload = _clip_audit(payload)
        # create_secret_text first, so the file is 0600 from the moment it
        # exists.
        with _AUDIT_LOCK, secure_io.file_lock(AUDIT_PATH):
            secure_io.create_secret_text(AUDIT_PATH, "")
            secure_io.append_text(
                AUDIT_PATH,
                json.dumps(payload, ensure_ascii=False, allow_nan=False, default=str) + "\n",
                mode=0o600,
            )
            st = AUDIT_PATH.stat()
            if (st.st_mode & 0o777) != 0o600:
                os.chmod(AUDIT_PATH, 0o600)
            if st.st_size > _AUDIT_MAX_BYTES:
                # Tail + atomic replace: a full slurp of a 512KB+ trail was
                # pointless, and write_secret_text (O_TRUNC) emptied the log
                # if the process died mid-rewrite.
                lines = tail_file_lines(
                    AUDIT_PATH, _AUDIT_KEEP_LINES, max_bytes=_AUDIT_MAX_BYTES
                )
                # Refuse the rewrite when the tail window holds no complete
                # line (a malformed torn fat line glued to the append).
                if lines:
                    secure_io.replace_secret_text(
                        AUDIT_PATH, "\n".join(lines) + "\n"
                    )
    except _CONTROL_FLOW:
        raise
    except BaseException:
        # Exception, not the old (OSError, ValueError, TypeError,
        # OverflowError, UnicodeError, RecursionError) shortlist — the
        # hub.audit.record() rule: the write path crosses the lock, the
        # secure_io writers, stat, chmod and the tail-trim, every one a seam
        # tests and tooling patch, and a patched writer raises whatever it
        # likes. A RuntimeError out of ``file_lock``/``append_text`` can
        # otherwise unwind through here as a raw 500 on POST /api/terminal/run
        # *after* the command had already executed. This function's one
        # guarantee is that logging never breaks the request being audited.
        # (RecursionError: malformed nested terminal audit after _jsonable is
        # not ValueError; that case is inside the wider net too.)
        pass


def _reap_group(proc: subprocess.Popen) -> None:
    for sig, grace in ((signal.SIGTERM, 2), (signal.SIGKILL, 2)):
        if proc.poll() is not None:
            return
        try:
            os.killpg(os.getpgid(proc.pid), sig)
        except (ProcessLookupError, PermissionError):
            return
        try:
            proc.wait(timeout=grace)
            return
        except subprocess.TimeoutExpired:
            continue


def _drain_capped(stream, limit: int) -> tuple[str, bool]:
    """Read *stream* line-capped, keep at most *limit* characters."""
    parts: list[str] = []
    total = 0
    clipped = False
    try:
        for line in iter_capped_lines(stream, 4096):
            if total >= limit:
                clipped = True
                continue
            room = limit - total
            if len(line) > room:
                parts.append(line[:room])
                total = limit
                clipped = True
            else:
                parts.append(line)
                total += len(line)
                if total < limit:
                    parts.append("\n")
                    total += 1
    except (OSError, ValueError):
        pass
    return "".join(parts), clipped


def _run(argv: list[str], timeout: int, cwd: str | None = None) -> dict:
    """Run *argv* with a byte cap and a process-group watchdog.

    ``subprocess.run(capture_output=True)`` buffered the whole pipe until
    exit.  ``yes`` / ``find /`` / ``cat`` of a huge file could RSS-bomb the
    panel for up to :data:`MAX_TIMEOUT` seconds before ``_drain_capped`` ran.
    """
    started = time.time()
    timeout = _clamp_timeout(timeout)
    try:
        proc = subprocess.Popen(
            list(argv),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            errors="replace",
            cwd=cwd or None,
            env=_color_env(),
            stdin=subprocess.DEVNULL,
            start_new_session=True,
        )
    except FileNotFoundError:
        return {
            "ok": False, "rc": 127, "stdout": "", "stderr": f"not found: {argv[0]}",
            "truncated": False, "duration_ms": 0,
        }
    except (OSError, ValueError, TypeError):
        # cwd EIO/ESTALE is OSError, not FileNotFoundError. NUL argv is
        # ValueError. Either can otherwise trigger HTTP 500 POST
        # /api/terminal/run.
        return {
            "ok": False, "rc": 127, "stdout": "", "stderr": "invalid argument",
            "truncated": False, "duration_ms": 0,
        }
    timed_out = threading.Event()

    def _on_deadline():
        if proc.poll() is None:
            timed_out.set()
            _reap_group(proc)

    watchdog = threading.Timer(timeout, _on_deadline)
    watchdog.daemon = True
    watchdog.start()
    out_box: list[tuple[str, bool]] = []
    err_box: list[tuple[str, bool]] = []

    def _read_out():
        out_box.append(_drain_capped(proc.stdout, MAX_OUTPUT))

    def _read_err():
        err_box.append(_drain_capped(proc.stderr, MAX_OUTPUT))

    readers = [
        threading.Thread(target=_read_out, daemon=True),
        threading.Thread(target=_read_err, daemon=True),
    ]
    for t in readers:
        t.start()
    try:
        proc.wait()
    finally:
        watchdog.cancel()
        if timed_out.is_set() or proc.poll() is None:
            _reap_group(proc)
        for t in readers:
            t.join(timeout=2)
        for stream in (proc.stdout, proc.stderr):
            close = getattr(stream, "close", None)
            if close is not None:
                try:
                    close()
                except OSError:
                    pass
    if timed_out.is_set():
        raise api_error("terminal.timeout", seconds=timeout)
    out, out_clipped = out_box[0] if out_box else ("", False)
    err, err_clipped = err_box[0] if err_box else ("", False)
    return {
        "ok": proc.returncode == 0,
        "rc": proc.returncode if proc.returncode is not None else -1,
        "stdout": out,
        "stderr": err,
        "truncated": out_clipped or err_clipped,
        "duration_ms": _duration_ms(started, time.time()),
    }


def _clamp_timeout(timeout: int | None) -> int:
    # _isa: a malformed timeout whose ``__class__`` is a raising property can
    # otherwise detonate the bare bool gate itself before the int() launder
    # ran.
    if _isa(timeout, bool) or timeout is None:
        value = DEFAULT_TIMEOUT
    else:
        try:
            # Bare except-Exception, not the usual numeric trio: int() of a
            # malformed int *subclass* runs the subclass's own ``__int__``,
            # and a bomb there raises an arbitrary type. On success int()
            # always answers an exact int, so the clamp below is safe.
            value = int(timeout)
        except _CONTROL_FLOW:
            raise
        except BaseException:
            value = DEFAULT_TIMEOUT
    return max(1, min(value, MAX_TIMEOUT))


def _spawn_receipt(argv: list[str], timeout: int, cwd: str | None = None) -> dict:
    """``_run`` through the seam guard, laundered into a plain receipt."""
    try:
        return _receipt_map(_run(argv, timeout, cwd=cwd))
    except HTTPException:
        raise
    except _CONTROL_FLOW:
        raise
    except BaseException:
        return _receipt_map({})


def _audited_spawn(argv: list[str], timeout: int, base: dict, cwd: str | None = None) -> dict:
    """:func:`_spawn_receipt`, auditing the run when it ends in a coded error.

    ``_run`` answers a timeout by raising the coded 504 after killing the
    process group, and the callers audit only after a receipt comes back, so
    a host command that ran for up to :data:`MAX_TIMEOUT` seconds left no
    line in the trail.  The normal path is audited by the caller as before.
    """
    try:
        return _spawn_receipt(argv, timeout, cwd=cwd)
    except HTTPException as exc:
        detail = getattr(exc, "detail", None)
        code = _mapping_get(detail, "code") if _isa(detail, dict) else None
        entry = {"ts": _now(), **base, "rc": -1, "duration_ms": timeout * 1000}
        if code == "terminal.timeout":
            entry["timed_out"] = True
        else:
            entry["error"] = code
        _audit(entry)
        raise


def _looks_engine_down(blob: str) -> bool:
    """``looks_engine_down`` through the seam guard."""
    try:
        return _cfg_truthy(looks_engine_down(blob))
    except _CONTROL_FLOW:
        raise
    except BaseException:
        return False


def _engine_confirmed_down() -> bool:
    """Forced ``engine_up`` probe through the seam guard, inverted.

    The coded 503 replaces the command's own output, so it requires a
    *confirmed* down answer. The bare ``not engine_up(force=True)`` ran a
    raising patched probe — and a probe answering a ``__bool__``-malformed
    bombing — straight into a raw 500 after the command had executed. An
    unreadable probe answer confirms nothing (``_cfg_truthy`` alone would read
    the bomb as falsy and *mint* the 503 from junk): the receipt is handed
    back verbatim, exactly what the route answered before the classifier
    existed. Only an honest falsy answer confirms down.
    """
    try:
        answer = engine_up(force=True)
    except _CONTROL_FLOW:
        raise
    except BaseException:
        return False
    try:
        return not bool(answer)
    except _CONTROL_FLOW:
        raise
    except BaseException:
        return False


def _check_command(command: str) -> str:
    # _isa + _config_text: a malformed command whose ``__class__`` is a
    # raising property can otherwise detonate the bare isinstance, and a str
    # subclass ``.strip()`` bomb raised one line later. An unreadable command
    # degrades to the coded 400, never a 500.
    if not _isa(command, str):
        raise api_error("terminal.empty_command")
    cmd = _config_text(command).strip()
    if not cmd:
        raise api_error("terminal.empty_command")
    if "\x00" in cmd:
        raise api_error("terminal.bad_command")
    if len(cmd) > MAX_COMMAND_LEN:
        raise api_error("terminal.command_too_long", max=MAX_COMMAND_LEN)
    return cmd


def run_host(
    command: str,
    timeout: int | None = None,
    who: str = "",
    cwd: str = "",
) -> dict:
    """Run *command* on the host through a login-less shell.

    Gated on ``settings.terminal.host_enabled``.  The command string is passed
    to ``$SHELL -c`` verbatim: this is an admin console, so pipes, redirection
    and globbing are the point.  There is deliberately no allowlist — a partial
    one would imply a safety property we cannot actually deliver.  The real
    control is that reaching this function at all requires an authenticated
    session plus an explicit opt-in.

    *cwd* lets a console tab carry its working directory between commands, so
    ``cd`` behaves the way it does in a real shell.
    """
    if not host_enabled():
        raise api_error("terminal.host_disabled")
    cmd = _check_command(command)
    secs = _clamp_timeout(timeout)
    tc = _terminal_cfg()
    # _config_text: a malformed hex-int shell from YAML can otherwise
    # ValueError the bare str() here, 500'ing the run before the command ever
    # started. _cfg_value: a malformed shell with a bombing ``__bool__`` can
    # otherwise raise out of the bare ``or`` truthiness probe the same way.
    shell = _config_text(_cfg_value(tc, "shell")) or _default_shell()
    start_cwd = _resolve_cwd(cwd)

    # _spawn_receipt: run_host does not own ``_run`` (tests and tooling patch
    # it) — a runner that *raises* can otherwise unwind out of the route as a
    # raw 500, and a dict-subclass receipt whose item hooks raise, a receipt
    # missing a field, or a hash-shadowing key can otherwise detonate the bare
    # ``result[...]`` reads and writes below — a raw 500 after the command had
    # already executed. _config_text on stdout: a non-str (or a str subclass
    # whose ``rfind``/``endswith`` raises) can otherwise blow ``_split_cwd``
    # the same way.
    base = {"target": "host", "who": who, "cwd": start_cwd, "shell": shell, "command": cmd}
    result = _audited_spawn([shell, "-c", _wrap_with_cwd(cmd)], secs, base, cwd=start_cwd)
    result["stdout"], end_cwd = _split_cwd(
        _config_text(_mapping_get(result, "stdout", "")), start_cwd
    )
    _audit({
        "ts": _now(),
        "target": "host",
        "who": who,
        # The directory the command *ran in* is the useful audit fact; where it
        # ended up is only state for the next request.
        "cwd": start_cwd,
        "shell": shell,
        "command": cmd,
        "rc": _mapping_get(result, "rc", -255),
        "duration_ms": _mapping_get(result, "duration_ms", 0),
    })
    result["target"] = "host"
    # Echoed back so the client can carry it into the next command, making `cd`
    # appear to persist across an inherently stateless transport.
    result["cwd"] = end_cwd
    return _response(result)


def _rc_int(rc) -> int:
    return _safe.rc_int(rc, strict=True, reject_bool=True, allow_huge=True)


def _docker_vanished(result: dict) -> bool:
    """True when the run receipt is ``_run``'s docker spawn sentinel and the
    CLI is confirmed gone from disk.
    """
    # _rc_int: an rc-subclass ``__ne__`` bomb in a patched receipt can
    # otherwise detonate the bare comparison (the run_container rc probe
    # rule).
    if _rc_int(_mapping_get(result, "rc")) != 127:
        return False
    # _config_text on the constant, not the bare f-string/Path probe: DOCKER
    # is a patched seam (the gateway11 bin-constant rule), and rc 127 is also
    # what a shell answers for a command missing *inside* the container — so
    # this probe runs on honest receipts. A malformed constant whose
    # ``__format__``/``__str__`` bombs can otherwise detonate the
    # interpolation, and ``Path()`` of a non-str constant TypeError'd outside
    # the (OSError, ValueError) net below — each a raw 500 on POST
    # /api/terminal/run *after* the command had already executed. An
    # unrenderable constant names no sentinel and confirms nothing: the
    # receipt stays the command's own answer.
    docker = _config_text(DOCKER)
    if not docker:
        return False
    if _config_text(_mapping_get(result, "stderr")).strip() != f"not found: {docker}":
        return False
    try:
        return not Path(docker).exists()
    except (OSError, ValueError):
        # exists() raises EIO/ESTALE on a dying mount: the CLI is not
        # spawnable from there either way.
        return True


def run_container(
    container: str,
    command: str,
    shell: str = "/bin/sh",
    timeout: int | None = None,
    who: str = "",
    cwd: str = "",
) -> dict:
    """Run *command* inside *container* via ``docker exec``.

    Deliberately *not* gated on ``host_enabled``: the blast radius is one
    container, and ``docker exec`` was already reachable from the Containers
    page.  Only the usual authenticated panel session is required.

    *cwd* is the directory inside the container, carried between commands the
    same way the host shell does it.
    """
    # _isa + _config_text on every caller-supplied string: a malformed whose
    # ``__class__`` is a raising property can otherwise detonate the bare
    # isinstance gates, and a str-subclass ``.strip()``/``__bool__`` bomb
    # raised out of the launder one line later. Unreadable values degrade to
    # the coded 400s, never a 500.
    if not _isa(container, str):
        raise api_error("terminal.no_container")
    name = _config_text(container).strip()
    if not name:
        raise api_error("terminal.no_container")
    name = cli_args.require_positional(name, label="container name")
    cmd = _check_command(command)
    secs = _clamp_timeout(timeout)
    # ``container`` and ``target`` already tolerate malformed non-str values;
    # a non-str shell can otherwise AttributeError on .strip() here.
    sh = _config_text(shell if _isa(shell, str) else "").strip() or "/bin/sh"
    # A container path cannot be validated from the host, so pass it through and
    # let the shell fall back to its own default if the directory is gone.
    start_cwd = _config_text(cwd).strip()
    wrapped = _wrap_with_cwd(cmd)
    if start_cwd:
        wrapped = f"cd {_sh_quote(start_cwd)} 2>/dev/null || true\n{wrapped}"

    # _spawn_receipt: the same seam guard + launder run_host applies — a
    # raising patched runner, a dict-subclass receipt, a missing field or a
    # hash-shadowing key can otherwise detonate the route after the command
    # already executed.
    base = {
        "target": "container", "container": name, "who": who, "cwd": start_cwd,
        "shell": sh, "command": cmd,
    }
    result = _audited_spawn([DOCKER, "exec", "--", name, sh, "-c", wrapped], secs, base)
    result["stdout"], end_cwd = _split_cwd(
        _config_text(_mapping_get(result, "stdout", "")), start_cwd
    )
    _audit({
        "ts": _now(),
        "target": "container",
        "container": name,
        "who": who,
        "cwd": start_cwd,
        "shell": sh,
        "command": cmd,
        "rc": _mapping_get(result, "rc", -255),
        "duration_ms": _mapping_get(result, "duration_ms", 0),
    })
    # _rc_int / _config_text on the probe inputs: run_container does not own
    # ``_run``'s receipt (tests and tooling patch it), and an rc-subclass
    # ``__ne__`` bomb or a stdout/stderr subclass whose
    # ``__bool__``/``__str__`` raises can otherwise detonate the bare
    # comparison / or-truthiness f-string — a raw 500 after the command had
    # already executed. _mapping_get on the reads: a stateful hostile key that
    # survived the launder still cannot 500 the probe lookups themselves.
    # _looks_engine_down / _engine_confirmed_down: the classifier and the
    # forced probe are patched seams too — a raising probe, or one answering a
    # ``__bool__``-malformed bombing, can otherwise detonate the bare ``or`` /
    # ``not`` right here.
    if (
        _rc_int(_mapping_get(result, "rc")) != 0
        and (
            _looks_engine_down(
                f"{_config_text(_mapping_get(result, 'stderr'))}\n"
                f"{_config_text(_mapping_get(result, 'stdout'))}"
            )
            or _docker_vanished(result)
        )
        and _engine_confirmed_down()
    ):
        # A dead daemon can otherwise be presented as the command's own output
        # (raw untranslated stderr).
        raise api_error("container.engine_down")
    result["target"] = "container"
    result["container"] = name
    result["cwd"] = end_cwd
    return _response(result)


def execute(
    target: str,
    command: str,
    container: str = "",
    shell: str = "",
    timeout: int | None = None,
    who: str = "",
    cwd: str = "",
) -> dict:
    if not _run_slots.acquire(blocking=False):
        raise api_error("terminal.too_many_runs")
    try:
        return _execute(target, command, container, shell, timeout, who, cwd)
    finally:
        _run_slots.release()


def _execute(target, command, container, shell, timeout, who, cwd) -> dict:
    # _isa + _config_text: the same class-property / subclass-method bomb
    # guard every other caller-supplied string above gets.
    if not _isa(target, str):
        raise api_error("terminal.bad_target", target="")
    tgt = (_config_text(target) or "host").strip().lower()
    if tgt == "host":
        return run_host(command, timeout=timeout, who=who, cwd=cwd)
    if tgt == "container":
        # ``shell=shell``, not the old ``shell or "/bin/sh"``: the bare ``or``
        # ran a caller-supplied value's own ``__bool__`` one line ahead of
        # run_container's ``_isa``/``_config_text`` launder, so a malformed
        # str-subclass shell whose ``__bool__`` bombs would fail on the
        # dispatcher itself. run_container already degrades empty and
        # unreadable shells to ``/bin/sh``, so the default is unchanged.
        return run_container(
            container, command, shell=shell, timeout=timeout,
            who=who, cwd=cwd,
        )
    raise api_error("terminal.bad_target", target=tgt)


_capped_json_int = _safe.capped_json_int


def recent_audit(limit: int = 50) -> list[dict]:
    """Tail of the audit log, newest last.  Used by the Terminal history pane."""
    # _isa + except-Exception: the _clamp_timeout rule — a class-property bomb
    # would fail on the bare bool gate, and int() of a malformed int subclass
    # runs the subclass's own bombing ``__int__``.
    if _isa(limit, bool) or limit is None:
        n = 50
    else:
        try:
            n = int(limit)
        except _CONTROL_FLOW:
            raise
        except BaseException:
            n = 50
    n = max(1, min(n, 500))
    try:
        if not AUDIT_PATH.exists():
            return []
        # The byte window must match what the trim legitimately keeps
        # (_AUDIT_MAX_BYTES), not tail_file_lines' 256 KB default.
        lines = tail_file_lines(AUDIT_PATH, n, max_bytes=_AUDIT_MAX_BYTES)
    except _CONTROL_FLOW:
        raise
    except BaseException:
        # Exception, not the old ``except OSError``: this reader does not own
        # the tailer (tests and tooling patch ``tail_file_lines`` — the
        # storage12 provider-seam rule), and a patched tailer that raises any
        # other type can otherwise unwind out of GET /api/terminal/history as
        # a raw 500. An unreadable trail answers the same empty pane a missing
        # file does.
        return []
    try:
        # Materialise through the guard: a tailer answering a non-iterable (or
        # a generator that raises mid-walk) can otherwise TypeError the row
        # loop itself — the ollama12 answer-shape rule.
        rows = list(lines)
    except _CONTROL_FLOW:
        raise
    except BaseException:
        return []
    out: list[dict] = []
    for raw in rows:
        # Only text can hold a JSON row: ``json.loads`` of a non-str/bytes
        # row from a patched tailer is TypeError, which the old
        # (ValueError, RecursionError) net let straight out as a raw 500.
        # A junk element costs itself; the honest rows beside it survive.
        if not _isa(raw, (str, bytes, bytearray)):
            continue
        try:
            parsed = safe_json_loads(raw, parse_int=_capped_json_int)
        except _CONTROL_FLOW:
            raise
        except BaseException:
            # ValueError (bad JSON) and RecursionError (over-deep nest) as
            # before, plus whatever a subclass row's own hooks raise while
            # the decoder walks it: the row is unreadable either way.
            continue
        if _isa(parsed, dict):
            cleaned = _jsonable(parsed)
            if _isa(cleaned, dict):
                # Clip on read too: a malformed fat field written by an older
                # build (or another writer) is bounded before Starlette
                # renders it, the same both-ways clip the auth trail applies.
                out.append(_clip_audit(cleaned))
    return out
