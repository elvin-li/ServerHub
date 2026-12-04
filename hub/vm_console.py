"""Authenticated web console (VNC/RFB) bridge for UTM virtual machines.

Design constraints that shape this module:

* The browser never names a target.  It sends an opaque ``console_id`` and the
  endpoint is resolved server-side from ``settings.vm_console.allowlist``, so a
  logged-in page cannot turn the panel into a generic TCP proxy.
* Only loopback endpoints are accepted.  A VNC listener reachable from the LAN
  would bypass panel authentication entirely, so a non-loopback configuration is
  refused rather than silently proxied.
* The 7-day browser session is too coarse to authorise a raw byte bridge, so a
  console URL carries a single-use, short-lived ticket bound to that session.
* OrbStack machines have no virtual display.  They report a stable reason
  instead of a console the operator could click but never use.
"""
from __future__ import annotations

import asyncio
import hashlib
import hmac
import ipaddress
import re
import secrets
import socket
import threading
import time
from dataclasses import dataclass
from typing import Any

# Imported at module scope even though `from __future__ import annotations`
# defers the annotation: FastAPI resolves the signature when the route is
# registered, so a lazily-typed WebSocket would fail at startup, not import.
from fastapi import WebSocket

from hub.config import settings_section

_CONTROL_FLOW = (KeyboardInterrupt, SystemExit)
_ADDR_REPR_RE = re.compile(r" at 0x[0-9a-fA-F]+>")

#: A console ticket only has to survive the round trip from the REST response to
#: the WebSocket upgrade the browser opens immediately afterwards.
TICKET_TTL_SECONDS = 30
MAX_SESSIONS = 4
MAX_SESSIONS_PER_USER = 2
MAX_SESSIONS_PER_VM = 1
IDLE_TIMEOUT_SECONDS = 15 * 60
MAX_SESSION_SECONDS = 60 * 60
CONNECT_TIMEOUT_SECONDS = 3.0
#: RFB framebuffer updates are large; read in chunks and await every send so a
#: slow browser applies backpressure instead of growing an unbounded queue.
READ_SIZE = 64 * 1024
MAX_CLIENT_FRAME_BYTES = 256 * 1024
#: Ticket minting is cheap for the server but is the entry point to a byte
#: bridge, so it is rate limited per administrator independently of session caps.
TICKET_RATE_LIMIT = 10
TICKET_RATE_WINDOW = 60.0
#: Watchdog tick: idle / max-duration checks and the mid-session re-check of
#: the browser session (logout, password change, revoke, demotion).
WATCHDOG_SECONDS = 5

_CONSOLE_ID_RE = re.compile(r"^utm:[0-9A-Fa-f-]{36}$")


@dataclass(frozen=True)
class ConsoleTarget:
    """A resolved, loopback-only console endpoint."""

    console_id: str
    vm_uuid: str
    protocol: str
    host: str
    port: int
    view_only: bool


@dataclass
class _Ticket:
    digest: str
    console_id: str
    user: str
    session_digest: str
    view_only: bool
    expires_at: float


@dataclass
class _Session:
    session_id: str
    console_id: str
    user: str
    started: float


_tickets: dict[str, _Ticket] = {}
_sessions: dict[str, _Session] = {}
#: Ticket-mint timestamps per admin user, so a scripted loop cannot mint an
#: unbounded number of short-lived bridge authorisations.
_ticket_requests: dict[str, list[float]] = {}
_lock = threading.Lock()


def console_id_for_utm(vm_uuid: str) -> str:
    """Stable console identifier.

    Keyed by UUID rather than the VM name: a rename must never silently move an
    authorisation to a different machine.
    """
    return f"utm:{vm_uuid}"


def _isa(value, kinds) -> bool:
    """``isinstance`` that survives a leftover ``__class__``-property bomb.

    ``isinstance`` consults ``value.__class__`` when the exact-type check
    misses, so a leftover whose ``__class__`` is a *raising property*
    detonated the bare type gates themselves — planted as the allowlist
    map, an allowlist key, an entry, or an entry's protocol/host/port
    value — and 500'd the console-session mint while ``capability()``
    silently emptied the whole UTM listing.  A real subclass still matches
    through the C-level type check (the storage_pool/vms_svc rule).
    """
    try:
        return isinstance(value, kinds)
    except _CONTROL_FLOW:
        raise
    except BaseException:
        return False


def _mapping_get(mapping, key, default=None):
    """Entry field read that a hostile mapping *key* cannot 500.

    ``_entry_for``'s laundering ``dict(value)`` copy keeps hostile keys, so
    a leftover str-subclass key whose hash shadows ``enabled`` / ``port`` /
    ``host`` / ``protocol`` / ``view_only`` and whose ``__eq__`` raises
    used to detonate the plain-dict ``entry.get`` probes in
    ``resolve_target`` — a 500 on the mint, an emptied UTM listing via
    ``capability()``.  Only the shadowed field degrades to its default.
    """
    if not _isa(mapping, dict):
        return default
    try:
        return dict.get(mapping, key, default)
    except _CONTROL_FLOW:
        raise
    except BaseException:
        return default


def _allowlist() -> dict[str, Any]:
    # Guarded read: ``settings_section`` re-raises a cfg snapshot provider
    # bomb (its try covers only the ``cfg()`` call, not the gates after),
    # and the bare ``isinstance`` gate here detonated on an allowlist whose
    # ``__class__`` is a raising property — both 500'd the mint and emptied
    # the UTM listing via ``capability()``.
    try:
        settings = settings_section("vm_console")
    except _CONTROL_FLOW:
        raise
    except BaseException:
        return {}
    allowlist = _mapping_get(settings, "allowlist")
    return allowlist if _isa(allowlist, dict) else {}


def _exact_str(value) -> str:
    """Exact-str copy without calling any overridable method.

    surrogatepass keeps the comparison faithful to what was stored; every
    caller then runs bound ``.strip()`` / ``.lower()`` safely.
    """
    if type(value) is str:
        return value
    try:
        return str.encode(value, "utf-8", "surrogatepass").decode(
            "utf-8", "surrogatepass"
        )
    except _CONTROL_FLOW:
        raise
    except BaseException:
        return ""


def _probe_text(value) -> str:
    """Comparable text for an allowlist key / protocol field.

    A ``str()`` probe, not an ``isinstance(x, str)`` gate: a numeric YAML key
    still compares as its decimal text instead of being silently dropped.  A
    leftover YAML hex key/value (``0x…`` dodges CPython's int(str) digit cap,
    so the *already-int* blows bare ``str()`` at 4300+ digits) used to
    ValueError out of ``_entry_for`` / ``resolve_target`` — a 500 on the
    console session mint, and an empty UTM listing via ``capability()``.
    ``!!binary`` keys decode instead of comparing as ``"b'…'"``.

    Hands back an *exact* str (unbound base decode, exact-str copies): a
    str-subclass leftover used to ride out with its bound ``.strip()`` /
    ``.lower()`` bombs live, and a bytes-subclass ``__bytes__``/``decode``
    bomb raised out of the ``bytes(value)`` copy — both 500'd the mint.

    ``_isa`` on the gates: a key/value whose ``__class__`` is a raising
    property detonated the bare ``isinstance`` itself.
    """
    if _isa(value, str):
        return _exact_str(value)
    if _isa(value, (bytes, bytearray)):
        base = bytes if _isa(value, bytes) else bytearray
        return base.decode(value, "utf-8", "replace")
    try:
        return _exact_str(str(value))
    except _CONTROL_FLOW:
        raise
    except BaseException:
        return ""


def _entry_for(vm_uuid: str) -> dict[str, Any] | None:
    allowlist = _allowlist()
    wanted = _probe_text(vm_uuid).strip().lower()
    # Unbound dict.items and a laundered entry: settings_section only
    # launders the top-level section, so a leftover allowlist that is a dict
    # *subclass* (bombing ``items()``) or an entry with a bombing ``.get``
    # used to 500 the console-session mint out of resolve_target.
    for key, value in dict.items(allowlist):
        if _probe_text(key).strip().lower() == wanted:
            # _isa: an entry whose ``__class__`` is a raising property
            # detonated this bare gate ahead of the laundering below.
            if not _isa(value, dict):
                return None
            if type(value) is dict:
                # The exact stored entry, not a copy: callers compare and
                # cache it, and a plain dict has nothing to launder.
                return value
            try:
                return dict(value)
            except _CONTROL_FLOW:
                raise
            except BaseException:
                return None
    return None


def _flag(value) -> bool:
    """Truthiness of a leftover allowlist flag without a subclass ``__bool__`` 500.

    ``not entry.get("enabled")`` and ``bool(entry.get("view_only"))`` used to
    run a leftover value's bombing ``__bool__`` straight into a 500 on the
    console-session mint (and an empty UTM listing via ``capability()``).
    """
    try:
        return bool(value)
    except _CONTROL_FLOW:
        raise
    except BaseException:
        return False


def _coerce_port(value) -> int | None:
    """A TCP port from a leftover allowlist value, or None.

    ``int(raw_port or 0)`` used to run a leftover subclass's ``__bool__`` (the
    ``or``) or ``__int__`` bomb, so a poisoned ``port`` 500'd the mint and
    emptied the UTM listing.  Numbers are base-coerced (``int.__index__`` /
    ``float.__float__``) so a subclass override never runs; a string keeps its
    exact-str copy before ``int()``.  ``_isa`` on the gates: a port whose
    ``__class__`` is a raising property detonated the first bare
    ``isinstance`` itself.
    """
    if value is None or _isa(value, bool):
        return None
    if _isa(value, int):
        try:
            return int.__index__(value)
        except _CONTROL_FLOW:
            raise
        except BaseException:
            return None
    if _isa(value, float):
        if type(value) is not float:
            try:
                value = float.__float__(value)
            except _CONTROL_FLOW:
                raise
            except BaseException:
                return None
        if value != value or value in (float("inf"), float("-inf")):
            return None
        try:
            return int(value)
        except (ValueError, OverflowError):
            return None
    if _isa(value, str):
        text = _exact_str(value).strip()
        if not text:
            return None
        try:
            return int(text)
        except ValueError:
            return None
    return None


def _as_host_text(value) -> str:
    """Allowlist host as text.  YAML ``!!binary`` is bytes; leftover numbers are not hosts.

    ``_isa`` on the gates: a host whose ``__class__`` is a raising property
    detonated the bare ``isinstance`` and 500'd the mint.
    """
    if _isa(value, (bytes, bytearray)):
        decoded = None
        for base in (bytes, bytearray):
            try:
                decoded = base.decode(value, "utf-8")
                break
            except UnicodeDecodeError:
                return ""
            except _CONTROL_FLOW:
                raise
            except BaseException:
                continue
        if decoded is not None:
            value = decoded
    if not _isa(value, str):
        return ""
    text = _exact_str(value).strip()
    return "" if _ADDR_REPR_RE.search(text) else text


def _is_loopback(host: str) -> bool:
    """True only when *host* can exclusively resolve to a loopback address.

    Resolution is checked rather than pattern-matched: a name that resolves off
    the loopback interface (or to a mix of addresses) is rejected, which also
    rules out DNS-rebinding style configuration mistakes.
    """
    text = _as_host_text(host)
    # Control characters (NUL) used to truncate ``127.0.0.1\\x00evil`` at the
    # resolver.  A leftover 10k host used to UnicodeError ``getaddrinfo`` and
    # 500 GET /api/vms via capability().  YAML ``!!binary`` host used to
    # TypeError ``ord()`` on bytes.
    if not text or len(text) > 253:
        return False
    if any(ord(c) < 0x20 or ord(c) == 0x7F for c in text):
        return False
    try:
        return ipaddress.ip_address(text).is_loopback
    except (TypeError, ValueError, OverflowError):
        pass
    try:
        infos = socket.getaddrinfo(text, None, proto=socket.IPPROTO_TCP)
    except (OSError, TypeError, ValueError, UnicodeError, OverflowError):
        return False
    if not infos:
        return False
    for info in infos:
        try:
            if not ipaddress.ip_address(info[4][0]).is_loopback:
                return False
        except (TypeError, ValueError, IndexError, OverflowError):
            return False
    return True


def resolve_target(console_id: str, *, vm_uuid: str | None = None) -> ConsoleTarget | None:
    """Resolve a console_id to its configured loopback endpoint, or None."""
    text = console_id.strip() if _isa(console_id, str) else ""
    if not _CONSOLE_ID_RE.match(text):
        return None
    uuid = text.split(":", 1)[1]
    if vm_uuid is not None and uuid.lower() != str(vm_uuid).strip().lower():
        return None
    entry = _entry_for(uuid)
    # ``_mapping_get`` for every field, not the plain-dict ``entry.get``:
    # the laundering copy keeps hostile hash-shadowing keys, whose stored
    # ``__eq__`` still ran during the bound get's probe — the mint 500'd,
    # capability() emptied the listing.
    # ``_flag``: ``not entry.get("enabled")`` used to run a leftover value's
    # bombing ``__bool__`` (the mint 500'd, capability() emptied the listing).
    if not entry or not _flag(_mapping_get(entry, "enabled")):
        return None
    # ``entry.get("protocol") or "vnc"`` ran that value's ``__bool__`` too.
    # ``_flag`` keeps the old ``or`` default (a *falsy* protocol → vnc) while a
    # bombing ``__bool__`` reads as falsy rather than 500ing; a truthy-but-junk
    # value (e.g. a huge-int hex leftover) still laundered to "" and is refused.
    raw_protocol = _mapping_get(entry, "protocol")
    if not _flag(raw_protocol):
        protocol = "vnc"
    else:
        protocol = _probe_text(raw_protocol).strip().lower()
    if protocol != "vnc":
        return None
    raw_host = _mapping_get(entry, "host")
    # ``raw_host in (None, "")`` ran a str-subclass reflected ``__eq__`` bomb.
    # ``_as_host_text`` is already bomb-safe and returns a plain str; an
    # omitted (``is None``) or explicitly-blank host defaults to loopback,
    # while a present-but-unusable host stays empty and is refused below
    # rather than being silently upgraded to the loopback default.
    host = _as_host_text(raw_host)
    if not host:
        if raw_host is None or (_isa(raw_host, str) and not _exact_str(raw_host)):
            host = "127.0.0.1"
        else:
            return None
    # Bool is an int (``True`` → port 1).  JSON ``1e309`` / YAML ``port: .inf``
    # OverflowError ``int(inf)``; a 400-digit leftover int is not a TCP port.
    port = _coerce_port(_mapping_get(entry, "port"))
    if port is None or not 1 <= port <= 65535 or not _is_loopback(host):
        return None
    return ConsoleTarget(
        console_id=console_id_for_utm(uuid),
        vm_uuid=uuid,
        protocol=protocol,
        host=host,
        view_only=_flag(_mapping_get(entry, "view_only")),
        port=port,
    )


def capability(*, backend: str, vm_uuid: str, running: bool) -> dict[str, Any]:
    """Safe console summary for /api/vms.

    Deliberately omits host, port and any credential: the list endpoint is the
    broadest surface in the panel and must not leak an internal endpoint map.
    """
    if backend != "utm":
        return {"available": False, "protocol": None, "reason": "vm_console.no_graphical_console"}
    target = resolve_target(console_id_for_utm(vm_uuid))
    if target is None:
        return {"available": False, "protocol": None, "reason": "vm_console.not_configured"}
    if not running:
        return {"available": False, "protocol": target.protocol, "reason": "vm_console.vm_not_running"}
    return {
        "available": True,
        "protocol": target.protocol,
        "reason": None,
        "view_only": target.view_only,
    }


def _digest(value: str) -> str:
    # Cookie / query leftovers can carry ``\\ud800``; strict UTF-8 used to 500
    # POST /api/vms/.../console/session and the WebSocket upgrade.
    return hashlib.sha256(str(value).encode("utf-8", "surrogatepass")).hexdigest()


def _now() -> float:
    """Finite wall clock. Leftover ``time.time() = inf`` used to poison ticket expiry."""
    try:
        n = float(time.time())
    except (TypeError, ValueError, OverflowError):
        return 0.0
    if n != n or n in (float("inf"), float("-inf")) or abs(n) > 1e18:
        return 0.0
    return n


def _purge_expired_locked(now: float) -> None:
    for key in [k for k, t in _tickets.items() if t.expires_at <= now]:
        _tickets.pop(key, None)


def issue_ticket(target: ConsoleTarget, *, user: str, session_token: str) -> dict[str, Any]:
    """Mint a single-use ticket bound to this admin session and VM."""
    ticket = secrets.token_urlsafe(32)
    now = _now()
    record = _Ticket(
        digest=_digest(ticket),
        console_id=target.console_id,
        user=user,
        session_digest=_digest(session_token),
        view_only=target.view_only,
        expires_at=now + TICKET_TTL_SECONDS,
    )
    with _lock:
        _purge_expired_locked(now)
        _tickets[record.digest] = record
    return {
        "ticket": ticket,
        "expires_in": TICKET_TTL_SECONDS,
        "view_only": target.view_only,
        "max_session_seconds": MAX_SESSION_SECONDS,
    }


def consume_ticket(ticket: str | None, *, console_id: str, user: str, session_token: str) -> _Ticket | None:
    """Validate and burn a ticket. Returns None when it must be refused."""
    if not ticket:
        return None
    digest = _digest(ticket)
    now = _now()
    with _lock:
        _purge_expired_locked(now)
        record = _tickets.get(digest)
        if record is None:
            return None
        # Single use: remove before any further check so a replay always fails.
        _tickets.pop(digest, None)
    if record.expires_at <= now:
        return None
    if record.console_id != console_id or record.user != user:
        return None
    if not hmac.compare_digest(record.session_digest, _digest(session_token)):
        return None
    return record


def allow_ticket_request(user: str) -> bool:
    """Throttle ticket minting so a stolen page cannot farm console URLs."""
    now = _now()
    with _lock:
        if len(_ticket_requests) > 128:
            for k in [
                u for u, ts_list in _ticket_requests.items()
                if not any(now - t < TICKET_RATE_WINDOW for t in ts_list)
            ]:
                _ticket_requests.pop(k, None)
        recent = [t for t in _ticket_requests.get(user, []) if now - t < TICKET_RATE_WINDOW]
        if len(recent) >= TICKET_RATE_LIMIT:
            if recent:
                _ticket_requests[user] = recent
            else:
                _ticket_requests.pop(user, None)
            return False
        recent.append(now)
        _ticket_requests[user] = recent
        return True


def reserve_session(*, console_id: str, user: str) -> _Session | None:
    with _lock:
        if len(_sessions) >= MAX_SESSIONS:
            return None
        if sum(s.user == user for s in _sessions.values()) >= MAX_SESSIONS_PER_USER:
            return None
        if sum(s.console_id == console_id for s in _sessions.values()) >= MAX_SESSIONS_PER_VM:
            return None
        session = _Session(secrets.token_urlsafe(12), console_id, user, time.monotonic())
        _sessions[session.session_id] = session
        return session


def release_session(session_id: str) -> None:
    with _lock:
        _sessions.pop(session_id, None)


class ViewOnlyViolation(Exception):
    """The client stream cannot be proven input-free for a view-only console."""


class RfbViewOnlyFilter:
    """Server-side view-only for the browser -> VNC byte stream.

    ``view_only`` used to be enforced only by noVNC in the page: the bridge
    forwarded every client byte, so a modified page could type, click and
    paste into a VM configured as view-only.  This parses the client half of
    RFB 3.7/3.8 (RFC 6143) and drops KeyEvent, PointerEvent, ClientCutText,
    SetDesktopSize and the QEMU extended key event; everything else is passed
    through unchanged.  Anything it cannot parse (RFB 3.3, a security type
    other than None/VNC auth, an unknown message) fails closed.
    """

    def __init__(self) -> None:
        self.state = "version"
        self.buf = bytearray()
        self.pass_n = 0
        self.drop_n = 0
        self.dropped = 0

    def feed(self, data: bytes) -> bytes:
        out = bytearray()
        view = memoryview(data)
        i = 0
        while i < len(view):
            if self.pass_n:
                n = min(self.pass_n, len(view) - i)
                out += view[i:i + n]
                i += n
                self.pass_n -= n
                continue
            if self.drop_n:
                n = min(self.drop_n, len(view) - i)
                i += n
                self.drop_n -= n
                self.dropped += n
                continue
            self.buf.append(view[i])
            i += 1
            self._step(out)
        return bytes(out)

    def _emit(self, out: bytearray, keep: bool) -> None:
        if keep:
            out += self.buf
        else:
            self.dropped += len(self.buf)
        self.buf.clear()

    def _step(self, out: bytearray) -> None:
        buf = self.buf
        if self.state == "version":
            if len(buf) < 12:
                return
            m = re.fullmatch(rb"RFB (\d{3})\.(\d{3})\n", bytes(buf))
            if m is None or (int(m.group(1)), int(m.group(2))) < (3, 7):
                raise ViewOnlyViolation("rfb_version")
            self.state = "sectype"
            self._emit(out, True)
        elif self.state == "sectype":
            kind = buf[0]
            if kind == 1:
                self.state = "init"
            elif kind == 2:
                self.state = "vncauth"
            else:
                raise ViewOnlyViolation("security_type")
            self._emit(out, True)
        elif self.state == "vncauth":
            if len(buf) == 16:
                self.state = "init"
                self._emit(out, True)
        elif self.state == "init":
            self.state = "msgs"
            self._emit(out, True)
        else:
            self._message(out)

    def _message(self, out: bytearray) -> None:
        buf = self.buf
        kind = buf[0]
        fixed = {0: (20, True), 3: (10, True), 150: (10, True), 4: (8, False), 5: (6, False)}
        if kind in fixed:
            size, keep = fixed[kind]
            if len(buf) == size:
                self._emit(out, keep)
        elif kind == 2:  # SetEncodings: u16 count of s32 encodings
            if len(buf) == 4:
                self.pass_n = 4 * int.from_bytes(buf[2:4], "big")
                self._emit(out, True)
        elif kind == 6:  # ClientCutText; extended clipboard sends a negative length
            if len(buf) == 8:
                self.drop_n = abs(int.from_bytes(buf[4:8], "big", signed=True))
                self._emit(out, False)
        elif kind == 248:  # ClientFence: u8 payload length
            if len(buf) == 9:
                self.pass_n = buf[8]
                self._emit(out, True)
        elif kind == 251:  # SetDesktopSize: u8 screen count, 16 bytes each
            if len(buf) == 8:
                self.drop_n = 16 * buf[6]
                self._emit(out, False)
        elif kind == 255:  # QEMU client message; only extended key events parsed
            if len(buf) >= 2 and buf[1] != 0:
                raise ViewOnlyViolation("qemu_message")
            if len(buf) == 12:
                self._emit(out, False)
        else:
            raise ViewOnlyViolation("message_type")


async def bridge(websocket, reader: asyncio.StreamReader, writer: asyncio.StreamWriter,
                 still_valid=None, view_only: bool = False) -> tuple[str, int, int]:
    """Pump bytes both ways until either side ends.

    *still_valid* is a blocking ``() -> bool`` run in a worker thread on every
    watchdog tick; ``False`` ends the bridge as ``session_revoked``.

    Returns ``(reason, bytes_from_client, bytes_to_client)``.  Every transfer is
    awaited, so a slow consumer throttles the producer instead of buffering an
    entire framebuffer in memory.
    """
    from fastapi import WebSocketDisconnect

    state = {"reason": "disconnect", "up": 0, "down": 0, "last": time.monotonic()}
    view_filter = RfbViewOnlyFilter() if view_only else None

    async def to_vnc() -> None:
        while True:
            message = await websocket.receive()
            kind = message.get("type")
            if kind == "websocket.disconnect":
                state["reason"] = "disconnect"
                return
            data = message.get("bytes")
            if data is None:
                # RFB is a binary protocol; a text frame means a non-conforming
                # client, not something to translate.
                state["reason"] = "protocol_error"
                return
            if len(data) > MAX_CLIENT_FRAME_BYTES:
                state["reason"] = "frame_too_large"
                return
            state["up"] += len(data)
            state["last"] = time.monotonic()
            if view_filter is not None:
                try:
                    data = view_filter.feed(data)
                except ViewOnlyViolation:
                    state["reason"] = "view_only_violation"
                    return
                if not data:
                    continue
            writer.write(data)
            await writer.drain()

    async def to_browser() -> None:
        while True:
            chunk = await reader.read(READ_SIZE)
            if not chunk:
                state["reason"] = "console_closed"
                return
            state["down"] += len(chunk)
            state["last"] = time.monotonic()
            await websocket.send_bytes(chunk)

    async def watchdog() -> None:
        started = time.monotonic()
        while True:
            await asyncio.sleep(WATCHDOG_SECONDS)
            now = time.monotonic()
            if now - started >= MAX_SESSION_SECONDS:
                state["reason"] = "max_duration"
                return
            if now - state["last"] >= IDLE_TIMEOUT_SECONDS:
                state["reason"] = "idle_timeout"
                return
            if still_valid is not None and not await asyncio.to_thread(still_valid):
                state["reason"] = "session_revoked"
                return

    tasks = [
        asyncio.create_task(to_vnc()),
        asyncio.create_task(to_browser()),
        asyncio.create_task(watchdog()),
    ]
    try:
        done, pending = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
        for task in pending:
            task.cancel()
        await asyncio.gather(*pending, return_exceptions=True)
        for task in done:
            try:
                task.result()
            except WebSocketDisconnect:
                state["reason"] = "disconnect"
            except (BrokenPipeError, ConnectionResetError):
                state["reason"] = "console_closed"
            except _CONTROL_FLOW:
                raise
            except BaseException:
                state["reason"] = "io_error"
    finally:
        for task in tasks:
            task.cancel()
    return str(state["reason"]), int(state["up"]), int(state["down"])


async def console_websocket(websocket: WebSocket, console_id: str) -> None:
    """Bridge one authenticated browser socket to a VM's loopback VNC port.

    Every check runs before ``accept()``: the browser session, an exact
    Origin/Host match, a single-use ticket bound to that session and VM, the VM
    still running, and the target still resolving to loopback in the current
    config.
    """
    from hub import terminal_svc, vms_svc
    from hub.websocket_security import (
        authenticate_websocket, reject_websocket, session_still_valid,
    )

    authenticated = await authenticate_websocket(websocket)
    if authenticated is None:
        return
    session_token, user = authenticated

    target = resolve_target(console_id)
    if target is None:
        await reject_websocket(websocket, 4404, "vm_console.unavailable")
        return

    ticket = consume_ticket(
        websocket.query_params.get("ticket"),
        console_id=target.console_id,
        user=user,
        session_token=session_token,
    )
    if ticket is None:
        await reject_websocket(websocket, 4401, "vm_console.invalid_ticket")
        return

    # Re-checked after the ticket is burned: a VM that stopped, or an allowlist
    # entry revoked, between issuing and connecting must not still open.
    # In a worker thread: this runs `utmctl` twice (up to 10s each) and this
    # handler is on the event loop — inline it would freeze every request in
    # the process for the duration.
    if not await asyncio.to_thread(vms_svc.utm_vm_running, target.vm_uuid):
        await reject_websocket(websocket, 4404, "vm_console.unavailable")
        return

    session = reserve_session(console_id=target.console_id, user=user)
    if session is None:
        await reject_websocket(websocket, 4429, "vm_console.too_many_sessions")
        return

    reader = writer = None
    started = time.monotonic()
    reason = "connect_failed"
    sent = received = 0
    try:
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(target.host, target.port),
                timeout=CONNECT_TIMEOUT_SECONDS,
            )
        except (OSError, asyncio.TimeoutError):
            await reject_websocket(websocket, 4502, "vm_console.connect_failed")
            return

        await websocket.accept()
        # The audit append waits on a file lock: worker thread, not the loop.
        await asyncio.to_thread(terminal_svc._audit, {
            "ts": terminal_svc._now(), "event": "vm_console_start",
            "session": session.session_id, "console": target.console_id,
            "who": user, "view_only": bool(ticket.view_only),
        })
        reason, sent, received = await bridge(
            websocket, reader, writer,
            still_valid=lambda: session_still_valid(session_token, user),
            view_only=bool(ticket.view_only),
        )
    finally:
        # Release and audit *before* any await: a cancellation landing in
        # this teardown (server shutdown/reload tearing the handler task
        # down mid-bridge) re-raises CancelledError out of ``await
        # writer.wait_closed()`` — it is a BaseException, so the ``except
        # Exception`` guard did not hold it — and ``release_session`` never
        # ran.  With MAX_SESSIONS_PER_VM=1 that leaked reservation kept the
        # VM's console answering the coded too_many_sessions until restart.
        release_session(session.session_id)
        if writer is not None:
            try:
                writer.close()
            except _CONTROL_FLOW:
                raise
            except BaseException:
                pass
        # Worker thread (audit append waits on a file lock).  A worker keeps
        # running when this await is cancelled, so the line still lands.
        try:
            await asyncio.to_thread(terminal_svc._audit, {
                "ts": terminal_svc._now(), "event": "vm_console_end",
                "session": session.session_id, "console": target.console_id,
                "who": user, "reason": reason,
                "duration_ms": terminal_svc._duration_ms(started, time.monotonic()),
                "bytes_from_client": sent, "bytes_to_client": received,
            })
        except _CONTROL_FLOW:
            raise
        except BaseException:
            pass
        if writer is not None:
            try:
                await writer.wait_closed()
            except _CONTROL_FLOW:
                raise
            except BaseException:
                pass
        try:
            await websocket.close(code=(
                1000 if reason == "console_closed"
                else 4401 if reason == "session_revoked" else 1001
            ))
        except _CONTROL_FLOW:
            raise
        except BaseException:
            pass

