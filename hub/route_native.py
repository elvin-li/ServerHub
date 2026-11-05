"""The kernel's route entry for an IPv4 address, read with one PF_ROUTE message.

The alias pass asks ``route -n get <alias ip>`` whether macOS still treats the
alias as a local address (``interface: lo0`` and the ``LOCAL`` flag), about
0.5 times a minute here: a spawn, 3 ms of panel CPU and 2 ms of child CPU.
``route`` gets its answer by sending one RTM_GET message on a routing socket
and printing the reply.  :func:`route_fingerprint` sends the same message
(destination plus an empty link address, so the kernel fills in the
interface) and returns the parts of the reply that ``route`` prints in the
fields the panel parses: the route flags and the interface, together with
the interface index, the gateway and the interface address.  Counters that
move on every use (``rtm_use``, the metrics) are left out, so the
fingerprint only changes when the route entry does, and the caller can keep
``route``'s last output while it holds.

It answers None whenever it cannot tell: not macOS, a routing socket that
cannot be opened, no route, a reply that does not arrive or does not parse,
anything but a plain dotted IPv4 address, or the switch below.  The caller
then runs ``route`` as before.

``SERVERHUB_NO_NATIVE_ROUTE`` turns it off: the test suite sets it so the
stubbed-``route`` tests keep exercising the parser on every call.
"""
from __future__ import annotations

import ipaddress
import itertools
import os
import socket
import struct
import sys
import threading

_CONTROL_FLOW = (KeyboardInterrupt, SystemExit)
_ON_MACOS = sys.platform == "darwin"

RTM_VERSION = 5
RTM_GET = 4
RTA_DST = 0x1
RTA_GATEWAY = 0x2
RTA_NETMASK = 0x4
RTA_GENMASK = 0x8
RTA_IFP = 0x10
RTA_IFA = 0x20
RTA_AUTHOR = 0x40
RTA_BRD = 0x80
_RTA_ORDER = (RTA_DST, RTA_GATEWAY, RTA_NETMASK, RTA_GENMASK, RTA_IFP, RTA_IFA, RTA_AUTHOR, RTA_BRD)
AF_LINK = 18
#: struct rt_msghdr (<net/route.h>): msglen, version, type, index, two bytes
#: of padding, flags, addrs, pid, seq, errno, use, inits, then struct
#: rt_metrics as fourteen 32-bit words.  92 bytes.
_HDR = struct.Struct("=HBBH2xiiiiiiI14I")
#: sockaddr_in (16 bytes) for the destination, and an empty sockaddr_dl
#: (20 bytes) asking the kernel to name the interface, exactly as route does.
_DST = struct.Struct("=BBH4s8x")
_IFP = struct.Struct("=BBHBBBB12x")
#: How long to wait for the kernel's answer before falling back to route.
_TIMEOUT_S = 1.0

_seq = itertools.count(1)
_seq_lock = threading.Lock()


def _next_seq() -> int:
    with _seq_lock:
        return next(_seq) & 0x7FFFFFFF


def _roundup(length: int) -> int:
    """Sockaddrs in a routing message are padded to 4 bytes."""
    return 1 + ((length - 1) | 3) if length > 0 else 4


def _query(packed: bytes) -> tuple | None:
    seq = _next_seq()
    body = _DST.pack(16, socket.AF_INET, 0, packed) + _IFP.pack(20, AF_LINK, 0, 0, 0, 0, 0)
    message = _HDR.pack(
        _HDR.size + len(body), RTM_VERSION, RTM_GET, 0, 0, RTA_DST | RTA_IFP,
        0, seq, 0, 0, 0, *([0] * 14),
    ) + body
    pid = os.getpid()
    with socket.socket(socket.AF_ROUTE, socket.SOCK_RAW, 0) as sock:
        sock.settimeout(_TIMEOUT_S)
        try:
            sock.send(message)
        except OSError:
            # ESRCH: no route to that address.  route prints an error then.
            return None
        while True:
            reply = sock.recv(4096)
            if len(reply) < _HDR.size:
                continue
            fields = _HDR.unpack_from(reply)
            msglen, version, kind, index, flags, addrs, rpid, rseq, rerrno = fields[:9]
            # A routing socket also hears every other routing message.
            if rpid == pid and rseq == seq and kind == RTM_GET:
                break
    if version != RTM_VERSION or rerrno or msglen > len(reply):
        return None
    pos, parts = _HDR.size, {}
    for bit in _RTA_ORDER:
        if not addrs & bit:
            continue
        if pos >= msglen:
            return None
        length = reply[pos]
        parts[bit] = bytes(reply[pos:pos + length])
        pos += _roundup(length)
    link = parts.get(RTA_IFP, b"")
    if len(link) < 8 or link[1] != AF_LINK:
        return None
    name_len = link[5]
    name = link[8:8 + name_len].decode("ascii", "replace")
    if not name:
        return None
    return (
        flags,
        index,
        addrs,
        name,
        parts.get(RTA_DST, b""),
        parts.get(RTA_GATEWAY, b""),
        parts.get(RTA_NETMASK, b""),
        parts.get(RTA_IFA, b""),
    )


def route_fingerprint(ip) -> tuple | None:
    """``(flags, index, addrs, interface, dst, gateway, netmask, ifa)`` for *ip*."""
    if os.environ.get("SERVERHUB_NO_NATIVE_ROUTE") or not _ON_MACOS:
        return None
    if type(ip) is not str:
        return None
    try:
        address = ipaddress.IPv4Address(ip)
    except ValueError:
        return None
    try:
        return _query(address.packed)
    except _CONTROL_FLOW:
        raise
    except BaseException:
        return None
