"""The kernel state ``ifconfig -a`` prints, read in-process as a fingerprint.

The alias/failover loop reads the interface table on every wake (about 1.3
times a minute on this host): one ``ifconfig -a`` spawn each, 4 ms of child
CPU plus the spawn itself.  Almost every wake finds the same table.

:func:`fingerprint` collects, without a spawn, everything that the parser in
``network_svc._interfaces_uncached`` reads from that output:

  getifaddrs()      every interface, in kernel order: its flags, and each
                    address record as raw bytes -- AF_INET address, netmask
                    and broadcast, AF_INET6 address, and the AF_LINK record
                    (the MAC) with the link's MTU
  SIOCGIFXMEDIA     per interface, the media words ifconfig turns into its
                    ``media:`` and ``status:`` lines (the same ioctl it uses)

Any change ifconfig could print in those fields changes the fingerprint, so
the loop can keep the last output while the fingerprint holds.  Counters and
other fields that move all the time (traffic, the IPv6 address flags) are
left out on purpose: the parser does not read them.

None whenever it cannot tell: not macOS, getifaddrs fails, a record it
cannot read, or the switch below.  The caller then runs ``ifconfig``.

``SERVERHUB_NO_NATIVE_IFSTATE`` turns it off: the test suite sets it so the
stubbed-``ifconfig`` tests keep exercising the parser on every call.
"""
from __future__ import annotations

import ctypes
import errno
import fcntl
import os
import socket
import struct
import sys

_CONTROL_FLOW = (KeyboardInterrupt, SystemExit)
_ON_MACOS = sys.platform == "darwin"

AF_LINK = 18
#: ``_IOWR('i', 72, struct ifmediareq)``: the extended media query ifconfig
#: itself uses.  struct ifmediareq is 44 bytes, packed: name[16], five ints
#: and the ``ifm_ulist`` pointer, left NULL so only the words come back.
#: (The 48-byte, 8-aligned layout answers EOPNOTSUPP for every interface.)
SIOCGIFXMEDIA = 0xC02C6948
_IFMEDIAREQ = struct.Struct("=16s5iQ")
#: An interface without media support: ifconfig prints no media/status lines.
_NO_MEDIA = frozenset({errno.EINVAL, errno.EOPNOTSUPP, errno.ENOTTY, errno.ENXIO, errno.ENODEV})
#: ``struct if_data`` puts ``ifi_mtu`` after eight one-byte fields.
_MTU_OFFSET = 8


class _Ifaddrs(ctypes.Structure):
    pass


_Ifaddrs._fields_ = [
    ("ifa_next", ctypes.POINTER(_Ifaddrs)),
    ("ifa_name", ctypes.c_char_p),
    ("ifa_flags", ctypes.c_uint),
    ("ifa_addr", ctypes.c_void_p),
    ("ifa_netmask", ctypes.c_void_p),
    ("ifa_dstaddr", ctypes.c_void_p),
    ("ifa_data", ctypes.c_void_p),
]

_libc = None


def _get_libc():
    global _libc
    if _libc is None:
        lib = ctypes.CDLL("/usr/lib/libSystem.B.dylib", use_errno=True)
        lib.getifaddrs.argtypes = [ctypes.POINTER(ctypes.POINTER(_Ifaddrs))]
        lib.getifaddrs.restype = ctypes.c_int
        lib.freeifaddrs.argtypes = [ctypes.POINTER(_Ifaddrs)]
        lib.freeifaddrs.restype = None
        _libc = lib
    return _libc


def _sockaddr(address) -> bytes:
    """A sockaddr's bytes, as long as its own ``sa_len`` says."""
    if not address:
        return b""
    length = ctypes.c_uint8.from_address(address).value
    return ctypes.string_at(address, length) if length else b""


def records() -> list | None:
    """``(name, flags, family, addr, netmask, broadcast, mtu)`` per getifaddrs record."""
    libc = _get_libc()
    head = ctypes.POINTER(_Ifaddrs)()
    if libc.getifaddrs(ctypes.byref(head)) != 0:
        return None
    out = []
    try:
        node = head
        while node:
            entry = node.contents
            name = entry.ifa_name.decode("ascii", "replace") if entry.ifa_name else ""
            addr = _sockaddr(entry.ifa_addr)
            family = addr[1] if len(addr) >= 2 else -1
            mtu = None
            if family == AF_LINK and entry.ifa_data:
                mtu = ctypes.c_uint32.from_address(entry.ifa_data + _MTU_OFFSET).value
            out.append((
                name,
                entry.ifa_flags,
                family,
                addr,
                _sockaddr(entry.ifa_netmask),
                _sockaddr(entry.ifa_dstaddr),
                mtu,
            ))
            node = entry.ifa_next
    finally:
        libc.freeifaddrs(head)
    return out


def media(sock: socket.socket, name: str) -> tuple | None:
    """``(current, status, active, count)`` media words, or None without media."""
    encoded = name.encode("ascii")
    if len(encoded) >= 16:
        raise ValueError(name)
    request = _IFMEDIAREQ.pack(encoded, 0, 0, 0, 0, 0, 0)
    try:
        answer = fcntl.ioctl(sock.fileno(), SIOCGIFXMEDIA, request)
    except OSError as exc:
        if exc.errno in _NO_MEDIA:
            return None
        raise
    _name, current, _mask, status, active, count, _list = _IFMEDIAREQ.unpack(answer)
    return (current, status, active, count)


def fingerprint() -> tuple | None:
    """What ``ifconfig -a`` would print in the fields the panel parses; None if unknown."""
    if os.environ.get("SERVERHUB_NO_NATIVE_IFSTATE") or not _ON_MACOS:
        return None
    try:
        rows = records()
        if not rows:
            return None
        names = []
        for row in rows:
            if row[0] not in names:
                names.append(row[0])
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            words = tuple((name, media(sock, name)) for name in names)
        return (tuple(rows), words)
    except _CONTROL_FLOW:
        raise
    except BaseException:
        return None
