"""One ICMP echo to a gateway from a given address, without spawning ``ping``.

The failover tick checks the wired link once a minute with
``ping -c 1 -W <ms> -S <wired ip> <gateway>``: a spawn, about 3 ms of panel
CPU and 2 ms of child CPU, for one echo request.  macOS lets an ordinary
process send ICMP echo requests on a datagram socket, so :func:`echo` sends
the same request from the same source address (bound, as ``ping -S`` binds
it) and waits as long as ``ping -W`` would.

It answers True only for an echo reply from the gateway that carries this
request's random token, and False for everything else: no reply in time, a
source address the host does not hold, any socket error, odd arguments, not
macOS, or the switch below.  False never stands for "unreachable": the caller
then runs ``ping`` as before, so a failed check keeps ping's own answer and
message.

``SERVERHUB_NO_NATIVE_ICMP`` turns it off: the test suite sets it so the
stubbed-``ping`` tests keep exercising that path.
"""
from __future__ import annotations

import ipaddress
import os
import select
import socket
import struct
import sys
import time

_CONTROL_FLOW = (KeyboardInterrupt, SystemExit)
_ON_MACOS = sys.platform == "darwin"
_ECHO_REQUEST = 8
_ECHO_REPLY = 0
_TOKEN_BYTES = 16
#: ping's -W ceiling here: the failover settings clamp the probe timeout.
_MAX_WAIT_MS = 10_000


def _checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\0"
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    total = (total >> 16) + (total & 0xFFFF)
    total += total >> 16
    return ~total & 0xFFFF


def _plain_ipv4(value) -> str | None:
    if type(value) is not str:
        return None
    try:
        return str(ipaddress.IPv4Address(value))
    except ValueError:
        return None


def _matches(data: bytes, token: bytes) -> bool:
    # These sockets hand over the IPv4 header with the ICMP message.
    offset = (data[0] & 0x0F) * 4 if data and data[0] >> 4 == 4 else 0
    message = data[offset:]
    return (
        len(message) >= 8 + len(token)
        and message[0] == _ECHO_REPLY
        and message[8:8 + len(token)] == token
    )


def echo(source, gateway, timeout_ms) -> bool:
    """Whether *gateway* answered one echo request sent from *source*."""
    if os.environ.get("SERVERHUB_NO_NATIVE_ICMP") or not _ON_MACOS:
        return False
    src, dst = _plain_ipv4(source), _plain_ipv4(gateway)
    if src is None or dst is None:
        return False
    if type(timeout_ms) is not int or not 1 <= timeout_ms <= _MAX_WAIT_MS:
        return False
    try:
        token = os.urandom(_TOKEN_BYTES)
        ident, seq = os.getpid() & 0xFFFF, 1
        unsummed = struct.pack("!BBHHH", _ECHO_REQUEST, 0, 0, ident, seq) + token
        packet = struct.pack(
            "!BBHHH", _ECHO_REQUEST, 0, _checksum(unsummed), ident, seq,
        ) + token
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_ICMP) as sock:
            sock.bind((src, 0))
            deadline = time.monotonic() + timeout_ms / 1000
            sock.sendto(packet, (dst, 0))
            while True:
                left = deadline - time.monotonic()
                if left <= 0:
                    return False
                ready, _, _ = select.select([sock], [], [], left)
                if not ready:
                    return False
                data, address = sock.recvfrom(2048)
                if address and address[0] == dst and _matches(data, token):
                    return True
    except _CONTROL_FLOW:
        raise
    except BaseException:
        return False
