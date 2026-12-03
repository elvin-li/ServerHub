"""Host + Docker network management (macOS networksetup + docker)."""
from __future__ import annotations

_CONTROL_FLOW = (KeyboardInterrupt, SystemExit)

import os
import re
import socket
import threading
import time
from pathlib import Path
from typing import Any

from fastapi import HTTPException

from hub import cli_args, icmp_native, ifstate_native, route_native, wifi_native
from hub.config import cfg
from hub.docker_cli import docker, engine_up, inspect_object
from hub.errors import api_error, exc_detail
from hub.host_address import default_route as host_default_route
from hub.host_address import invalidate_routing
from hub.libproc_listen import lsof_text
from hub.msg_i18n import message_keys
from hub.service_signatures import unescape_proc_name
from hub.util import LazyPool, fan_out, sh, strftime_now, ttl_memo

_cache = {"t": 0.0, "v": None}
_CACHE_TTL = 6.0
_cache_lock = threading.Lock()
_refresh_lock = threading.Lock()
_cache_generation = 0
_cache_refresh_serial = 0
_overview_pool = LazyPool(11, "hub-network")


def shutdown_executor() -> None:
    _overview_pool.shutdown()

_services_cache = {"t": 0.0, "v": None}
_SERVICES_CACHE_TTL = 6.0
_services_cache_lock = threading.Lock()
_services_refresh_lock = threading.Lock()
_services_cache_generation = 0
_services_refresh_serial = 0

#: TTL for the reads that are pure dumps of system network configuration:
#: `ifconfig -a`, `networksetup -listallhardwareports` and
#: `networksetup -listnetworkserviceorder`.
#:
#: Each of these is read by several call sites, some of them inside per-interface
#: loops, so a single request ran each command repeatedly for byte-identical output
#: -- six times for the service order before it was memoised at all, and three
#: times after, because the first memo was not single-flight. One call per request
#: window is enough. The TTL matches the caches around them and `_bust()` clears
#: them together, so a configuration change is not masked for longer than the page
#: already allows.
_INTERFACE_CACHE_TTL = 6.0
_ORDER_CACHE_TTL = 6.0

#: How long the alias/failover loop may keep answering from one static
#: listing while its fingerprint holds (see :func:`_static_listing`).
#: A backstop for a change the fingerprint cannot see, not the expected
#: path: the listing is re-read as soon as the fingerprint moves.
_STATIC_REUSE_MAX = 600.0
#: Where SystemConfiguration keeps every network service: its name, order,
#: enabled flag and the device it is bound to.  ``-listnetworkserviceorder``
#: prints that file's content, and every change to it, from System Settings
#: or from ``networksetup -set*``, rewrites the file.
_SC_PREFERENCES = "/Library/Preferences/SystemConfiguration/preferences.plist"

_static_lock = threading.Lock()
#: kind -> (fingerprint, listing, monotonic time it was read)
_static_store: dict[str, tuple] = {}
#: ``reuse`` is set only on the alias/failover loop's own thread.
_loop_local = threading.local()

NS = "/usr/sbin/networksetup"
#: Module-level so the vanished-CLI probe re-checks the exact path the
#: alias/interface spawns used (the identity ``SCUTIL`` convention).
IFCONFIG = "/sbin/ifconfig"
#: Same convention for the remaining host tools the alias / failover /
#: dns-lookup flows spawn: the confirmed-vanished disk probes below must
#: re-check the exact path the spawn used.
ROUTE = "/sbin/route"
PING = "/sbin/ping"
DSCACHEUTIL = "/usr/bin/dscacheutil"
DIG = "/usr/bin/dig"


def _isinst(value, types) -> bool:
    """``isinstance`` that a leftover ``__class__`` bomb cannot 500 through.

    CPython's ``isinstance`` reads the operand's ``__class__`` whenever the
    real-type fast check misses, so a stored value whose ``__class__`` is a
    raising property blew straight through every bare type-gate here —
    ``_truthy``'s bool gate, ``_as_text``'s bytes gate, ``_alias_settings``'
    str/list ladder — before any of the earlier hardening could run: raw
    500s on GET /api/system/network/alias/auto, GET/POST failover and
    POST alias/auto/run (the bookmarks8/modules8 rule).  A *lying*
    ``__class__`` (real type X, claims str/bytes/list) still reports its
    claim here; each caller's unbound base call then degrades it in its own
    try instead of TypeErroring out of the route.
    """
    try:
        return isinstance(value, types)
    except _CONTROL_FLOW:
        raise
    except BaseException:
        return False


def _decode_bytes(value) -> str:
    """Unbound base decode: a leftover subclass ``.decode`` bomb cannot 500."""
    base = bytes if _isinst(value, bytes) else bytearray
    return base.decode(value, "utf-8", "replace")


def _as_text(value) -> str:
    """Drop leftover ``\\ud800`` so GET /api/system/network cannot UTF-8 500."""
    if _isinst(value, (bytes, bytearray)):
        try:
            return _decode_bytes(value)
        except _CONTROL_FLOW:
            raise
        except BaseException:
            # A lying ``__class__`` (claims bytes, is not) TypeErrors the
            # unbound base decode; junk answers "" like every other
            # unreadable leftover instead of 500ing the caller.
            return ""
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
        # RecursionError: leftover ``str(e)`` on a nested exception is not ValueError.
        return ""
    # Unbound base encode: ``str()`` of a subclass whose ``__str__`` answers
    # *self* skips CPython's exact-str copy, so a leftover bound ``encode``
    # bomb rode this line into a 500 on every ``_sh`` consumer (the whole
    # Network page inherits this scrub through ``_sh``).
    return str.encode(value, "utf-8", "replace").decode("utf-8")


def _truthy(value) -> bool:
    """``bool(value)`` that survives a leftover ``__bool__`` bomb.

    The ``hub.jobs._truthy`` rule: the truth tests hidden in
    ``bool(s.get("auto_bind", True))`` / ``settings.get("enabled", False)``
    used to detonate a junk stored value whose ``__bool__`` raises and 500
    GET /api/system/network/alias/auto and GET/POST failover.  Fails closed
    to False — a bomb flag is junk, not consent to rebind interfaces or to
    toggle the Wi-Fi radio.

    Identity, not ``_isinst(value, bool)``: a ``__class__`` bomb raised
    out of the old gate, and a *lying* ``__class__`` (claims bool, is not)
    passed it and rode a non-bool into the response JSON — both raw 500s on
    the same routes.  ``bool`` cannot be subclassed, so identity is exact.
    """
    if value is True or value is False:
        return value
    try:
        return bool(value)
    except _CONTROL_FLOW:
        raise
    except BaseException:
        return False


def _pick(value, fallback):
    """``value or fallback`` that survives a leftover ``__bool__`` bomb."""
    try:
        return value if value else fallback
    except _CONTROL_FLOW:
        raise
    except BaseException:
        return fallback


def _mapping_get(mapping, key, default=None):
    """``dict.get`` that a leftover mapping cannot 500 through.

    The row readers below (``preferred_active_device``, ``_iface_usable``,
    ``find_ip_locations``, the settings readers…) all reach into dicts that
    an in-process caller last populated, so the bound ``mapping.get`` used to
    dispatch into a dict *subclass*' own bombing ``.get`` — or TypeError on a
    lying ``__class__`` that claims dict over no mapping storage — a raw 500
    on GET /api/system/network/alias/auto, POST alias/auto/run and the
    failover routes (the config._settings / vms _mapping_get rule).

    The unbound builtin reads the C-level storage past the override, but it
    still runs the hash lookup, so a *hash-shadowing* leftover key (same hash
    as ``key``, raising ``__eq__``) detonated the compare inside the C lookup
    itself — the host10 vector the task calls out.  The try fails that closed
    to ``default`` like every other unreadable leftover.
    """
    if not _isinst(mapping, dict):
        return default
    try:
        return dict.get(mapping, key, default)
    except _CONTROL_FLOW:
        raise
    except BaseException:
        return default


def _rows(value) -> list:
    """Exact list storage from a possibly-poisoned listing.

    ``interfaces()`` / ``hardware_ports()`` / ``_network_service_order_entries``
    normally answer plain lists of plain dicts, but the row loops iterate
    whatever an in-process caller last stored: a list *subclass* whose bound
    ``__iter__`` bombs — or a lying ``__class__`` claiming list over no
    sequence storage — used to raise straight out of the loop header (the
    ``_sh_triple`` unbound-read rule).  The unbound base slice sees the real
    elements, so an honest listing in a subclass wrapper survives untouched
    and junk degrades to ``[]``.
    """
    if type(value) is list:
        return value
    if not _isinst(value, list):
        return []
    try:
        return list.__getitem__(value, slice(None))
    except _CONTROL_FLOW:
        raise
    except BaseException:
        return []


def _as_rc(value) -> int:
    """Exact int exit status from a possibly-poisoned ``rc``.

    A real spawn always answers an exact int, but ``sh`` is stubbed
    in-process and an rc *subclass* whose ``__eq__`` bombs detonated the
    very first ``rc == 0`` / ``_spawn_sentinel`` compare — raw 500s on
    every route below (dhcp/manual/dns/enabled, dns-lookup, wifi…).  An
    over-cap exact int (YAML hex leftovers skip CPython's digit cap) blew
    the ``f"exit {rc}"`` message renders the same way.  Junk degrades to
    ``-255``: nonzero (a poisoned rc is not consent to claim success) and
    never ``-1`` (the vanished-spawn sentinel must stay unforgeable).
    """
    if type(value) is not int:
        try:
            value = int(value)
        except _CONTROL_FLOW:
            raise
        except BaseException:
            return -255
        if type(value) is not int:
            return -255
    try:
        str(value)
    except ValueError:
        return -255
    return value


def _sh_triple(value) -> tuple:
    """Exact ``(rc, out, err)`` storage from a possibly-poisoned ``sh`` answer.

    A real spawn always answers an exact 3-tuple, but ``sh`` is stubbed
    in-process, and the bare ``rc, out, err = sh(...)`` unpack dispatched
    into the answer's own iteration: a tuple/list *subclass* whose bound
    ``__iter__`` bombs — or a lying ``__class__`` that claims tuple/list
    over no real sequence storage at all (the modules9/bookmarks9 impostor
    class) — raised straight out of ``_sh`` before the per-slot laundering
    below could run, a raw 500 on every spawning route in this module at
    once (dhcp/manual/dns/enabled/order, wifi, alias add/remove,
    dns-lookup…).  The unbound base reads see the real C-level storage, so
    an honest answer in a subclass wrapper survives untouched — the
    vanished-spawn sentinel included — while junk degrades to
    ``(-255, "", "")``: nonzero (a poisoned answer is not consent to claim
    success) and never the ``-1`` sentinel (an unusable answer cannot
    forge the coded 503 either).
    """
    if type(value) is tuple:
        items = value
    elif _isinst(value, tuple):
        try:
            items = tuple(tuple.__iter__(value))
        except _CONTROL_FLOW:
            raise
        except BaseException:
            return (-255, "", "")
    elif _isinst(value, list):
        try:
            items = tuple(list.__getitem__(value, slice(None)))
        except _CONTROL_FLOW:
            raise
        except BaseException:
            return (-255, "", "")
    else:
        return (-255, "", "")
    if len(items) != 3:
        return (-255, "", "")
    return items


def _sh(cmd, timeout=10, **kwargs):
    # Tests stub ``sh`` with leftover None/bytes/int; parsers below assume text.
    rc, out, err = _sh_triple(sh(cmd, timeout=timeout, **kwargs))
    return _as_rc(rc), _as_text(out), _as_text(err)


def _hex_netmask_to_dotted(mask: str) -> str:
    """0xffffff00 → 255.255.255.0"""
    if type(mask) is not str:
        # Exact-type gate, not isinstance: a str-*subclass* leftover runs its
        # own ``startswith`` through the probe below, and a bomb there used
        # to 500 the interface parsers.  ``_as_text`` launders it to an
        # exact str (and still covers the bytes/None/date leftovers).
        mask = _as_text(mask)
    if not mask:
        return ""
    if mask.startswith("0x"):
        try:
            n = int(mask, 16)
            return ".".join(str((n >> (8 * i)) & 0xFF) for i in (3, 2, 1, 0))
        except (ValueError, OverflowError, TypeError):
            return mask
    if re.match(r"^\d+\.\d+\.\d+\.\d+$", mask):
        return mask
    return mask


def _ifconfig_output() -> tuple:
    """``ifconfig -a``'s exit code and output, or on the loop its last output.

    The alias/failover loop reads the interface table on every wake, about
    1.3 ``ifconfig -a`` spawns a minute, and almost every wake finds the same
    table.  On the loop's thread the last output is kept while
    :func:`ifstate_native.fingerprint` holds: the kernel state behind every
    field the parser below reads (flags, MTU, addresses, media and status
    words), read in-process in under a millisecond.  The fingerprint is taken
    before the spawn, so a change between the two leaves a stored fingerprint
    that no longer matches.  It shares the static listings' store, lock and
    :data:`_STATIC_REUSE_MAX` backstop, so :func:`_bust` re-reads it after
    every change the panel makes.  Requests neither reuse nor store.
    """
    fingerprint = None
    if getattr(_loop_local, "reuse", False):
        fingerprint = ifstate_native.fingerprint()
        if fingerprint is not None:
            with _static_lock:
                hit = _static_store.get("ifconfig")
            if (
                hit is not None
                and hit[0] == fingerprint
                and time.monotonic() - hit[2] < _STATIC_REUSE_MAX
            ):
                return 0, hit[1]
    rc, out, _ = _sh([IFCONFIG, "-a"], timeout=8)
    if fingerprint is not None and type(rc) is int and rc == 0 and type(out) is str and out:
        with _static_lock:
            _static_store["ifconfig"] = (fingerprint, out, time.monotonic())
    return rc, out


def _interfaces_uncached() -> list:
    items = []
    rc, out = _ifconfig_output()
    if rc != 0:
        return items
    cur = None
    for line in out.splitlines():
        m = re.match(r"^([a-zA-Z0-9.\-]+):\s+flags=", line)
        if m:
            if cur:
                items.append(cur)
            name = m.group(1)
            flags = re.search(r"flags=\w+<([^>]+)>", line)
            mtu_m = re.search(r"mtu\s+(\d+)", line)
            try:
                # The ``(\d+)`` capture is unbounded and CPython caps str->int
                # at 4300 digits with ValueError; a garbled mtu column used to
                # 500 GET /api/system/network/addresses and alias/auto.
                mtu = int(mtu_m.group(1)) if mtu_m else None
            except ValueError:
                mtu = None
            cur = {
                "name": name,
                "flags": (flags.group(1).split(",") if flags else []),
                "up": False,
                "ipv4": [],
                "ipv6": [],
                "mac": None,
                "status": None,
                "media": None,
                "mtu": mtu,
            }
            if flags and "UP" in flags.group(1).split(","):
                cur["up"] = True
            continue
        if not cur:
            continue
        s = line.strip()
        if s.startswith("inet "):
            parts = s.split()
            ip = parts[1] if len(parts) > 1 else ""
            mask = ""
            if "netmask" in parts:
                ni = parts.index("netmask")
                mask = _hex_netmask_to_dotted(parts[ni + 1]) if ni + 1 < len(parts) else ""
            bcast = ""
            if "broadcast" in parts:
                bi = parts.index("broadcast")
                bcast = parts[bi + 1] if bi + 1 < len(parts) else ""
            cur["ipv4"].append({"ip": ip, "netmask": mask, "broadcast": bcast})
        elif s.startswith("inet6 "):
            parts = s.split()
            ip = parts[1].split("%")[0] if len(parts) > 1 else ""
            if ip and not ip.startswith("fe80"):
                cur["ipv6"].append(ip)
        elif "ether " in s:
            # `ifconfig` can emit a trailing "ether" with no address (virtual
            # interfaces, truncated output).  split()[0] on that empty token
            # list was IndexError and 500'd /api/system/network.
            mac_tokens = s.split("ether", 1)[1].strip().split()
            if mac_tokens:
                cur["mac"] = mac_tokens[0]
        elif s.startswith("status:"):
            cur["status"] = s.split(":", 1)[1].strip()
            if cur["status"] == "active":
                cur["up"] = True
        elif s.startswith("media:"):
            cur["media"] = s.split(":", 1)[1].strip()
    if cur:
        items.append(cur)
    skip_exact = {"lo0"}
    skip_prefix = ("awdl", "llw", "utun", "anpi", "ap", "gif", "stf", "XHC")
    # Devices registered as network services (worth showing even without IPv4)
    svc_devices = {e["device"] for e in _network_service_order_entries() if e.get("device")}
    # Built-in Thunderbolt bridge devices ("Thunderbolt 1/2/3"), not TB-Ethernet adapters
    tb_devices = {
        p["device"] for p in hardware_ports()
        if re.search(r"thunderbolt\s*\d+$", p.get("port") or "", re.I)
    }
    out = []
    for i in items:
        n = i["name"]
        if n in skip_exact:
            continue
        if any(n.startswith(p) for p in skip_prefix) and not i["ipv4"]:
            continue
        if i["ipv4"]:
            out.append(i)
        elif n.startswith("en") and n not in svc_devices and (
            (i.get("media") or "") == "none" or n in tb_devices
        ):
            continue  # phantom (media:none) or unused Thunderbolt bridge
        elif i["up"] or n.startswith(("en", "bridge", "vmenet")):
            out.append(i)
    return out


@ttl_memo(_INTERFACE_CACHE_TTL)
def interfaces() -> list:
    """Every interface and its addresses, from one ``ifconfig -a``.

    Memoised for the reason :data:`_INTERFACE_CACHE_TTL` documents, which turned out
    to apply here just as much: five call sites read this, two of them
    (``interface_addresses`` and ``preferred_active_device``) on the same request,
    so ``/api/system/network/alias/auto`` ran ``ifconfig -a`` twice per read and
    ``/api/system/network`` more than that -- identical output each time.

    Single-flight matters here specifically: these call sites now sit inside
    fan-outs, so without it several workers miss a cold cache together and each
    runs the command, which is the failure mode ``ttl_memo`` exists to prevent.

    TTL matches the surrounding caches and ``_bust()`` clears it with them, so an
    added or removed IP alias is not masked for longer than the page already
    allows.
    """
    return _interfaces_uncached()


def _hardware_ports_uncached() -> list:
    rc, out, _ = _sh([NS, "-listallhardwareports"], timeout=8)
    if rc != 0:
        return []
    items = []
    cur: dict | None = None
    for line in out.splitlines():
        if line.startswith("Hardware Port:"):
            if cur:
                items.append(cur)
            cur = {"port": line.split(":", 1)[1].strip(), "device": "", "mac": ""}
        elif cur and line.startswith("Device:"):
            cur["device"] = line.split(":", 1)[1].strip()
        elif cur and line.startswith("Ethernet Address:"):
            cur["mac"] = line.split(":", 1)[1].strip()
    if cur:
        items.append(cur)
    return items


def _interface_names() -> tuple | None:
    """Every interface name the kernel has, sorted; None when unreadable."""
    try:
        return tuple(sorted(name for _index, name in socket.if_nameindex()))
    except _CONTROL_FLOW:
        raise
    except BaseException:
        return None


def _static_fingerprint(kind: str) -> tuple | None:
    """What has to change before *kind*'s listing can print something new.

    The hardware ports are a description of the hardware, so the set of
    interfaces is enough: an adapter that comes or goes adds or drops one.
    The service order is a dump of :data:`_SC_PREFERENCES`, and its device
    column depends on the interfaces too.  None when either cannot be read,
    which turns reuse off.
    """
    names = _interface_names()
    if names is None:
        return None
    if kind == "hardware_ports":
        return names
    try:
        st = os.stat(_SC_PREFERENCES)
    except _CONTROL_FLOW:
        raise
    except BaseException:
        return None
    return (names, st.st_mtime_ns, st.st_size, st.st_ino)


def _static_listing(kind: str, read):
    """``read()``, or on the alias/failover loop its last answer.

    The loop wakes every minute or so for the failover tick and every
    ``ip_aliases.interval`` for the alias pass.  Each wake found the 6 s
    memos long expired, so each one ran ``-listallhardwareports`` and
    ``-listnetworkserviceorder`` again: about 3.3 networksetup spawns a
    minute (14 ms of child CPU and 40 ms of wall time each), all for output
    that only changes when the user edits the network settings or plugs in
    an adapter.  The loop now keeps the listing
    while :func:`_static_fingerprint` holds, for at most
    :data:`_STATIC_REUSE_MAX`.  Requests are unchanged: they neither reuse
    nor store, so the Network page still reads the host.  :func:`_bust`
    drops what is stored, so the loop re-reads after every network change
    the panel makes itself.  Empty listings are not kept: one may be a
    failed or vanished networksetup, which the next wake must see.
    """
    if not getattr(_loop_local, "reuse", False):
        return read()
    # Taken before the read: a change between the two then leaves a stored
    # fingerprint that no longer matches, so the next wake reads again.
    fingerprint = _static_fingerprint(kind)
    if fingerprint is not None:
        with _static_lock:
            hit = _static_store.get(kind)
        if (
            hit is not None
            and hit[0] == fingerprint
            and time.monotonic() - hit[2] < _STATIC_REUSE_MAX
        ):
            return hit[1]
    value = read()
    if fingerprint is not None and type(value) is list and value:
        with _static_lock:
            _static_store[kind] = (fingerprint, value, time.monotonic())
    return value


@ttl_memo(_INTERFACE_CACHE_TTL)
def hardware_ports() -> list:
    """Physical ports and their device names, from one ``networksetup`` call.

    Three call sites, two of them inside loops, so this had the same duplication
    as :func:`interfaces`.  The output is a static description of the hardware, not
    live state, which is why a short TTL is enough, and why the alias/failover
    loop keeps it across wakes (:func:`_static_listing`).
    """
    return _static_listing("hardware_ports", _hardware_ports_uncached)


@ttl_memo(_ORDER_CACHE_TTL)
def _network_service_order_entries() -> list[dict]:
    """Read service order without the expensive per-service detail calls.

    Callers treat this as cheap and some of them loop, so the cost has to live here
    rather than in each call site.

    Single-flight, which the hand-rolled memo it replaces was not: that one released
    its lock before running the command, so several fan-out workers reaching a cold
    cache together all missed and all ran it.  ``/api/system/network`` still spawned
    ``networksetup -listnetworkserviceorder`` three times with the old memo in
    place -- better than the six it was written to fix, but the remaining three were
    pure duplication.

    The alias/failover loop also keeps it across wakes while the preferences
    file and the interface set are unchanged (:func:`_static_listing`).
    """
    return _static_listing("service_order", _network_service_order_uncached)


def _network_service_order_uncached() -> list[dict]:
    rc, out, _ = _sh([NS, "-listnetworkserviceorder"], timeout=10)
    if rc != 0:
        return []
    entries = []
    for block in re.split(r"\n(?=\(\d+\))", out):
        match = re.search(r"\((\d+)\)\s+(.+)", block)
        if not match:
            continue
        try:
            order = int(match.group(1))
        except ValueError:
            # A >4300-digit index is ValueError (CPython's str->int cap).
            # Skip the garbled block like any other unparsable one instead of
            # 500ing GET /api/system/network/services.
            continue
        name = match.group(2).strip()
        disabled = name.startswith("*")
        if disabled:
            name = name.lstrip("*").strip()
        hardware = re.search(
            r"Hardware Port:\s*([^,]+),\s*Device:\s*([^)\s]+)", block
        )
        entries.append({
            "order": order,
            "name": name,
            "disabled": disabled,
            "port": hardware.group(1).strip() if hardware else "",
            "device": hardware.group(2).strip().rstrip(")") if hardware else "",
        })
    return entries


def _build_network_services() -> list:
    """Read all networksetup services and their IP/DNS configuration."""
    services = []
    parsed = _network_service_order_entries()

    # service_info() spawns 3 networksetup calls each; fan out so the network
    # page cost is one slow call rather than N-services × 3 sequential calls.
    infos = fan_out(lambda p: service_info(p["name"]), parsed)

    for p, info in zip(parsed, infos):
        services.append({
            "order": p["order"],
            "name": p["name"],
            "disabled": p["disabled"],
            "hardware_port": p["port"],
            "device": p["device"],
            **info,
            "actions": _service_actions(p["name"], info, p["disabled"]),
        })
    return services


def network_services(force: bool = False) -> list:
    """Cached service details with one in-flight networksetup refresh."""
    global _services_refresh_serial

    with _services_cache_lock:
        observed_refresh = _services_refresh_serial
        if not force:
            hit = _services_cache["v"]
            if hit is not None and time.time() - _services_cache["t"] < _SERVICES_CACHE_TTL:
                return list(hit)

    with _services_refresh_lock:
        with _services_cache_lock:
            hit = _services_cache["v"]
            if not force:
                if hit is not None and time.time() - _services_cache["t"] < _SERVICES_CACHE_TTL:
                    return list(hit)
            elif hit is not None and _services_refresh_serial != observed_refresh:
                # A caller that held the refresh lock published while this forced
                # caller waited. Reuse exactly that refresh, not an older warm hit.
                return list(hit)
            build_generation = _services_cache_generation

        services = _build_network_services()
        with _services_cache_lock:
            if _services_cache_generation == build_generation:
                _services_cache.update(t=time.time(), v=services)
                _services_refresh_serial += 1
        return list(services)


def network_services_listing(force: bool = False) -> list:
    """The GET /api/system/network/services read, vanished-tool honest.

    A vanished ``networksetup`` empties the listing (``sh`` answers its
    spawn sentinel and the parser returns ``[]``), so the route answered
    200 ``{"services": []}`` — which reads like a Mac with no network
    services, a configuration that does not exist.  Same rule as the
    mutation siblings (``set_service_order`` / ``switch_profile``): the
    disk is probed on the empty-listing failure path only, so a readable
    listing never pays the stat, and a present-but-empty answer keeps the
    honest 200.  Only this route uses the wrapper — the overview collector
    keeps its own ``services_error`` seam and internal callers keep the
    plain listing.
    """
    services = network_services(force)
    if not services and _networksetup_missing():
        raise api_error("network.networksetup_missing")
    return services


def service_info(service: str) -> dict:
    """Parse networksetup -getinfo / DNS for one service."""
    rc, out, err = _sh([NS, "-getinfo", service], timeout=8)
    info: dict[str, Any] = {
        "mode": "unknown",  # dhcp | manual | off | unknown
        "ip": "",
        "subnet": "",
        "router": "",
        "client_id": "",
        "ipv6": "",
        "raw": out if rc == 0 else (err or ""),
    }
    if rc != 0:
        info["error"] = err or out
        return info
    for line in out.splitlines():
        line = line.strip()
        low = line.lower()
        if "dhcp configuration" in low:
            info["mode"] = "dhcp"
        elif "manual configuration" in low:
            info["mode"] = "manual"
        elif "disabled" in low and "configuration" in low:
            info["mode"] = "off"
        elif low.startswith("ip address:"):
            info["ip"] = line.split(":", 1)[1].strip()
        elif low.startswith("subnet mask:"):
            info["subnet"] = line.split(":", 1)[1].strip()
        elif low.startswith("router:"):
            info["router"] = line.split(":", 1)[1].strip()
        elif low.startswith("client id:"):
            info["client_id"] = line.split(":", 1)[1].strip()
        elif low.startswith("ipv6:"):
            info["ipv6"] = line.split(":", 1)[1].strip()
    # DNS
    rc2, dns_out, _ = _sh([NS, "-getdnsservers", service], timeout=5)
    dns = []
    if rc2 == 0 and dns_out and "aren't any" not in dns_out.lower() and "there aren't" not in dns_out.lower():
        dns = [ln.strip() for ln in dns_out.splitlines() if ln.strip() and not ln.lower().startswith("there")]
    info["dns"] = dns
    rc3, search_out, _ = _sh([NS, "-getsearchdomains", service], timeout=5)
    search = []
    if rc3 == 0 and search_out and "aren't any" not in search_out.lower():
        search = [ln.strip() for ln in search_out.splitlines() if ln.strip() and not ln.lower().startswith("there")]
    info["search_domains"] = search
    return info


def _service_actions(name: str, info: dict, disabled: bool) -> list:
    if disabled:
        return ["enable"]
    acts = ["set_dhcp", "set_manual", "set_dns"]
    if name == "Wi-Fi" or "Wi-Fi" in name or "WiFi" in name:
        acts += ["wifi_power_on", "wifi_power_off"]
    return acts


def _write_outcome(rc, out, err, timeout: int, ok_text: str, ok_key: str,
                   **ok_params) -> tuple[str, dict]:
    """``(message, key fields)`` for a networksetup write.

    ``sh`` reports a timeout as the bare word "timeout", which the Network page
    toasted as is.  networksetup is killed at the deadline, possibly after
    configd committed the change, so the text says it may have landed.

    The key fields (``message_key`` / ``params``) are present only when the text
    is ours: the tool's own output, when it printed any, has nothing to translate.
    """
    if _as_rc(rc) == -1 and _as_text(err).strip() == "timeout" and not _as_text(out).strip():
        return (f"networksetup timed out after {timeout}s; the change may have been "
                "applied, refresh to see the current state",
                message_keys("timed_out", timeout=timeout))
    said = out or err
    if said:
        return said, {}
    if _as_rc(rc) == 0:
        return ok_text, message_keys(ok_key, **ok_params)
    return f"exit {rc}", message_keys("exit_code", code=rc)


def _write_result(rc, out, err, timeout: int, ok_text: str, ok_key: str,
                  **ok_params) -> dict:
    """``{"message": ..., "message_key": ..., "params": ...}`` of a write."""
    message, keys = _write_outcome(rc, out, err, timeout, ok_text, ok_key, **ok_params)
    return {"message": message, **keys}


def set_service_dhcp(service: str) -> dict:
    service = _validate_service(service)
    rc, out, err = _sh([NS, "-setdhcp", service], timeout=15)
    _raise_if_networksetup_vanished(rc, out, err)
    _bust()
    return {"ok": rc == 0, **_write_result(rc, out, err, 15, "Switched to DHCP", "dhcp_set")}


def set_service_manual(service: str, ip: str, subnet: str, router: str = "") -> dict:
    service = _validate_service(service)
    if not _valid_ip(ip) or not _valid_ip(subnet):
        raise api_error("network.invalid_ip")
    if router and not _valid_ip(router):
        raise api_error("network.invalid_router")
    args = [NS, "-setmanual", service, ip, subnet]
    if router:
        args.append(router)
    else:
        # networksetup requires router for setmanual on some versions — use 0.0.0.0
        args.append(router or "0.0.0.0")
    rc, out, err = _sh(args, timeout=15)
    _raise_if_networksetup_vanished(rc, out, err)
    _bust()
    return {"ok": rc == 0, **_write_result(rc, out, err, 15, "Static IP configured", "static_set")}


def _valid_dns_server(value: str) -> bool:
    """True for a DNS server that networksetup will read as an address.

    Each server occupies its own argv slot, so a value beginning with ``-`` is
    parsed as an option instead.  The previous fallback class
    ``^[a-zA-Z0-9.-]+$`` matched ``-getinfo`` for exactly that reason.
    """
    return _valid_ip(value) or cli_args.is_safe_hostname(value)


def set_service_dns(service: str, servers: list[str] | None = None) -> dict:
    service = _validate_service(service)
    servers = [s.strip() for s in (servers or []) if s and s.strip()]
    if not servers:
        rc, out, err = _sh([NS, "-setdnsservers", service, "Empty"], timeout=10)
    else:
        for s in servers:
            if not _valid_dns_server(s):
                raise api_error("network.invalid_dns", server=s)
        rc, out, err = _sh([NS, "-setdnsservers", service, *servers], timeout=10)
    _raise_if_networksetup_vanished(rc, out, err)
    _bust()
    return {"ok": rc == 0, **_write_result(rc, out, err, 10, "DNS updated", "dns_updated")}


def _wifi_devices() -> list[str]:
    devices = []
    # ``_rows`` + ``_mapping_get`` + ``_as_text``: a poisoned ``hardware_ports()``
    # listing or a row whose stored port/device is a bomb, liar or surrogate
    # used to raise out of this reader — a raw 500 on POST /wifi/{state} and
    # (through ``wifi_power_status``) the failover routes.
    for port in _rows(hardware_ports()):
        if not _isinst(port, dict):
            continue
        label = _as_text(_mapping_get(port, "port"))
        device = _as_text(_mapping_get(port, "device"))
        if device and re.search(r"wi-?fi|airport|无线", label, re.I):  # cjk-input: networksetup port names are localized
            devices.append(device)
    return devices


def wifi_power_status() -> dict:
    devices = _wifi_devices()
    if not devices:
        return {"ok": False, "on": None, "device": None, "message": "No Wi-Fi adapter found",
                **message_keys("no_wifi")}
    device = devices[0]
    # configd's dynamic store holds the field networksetup prints; reading it
    # in-process saves a spawn on every failover tick.  None means "could not
    # tell", and networksetup answers as before.
    native = wifi_native.airport_power(device)
    if native is not None:
        return {
            "ok": True,
            "on": native,
            "device": device,
            "message": f"Wi-Fi Power ({device}): {'On' if native else 'Off'}",
            **message_keys("wifi_power_on" if native else "wifi_power_off", device=device),
        }
    rc, out, err = _sh([NS, "-getairportpower", device], timeout=8)
    if rc != 0:
        rc, out, err = _sh(["/usr/bin/sudo", "-n", NS, "-getairportpower", device], timeout=8)
    message = out or err or ""
    match = re.search(r":\s*(On|Off)\s*$", message, re.I)
    return {
        "ok": rc == 0 and bool(match),
        "on": match.group(1).lower() == "on" if match else None,
        "device": device,
        "message": message or f"exit {rc}",
        **({} if message else message_keys("exit_code", code=rc)),
    }


def set_wifi_power(on: bool) -> dict:
    arg = "on" if on else "off"
    devices = _wifi_devices()
    if not devices:
        if not hardware_ports() and _networksetup_missing():
            # A vanished networksetup empties the hardware-port listing, so
            # POST /wifi/{state} used to answer 200 "No Wi-Fi adapter found"
            # — blaming the adapter for a missing host tool.  Same rule as
            # its dhcp/manual/dns/enabled/order siblings: the disk is probed
            # on the empty-listing failure path only, and a listing that
            # names ports (just no Wi-Fi one) keeps the honest answer.
            raise api_error("network.networksetup_missing")
        return {"ok": False, "on": None, "device": None, "message": "No Wi-Fi adapter found",
                **message_keys("no_wifi")}
    device = devices[0]
    rc, out, err = _sh([NS, "-setairportpower", device, arg], timeout=10)
    if rc != 0:
        # Before the sudo fallback (the flush-dns rule): a networksetup
        # that vanished after the hardware listing named a Wi-Fi port must
        # not be re-spawned under sudo, and the 200 ok:false "not found"
        # answer read like the radio toggle failed for an unknown reason.
        _raise_if_networksetup_vanished(rc, out, err)
        rc, out, err = _sh(
            ["/usr/bin/sudo", "-n", NS, "-setairportpower", device, arg], timeout=10
        )
    _bust()
    return {
        "ok": rc == 0,
        "on": on if rc == 0 else None,
        "device": device,
        **_write_result(rc, out, err, 10, f"Wi-Fi {arg}", f"wifi_{arg}"),
    }


def set_service_enabled(service: str, enabled: bool) -> dict:
    """Enable/disable a networksetup service (does not delete it)."""
    service = _validate_service(service)
    rc, out, err = _sh(
        [NS, "-setnetworkserviceenabled", service, "on" if enabled else "off"],
        timeout=15,
    )
    _raise_if_networksetup_vanished(rc, out, err)
    _bust()
    return {
        "ok": rc == 0,
        **_write_result(
            rc, out, err, 15, f"{'Enabled' if enabled else 'Disabled'} {service}",
            "service_enabled" if enabled else "service_disabled", service=service,
        ),
    }


def set_service_order(services: list[str]) -> dict:
    """Reorder network services (first = preferred path for outbound)."""
    if not services or len(services) < 1:
        raise api_error("network.order_required")
    # validate all names
    current = network_services()
    if not current and _networksetup_missing():
        # An empty listing with the binary confirmed absent used to blame the
        # first requested name with the 400 ``network.unknown_service``; the
        # profile route's twin (switch_profile) already answers the coded 503.
        raise api_error("network.networksetup_missing")
    names = [s["name"] for s in current]
    cleaned = []
    for s in services:
        s = (s or "").strip()
        if not s:
            continue
        if s not in names:
            raise api_error("network.unknown_service", service=s)
        if s not in cleaned:
            cleaned.append(s)
    # append any missing so ordernetworkservices has full set
    for n in names:
        if n not in cleaned:
            cleaned.append(n)
    rc, out, err = _sh([NS, "-ordernetworkservices", *cleaned], timeout=20)
    _raise_if_networksetup_vanished(rc, out, err)
    _bust()
    return {
        "ok": rc == 0,
        "order": cleaned,
        **_write_result(rc, out, err, 20, "Service order updated", "order_updated"),
    }


def _cli_gone(path: str) -> bool:
    """Fresh disk probe: True only for a confirmed-absent binary at *path*.

    Run on a failure path only (the identity ``_scutil_missing`` / docker
    ``cli_on_disk`` rule — a successful spawn never pays the stat).  An
    unreadable parent directory (EIO/ESTALE on a dying mount) must not
    upgrade the failure to the coded 503, so a stat that raises reads as
    "still present".
    """
    try:
        return not Path(path).is_file()
    except (OSError, ValueError):
        return False


def _spawn_sentinel(rc, out: str, err: str) -> bool:
    """True when ``(rc, out, err)`` is ``sh``'s FileNotFoundError sentinel.

    ``run_capped``/``sh`` collapse every failed spawn of a missing binary
    into exactly ``(-1, "", "not found")`` — never a real CLI exit.  A
    genuine run whose output merely reads "not found" is disambiguated by
    the :func:`_cli_gone` disk confirm every caller pairs with this check.
    """
    return rc == -1 and (err or out or "").strip() == "not found"


def _networksetup_missing() -> bool:
    """Whether an empty service listing means networksetup itself is gone.

    An empty ``network_services()`` flattens two very different failures: a
    vanished ``/usr/sbin/networksetup`` (``sh`` answers its spawn sentinel and
    the parser returns ``[]``) and a readable-but-empty listing.  The disk is
    probed *on this failure path only* (the identity ``_scutil_missing`` /
    docker ``cli_on_disk`` rule — a successful listing never pays the stat) so
    the tool-absent case can answer the coded 503 its siblings do instead of a
    500 that blames the server — or, on the per-service mutation routes, a
    404 that blames the caller's service name.
    """
    return _cli_gone(NS)


def _ifconfig_missing() -> bool:
    """The ``_networksetup_missing`` twin for the alias routes' ifconfig.

    A vanished ``/sbin/ifconfig`` empties ``interfaces()`` the same way, so
    POST alias/add and alias/remove used to answer the coded 404
    ``network.device_not_found`` — "no such interface: en0" for a missing
    host tool.  Same rule: the disk is probed on the empty-listing failure
    path only, and only a confirmed-absent binary answers the coded 503.
    """
    return _cli_gone(IFCONFIG)


def _raise_if_networksetup_vanished(rc, out: str, err: str) -> None:
    """The mutation-*spawn* twin of the empty-listing probes above.

    a11y4–a11y8 sealed the listing side: an empty service/hardware listing
    with networksetup confirmed absent answers the coded 503 instead of a
    404/200 lie.  But the binary can also vanish *after* the listing
    validated the name — the listings are cached for 6s — and the mutation
    spawn itself then answered ``sh``'s sentinel: POST dhcp/manual/dns/
    enabled/order and wifi/{state} all returned 200
    ``{"ok": false, "message": "not found"}``, which reads like the
    *configuration change* failed for an unknown reason.  Same rule as
    everywhere else: the disk probe runs on the spawn-sentinel failure
    path only, and a present-but-failing networksetup (a genuine nonzero
    exit, even one whose output says "not found") keeps its honest answer.
    """
    if _spawn_sentinel(rc, out, err) and _networksetup_missing():
        raise api_error("network.networksetup_missing")


def _raise_if_ifconfig_vanished(rc, out: str, err: str) -> None:
    """The same mutation-spawn rule for the alias routes' ifconfig.

    POST alias/add and alias/remove validate the device against the cached
    ``interfaces()`` listing, so an ifconfig that vanished inside the TTL
    still reached the spawn — 200 ``{"ok": false, "message": "not found"}``
    (plus a "run manually: sudo ifconfig …" hint for a binary that is not
    there to run).  Callers check *before* their sudo fallback, the
    flush-dns precedent: nothing re-spawns over a confirmed-gone binary.
    """
    if _spawn_sentinel(rc, out, err) and _ifconfig_missing():
        raise api_error("network.ifconfig_missing")


def switch_profile(profile: str) -> dict:
    """Quick switch: wifi | ethernet (wired preferred) | ethernet_only | wifi_only."""
    profile = (profile or "").strip().lower()
    svcs = network_services()
    if not svcs:
        if _networksetup_missing():
            # A vanished networksetup used to answer the services_unreadable
            # 500 — the panel toasted a server fault for a missing host tool.
            raise api_error("network.networksetup_missing")
        raise api_error("network.services_unreadable")

    def is_wifi(s: dict) -> bool:
        n = " ".join(v for v in (s.get("name"), s.get("hardware_port")) if _isinst(v, str) and v)
        return bool(re.search(r"wi-?fi|airport|无线", n, re.I))  # cjk-input: networksetup port names are localized

    def is_ethernet(s: dict) -> bool:
        if is_wifi(s):
            return False
        d = s.get("device") if _isinst(s.get("device"), str) else ""
        n = " ".join(v for v in (s.get("name"), s.get("hardware_port")) if _isinst(v, str) and v)
        if d.startswith("en") and d != "en0":
            # en0 often Wi-Fi on MacBooks; other en* often dongles
            return True
        if re.search(r"ethernet|lan|usb.*lan|thunderbolt.*ethernet|有线", n, re.I):  # cjk-input: networksetup port names are localized
            return True
        # Thunderbolt Bridge usually not primary LAN
        if "bridge" in d or re.search(r"bridge", n, re.I):
            return False
        return False

    def is_junk(s: dict) -> bool:
        n = s.get("name") if _isinst(s.get("name"), str) else ""
        d = (s.get("device") if _isinst(s.get("device"), str) else "").lower()
        if "modem" in d or "Monitor" in n or "iPhone" in n:
            return True
        return False

    wifi = [s for s in svcs if is_wifi(s) and not is_junk(s)]
    eth = [s for s in svcs if is_ethernet(s) and not is_junk(s)]
    other = [s for s in svcs if s not in wifi and s not in eth]

    logs = []
    steps: list[dict] = []
    order_names: list[str] = []

    def record(label: str, result: dict, *, critical: bool = True,
               label_key: str = "", **label_params) -> None:
        # ``step_key`` names the label, ``message_key`` the result's own text;
        # both share one ``params`` (label params: ``name``; results use other
        # names), so the SPA can rebuild the "label: message; ..." line.
        step = {"step": label, "critical": critical, **result}
        if label_key:
            step["step_key"] = "netmsg." + label_key
            merged = {k: str(v) for k, v in label_params.items()}
            merged.update(result.get("params") or {})
            step["params"] = merged
        steps.append(step)
        logs.append(f"{label}: {result.get('message') or ''}".rstrip())

    def _disable_unless_stranded(labels: list[str], services: list[dict]) -> None:
        """Disable the other link only once every step bringing the kept one up worked.

        The *_only profiles used to disable first and report later: a failed
        enable (or, for wifi_only, a radio that would not power on) left the
        Mac with no enabled link at all, this panel unreachable with it.
        """
        if any(step.get("ok") is False and step.get("critical", True) for step in steps):
            for label, service in zip(labels, services):
                record(label, {
                    "ok": False,
                    "message": "skipped: the link this profile keeps did not come up",
                    **message_keys("skipped_link"),
                }, label_key="step_disable", name=service["name"])
            return
        for label, service in zip(labels, services):
            record(label, set_service_enabled(service["name"], False),
                   label_key="step_disable", name=service["name"])

    missing_kind = None
    if profile in ("ethernet", "wired", "lan", "ethernet_only", "wired_only") and not eth:
        missing_kind = "wired"
    elif profile in ("wifi", "wireless", "wifi_only") and not wifi:
        missing_kind = "Wi-Fi"
    if missing_kind:
        return {
            "ok": False,
            "profile": profile,
            "order": [],
            "ethernet_services": [s["name"] for s in eth],
            "wifi_services": [s["name"] for s in wifi],
            "steps": [],
            "alias_rebind": None,
            "message": f"No usable {missing_kind} network service found; network configuration unchanged",
            **(message_keys("no_usable_wired") if missing_kind == "wired"
               else message_keys("no_usable_wifi")),
        }

    if profile in ("ethernet", "wired", "lan"):
        # Prefer wired, keep Wi-Fi as fallback.
        order_names = [s["name"] for s in eth] + [s["name"] for s in wifi] + [s["name"] for s in other]
        for s in eth:
            record(f"enable {s['name']}", set_service_enabled(s["name"], True),
                   label_key="step_enable", name=s["name"])
    elif profile in ("ethernet_only", "wired_only"):
        order_names = [s["name"] for s in eth] + [s["name"] for s in other] + [s["name"] for s in wifi]
        for s in eth:
            record(f"enable {s['name']}", set_service_enabled(s["name"], True),
                   label_key="step_enable", name=s["name"])
        _disable_unless_stranded([f"disable {s['name']}" for s in wifi], wifi)
    elif profile in ("wifi", "wireless"):
        order_names = [s["name"] for s in wifi] + [s["name"] for s in eth] + [s["name"] for s in other]
        for s in wifi:
            record(f"enable {s['name']}", set_service_enabled(s["name"], True),
                   label_key="step_enable", name=s["name"])
        record("enable Wi-Fi radio", set_wifi_power(True), critical=False,
               label_key="step_wifi_radio")
    elif profile == "wifi_only":
        order_names = [s["name"] for s in wifi] + [s["name"] for s in other] + [s["name"] for s in eth]
        for s in wifi:
            record(f"enable {s['name']}", set_service_enabled(s["name"], True),
                   label_key="step_enable", name=s["name"])
        # Critical here, and before Ethernet goes away: Wi-Fi is the only link
        # this profile keeps, so a radio that stays off strands the host.
        record("enable Wi-Fi radio", set_wifi_power(True), label_key="step_wifi_radio")
        _disable_unless_stranded([f"disable {s['name']}" for s in eth], eth)
    else:
        raise api_error("network.bad_profile")

    ord_r = set_service_order(order_names)
    record("set service order", ord_r, label_key="step_order")
    _bust()

    # After path change, rebind managed IP aliases onto the new preferred NIC.
    try:
        time.sleep(1.5)  # allow link/DHCP to settle slightly
        alias_r = ensure_aliases_on_preferred(force=True)
    except _CONTROL_FLOW:
        raise
    except BaseException as e:
        # exc_detail, not str(): the rebind can now raise the coded
        # network.ifconfig_missing HTTPException (ifconfig vanished after
        # the service listing succeeded), and str() on that renders the
        # detail dict's Python repr into this non-critical step's message.
        alias_r = {"ok": False, "message": exc_detail(e)}
    record("rebind aliases", alias_r, critical=False, label_key="step_rebind")

    return {
        "ok": all(
            step.get("ok") is not False
            for step in steps
            if step.get("critical", True)
        ),
        "profile": profile,
        "order": order_names,
        "ethernet_services": [s["name"] for s in eth],
        "wifi_services": [s["name"] for s in wifi],
        "steps": steps,
        "alias_rebind": alias_r,
        "message": "; ".join(x for x in logs if x),
        "hint": "Plug in the Ethernet cable when preferring wired; if the adapter is not detected, run networksetup -detectnewhardware first",
    }


def interface_addresses() -> list:
    """All IPv4 addresses per interface, mark primary vs alias (host netmask or secondary).

    ``_rows`` / ``_mapping_get`` / ``_as_text`` throughout: a poisoned
    ``interfaces()`` listing or a row whose stored ip / broadcast is a bomb,
    surrogate or over-cap int used to raise out of the loop — or ride raw into
    the JSON render of GET /api/system/network/addresses and the alias-auto
    status page.  Each unrenderable field costs its own value, never the read.
    """
    out = []
    for iface in _rows(interfaces()):
        if not _isinst(iface, dict):
            continue
        addrs = []
        ipv4s = [x for x in _rows(_mapping_get(iface, "ipv4")) if _isinst(x, dict)]
        for idx, a in enumerate(ipv4s):
            mask = _as_text(_mapping_get(a, "netmask"))
            first_mask = _as_text(_mapping_get(ipv4s[0], "netmask")) if idx > 0 else ""
            # /32 or 255.255.255.255 typically alias; first non-/32 is primary-ish
            is_alias = mask in ("255.255.255.255", "0xffffffff", "0xFFFFFFFF") or (
                idx > 0 and mask == first_mask
            )
            # if first is /32 and second is normal, still treat /32 as alias
            if mask in ("255.255.255.255", "0xffffffff", "0xFFFFFFFF"):
                is_alias = True
            if idx == 0 and mask not in ("255.255.255.255", "0xffffffff", "0xFFFFFFFF"):
                is_alias = False
            addrs.append({
                "ip": _as_text(_mapping_get(a, "ip")),
                "netmask": mask,
                "broadcast": _as_text(_mapping_get(a, "broadcast")),
                "alias": is_alias or (idx > 0),
                "primary": idx == 0 and not (mask in ("255.255.255.255", "0xffffffff")),
            })
        # fix primary flag: prefer non-alias
        for a in addrs:
            if not a["alias"]:
                a["primary"] = True
                break
        name = _as_text(_mapping_get(iface, "name"))
        if not name:
            continue
        out.append({
            "device": name,
            "up": _truthy(_mapping_get(iface, "up")),
            "mac": _as_text(_mapping_get(iface, "mac")) or None,
            "status": _as_text(_mapping_get(iface, "status")) or None,
            "addresses": addrs,
        })
    return out


def add_ip_alias(device: str, ip: str, netmask: str = "255.255.255.255") -> dict:
    """Add secondary IPv4 on interface (ifconfig alias). Good for binding .204 on en0."""
    device = _validate_device(device)
    if not _valid_ip(ip):
        raise api_error("network.invalid_ip")
    if not _valid_ip(netmask):
        raise api_error("network.invalid_netmask")
    # try without sudo first
    rc, out, err = _sh([IFCONFIG, device, "alias", ip, "netmask", netmask], timeout=10)
    if rc != 0:
        _raise_if_ifconfig_vanished(rc, out, err)
        rc, out, err = _sh(
            ["/usr/bin/sudo", "-n", IFCONFIG, device, "alias", ip, "netmask", netmask],
            timeout=10,
        )
    _bust()
    msg = out or err
    if rc != 0 and ("password" in (msg or "").lower() or "sudo" in (msg or "").lower()):
        msg = (msg or "") + " · requires passwordless sudo for ifconfig; or run manually in a terminal: sudo ifconfig " \
            f"{device} alias {ip} netmask {netmask}"
    return {
        "ok": rc == 0, "device": device, "ip": ip, "netmask": netmask,
        "message": msg or ("Alias added" if rc == 0 else f"exit {rc}"),
        **({} if msg else message_keys("alias_added") if rc == 0 else message_keys("exit_code", code=rc)),
    }


def remove_ip_alias(device: str, ip: str) -> dict:
    device = _validate_device(device)
    if not _valid_ip(ip):
        raise api_error("network.invalid_ip")
    rc, out, err = _sh([IFCONFIG, device, "-alias", ip], timeout=10)
    if rc != 0:
        _raise_if_ifconfig_vanished(rc, out, err)
        rc, out, err = _sh(["/usr/bin/sudo", "-n", IFCONFIG, device, "-alias", ip], timeout=10)
    _bust()
    msg = out or err
    if rc != 0:
        msg = (msg or "") + f" · run manually: sudo ifconfig {device} -alias {ip}"
    return {
        "ok": rc == 0, "device": device, "ip": ip,
        "message": msg or ("Alias removed" if rc == 0 else f"exit {rc}"),
        **({} if msg else message_keys("alias_removed") if rc == 0 else message_keys("exit_code", code=rc)),
    }


# ---------- Auto-bind managed IP aliases to preferred active NIC ----------

_alias_thread = None
_alias_stop = None
_alias_lock = threading.RLock()
_failover_lock = threading.Lock()
_failover_state = {
    "mode": "starting",
    "wired_failures": 0,
    "wired_successes": 0,
    "last_action": None,
    "last_action_at": None,
    "last_check_at": None,
    "last_result": None,
}


def _coerce_int(value, default: int) -> int:
    """``int(value)``, or *default* when the value does not parse.

    services.yaml is hand-editable, and both settings readers below run at
    the *head* of the autobind loop: a bare ``int("abc")`` there raised out
    of the loop body and silently killed the worker thread until the next
    panel restart.  A bad value now degrades to the default instead.
    """
    try:
        coerced = int(value)
    except _CONTROL_FLOW:
        raise
    except BaseException:
        # YAML ``.inf`` / ``.nan``: ``int(inf)`` is OverflowError, not ValueError,
        # and both settings readers sit on GET /api/system/network.  Broader
        # than the (TypeError, ValueError, OverflowError) net it replaces:
        # ``int()`` reflects into the stored value's own ``__int__`` /
        # ``__index__`` / ``__trunc__``, and a leftover bomb there raised
        # straight past the tuple and 500'd the same GETs.
        return default
    try:
        str(coerced)
    except ValueError:
        # YAML hex/octal ints skip CPython's str->int digit cap (base 16/8 are
        # exempt), so ``interval: 0x<4300+ digits>`` parsed fine and the number
        # then blew up ``json.dumps`` on GET /api/system/network — the encoder
        # renders ints through the same capped int->str conversion.
        return default
    return coerced


def _alias_settings() -> dict:
    from hub.config import settings_section

    s = settings_section("ip_aliases")
    # ``_pick`` / unbound base views throughout: ``settings_section`` launders
    # the *section* to an exact dict, but the nested values are whatever an
    # in-process caller last stored, and a subclass ``__bool__`` /
    # ``replace`` / ``__iter__`` bomb there used to raise out of this reader
    # and 500 GET /api/system/network/alias/auto, the alias PUT/run routes
    # and the autobind loop at once.
    # No truth test on ``ips`` at all: the ``or []`` this replaces only
    # existed to turn None into [], which the isinstance ladder already does
    # — and it ran a list-subclass ``__bool__`` bomb whose real elements the
    # unbound iteration below can still read.
    #
    # ``_isinst`` + the trys around the unbound base calls: a ``__class__``
    # bomb raised out of the bare isinstance ladder, and a lying
    # ``__class__`` (claims str/list, is neither) TypeErrored ``str.split``
    # / ``list.__iter__`` — raw 500s on GET /api/system/network/alias/auto,
    # PUT/POST alias/auto and the autobind loop's settings read.
    # ``_mapping_get``, not ``s.get(...)``: ``settings_section`` hands back a
    # shallow ``dict(raw)`` copy, so a *hash-shadowing* leftover key (same
    # hash as "ips"/"netmask"/…, raising ``__eq__``) survives the copy and
    # detonated the bound ``.get`` lookup here — a raw 500 on GET
    # /api/system/network/alias/auto and the alias run/PUT routes (the
    # host10/config rule).
    ips = _mapping_get(s, "ips")
    if _isinst(ips, str):
        try:
            ips = str.split(str.replace(ips, ",", " "))
        except _CONTROL_FLOW:
            raise
        except BaseException:
            ips = []
    elif not _isinst(ips, list):
        ips = []
    try:
        rows = list.__iter__(ips)
    except _CONTROL_FLOW:
        raise
    except BaseException:
        rows = iter(())
    # sanitize
    clean = []
    for ip in rows:
        # `_as_text` is the str() probe: a YAML hex/octal int past CPython's
        # 4300-digit cap raises ValueError from bare ``str(ip)`` and used to
        # 500 GET /api/system/network/alias/auto (and silently skip every
        # autobind pass).  Bytes (`!!binary`) decode instead of becoming
        # "b'…'" junk, and lone surrogates are scrubbed the same way.
        text = _as_text(ip).strip()
        if _valid_ip(text):
            clean.append(text)
    # `_valid_ip` accepts bytes, so a YAML ``!!binary`` netmask used to ride
    # through here *as bytes* and TypeError the JSON encoder on the same GETs.
    netmask = _as_text(_mapping_get(s, "netmask")).strip()
    if not _valid_ip(netmask):
        netmask = "255.255.255.255"
    return {
        "auto_bind": _truthy(_mapping_get(s, "auto_bind", True)),
        "ips": clean,
        "netmask": netmask,
        "interval": _coerce_int(_pick(_mapping_get(s, "interval"), 60), 60),
        "prefer_wired": _truthy(_mapping_get(s, "prefer_wired", True)),
    }


def _failover_settings() -> dict:
    from hub.config import settings_section

    settings = settings_section("network_failover")
    # Same nested-bomb rule as ``_alias_settings`` — plus ``_mapping_get`` for
    # the hash-shadowing key: these truth tests used to 500 GET
    # /api/system/network/failover and POST /failover/run.
    return {
        "enabled": _truthy(_mapping_get(settings, "enabled", False)),
        "power_save_wifi": _truthy(_mapping_get(settings, "power_save_wifi", True)),
        "interval": max(10, min(300, _coerce_int(_pick(_mapping_get(settings, "interval"), 15), 15))),
        "fail_threshold": max(1, min(10, _coerce_int(_pick(_mapping_get(settings, "fail_threshold"), 2), 2))),
        "recover_threshold": max(1, min(10, _coerce_int(_pick(_mapping_get(settings, "recover_threshold"), 2), 2))),
        "probe_timeout_ms": max(500, min(5000, _coerce_int(_pick(_mapping_get(settings, "probe_timeout_ms"), 1200), 1200))),
    }


def _iface_by_name(name: str) -> dict | None:
    # ``_rows`` + ``_mapping_get`` + ``_as_text`` compare: a poisoned
    # ``interfaces()`` listing (iter bomb / lying list) or a row whose stored
    # name ``__eq__`` bombs used to raise out of the bare ``i.get("name") ==
    # name`` loop that GET failover and the alias routes lean on.
    for i in _rows(interfaces()):
        if _isinst(i, dict) and _as_text(_mapping_get(i, "name")) == name:
            return i
    return None


def _iface_usable(iface: dict | None) -> bool:
    if not _isinst(iface, dict):
        return False
    if not _truthy(_mapping_get(iface, "up")):
        return False
    # ``_as_text`` launders a bomb/liar status to an exact str; ``.lower`` is
    # then a plain-str call.  ``_truthy``/``_mapping_get`` above kill the
    # ``iface.get("up")`` bool bomb and the dict-subclass ``.get`` bomb.
    st = _as_text(_mapping_get(iface, "status")).lower()
    if st in ("inactive", "not present"):
        return False
    # need at least one IPv4 (primary or already has connectivity)
    ipv4 = _rows(_mapping_get(iface, "ipv4"))
    if not ipv4:
        return False
    return True


def _is_junk_service(s: dict) -> bool:
    parts = []
    for key in ("name", "hardware_port", "port"):
        value = _mapping_get(s, key)
        # Only real strings, like the original ``_isinst(v, str) and v``;
        # ``_as_text`` then scrubs a str-subclass bomb / surrogate to text.
        if _isinst(value, str):
            text = _as_text(value)
            if text:
                parts.append(text)
    n = " ".join(parts)
    d = _as_text(_mapping_get(s, "device")).lower()
    if re.search(r"modem|monitor|iphone|ipad|apple.?watch|thunderbolt bridge", n, re.I):
        return True
    if "modem" in d or d.startswith("bridge"):
        return True
    return False


def preferred_active_device() -> dict | None:
    """Pick the highest-priority networkservice that is enabled + interface usable.

    Priority = system Network Service Order (first = preferred outbound path).
    """
    try:
        svcs = _network_service_order_entries()
    except _CONTROL_FLOW:
        raise
    except BaseException:
        svcs = []
    # ``_rows`` + ``_mapping_get`` + ``_as_text`` throughout: a poisoned
    # ``interfaces()`` / order listing (iter bomb / lying list), a row that is
    # a dict *subclass* with a bombing ``.get`` or a lying ``__class__``, an
    # unhashable / hash-shadowing / ``__eq__``-bomb device name, and a
    # bomb/surrogate/over-cap field all used to raise straight out of this
    # collector — a raw 500 on GET /api/system/network/alias/auto, POST
    # alias/auto/run and the failover routes that all read it.  Every field
    # that reaches the response JSON is laundered so an unrenderable leftover
    # costs its own value, never the whole route.
    iface_map = {}
    for iface in _rows(interfaces()):
        if not _isinst(iface, dict):
            continue
        name = _as_text(_mapping_get(iface, "name"))
        if name:
            iface_map[name] = iface
    candidates = []
    for order, s in enumerate(_rows(svcs)):
        if not _isinst(s, dict):
            continue
        if _truthy(_mapping_get(s, "disabled")):
            continue
        if _is_junk_service(s):
            continue
        device = _as_text(_mapping_get(s, "device")).strip()
        if not device:
            continue
        iface = iface_map.get(device)
        if not _iface_usable(iface):
            continue
        # prefer interfaces with a non-/32 primary address
        primary_ip = None
        ipv4 = _rows(_mapping_get(iface, "ipv4"))
        for a in ipv4:
            if not _isinst(a, dict):
                continue
            mask = _as_text(_mapping_get(a, "netmask"))
            dotted = _hex_netmask_to_dotted(mask)
            if dotted not in ("255.255.255.255",) and mask.lower() not in ("0xffffffff",):
                primary_ip = _as_text(_mapping_get(a, "ip"))
                break
        if not primary_ip and ipv4 and _isinst(ipv4[0], dict):
            primary_ip = _as_text(_mapping_get(ipv4[0], "ip"))
        candidates.append({
            "order": order,
            "service": _as_text(_mapping_get(s, "name")),
            "device": device,
            "primary_ip": primary_ip,
            "hardware_port": _as_text(_mapping_get(s, "port")),
            "status": _as_text(_mapping_get(iface, "status")),
            "up": _truthy(_mapping_get(iface, "up")),
        })
    if not candidates:
        return None
    # already in service order; first is best
    return candidates[0]


def find_ip_locations(ip: str, addresses: list | None = None) -> list[dict]:
    """Where an IPv4 currently appears (device + alias flag).

    ``addresses`` lets a caller checking several IPs read the interface table once
    and share it: the table is the same for every IP, but this used to re-read it
    per IP and then discard every row that did not match.
    """
    found = []
    for iface in _rows(addresses if addresses is not None else interface_addresses()):
        if not _isinst(iface, dict):
            continue
        for a in _rows(_mapping_get(iface, "addresses")):
            if not _isinst(a, dict):
                continue
            # ``_as_text`` on both sides, not ``a.get("ip") == ip``: a stored
            # ip whose ``__eq__`` bombs (or a surrogate/over-cap ip that would
            # 500 the JSON render) used to raise out of this compare / into the
            # locations the alias routes echo back.
            if _as_text(_mapping_get(a, "ip")) == ip:
                found.append({
                    "device": _as_text(_mapping_get(iface, "device")),
                    "alias": _truthy(_mapping_get(a, "alias")),
                    "netmask": _as_text(_mapping_get(a, "netmask")),
                    "up": _truthy(_mapping_get(iface, "up")),
                })
    return found


def _route_get(ip) -> tuple:
    """``route -n get <ip>``'s answer, or on the loop its last one.

    The alias pass asks this for every managed IP on every pass, and the
    answer only changes when the kernel's route entry for the address does.
    On the loop's thread the last answer is kept while
    :func:`route_native.route_fingerprint` holds: the route's flags,
    interface, gateway and addresses from one RTM_GET message, the same one
    ``route`` sends (0.1 ms instead of a spawn).  The fingerprint is taken
    before the spawn, a failed lookup is never kept, and the entry shares the
    static listings' store, so :func:`_bust` drops it after every alias change
    the panel makes.  Requests neither reuse nor store.
    """
    fingerprint = None
    key = f"route:{ip}" if type(ip) is str else None
    if key is not None and getattr(_loop_local, "reuse", False):
        fingerprint = route_native.route_fingerprint(ip)
        if fingerprint is not None:
            with _static_lock:
                hit = _static_store.get(key)
            if (
                hit is not None
                and hit[0] == fingerprint
                and time.monotonic() - hit[2] < _STATIC_REUSE_MAX
            ):
                return 0, hit[1], ""
    rc, out, err = _sh([ROUTE, "-n", "get", ip], timeout=5)
    if fingerprint is not None and type(rc) is int and rc == 0 and type(out) is str and out:
        with _static_lock:
            _static_store[key] = (fingerprint, out, time.monotonic())
    return rc, out, err


def _alias_local_route(ip: str) -> dict:
    """Return whether macOS considers an alias a real local address."""
    rc, out, err = _route_get(ip)
    if _spawn_sentinel(rc, out, err) and _cli_gone(ROUTE):
        # A vanished /sbin/route made every lookup read "not found", so
        # POST /alias/auto/run tore the alias down and re-added it every
        # pass, then answered 200 "local route still broken" — churning the
        # alias and blaming the route for a missing host tool.  Same rule as
        # the networksetup/ifconfig probes: disk-confirmed on the spawn
        # sentinel failure path only, and a present-but-failing route keeps
        # the honest repair answer.  The status readers wrap this call
        # (alias_auto_status catches into the row; overview wraps in _safe),
        # so only the mutating routes surface the coded 503.
        raise api_error("network.route_missing")
    interface = ""
    flags = ""
    if rc == 0:
        for line in out.splitlines():
            if ":" not in line:
                continue
            key, value = line.split(":", 1)
            if key.strip() == "interface":
                interface = value.strip()
            elif key.strip() == "flags":
                flags = value.strip().strip("<>")
    flag_set = {part.strip().upper() for part in flags.split(",") if part.strip()}
    return {
        "ok": rc == 0 and interface == "lo0" and "LOCAL" in flag_set,
        "interface": interface,
        "flags": sorted(flag_set),
        "message": err or (out if rc != 0 else ""),
    }


def ensure_aliases_on_preferred(force: bool = False) -> dict:
    with _alias_lock:
        return _ensure_aliases_on_preferred(force=force)


def _ensure_aliases_on_preferred(force: bool = False) -> dict:
    """Ensure managed alias IPs live on the preferred active NIC.

    - If IP missing → add on preferred device
    - If IP on wrong device → add on preferred then remove from others
    - If already correct → no-op
    Never removes primary (non-alias) addresses.
    """
    conf = _alias_settings()
    preferred = preferred_active_device()
    result = {
        "ok": True,
        "auto_bind": conf["auto_bind"],
        "preferred": preferred,
        "managed_ips": conf["ips"],
        "actions": [],
        "errors": [],
        "skipped": False,
    }
    # Devices an add or remove ran on during this pass (see the end).
    changed: list[str] = []

    def add(device, ip, netmask):
        changed.append(device)
        return add_ip_alias(device, ip, netmask)

    def remove(device, ip):
        changed.append(device)
        return remove_ip_alias(device, ip)

    if not conf["auto_bind"] and not force:
        result["skipped"] = True
        result["message"] = "Auto-bind is disabled"
        result.update(message_keys("autobind_disabled"))
        return result
    if not conf["ips"]:
        result["message"] = "No managed IPs configured (settings.ip_aliases.ips)"
        result.update(message_keys("autobind_no_ips"))
        return result
    if not preferred:
        # "Check the Ethernet cable" is only honest while the listing tools
        # exist.  A vanished /sbin/ifconfig empties interfaces() and a
        # vanished networksetup empties the service order, and either way
        # POST /alias/auto/run used to answer 200 with this message —
        # blaming the cable for a missing host tool.  Both disk probes run
        # on this no-candidate failure path only (the a11y4
        # _validate_device/_validate_service rule).
        if not interfaces() and _ifconfig_missing():
            raise api_error("network.ifconfig_missing")
        if not _network_service_order_entries() and _networksetup_missing():
            raise api_error("network.networksetup_missing")
        result["ok"] = False
        result["message"] = "No usable preferred network (check the Ethernet cable / Wi-Fi)"
        result.update(message_keys("autobind_no_preferred"))
        return result

    target = preferred["device"]
    netmask = conf["netmask"]
    for ip in conf["ips"]:
        locs = find_ip_locations(ip)
        on_target = [L for L in locs if L["device"] == target]
        on_others = [L for L in locs if L["device"] != target]
        route_state = _alias_local_route(ip) if on_target else {"ok": False}
        if on_target and not on_others and not route_state.get("ok"):
            # A /32 may remain visible in ifconfig while macOS has lost its
            # LOCAL/lo0 route.  Recreate it so local sockets stop hitting a
            # rejected ARP route on the physical interface.
            removed = remove(target, ip)
            if not removed.get("ok"):
                result["ok"] = False
                result["errors"].append(removed.get("message") or f"failed to remove {ip} before recreating it")
                result["actions"].append({
                    "ip": ip, "status": "error", "device": target,
                    "message": removed.get("message") or "failed to remove the broken alias",
                })
                continue
            added = add(target, ip, netmask)
            repaired_route = _alias_local_route(ip) if added.get("ok") else {"ok": False}
            repaired = bool(added.get("ok") and repaired_route.get("ok"))
            result["actions"].append({
                "ip": ip,
                "status": "repaired" if repaired else "error",
                "device": target,
                "local_route": repaired_route,
                "message": "Local route rebuilt" if repaired else (added.get("message") or "local route still broken"),
            })
            if not repaired:
                result["ok"] = False
                result["errors"].append(added.get("message") or f"{ip}: local route repair failed")
            continue
        # already only on target
        if on_target and not on_others:
            result["actions"].append({
                "ip": ip, "status": "ok", "device": target,
                "local_route": route_state,
                "message": f"Already on preferred interface {target}; local route OK",
            })
            continue
        # add on target if missing
        if not on_target:
            r = add(target, ip, netmask)
            added_route = _alias_local_route(ip) if r.get("ok") else {"ok": False}
            result["actions"].append({
                "ip": ip, "status": "added" if r.get("ok") and added_route.get("ok") else "error",
                "device": target, "local_route": added_route, "message": r.get("message"),
            })
            if not r.get("ok") or not added_route.get("ok"):
                result["ok"] = False
                result["errors"].append(r.get("message") or f"failed to add {ip}@{target} or establish its local route")
                continue
        else:
            result["actions"].append({
                "ip": ip, "status": "present", "device": target,
                "message": f"Already present on preferred interface {target}",
            })
        # remove from other devices (aliases only)
        for L in on_others:
            if not L.get("alias"):
                result["actions"].append({
                    "ip": ip, "status": "keep_primary", "device": L["device"],
                    "message": f"primary address on {L['device']}; not removed",
                })
                continue
            r = remove(L["device"], ip)
            result["actions"].append({
                "ip": ip,
                "status": "moved" if r.get("ok") else "error",
                "from": L["device"],
                "to": target,
                "message": r.get("message") or f"removed from {L['device']}",
            })
            if not r.get("ok"):
                result["ok"] = False
                result["errors"].append(r.get("message") or f"failed to remove from {L['device']}")
        # Removing the old interface's copy can also remove macOS's shared
        # LOCAL route.  Verify once more after a move and repair in place.
        if on_others:
            final_route = _alias_local_route(ip)
            if not final_route.get("ok"):
                removed = remove(target, ip)
                added = add(target, ip, netmask) if removed.get("ok") else {"ok": False}
                final_route = _alias_local_route(ip) if added.get("ok") else {"ok": False}
                repaired = bool(added.get("ok") and final_route.get("ok"))
                result["actions"].append({
                    "ip": ip,
                    "status": "route_repaired" if repaired else "error",
                    "device": target,
                    "local_route": final_route,
                    "message": "Local route rebuilt after move" if repaired else "local route repair failed after move",
                })
                if not repaired:
                    result["ok"] = False
                    result["errors"].append(f"{ip}: local route repair failed after move")

    result["message"] = (
        f"Preferred interface {target} ({preferred.get('service')}) · "
        + ("done" if result["ok"] else "partially failed")
    )
    result.update(message_keys(
        "autobind_done" if result["ok"] else "autobind_partial",
        target=target, service=preferred.get("service"),
    ))
    # Only after a pass that changed something (add/remove already bust on
    # their own; this keeps the sweep after the last one).  The loop runs a
    # pass every ``ip_aliases.interval``, and almost every pass finds the
    # alias where it belongs: busting after those threw away the Network
    # page's caches and the loop's own static listings for nothing.
    if changed:
        _bust()
    return result


def alias_auto_status() -> dict:
    # Three independent opening reads. `_alias_settings` is config, the other two
    # each drive their own subprocesses, and none consumes another's output -- so
    # they were three waves of pure prologue before any per-IP work could start.
    #
    # The interface table answers "where does this IP live" for every configured IP
    # at once, so it is read once here rather than once per IP inside the loop.
    conf, preferred, addresses = fan_out(
        lambda probe: probe(),
        [_alias_settings, preferred_active_device, interface_addresses],
        max_workers=3,
    )

    def route(ip: str) -> dict:
        """Never raises: one bad route lookup should not drop the whole page."""
        try:
            return _alias_local_route(ip)
        except HTTPException as exc:
            # exc_detail, not str(): the lookup can now raise the coded
            # network.route_missing HTTPException, and str() on that renders
            # the detail dict's Python repr into this 200 status row.
            return {"ok": False, "reason": "route lookup failed: " + exc_detail(exc)}
        except _CONTROL_FLOW:
            raise
        except BaseException as exc:  # noqa: BLE001 - surfaced in the row
            return {"ok": False, "reason": "route lookup failed: " + _as_text(exc)}

    # `route -n get` is genuinely per IP, so those overlap; order follows the
    # configured list, which is what the page renders.
    routes = fan_out(route, conf["ips"])

    ips_state = []
    for ip, local_route in zip(conf["ips"], routes):
        locs = find_ip_locations(ip, addresses=addresses)
        ips_state.append({
            "ip": ip,
            "locations": locs,
            "local_route": local_route,
            "on_preferred": bool(
                preferred
                and any(L["device"] == preferred["device"] for L in locs)
                and local_route.get("ok")
            ),
            "missing": len(locs) == 0,
        })
    return {
        "config": conf,
        "preferred": preferred,
        "ips": ips_state,
    }


def _primary_ipv4_for_device(device: str, iface: dict | None = None) -> str | None:
    if not _isinst(iface, dict):
        iface = _iface_by_name(device)
    if not _isinst(iface, dict) or _as_text(_mapping_get(iface, "status")).lower() != "active":
        return None
    for address in _rows(_mapping_get(iface, "ipv4")):
        if not _isinst(address, dict):
            continue
        ip = _as_text(_mapping_get(address, "ip"))
        mask = _hex_netmask_to_dotted(_as_text(_mapping_get(address, "netmask")))
        if ip and not ip.startswith("169.254.") and mask != "255.255.255.255":
            return ip
    return None


def _wired_devices() -> list[dict]:
    """Discover physical LAN adapters; never assumes a fixed en-number."""
    devices = []
    # Same ``_rows`` / ``_mapping_get`` / ``_as_text`` laundering as
    # ``_wifi_devices``: a poisoned hardware-port row used to 500 POST
    # /failover/run before any probe ran, and ``{"device": device, ...}``
    # rides into the tick result JSON.
    for port in _rows(hardware_ports()):
        if not _isinst(port, dict):
            continue
        label = _as_text(_mapping_get(port, "port"))
        device = _as_text(_mapping_get(port, "device"))
        if not device:
            continue
        if re.search(r"wi-?fi|airport|无线|bridge", label, re.I):  # cjk-input: networksetup port names are localized
            continue
        if re.search(r"ethernet|\blan\b|10/100|usb.*network", label, re.I):
            devices.append({"device": device, "port": label})
    return devices


def _service_gateway_for_device(device: str) -> dict:
    # ``_rows`` + ``_mapping_get`` + ``_as_text``: a poisoned order listing or a
    # row whose stored device ``__eq__`` bombs used to raise out of the ``next``
    # generator on the failover probe path.
    entry = None
    for item in _rows(_network_service_order_entries()):
        if _isinst(item, dict) and _as_text(_mapping_get(item, "device")) == device:
            entry = item
            break
    if not entry:
        return {"service": None, "gateway": None}
    service_name = _as_text(_mapping_get(entry, "name"))
    rc, out, _ = _sh([NS, "-getinfo", service_name], timeout=8)
    gateway = None
    if rc == 0:
        match = re.search(r"^Router:\s*(\S+)", out, re.M | re.I)
        candidate = match.group(1) if match else ""
        if _valid_ip(candidate) and candidate != "0.0.0.0":
            gateway = candidate
    return {"service": service_name, "gateway": gateway}


def _probe_wired_device(
    device: str, timeout_ms: int, iface: dict | None = None, *, native: bool = False,
) -> dict:
    ip = _primary_ipv4_for_device(device, iface=iface)
    if not ip:
        return {"ok": False, "device": device, "ip": None, "gateway": None, "reason": "link or IPv4 not ready"}
    service = _service_gateway_for_device(device)
    gateway = service.get("gateway")
    if not gateway:
        return {
            "ok": False,
            "device": device,
            "ip": ip,
            "gateway": None,
            "service": service.get("service"),
            "reason": "the wired service has no valid gateway",
        }
    ms = _coerce_int(timeout_ms, 1200)
    if native and icmp_native.echo(ip, gateway, ms):
        # The alias/failover loop's once-a-minute check: the same echo
        # request ping would send, from the same source address, without the
        # spawn.  Only a reply counts; anything else asks ping below, so a
        # failed check keeps ping's own exit status and message.
        rc, out, err = 0, "", ""
    else:
        rc, out, err = _sh(
            [
                PING, "-c", "1", "-W", str(ms),
                "-S", ip, gateway,
            ],
            timeout=max(3, ms // 1000 + 2),
        )
    return {
        "ok": rc == 0,
        "device": device,
        "ip": ip,
        "gateway": gateway,
        "service": service.get("service"),
        "reason": "gateway reachable" if rc == 0 else (err or out or "gateway unreachable").strip(),
    }


def network_failover_tick(force: bool = False) -> dict:
    """Power-save Wi-Fi while wired is healthy; restore it after stable failure."""
    conf = _failover_settings()
    with _failover_lock:
        if not conf["enabled"]:
            result = {"ok": True, "enabled": False, "mode": "disabled", "action": None}
            _failover_state.update(mode="disabled", last_check_at=strftime_now("%Y-%m-%d %H:%M:%S"), last_result=result)
            return result

        wired = _wired_devices()
        if not wired and not hardware_ports() and _networksetup_missing():
            # An empty hardware-port listing with networksetup confirmed
            # absent is the tool gone, not a Mac without wired adapters —
            # POST /failover/run used to answer 200 ok:false with the nested
            # "No Wi-Fi adapter found" lie.  The background loop wraps this
            # tick in its own try, so the coded raise only reaches HTTP.
            raise api_error("network.networksetup_missing")
        # ``_rows`` + ``_mapping_get`` + ``_as_text``, not a bare comprehension:
        # a poisoned ``interfaces()`` listing or a row whose stored name bombs /
        # is unhashable used to 500 POST /failover/run before any probe ran.
        iface_map = {}
        for iface in _rows(interfaces()):
            if not _isinst(iface, dict):
                continue
            name = _as_text(_mapping_get(iface, "name"))
            if name:
                iface_map[name] = iface

        # Read here, on the calling thread: fan_out may run the probes on pool
        # threads, which never carry the loop's flag.  Passed only when set, so
        # every other caller makes the same call as before (tests replace the
        # probe with the old three-argument signature).
        native_kwargs = {"native": True} if getattr(_loop_local, "reuse", False) else {}

        def probe(item) -> dict:
            """Never raises: `fan_out` re-raises on iteration, and losing the whole
            batch here would read as "no wired link" and switch Wi-Fi back on."""
            device = item["device"]
            try:
                return _probe_wired_device(
                    device, conf["probe_timeout_ms"], iface=iface_map.get(device),
                    **native_kwargs,
                )
            except _CONTROL_FLOW:
                raise
            except BaseException as exc:  # noqa: BLE001 - reported, not swallowed
                # The label stays ASCII on purpose: the payload is the operating
                # system's own message ("no route to host"), which has no
                # translation, and hub/errors.py is for text we author.
                return {
                    "ok": False, "device": device, "ip": None, "gateway": None,
                    "reason": "probe failed: " + _as_text(exc),
                }

        # Every wired device is probed regardless -- the healthy pick below reads the
        # finished list -- so there is no short-circuit to preserve, and in series a
        # machine with two wired links waited out both ping timeouts on a poll that
        # runs on a timer.  `fan_out` keeps device order, so which link is chosen as
        # healthy stays deterministic rather than depending on which ping returned
        # first.
        probes = fan_out(probe, wired)
        healthy = next((probe_result for probe_result in probes if probe_result.get("ok")), None)
        if not healthy and wired and not iface_map and _ifconfig_missing():
            # networksetup still lists wired adapters, but every probe read
            # "link or IPv4 not ready" because a vanished ifconfig emptied
            # the interface table — blaming the link for a missing host
            # tool.  Disk-confirmed on the empty-table failure path only.
            raise api_error("network.ifconfig_missing")
        if (
            not healthy
            and any(
                _isinst(probe_result, dict)
                and probe_result.get("reason") == "not found"
                for probe_result in probes
            )
            and _cli_gone(PING)
        ):
            # A probe that reached the ping spawn and got ``sh``'s vanished
            # sentinel is not an unreachable gateway.  Before this raise, a
            # vanished /sbin/ping read every wired link as dead: the tick
            # switched the Wi-Fi radio ON and answered 200 mode wifi_backup
            # — mutating radio state over a missing host tool.  The raise
            # sits before the wifi read/action on purpose, and the
            # background loop's own try wraps the tick.
            raise api_error("network.ping_missing")
        wifi = wifi_power_status()
        action = None
        action_result = None

        wifi_preferred = False
        if healthy:
            _failover_state["wired_successes"] += 1
            _failover_state["wired_failures"] = 0
            threshold_met = force or _failover_state["wired_successes"] >= conf["recover_threshold"]
            if conf["power_save_wifi"] and wifi.get("on") is True and threshold_met:
                # Power-saving the radio is for a wired-preferred order.  When
                # the user put Wi-Fi first (the wifi / wifi_only profiles turn
                # it on and move it up), switching it off here silently undid
                # that choice on the next tick.
                wifi_preferred = _wifi_preferred(_as_text(wifi.get("device")))
                if not wifi_preferred:
                    action = "wifi_off"
                    action_result = set_wifi_power(False)
            mode = "wired"
        else:
            _failover_state["wired_failures"] += 1
            _failover_state["wired_successes"] = 0
            threshold_met = force or _failover_state["wired_failures"] >= conf["fail_threshold"]
            if wifi.get("on") is False and threshold_met:
                action = "wifi_on"
                action_result = set_wifi_power(True)
            mode = "wifi_backup" if wifi.get("on") is not False or action == "wifi_on" else "waiting_for_failover"

        if action:
            _failover_state["last_action"] = action
            _failover_state["last_action_at"] = strftime_now("%Y-%m-%d %H:%M:%S")
            if action_result and action_result.get("ok"):
                wifi = {**wifi, "on": action == "wifi_on"}
        result = {
            "ok": bool(wired) and (action_result is None or bool(action_result.get("ok"))),
            "enabled": True,
            "mode": mode,
            "wired_healthy": bool(healthy),
            "active_wired": healthy,
            "wired_probes": probes,
            "wifi": wifi,
            "action": action,
            "action_result": action_result,
            "wired_failures": _failover_state["wired_failures"],
            "wired_successes": _failover_state["wired_successes"],
            "wifi_preferred": wifi_preferred,
        }
        _failover_state.update(
            mode=mode,
            last_check_at=strftime_now("%Y-%m-%d %H:%M:%S"),
            last_result=result,
        )
        return result


def _wifi_preferred(wifi_device: str) -> bool:
    """True when *wifi_device* backs the first enabled service in the order.

    Disabled services, the junk kinds :func:`preferred_active_device` also
    skips (iPhone USB, Thunderbolt Bridge, modems) and device-less services
    (VPNs) do not count.  An unreadable order answers False, so the power-save
    behaviour is unchanged when the order cannot be read.
    """
    if not wifi_device:
        return False
    try:
        entries = _network_service_order_entries()
    except _CONTROL_FLOW:
        raise
    except BaseException:
        return False
    for s in _rows(entries):
        if not _isinst(s, dict) or _truthy(_mapping_get(s, "disabled")) or _is_junk_service(s):
            continue
        device = _as_text(_mapping_get(s, "device")).strip()
        if device:
            return device == wifi_device
    return False


def network_failover_status() -> dict:
    with _failover_lock:
        state = dict(_failover_state)
    return {"config": _failover_settings(), "state": state}


def update_alias_auto_config(
    *,
    auto_bind: bool | None = None,
    ips: list[str] | None = None,
    netmask: str | None = None,
    interval: int | None = None,
) -> dict:
    from hub.config import settings_section, update_settings

    # Rebuild the patch from guarded reads of the known keys rather than
    # ``dict(settings_section(...))``: the section is a shallow copy that can
    # still carry a *hash-shadowing* leftover key (raising ``__eq__``), and
    # copying / indexing it used to 500 the PUT write path.  ``update_settings``
    # deep-merges onto the on-disk config, so keys we do not carry here are
    # preserved untouched.
    raw = settings_section("ip_aliases")
    cur: dict[str, Any] = {}
    for key in ("auto_bind", "ips", "netmask", "interval", "prefer_wired"):
        value = _mapping_get(raw, key)
        if value is not None:
            cur[key] = value
    if auto_bind is not None:
        # _truthy, not bare bool(): the route hands over a Pydantic-exact
        # bool, but in-process callers stored ``__bool__`` bombs here and
        # the bare truth test raised out of the write path.
        cur["auto_bind"] = _truthy(auto_bind)
    if ips is not None:
        # Same str() probe as `_alias_settings`: a caller-supplied over-cap
        # int must not ValueError the write path's bare ``str(x)``.
        candidates = (_as_text(x).strip() for x in ips)
        cur["ips"] = [x for x in candidates if _valid_ip(x)]
    if netmask is not None and _valid_ip(netmask):
        cur["netmask"] = _as_text(netmask).strip()
    if interval is not None:
        cur["interval"] = max(30, min(600, _coerce_int(interval, 60)))
    update_settings({"ip_aliases": cur})
    return alias_auto_status()


def start_alias_autobind(interval: int | None = None) -> None:
    """Background loop for alias health and wired/Wi-Fi failover."""
    global _alias_thread, _alias_stop
    if _alias_thread and _alias_thread.is_alive():
        return
    conf = _alias_settings()
    failover_conf = _failover_settings()
    if not conf["auto_bind"] and not failover_conf["enabled"]:
        return
    _alias_stop = threading.Event()

    def loop():
        # initial settle after boot
        if _alias_stop.wait(8):
            return
        # Only this thread reuses the static listings across wakes
        # (``_static_listing``).  Reset on the way out: a test runs this body
        # on its own thread, which must not keep the flag afterwards.
        _loop_local.reuse = True
        try:
            _loop_body()
        finally:
            _loop_local.reuse = False

    def _loop_body():
        next_alias = 0.0
        next_failover = 0.0
        while not _alias_stop.is_set():
            # The whole iteration is guarded, settings reads included: the
            # config reads used to sit outside the try, so a raise there (a
            # corrupt services.yaml, cfg() failing mid-edit) escaped the loop
            # body and silently killed this thread until the next restart.
            wait_for = 30.0
            try:
                now = time.monotonic()
                alias_conf = _alias_settings()
                fail_conf = _failover_settings()
                failover_action = None
                try:
                    if fail_conf["enabled"] and now >= next_failover:
                        fail_result = network_failover_tick(force=False)
                        failover_action = fail_result.get("action")
                        next_failover = now + fail_conf["interval"]
                    if alias_conf["auto_bind"] and (now >= next_alias or failover_action):
                        if not alias_conf["ips"]:
                            # Nothing to keep bound.  The pass would still find
                            # the preferred NIC first (ifconfig -a and two
                            # networksetup listings) only to report "No managed
                            # IPs configured" -- every interval, on every
                            # install that never set up an alias, since
                            # auto_bind defaults on.  Look again next interval:
                            # IPs added in the meantime are picked up then.
                            next_alias = now + (interval or alias_conf["interval"] or 60)
                        else:
                            alias_result = ensure_aliases_on_preferred(force=False)
                            # Wi-Fi needs a few seconds for association and DHCP
                            # after power-on; retry soon if no usable target
                            # exists yet.
                            if failover_action == "wifi_on" and not alias_result.get("ok"):
                                next_alias = now + 5
                            else:
                                next_alias = now + (interval or alias_conf["interval"] or 60)
                except _CONTROL_FLOW:
                    raise
                except BaseException:
                    pass
                deadlines = []
                if alias_conf["auto_bind"]:
                    deadlines.append(next_alias)
                if fail_conf["enabled"]:
                    deadlines.append(next_failover)
                if deadlines:
                    wait_for = max(1.0, min(deadlines) - time.monotonic())
            except _CONTROL_FLOW:
                raise
            except BaseException:
                pass
            _alias_stop.wait(wait_for)

    _alias_thread = threading.Thread(target=loop, daemon=True, name="ip-alias-autobind")
    _alias_thread.start()


def stop_alias_autobind(timeout: float = 3.0) -> None:
    """Stop the alias worker cleanly during app shutdown/reload."""
    global _alias_thread, _alias_stop
    stop = _alias_stop
    if stop is not None:
        stop.set()
    thread = _alias_thread
    if thread and thread.is_alive() and thread is not threading.current_thread():
        thread.join(timeout=timeout)
    _alias_thread = None
    _alias_stop = None


def _validate_device(device: str) -> str:
    device = (device or "").strip()
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9]*\d*$", device):
        raise api_error("network.invalid_device", device=device)
    # must exist in ifconfig.  ``_rows`` + ``_mapping_get`` + ``_as_text``, not
    # ``{i["name"] for i in interfaces()}``: a poisoned listing (iter bomb /
    # lying list), a non-dict / dict-subclass-with-bombing-.get row, a missing
    # ``name`` key or an unhashable / hash-shadowing name all used to raise out
    # of the set comprehension — a raw 500 on POST alias/add and alias/remove.
    names = set()
    for i in _rows(interfaces()):
        if not _isinst(i, dict):
            continue
        name = _as_text(_mapping_get(i, "name"))
        if name:
            names.add(name)
    if device not in names:
        if not names and _ifconfig_missing():
            # An empty interface listing with ifconfig confirmed absent is
            # the tool gone, not a caller typo — see _ifconfig_missing.
            raise api_error("network.ifconfig_missing")
        raise api_error("network.device_not_found", device=device)
    return device


def _validate_service(service: str) -> str:
    service = (service or "").strip()
    if not service or len(service) > 80 or service.startswith("-"):
        raise api_error("network.invalid_service_name")
    # must exist
    names = {s["name"] for s in network_services()}
    if service not in names:
        # allow even if cache empty
        rc, out, _ = _sh([NS, "-listallnetworkservices"], timeout=8)
        listed = {ln.strip().lstrip("* ").strip() for ln in (out or "").splitlines()[1:] if ln.strip()}
        if service not in listed:
            if not listed and _networksetup_missing():
                # A vanished networksetup empties both listings (``sh``
                # answers its spawn sentinel), so dhcp/manual/dns/enabled
                # used to 404 ``service_not_found`` — blaming the caller's
                # service name for a missing host tool.  The disk confirm
                # runs on the empty-fallback failure path only; a listing
                # that names other services keeps the honest 404.
                raise api_error("network.networksetup_missing")
            raise api_error("network.service_not_found", service=service)
    return service


def _valid_ip(ip: str) -> bool:
    """True for a dotted-quad IPv4 literal.

    Each octet must be digits only.  ``int()`` accepts a sign, so the earlier
    ``0 <= int(p) <= 255`` form treated ``-0.0.0.0`` as valid and let a value
    starting with ``-`` reach an argv positional, where ifconfig and
    networksetup read it as an option.

    YAML leftover ``netmask: 2026-08-19`` used to AttributeError ``.strip``
    on GET /api/system/network and GET /api/system/network/alias/auto.
    Unicode digits pass ``str.isdigit()`` (``١`` / ``²``) and used to
    ValueError ``int()`` or become a leftover "valid" octet the same way
    non-ASCII dword hosts did in http_guard.

    Unbound base decode/strip/split: a bytes-subclass ``decode`` bomb or a
    str-subclass ``strip``/``split`` bomb from an in-process caller used to
    raise straight out of this validator (the octet probes below already run
    on the exact strs ``str.split`` returns).

    ``_isinst`` + the try around the unbound calls: a ``__class__`` bomb
    raised out of the old bare gates, and a lying ``__class__`` (claims
    str/bytes, is neither) TypeErrored the unbound base calls — junk is
    simply not a valid IP.
    """
    if _isinst(ip, (bytes, bytearray)):
        try:
            ip = _decode_bytes(ip)
        except _CONTROL_FLOW:
            raise
        except BaseException:
            return False
    elif not _isinst(ip, str):
        return False
    try:
        parts = str.split(str.strip(ip), ".")
    except _CONTROL_FLOW:
        raise
    except BaseException:
        return False
    if len(parts) != 4:
        return False
    for p in parts:
        if not p.isascii() or not p.isdigit():
            return False
        try:
            n = int(p)
        except (ValueError, OverflowError):
            return False
        if not 0 <= n <= 255:
            return False
    return True


def listening_ports(limit: int = 100) -> list:
    # lsof's output, read in-process (hub/libproc_listen.py); lsof itself
    # runs only when that read cannot reproduce it.
    out = lsof_text()
    if out is None:
        rc, out, _ = _sh(["/usr/sbin/lsof", "-nP", "-iTCP", "-sTCP:LISTEN"], timeout=12)
        if rc != 0:
            return []
    rows = []
    seen = set()
    for line in out.splitlines()[1:]:
        parts = line.split()
        if len(parts) < 9:
            continue
        proc, pid, user, name = unescape_proc_name(parts[0]), parts[1], parts[2], parts[8]
        port = name.rsplit(":", 1)[-1]
        key = (proc, pid, port, name)
        if key in seen:
            continue
        seen.add(key)
        rows.append({
            "process": proc,
            "pid": pid,
            "user": user,
            "address": name,
            "port": port,
        })
        if len(rows) >= limit:
            break
    return rows


def routes(limit: int = 40) -> list:
    rc, out, _ = _sh(["/usr/sbin/netstat", "-rn", "-f", "inet"], timeout=8)
    if rc != 0:
        return []
    rows = []
    for line in out.splitlines():
        parts = line.split()
        if len(parts) < 4 or parts[0] in ("Destination", "Routing", "Internet:"):
            continue
        if not re.match(r"^[\d./]+$|default", parts[0]):
            continue
        rows.append({
            "destination": parts[0],
            "gateway": parts[1] if len(parts) > 1 else "",
            "flags": parts[2] if len(parts) > 2 else "",
            "netif": parts[3] if len(parts) > 3 else "",
        })
        if len(rows) >= limit:
            break
    return rows


#: One definition, in hub.host_address, memoised and shared with the power page, the
#: WireGuard NAT egress lookup and `host_ip()`.  The parse and the returned shape are
#: unchanged; only the subprocess is now shared, and `_bust()` drops it.
default_route = host_default_route


def _valid_lookup_target(host: str) -> bool:
    """A hostname or IP literal that cannot be read as a ``dig`` option.

    ``host`` reaches a bare positional slot (``dig +short <host>``), so a value
    beginning with ``-`` is parsed as a flag rather than as data -- and this
    endpoint returns the command's output to the caller, which makes it a read
    primitive.  ``-f-`` tells dig to take its query list from stdin, ``-p``/``-b``
    retarget the port and source address.

    The previous check was ``^[a-zA-Z0-9._:-]+$``: the hyphen sits inside the
    character class with no anchor on the first character, so ``--help`` and
    ``-p53`` passed it.  ``cli_args.is_safe_hostname`` is the module that exists
    for exactly this, and it is already used elsewhere in this file.
    """
    if cli_args.is_safe_hostname(host):
        return True
    # is_safe_hostname requires an alphanumeric first character, which would
    # reject a bare IPv6 literal such as "::1".  A leading colon cannot be read
    # as an option, so allow it when the whole value really is an address.
    import ipaddress

    try:
        ipaddress.ip_address(host)
    except ValueError:
        return False
    return True


def dns_resolve(host: str) -> dict:
    host = (host or "").strip()
    if not _valid_lookup_target(host):
        raise api_error("network.invalid_hostname")
    rc, out, err = _sh([DSCACHEUTIL, "-q", "host", "-a", "name", host], timeout=8)
    if rc != 0 or not out.strip():
        rc2, out2, err2 = _sh([DIG, "+short", host], timeout=8)
        if (
            _spawn_sentinel(rc, out, err)
            and _spawn_sentinel(rc2, out2, err2)
            and _cli_gone(DSCACHEUTIL)
            and _cli_gone(DIG)
        ):
            # Both resolvers answered the vanished-spawn sentinel and both
            # are confirmed off disk: the 200 ok:false "not found" body this
            # used to return reads like the host does not resolve.  Either
            # tool still on disk — including present-but-empty answers —
            # keeps the honest lookup result.
            raise api_error("network.lookup_tools_missing")
        return {
            "ok": rc2 == 0 and bool(out2.strip()),
            "host": host,
            "answers": [ln.strip() for ln in (out2 or "").splitlines() if ln.strip()],
            "message": out2 or err2 or err or out,
        }
    ips = re.findall(r"ip_address:\s*(\S+)", out)
    return {"ok": bool(ips), "host": host, "answers": ips, "message": out}


# ---------- Docker networking ----------

def _is_apple_engine() -> bool:
    try:
        raw_settings = cfg().get("settings")
        return _isinst(raw_settings, dict) and dict.get(raw_settings, "container_engine") == "apple"
    except _CONTROL_FLOW:
        raise
    except BaseException:
        return False


def docker_published_ports() -> list:
    """All container host port mappings."""
    if _is_apple_engine() or not engine_up():
        return []
    rc, out, err = docker(
        "ps", "-a",
        "--format", "{{.Names}}\t{{.ID}}\t{{.Status}}\t{{.Ports}}",
        timeout=12,
    )
    if rc != 0:
        return []
    rows = []
    for line in out.splitlines():
        p = line.split("\t")
        if len(p) < 4:
            continue
        name, cid, status, ports = p[0], p[1][:12], p[2], p[3]
        mappings = _parse_ports_field(ports)
        for m in mappings:
            rows.append({
                "container": name,
                "cid": cid,
                "status": status,
                "host_ip": m.get("host_ip") or "0.0.0.0",
                "host_port": m.get("host_port"),
                "container_port": m.get("container_port"),
                "protocol": m.get("protocol") or "tcp",
                "raw": ports,
            })
        if not mappings and ports and ports != "":
            rows.append({
                "container": name,
                "cid": cid,
                "status": status,
                "host_ip": "",
                "host_port": "",
                "container_port": "",
                "protocol": "",
                "raw": ports,
            })
    return rows


def _parse_ports_field(ports: str) -> list:
    """Parse docker ps Ports: 0.0.0.0:4000->4000/tcp, :::4000->4000/tcp"""
    if not ports or ports == "":
        return []
    out = []
    for part in ports.split(","):
        part = part.strip()
        m = re.match(
            r"^(?:(\d+\.\d+\.\d+\.\d+|\*|\[::\]|::):)?(\d+)->(\d+)(?:/(tcp|udp))?$",
            part,
        )
        if m:
            out.append({
                "host_ip": (m.group(1) or "0.0.0.0").replace("[::]", "::"),
                "host_port": m.group(2),
                "container_port": m.group(3),
                "protocol": m.group(4) or "tcp",
            })
            continue
        # published without host ip
        m2 = re.match(r"^(\d+)->(\d+)(?:/(tcp|udp))?$", part)
        if m2:
            out.append({
                "host_ip": "0.0.0.0",
                "host_port": m2.group(1),
                "container_port": m2.group(2),
                "protocol": m2.group(3) or "tcp",
            })
    return out


def docker_networks_detail() -> list:
    if _is_apple_engine() or not engine_up():
        return []
    rc, out, err = docker("network", "ls", "--format", "{{.ID}}\t{{.Name}}\t{{.Driver}}\t{{.Scope}}", timeout=12)
    if rc != 0:
        return []
    rows = []
    for line in out.splitlines():
        p = line.split("\t")
        if len(p) < 4:
            continue
        rows.append((p[0], p[1], p[2], p[3]))  # id, name, driver, scope

    def _detail(row: tuple) -> dict:
        nid, name, driver, scope = row
        containers: list = []
        subnet = gateway = ""
        rc2, jout, _ = docker("network", "inspect", name, timeout=10)
        if rc2 == 0:
            try:
                # docker inspect is a list; a dict/string leftover used to
                # AttributeError on ``.get`` inside this page collector.
                n = inspect_object(jout) or {}
                ipam_obj = n.get("IPAM") if _isinst(n.get("IPAM"), dict) else {}
                ipam = ipam_obj.get("Config") if _isinst(ipam_obj.get("Config"), list) else []
                first = ipam[0] if ipam and _isinst(ipam[0], dict) else {}
                subnet = first.get("Subnet") or ""
                gateway = first.get("Gateway") or ""
                attached = n.get("Containers") if _isinst(n.get("Containers"), dict) else {}
                for cname, c in attached.items():
                    if not _isinst(c, dict):
                        continue
                    containers.append({
                        "id": cname[:12],
                        "name": (c.get("Name") or "").lstrip("/"),
                        "ipv4": c.get("IPv4Address") or "",
                        "ipv6": c.get("IPv6Address") or "",
                    })
            except _CONTROL_FLOW:
                raise
            except BaseException:
                pass
        return {
            "id": nid[:12],
            "name": name,
            "driver": driver,
            "scope": scope,
            "subnet": subnet,
            "gateway": gateway,
            "containers": containers,
            "builtin": name in ("bridge", "host", "none"),
        }

    # `docker network inspect` per network is the bottleneck — fan out.
    return fan_out(_detail, rows)


def _classify_docker_failure() -> None:
    """Raise the coded 503 when a failed docker command means the engine is off.

    ``docker network connect``/``disconnect`` returned the daemon's raw stderr
    ("Cannot connect to the Docker daemon…") as an untranslated ``ok: false``
    message, pointing away from the real remedy (start the engine).  Same
    convention as ``docker_update_ports`` below and ``_raise_inspect_failure``
    in containers_svc: the probe is *forced* because the memoised ``engine_up``
    answer has a 5s TTL, and the seconds right after the engine stops are
    exactly when a stale "up" would misclassify the failure.  Failures while
    the engine really is up keep their original mapping.
    """
    if not engine_up(force=True):
        raise api_error("container.engine_down")


def docker_network_connect(network: str, container: str) -> dict:
    if not network or not container:
        raise api_error("network.docker_args_required")
    if network in ("host", "none"):
        raise api_error("network.builtin_network_connect")
    network = cli_args.require_positional(network, label="network name")
    container = cli_args.require_positional(container, label="container name")
    rc, out, err = docker("network", "connect", network, container, timeout=30)
    if rc != 0:
        _classify_docker_failure()
    return {"ok": rc == 0, "message": out if rc == 0 else (err or out)}


def docker_network_disconnect(network: str, container: str, force: bool = False) -> dict:
    network = cli_args.require_positional(network, label="network name")
    container = cli_args.require_positional(container, label="container name")
    args = ["network", "disconnect"]
    if force:
        args.append("-f")
    args += [network, container]
    rc, out, err = docker(*args, timeout=30)
    if rc != 0:
        _classify_docker_failure()
    return {"ok": rc == 0, "message": out if rc == 0 else (err or out)}


def docker_update_ports(container: str, ports: list[str]) -> dict:
    """Recreate container with new -p mappings (best-effort from inspect)."""
    from hub import containers_svc
    if not engine_up():
        raise api_error("container.engine_down")
    container = cli_args.require_positional(container, label="container name")
    rc, out, err = docker("inspect", container, timeout=15)
    if rc != 0:
        # The engine_up() gate above trusts a 5s memo, so an engine that dies
        # inside the TTL still reaches this inspect — classify the failure
        # with a forced probe instead of claiming the container vanished.
        if not engine_up(force=True):
            raise api_error("container.engine_down")
        raise api_error("network.container_not_found", name=container)
    data = inspect_object(out)
    if data is None:
        raise api_error("network.container_not_found", name=container)
    cfg_ = data.get("Config") if _isinst(data.get("Config"), dict) else {}
    image = cfg_.get("Image") or ""
    if not image:
        raise api_error("network.image_unresolvable")
    host = data.get("HostConfig") if _isinst(data.get("HostConfig"), dict) else {}
    # build run body
    env = []
    for e in cfg_.get("Env") if _isinst(cfg_.get("Env"), list) else []:
        if _isinst(e, str) and e.startswith("PATH="):
            continue
        if _isinst(e, str):
            env.append(e)
    binds = host.get("Binds")
    volumes = list(binds) if _isinst(binds, list) else []
    network = host.get("NetworkMode") or "bridge"
    if _isinst(network, str) and network.startswith("container:"):
        network = "bridge"
    rp = host.get("RestartPolicy") if _isinst(host.get("RestartPolicy"), dict) else {}
    restart = rp.get("Name") or "unless-stopped"
    # normalize ports
    port_list = []
    for p in ports or []:
        p = str(p).strip()
        if p and re.match(r"^[0-9.:\-/tcpudp]+$", p):
            port_list.append(p)
    body = {
        "image": image,
        "name": container,
        "restart": restart if restart != "no" else "no",
        "ports": port_list,
        "volumes": volumes,
        "env": env,
        "network": network if network not in ("default",) else None,
        "privileged": bool(host.get("Privileged")),
        "command": cfg_.get("Cmd"),
    }
    # Run every recreate gate BEFORE the destructive stop/rm.  The gates
    # used to live only inside create_run_container, *after* ``docker rm``:
    # a container name past the panel's 64-char form cap (legal for docker,
    # routine for compose-generated names) or a digest-pinned image past the
    # 201-char cap answered the coded 400 with the container already
    # destroyed and nothing recreated.  Validation raising here leaves the
    # container untouched.
    containers_svc.build_run_args(body)
    # stop & remove then run
    docker("stop", container, timeout=90)
    docker("rm", container, timeout=60)
    return containers_svc.create_run_container(body)


def _bust():
    """Invalidate caches and prevent older in-flight builds from publishing."""
    global _cache_generation, _services_cache_generation

    with _cache_lock:
        _cache_generation += 1
        _cache.update(t=0.0, v=None)
    with _services_cache_lock:
        _services_cache_generation += 1
        _services_cache.update(t=0.0, v=None)
    # Cleared with the rest: an added or removed IP alias changes `ifconfig`
    # output, a changed service configuration changes the service order, and
    # `add_ip_alias`/`remove_ip_alias`/`set_service_*` all reach here right after
    # their command runs.
    _network_service_order_entries.invalidate()
    interfaces.invalidate()
    hardware_ports.invalidate()
    # And the alias/failover loop's copies of the two static listings, so a
    # change made through the panel is read back on the loop's next wake
    # rather than waiting for the fingerprint to notice it.
    with _static_lock:
        _static_store.clear()
    # The routing table and the per-interface addresses belong in the same sweep:
    # switching to DHCP, setting a manual address or reordering services changes
    # which interface holds the default route and what address it carries, and every
    # one of those handlers returns the new state by re-reading it.
    invalidate_routing()


def _wstunnel_snapshot() -> dict | None:
    """WireGuard obfuscation layout.  Imported lazily so a wg import error
    cannot empty the rest of the Network page."""
    from hub.wireguard_svc import wstunnel_status

    return wstunnel_status()


def _with_wstunnel_listener(rows: list, snapshot: dict | None) -> list:
    """Surface the root wstunnel bind that unprivileged ``lsof`` cannot see."""
    from hub.wireguard_wstunnel import listener_row

    extra = listener_row(snapshot)
    if not extra:
        return rows
    if not _isinst(rows, list):
        rows = []
    port = str(extra.get("port") or "")
    if port and any(
        _isinst(row, dict)
        and str(row.get("port")) == port
        and "wstunnel" in str(row.get("process") or "").lower()
        for row in rows
    ):
        return rows
    return list(rows) + [extra]


def _build_overview(force_services: bool = False) -> dict:
    # Every collector below is an independent subprocess-bound call; run them
    # concurrently so page latency ≈ the single slowest call, not their sum.
    #
    # Named futures rather than `fan_out` deliberately: heterogeneous results
    # with per-collector fallbacks, where positional unpacking would silently pair a
    # value with the wrong key. `fan_out` is the right tool for mapping one probe
    # over many like items, which is what the rest of this module uses it for.
    def _safe(fn, default):
        try:
            return fn()
        except _CONTROL_FLOW:
            raise
        except BaseException:
            return default

    _wifi_power_unknown = {"ok": False, "on": None, "device": None, "message": ""}

    f_ifaces = _overview_pool.submit(interfaces)
    f_services = _overview_pool.submit(network_services, force_services)
    f_hwports = _overview_pool.submit(hardware_ports)
    f_addrs = _overview_pool.submit(_safe, interface_addresses, [])
    f_listen = _overview_pool.submit(_safe, listening_ports, [])
    f_routes = _overview_pool.submit(_safe, routes, [])
    f_defroute = _overview_pool.submit(_safe, default_route, {})
    f_dports = _overview_pool.submit(_safe, docker_published_ports, [])
    f_dnets = _overview_pool.submit(_safe, docker_networks_detail, [])
    f_alias = _overview_pool.submit(_safe, alias_auto_status, None)
    f_failover = _overview_pool.submit(_safe, network_failover_status, None)
    if _is_apple_engine():
        from hub import apple_container
        f_engine = _overview_pool.submit(lambda: apple_container.inventory("containers") is not None)
    else:
        f_engine = _overview_pool.submit(engine_up)
    f_wstunnel = _overview_pool.submit(_safe, _wstunnel_snapshot, None)
    f_wifi = _overview_pool.submit(_safe, wifi_power_status, dict(_wifi_power_unknown))

    ifaces = _safe(f_ifaces.result, [])
    if not _isinst(ifaces, list):
        ifaces = []
    try:
        services = f_services.result()
        svc_error = None
    except _CONTROL_FLOW:
        raise
    except BaseException as e:
        services = []
        svc_error = _as_text(e)

    primary = None
    for i in ifaces:
        if not _isinst(i, dict):
            continue
        name = i.get("name")
        if _isinst(name, str) and i.get("up") and i.get("ipv4") and name.startswith("en"):
            primary = i
            break

    v = {
        "interfaces": ifaces,
        "primary": primary,
        "services": services,
        "services_error": svc_error,
        "hardware_ports": _safe(f_hwports.result, []),
        "interface_addresses": _safe(f_addrs.result, []),
        "listening": _with_wstunnel_listener(
            _safe(f_listen.result, []), _safe(f_wstunnel.result, None),
        ),
        "routes": _safe(f_routes.result, []),
        "default_route": _safe(f_defroute.result, {}),
        "docker_ports": _safe(f_dports.result, []),
        "docker_networks": _safe(f_dnets.result, []),
        "engine_up": _safe(f_engine.result, False),
        "alias_auto": _safe(f_alias.result, None),
        "network_failover": _safe(f_failover.result, None),
        "wstunnel": _safe(f_wstunnel.result, None),
        "wifi_power": _safe(f_wifi.result, dict(_wifi_power_unknown)),
        "ts": strftime_now("%H:%M:%S"),
        "profiles": [
            {"id": "wifi", "label": "Prefer Wi-Fi (wired as fallback)"},
            {"id": "ethernet", "label": "Prefer wired (Wi-Fi as fallback)"},
            {"id": "wifi_only", "label": "Wi-Fi only"},
            {"id": "ethernet_only", "label": "Wired only"},
        ],
    }
    return v


def overview(force: bool = False) -> dict:
    """Cached network overview with one in-flight subprocess refresh."""
    global _cache_refresh_serial

    with _cache_lock:
        observed_refresh = _cache_refresh_serial
        if not force:
            hit = _cache["v"]
            if hit is not None and time.time() - _cache["t"] < _CACHE_TTL:
                return dict(hit)

    with _refresh_lock:
        with _cache_lock:
            hit = _cache["v"]
            if not force:
                if hit is not None and time.time() - _cache["t"] < _CACHE_TTL:
                    return dict(hit)
            elif hit is not None and _cache_refresh_serial != observed_refresh:
                # A caller that held the refresh lock published while this forced
                # caller waited. Reuse exactly that refresh, not an older warm hit.
                return dict(hit)
            build_generation = _cache_generation

        data = _build_overview(force_services=force)
        with _cache_lock:
            if _cache_generation == build_generation:
                _cache.update(t=time.time(), v=data)
                _cache_refresh_serial += 1
        return dict(data)
