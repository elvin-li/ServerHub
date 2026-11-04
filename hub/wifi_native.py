"""The Wi-Fi radio's power state from configd, without spawning ``networksetup``.

The alias/failover loop asks for the radio's power on every failover tick
(once a minute on a host with failover on): ``networksetup -getairportpower``
costs a spawn and about 38 ms of wall time each.  ``networksetup`` itself
answers from configd's dynamic store, key
``State:/Network/Interface/<device>/AirPort``, field ``Power Status``.  This
reads that field in-process with ``SCDynamicStoreCopyValue``.

:func:`airport_power` answers True / False, or None whenever it cannot: not
macOS, a framework that does not load, a device name that is not a plain BSD
name, a missing key or field, or the switch below.  The caller then runs
``networksetup`` as before, so an odd host loses nothing.

``SERVERHUB_NO_NATIVE_WIFI`` turns it off: the test suite sets it so the
stubbed-``networksetup`` tests keep exercising that path.
"""
from __future__ import annotations

import ctypes
import os
import re
import sys
import threading

_CORE_FOUNDATION = "/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation"
_SYSTEM_CONFIGURATION = (
    "/System/Library/Frameworks/SystemConfiguration.framework/SystemConfiguration"
)
_UTF8 = 0x08000100  # kCFStringEncodingUTF8
_DEVICE = re.compile(r"[a-z]{1,15}[0-9]{1,4}")

_CONTROL_FLOW = (KeyboardInterrupt, SystemExit)
_ON_MACOS = sys.platform == "darwin"
_lock = threading.Lock()
_reader: _Reader | None = None
_unavailable = False


class _Reader:
    """The few CoreFoundation / SystemConfiguration calls, typed once."""

    def __init__(self) -> None:
        cf = ctypes.CDLL(_CORE_FOUNDATION)
        sc = ctypes.CDLL(_SYSTEM_CONFIGURATION)
        vp, u32 = ctypes.c_void_p, ctypes.c_uint32

        def fn(lib, name, restype, *argtypes):
            f = getattr(lib, name)
            f.restype = restype
            f.argtypes = list(argtypes)
            return f

        self.cfstr = fn(cf, "CFStringCreateWithCString", vp, vp, ctypes.c_char_p, u32)
        self.release = fn(cf, "CFRelease", None, vp)
        self.type_of = fn(cf, "CFGetTypeID", ctypes.c_ulong, vp)
        self.dict_get = fn(cf, "CFDictionaryGetValue", vp, vp, vp)
        self.boolean = fn(cf, "CFBooleanGetValue", ctypes.c_bool, vp)
        self.t_dict = fn(cf, "CFDictionaryGetTypeID", ctypes.c_ulong)()
        self.t_bool = fn(cf, "CFBooleanGetTypeID", ctypes.c_ulong)()
        self.copy_value = fn(sc, "SCDynamicStoreCopyValue", vp, vp, vp)
        self.power_key = self.cfstr(None, b"Power Status", _UTF8)
        if not self.power_key:
            raise OSError("CFStringCreateWithCString failed")

    def power(self, device: str) -> bool | None:
        key = self.cfstr(None, f"State:/Network/Interface/{device}/AirPort".encode(), _UTF8)
        if not key:
            return None
        try:
            # A NULL store asks configd through a temporary session.
            state = self.copy_value(None, key)
        finally:
            self.release(key)
        if not state:
            return None
        try:
            if self.type_of(state) != self.t_dict:
                return None
            value = self.dict_get(state, self.power_key)
            if not value or self.type_of(value) != self.t_bool:
                return None
            return bool(self.boolean(value))
        finally:
            self.release(state)


def _get_reader() -> _Reader | None:
    global _reader, _unavailable
    if _reader is not None or _unavailable:
        return _reader
    with _lock:
        if _reader is None and not _unavailable:
            try:
                _reader = _Reader()
            except _CONTROL_FLOW:
                raise
            except BaseException:
                # A framework that does not load will not load later either.
                _unavailable = True
    return _reader


def airport_power(device) -> bool | None:
    """Whether *device*'s Wi-Fi radio is on, or None to ask ``networksetup``."""
    if os.environ.get("SERVERHUB_NO_NATIVE_WIFI") or not _ON_MACOS:
        return None
    if type(device) is not str or not _DEVICE.fullmatch(device):
        return None
    reader = _get_reader()
    if reader is None:
        return None
    try:
        return reader.power(device)
    except _CONTROL_FLOW:
        raise
    except BaseException:
        return None
