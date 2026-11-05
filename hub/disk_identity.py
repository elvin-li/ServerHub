"""Which IOMedia object a BSD disk name stands for, straight from IOKit.

``storage_svc._probe_disk`` ran ``diskutil info /dev/diskN`` on every SMART
refresh: about 65 ms of child CPU each on this host, to read four fields
(media name, size, solid state, protocol) that belong to the disk itself and
cannot change while it stays attached.  :func:`media_identity` answers which
IOMedia object is behind the name right now: its registry entry ID, which
IOKit never hands to a second object during a boot, and its size.  A disk
that is ejected and plugged back in, or a different disk that takes over the
name, is a new IOMedia object with a new ID, so the caller asks ``diskutil``
again.

It answers None whenever it cannot tell: not macOS, IOKit does not load, no
such disk, an odd name, or the switch below.  The caller then runs
``diskutil`` as before, so nothing is lost on an odd host.

``SERVERHUB_NO_NATIVE_DISKID`` turns it off: the test suite sets it so the
stubbed-``diskutil`` tests keep exercising the parser on every call.
"""
from __future__ import annotations

import ctypes
import os
import re
import sys
import threading

_IOKIT = "/System/Library/Frameworks/IOKit.framework/IOKit"
_CORE_FOUNDATION = "/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation"
_UTF8 = 0x08000100  # kCFStringEncodingUTF8
_SINT64 = 4  # kCFNumberSInt64Type
#: A whole disk or a slice: ``disk0``, ``disk4s2``.  Anything else is refused
#: before it reaches IOKit.
_NAME = re.compile(r"disk[0-9]{1,4}(?:s[0-9]{1,4})?")

_CONTROL_FLOW = (KeyboardInterrupt, SystemExit)
_ON_MACOS = sys.platform == "darwin"
_lock = threading.Lock()
_reader: _Reader | None = None
_unavailable = False


class _Reader:
    """The few IOKit / CoreFoundation calls, typed once.

    Pointer results are declared ``c_void_p``: ctypes' default ``int`` would
    truncate a 64-bit CF reference.
    """

    def __init__(self) -> None:
        iokit = ctypes.CDLL(_IOKIT)
        cf = ctypes.CDLL(_CORE_FOUNDATION)
        vp, u32 = ctypes.c_void_p, ctypes.c_uint32

        def fn(lib, name, restype, *argtypes):
            f = getattr(lib, name)
            f.restype = restype
            f.argtypes = list(argtypes)
            return f

        self.bsd_matching = fn(iokit, "IOBSDNameMatching", vp, u32, u32, ctypes.c_char_p)
        self.service = fn(iokit, "IOServiceGetMatchingService", u32, u32, vp)
        self.conforms = fn(iokit, "IOObjectConformsTo", ctypes.c_int, u32, ctypes.c_char_p)
        self.entry_id = fn(
            iokit, "IORegistryEntryGetRegistryEntryID", ctypes.c_int, u32,
            ctypes.POINTER(ctypes.c_uint64),
        )
        self.prop = fn(iokit, "IORegistryEntryCreateCFProperty", vp, u32, vp, vp, u32)
        self.release_object = fn(iokit, "IOObjectRelease", ctypes.c_int, u32)
        cfstr = fn(cf, "CFStringCreateWithCString", vp, vp, ctypes.c_char_p, u32)
        self.release = fn(cf, "CFRelease", None, vp)
        self.type_of = fn(cf, "CFGetTypeID", ctypes.c_ulong, vp)
        self.number = fn(cf, "CFNumberGetValue", ctypes.c_bool, vp, ctypes.c_long, vp)
        self.t_number = fn(cf, "CFNumberGetTypeID", ctypes.c_ulong)()
        self.matching = fn(iokit, "IOServiceMatching", vp, ctypes.c_char_p)
        self.services = fn(
            iokit, "IOServiceGetMatchingServices", ctypes.c_int, u32, vp, ctypes.POINTER(u32),
        )
        self.next = fn(iokit, "IOIteratorNext", u32, u32)
        self.boolean = fn(cf, "CFBooleanGetValue", ctypes.c_bool, vp)
        self.str_len = fn(cf, "CFStringGetLength", ctypes.c_long, vp)
        self.str_max = fn(cf, "CFStringGetMaximumSizeForEncoding", ctypes.c_long, ctypes.c_long, u32)
        self.str_get = fn(cf, "CFStringGetCString", ctypes.c_bool, vp, ctypes.c_char_p, ctypes.c_long, u32)
        self.t_bool = fn(cf, "CFBooleanGetTypeID", ctypes.c_ulong)()
        self.t_string = fn(cf, "CFStringGetTypeID", ctypes.c_ulong)()
        # Made once and kept for the process.
        self.size_key = cfstr(None, b"Size", _UTF8)
        self.whole_key = cfstr(None, b"Whole", _UTF8)
        self.bsd_key = cfstr(None, b"BSD Name", _UTF8)
        if not (self.size_key and self.whole_key and self.bsd_key):
            raise OSError("CFStringCreateWithCString failed")

    def _text(self, ref) -> str | None:
        size = self.str_max(self.str_len(ref), _UTF8) + 1
        if size < 1 or size > 4096:
            return None
        buf = ctypes.create_string_buffer(size)
        if not self.str_get(ref, buf, size, _UTF8):
            return None
        return buf.value.decode("utf-8", "replace")

    def _property(self, entry, key, kind):
        ref = self.prop(entry, key, None, 0)
        if not ref:
            return None
        try:
            if self.type_of(ref) != kind:
                return None
            if kind == self.t_bool:
                return bool(self.boolean(ref))
            return self._text(ref)
        finally:
            self.release(ref)

    def whole_disks(self) -> tuple | None:
        matching = self.matching(b"IOMedia")
        if not matching:
            return None
        iterator = ctypes.c_uint32(0)
        # Consumes the matching dictionary whether it succeeds or not.
        if self.services(0, matching, ctypes.byref(iterator)) != 0:
            return None
        found = []
        try:
            while True:
                entry = self.next(iterator)
                if not entry:
                    break
                try:
                    if self._property(entry, self.whole_key, self.t_bool) is not True:
                        continue
                    name = self._property(entry, self.bsd_key, self.t_string)
                    entry_id = ctypes.c_uint64(0)
                    if not name or self.entry_id(entry, ctypes.byref(entry_id)) != 0:
                        return None
                    found.append((name, entry_id.value))
                finally:
                    self.release_object(entry)
        finally:
            self.release_object(iterator.value)
        return tuple(sorted(found))

    def identity(self, name: str) -> tuple | None:
        matching = self.bsd_matching(0, 0, name.encode())
        if not matching:
            return None
        # Consumes the matching dictionary whether it finds a service or not.
        service = self.service(0, matching)
        if not service:
            return None
        try:
            if not self.conforms(service, b"IOMedia"):
                return None
            entry = ctypes.c_uint64(0)
            if self.entry_id(service, ctypes.byref(entry)) != 0 or not entry.value:
                return None
            ref = self.prop(service, self.size_key, None, 0)
            if not ref:
                return None
            try:
                if self.type_of(ref) != self.t_number:
                    return None
                size = ctypes.c_int64(0)
                if not self.number(ref, _SINT64, ctypes.byref(size)):
                    return None
            finally:
                self.release(ref)
            return (entry.value, size.value)
        finally:
            self.release_object(service)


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


def media_identity(device) -> tuple | None:
    """``(registry entry ID, size in bytes)`` of *device*'s IOMedia, or None.

    *device* is a BSD name (``disk0``) or its node (``/dev/disk0``).
    """
    if os.environ.get("SERVERHUB_NO_NATIVE_DISKID") or not _ON_MACOS:
        return None
    if type(device) is not str:
        return None
    name = device[5:] if device.startswith("/dev/") else device
    if not _NAME.fullmatch(name):
        return None
    reader = _get_reader()
    if reader is None:
        return None
    try:
        return reader.identity(name)
    except _CONTROL_FLOW:
        raise
    except BaseException:
        return None


def whole_disks() -> tuple | None:
    """``((bsd name, registry entry ID), ...)`` of every whole-disk IOMedia, sorted.

    Physical disks, synthesized APFS containers and attached disk images
    alike: any disk that appears, goes or is replaced changes the answer.
    None when it cannot tell (the same cases as :func:`media_identity`).
    """
    if os.environ.get("SERVERHUB_NO_NATIVE_DISKID") or not _ON_MACOS:
        return None
    reader = _get_reader()
    if reader is None:
        return None
    try:
        return reader.whole_disks()
    except _CONTROL_FLOW:
        raise
    except BaseException:
        return None
