"""AppleRAID sets — the mirror/stripe/concat layer Unraid and OMV expose as RAID.

macOS has a software RAID implementation built into ``diskutil`` that most panels
ignore: mirrors (RAID 1), stripes (RAID 0) and concatenated sets (JBOD span).
This module reports set health, degraded members and rebuild progress, and drives
creation, member replacement and teardown.

Boundaries worth stating plainly, because they differ from Unraid:

* There is no parity-with-one-disk-failure mode like Unraid's array.  A mirror is
  the only redundant level macOS offers, so the UI must not imply otherwise.
* Every mutation here destroys or rewrites data on the selected devices.  Each one
  demands an explicit confirmation token and refuses any device that carries a
  mounted system volume, and the argv handed to the authorization sheet is rebuilt
  from device identifiers this process re-enumerated rather than from request data.
"""
from __future__ import annotations

import plistlib
import re

from pathlib import Path

from hub.macos_admin import run_admin
from hub.util import cached_snapshot, fan_out, sh, strftime_now
from hub import _safe

DISKUTIL = "/usr/sbin/diskutil"

#: ``disk4`` / ``disk4s2`` — the only device shape any argv here accepts.
_DEV_RE = re.compile(r"^disk\d{1,3}(?:s\d{1,3})*$")

#: Set names: keep to what diskutil and the Finder both handle predictably.
_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 ._-]{0,62}$")

LEVELS = ("mirror", "stripe", "concat")
FILESYSTEMS = ("APFS", "JHFS+", "ExFAT")

_CACHE_TTL = 15.0

#: Concurrent ``diskutil info`` reads.  Measured knee: throughput stops improving at
#: 8 and degrades past it (16 and above ran slower than 8) because the requests
#: contend inside diskutil rather than on the bus.  Same value and same reason as the
#: constant in disk_manage_svc; kept local so neither module reaches into the other.
_INFO_WORKERS = 8

#: Real control flow must keep propagating even through the bomb guards (the
#: modules12/logs12/json13 convention): swallowing a Ctrl-C or an interpreter
#: shutdown to save one plist field would turn the sanitizer into a hang.
#: Everything else BaseException-shaped that a malformed raises out of its own
#: hooks is a bomb like any other — the nas12 guards all stopped at ``except
#: Exception``, so one such malformed sailed past every catch in the module at
#: once.
_CONTROL_FLOW = (KeyboardInterrupt, SystemExit)


class RaidError(ValueError):
    """Carries a stable ``code`` for the router to translate."""

    def __init__(self, code: str, **params):
        super().__init__(code)
        self.code = code
        self.params = params


def _rc_int(rc) -> int:
    return _safe.rc_int(rc, strict=True)


def _sh_triple(argv, *, timeout: int) -> tuple:
    return _safe.safe_sh_call(
        sh, argv, timeout, bound_unpack=True, coerce_rc=True, strict_rc=True
    )


def _plist(argv: list[str], *, timeout: int = 15) -> dict:
    rc, out, _ = _sh_triple(argv, timeout=timeout)
    if _rc_int(rc) != 0:
        return {}
    if _isa(out, (bytes, bytearray)):
        # Unbound base decode in a try (the modules9 / snapshots rule): the
        # old bound ``bytes(out)`` copy consulted a subclass ``__bytes__``,
        # and a *lying* ``__class__`` claiming bytes rejects either call
        # with a TypeError — outside any try, a raw 500 on every
        # POST /api/raid/* through the mutation walks (the read page hides
        # behind ``_listing``).  Output that cannot decode is no plist.
        # Both bases are tried, real layout first-come (the modules12 /
        # logs12 ``_decode_bytes`` rule): the old arm picked the base off
        # the *claimed* ``__class__``, so a genuine ``bytearray`` whose
        # ``__class__`` lied ``bytes`` was handed to ``bytes.decode``,
        # rejected by the descriptor, and its perfectly decodable plist
        # vanished to the empty document — degrade at the wrong rank.
        decoded = None
        for base in (bytes, bytearray):
            try:
                decoded = base.decode(out, "utf-8", "replace")
                break
            except _CONTROL_FLOW:
                raise
            except BaseException:
                continue
        if decoded is None:
            return {}
        out = decoded
    elif not _isa(out, str):
        try:
            out = str(out)
        except RecursionError:
            return {}
        except _CONTROL_FLOW:
            raise
        except BaseException:
            return {}
    # Exact-str copy before any probe: the old bare ``not out`` asked a
    # malformed str-subclass ``__bool__`` bomb for truth, and the bound
    # ``out.find`` ran a subclass override — each a raw raise on the same
    # mutation paths. The unbound base pair answers an exact str (and scrubs
    # lone surrogates); a str-liar impostor TypeErrors here and reads as the
    # empty document.
    try:
        out = bytes.decode(str.encode(out, "utf-8", "replace"), "utf-8")
    except _CONTROL_FLOW:
        raise
    except BaseException:
        return {}
    if not out:
        return {}
    start = out.find("<?xml")
    if start < 0:
        return {}
    try:
        parsed = plistlib.loads(out[start:].encode())
    except _CONTROL_FLOW:
        raise
    except BaseException:
        # Torn XML (``sh`` cap, diagnostics ahead of a truncated plist) raises
        # xml.parsers.expat.ExpatError, which is not ValueError — that can
        # otherwise trigger HTTP 500 /api/raid.
        return {}
    return parsed if _isa(parsed, dict) else {}


def _disk_info(device: str) -> dict:
    """``diskutil info -plist`` for one device, as a plain dict."""
    if not _DEV_RE.match(device or ""):
        return {}
    return _plist([DISKUTIL, "info", "-plist", device], timeout=10)


_isa = _safe.safe_isinstance


_real = _safe.safe_real




#: CPython's angle-repr shape (``<X object at 0x7f...>``) — a raw heap
#: address, never RAID data.  Applied to the *coercion* arms only: real str
#: storage is data (a diskutil stderr tail quoting a repr serves verbatim).
_ADDR_REPR_RE = re.compile(r" at 0x[0-9a-fA-F]+>")


def _ident(value) -> str:
    """Plist device / mount field as text."""
    if _isa(value, (list, tuple)):
        try:
            # A malformed subclass ``__bool__``/``__getitem__`` bomb must cost
            # this field, never the page.
            value = value[0] if value else ""
        except _CONTROL_FLOW:
            raise
        except BaseException:
            return ""
    if _isa(value, (bytes, bytearray)):
        # Unbound base decode in a try (the modules9 rule): the old bound
        # ``bytes(value)`` copy consulted a subclass ``__bytes__``, and a
        # *lying* ``__class__`` claiming bytes rejects either call with a
        # TypeError outside any try — a raw 500 on the raid mutations
        # through _jsonable/_req_text.  An impostor that cannot decode
        # reads as an empty field like any other junk ident.
        # Both bases, real layout first-come (the modules12/logs12 rule):
        # picking the base off the *claimed* ``__class__`` handed a genuine
        # bytearray lying ``bytes`` to ``bytes.decode``, and its perfectly
        # decodable device id vanished to "" — the store silently dropped
        # from the boot-disk union again.
        decoded = None
        for base in (bytes, bytearray):
            try:
                decoded = base.decode(value, "utf-8", "replace")
                break
            except _CONTROL_FLOW:
                raise
            except BaseException:
                continue
        if decoded is not None:
            value = decoded
        # A lying-bytes claim over no byte storage falls through: a genuine
        # str device id whose ``__class__`` lied bytes can otherwise wipe to
        # "" here — the store silently dropped from the boot-disk union at the
        # wrong rank (the nas14 recovery rule); a total impostor still fails
        # the str gate below and reads as an empty ident.
    if not _isa(value, str):
        return ""
    # Malformed ``\\ud800`` in a plist Name can otherwise trigger HTTP 500 GET
    # /api/raid.
    try:
        return bytes.decode(str.encode(value, "utf-8", "replace"), "utf-8")
    except _CONTROL_FLOW:
        raise
    except BaseException:
        return ""


_key_text = _safe.key_text


def _jsonable(value, depth: int = 0):
    """Coerce values into JSON-safe native primitives."""
    return _safe.jsonable(value, depth, max_depth=16, unknown="text_or_none", impostor="none")


def _req_text(raw) -> str:
    """Mutation argument as text via the str() probe (never the digit-cap raise).

    Arguments arrive as str through Pydantic, but the service is also called
    in-process, and a malformed YAML/plist hex int is *already-int* — ``int(x,
    16)`` is exempt from CPython's 4300-digit parse cap — so the bare
    ``str()`` these call sites used raised the int->str digit-cap ValueError
    (a 500 on POST /api/raid/sets, /delete, /repair and /members/*) where
    every other junk value gets the coded refusal. A str() probe, not an
    ``_isa(str)`` gate: a finite numeric malformed must keep behaving as its
    string form and earn the same coded refusal path. Lone surrogates are
    scrubbed so a refusal's own params cannot 500 the error body.
    """
    if raw is None or _isa(raw, bool):
        return ""
    if _isa(raw, (bytes, bytearray)):
        # Unbound base decode in a try (the modules9 rule): a bytes-liar
        # argument rejects both the old ``bytes(raw)`` copy and the descriptor
        # with a raise outside any try — a raw 500 on the raid mutations where
        # every junk argument earns its coded refusal. An impostor that cannot
        # decode falls through to the str() probe. Both bases, real layout
        # first-come (the modules12/logs12 rule): a genuine bytearray lying
        # ``bytes`` can otherwise fail the claimed base's descriptor and fall
        # to the str() probe, which handed the ``bytearray(b'…')`` repr to the
        # validators instead of the text.
        for base in (bytes, bytearray):
            try:
                return base.decode(raw, "utf-8", "replace")
            except _CONTROL_FLOW:
                raise
            except BaseException:
                continue
    coerced = False
    if type(raw) is not str:
        if not _real(raw, str):
            # Slot probe (the maint14/nas14 rule): for a type that never
            # overrode ``__str__``/``__repr__`` the str() below answers the
            # default ``object.__repr__`` — ``<X object at 0x7f...>``, a raw
            # heap address — which can otherwise ride into the coded refusal's
            # own params (``raid.bad_device`` device=…, ``raid.bad_set``
            # uuid=…) and onto the wire.
            try:
                cls = type(raw)
                if cls.__str__ is object.__str__ and cls.__repr__ is object.__repr__:
                    return ""
            except _CONTROL_FLOW:
                raise
            except BaseException:
                return ""
            coerced = True
        try:
            raw = str(raw)
        except _CONTROL_FLOW:
            raise
        except BaseException:
            # The digit-cap ValueError, or a malformed whose __str__ raises.
            return ""
    # Unbound ``str.encode`` in a try: a subclass whose ``__str__`` answers
    # *self* keeps its bound encode bomb past the str() above, and the
    # descriptor rejects nothing real — junk coerces to "" for the coded
    # refusal path instead of raising.
    try:
        text = bytes.decode(str.encode(raw, "utf-8", "replace"), "utf-8")
    except _CONTROL_FLOW:
        raise
    except BaseException:
        return ""
    # The address belt, on the coercion arm only (real str storage is
    # data): a custom ``__repr__`` embedding a heap address the slot probe
    # cannot see must not reach a refusal param either.
    return "" if coerced and _ADDR_REPR_RE.search(text) else text


def _plain_map(value) -> dict | None:
    """*value* as a plain dict, or None for junk (the _plain_result rule).

    The plist walks below gate rows with ``_isa(row, dict)`` and then read
    them with bound ``.get`` — but ``isinstance`` honours a *lying*
    ``__class__``, so an impostor claiming dict passed the gate with no
    ``.get`` at all, and the AttributeError raised raw out of ``list_sets``
    / ``disk_topology`` / ``candidate_devices`` on the mutation path
    (``_resolve_set`` / ``_check_devices`` walk them outside ``_listing``'s
    guard) — a raw 500 on every POST /api/raid/* where every other junk row
    already drops.  ``dict()`` copies through the C-level storage, so a
    genuine subclass keeps its salvageable rows and no override can fire.
    """
    if type(value) is dict:
        return value
    if not _isa(value, dict):
        return None
    try:
        return dict(value)
    except _CONTROL_FLOW:
        raise
    except BaseException:
        return None


def _row_list(value) -> list:
    """A plist row table materialized under its own guard.

    The unbound ``__iter__`` in a try (the modules9 rule): a *lying*
    ``__class__`` claiming list passed the old ``_isa(value, list)`` gates
    and the loop header's TypeError raised raw out of the same mutation
    walks ``_plain_map`` covers.  A genuine list passes through untouched.
    """
    if type(value) is list:
        return value
    if not _isa(value, list):
        return []
    try:
        return list(list.__iter__(value))
    except _CONTROL_FLOW:
        raise
    except BaseException:
        return []


def _diskutil_on_disk() -> bool:
    """Fresh disk probe for the mutation-failure path only (vms/brew/rsync rule).

    ``Path.is_file()`` can itself raise on a dying volume (EIO/ESTALE); a disk
    that cannot even answer for /usr/sbin is not confirmably carrying it.
    """
    try:
        return Path(DISKUTIL).is_file()
    except (OSError, ValueError):
        return False


#: What a spawn of a gone binary reads like through run_admin: the shell's own
#: refusal (``sh: /usr/sbin/diskutil: command not found`` / ``No such file or
#: directory``) or sh()'s FileNotFoundError sentinel (``not found``).  Purely a
#: message-pattern gate: classification additionally requires the fresh
#: :func:`_diskutil_on_disk` probe to confirm the binary is really gone.
_VANISH_MARKERS = ("command not found", "no such file or directory", "not found")


def _admin_result(result) -> dict:
    # _isa: a ``__class__``-property bomb result would fail on the bare gate
    # itself — a raw 500 on every raid mutation one line ahead of the
    # laundering built to absorb junk shapes.
    cleaned = _jsonable(result) if _isa(result, dict) else {}
    if not _isa(cleaned, dict):
        return {"ok": False, "error": "failed"}
    # A diskutil that vanished between the eligibility check and the spawn (an
    # OS update mid-flight, a dying system volume) can otherwise surface as
    # the generic 500 ``admin.failed`` — "the privileged macOS operation
    # failed" sends the operator to re-enter a password that can never help.
    # The coded 503 fires only after a fresh disk probe confirms diskutil is
    # gone (the vms/brew/rsync rule); with the binary still on disk the raw
    # failure is the truth and keeps its own message. The probe runs only on
    # this failure path, never on a successful mutation.
    if not cleaned.get("ok") and cleaned.get("error") == "failed":
        message = _ident(cleaned.get("message") or "").lower()
        if any(marker in message for marker in _VANISH_MARKERS) and not _diskutil_on_disk():
            return {"ok": False, "error": "diskutil_missing"}
    return cleaned


def _run_admin(argv, *, timeout) -> dict:
    """The privileged-runner *call* itself guarded (the users12 rule).

    ``_admin_result`` launders ``run_admin``'s junk *answers*, but every
    mutation seam ran the call bare — and this module does not own the runner
    (tests and tooling patch it; the share_acl_svc ``_sh_call`` /
    ``_admin_sequence`` guarded-call rule). A malformed stub that *raises*
    instead of answering blew every POST /api/raid/* mutation one seam ahead
    of the launder built for its answers. A raising runner reads as the
    generic coded failure — with no message text it can never mint the
    disk-confirmed vanished-CLI 503 — while an honest answer keeps riding
    ``_admin_result`` untouched, cancelled / password_required shapes
    included.
    """
    try:
        return run_admin(argv, timeout=timeout)
    except _CONTROL_FLOW:
        raise
    except BaseException:
        return {"ok": False, "error": "failed"}


def _whole_disk(device: str) -> str:
    """``disk0s2`` → ``disk0``; a whole-disk id passes through unchanged."""
    m = re.match(r"^(disk\d{1,3})", _ident(device))
    return m.group(1) if m else ""


def _size_fields(raw) -> tuple:
    """JSON-safe ``(size_bytes, size_gb)``."""
    if type(raw) is bool or raw is None:
        return None, None
    try:
        # One guard around the probes and the coercion: a float-subclass
        # ``__eq__``/``__ne__`` bomb Size can otherwise detonate the NaN/inf
        # probes themselves (not the numeric trio the old except named).
        if _isa(raw, float) and (raw != raw or raw in (float("inf"), float("-inf"))):
            return None, None
        n = int(raw)
    except _CONTROL_FLOW:
        raise
    except BaseException:
        return None, None
    try:
        str(n)
    except ValueError:
        # A malformed plist Size already past CPython's int->str digit cap
        # survives ``int()`` unchanged and would otherwise raise ValueError on
        # json.dumps itself on GET /api/raid (the 400-digit class only lost
        # its GB figure).
        return None, None
    try:
        str(n)
    except ValueError:
        # A malformed plist Size already past CPython's int->str digit cap
        # survives ``int()`` unchanged and would otherwise raise ValueError on
        # json.dumps itself on GET /api/raid (the 400-digit class only lost
        # its GB figure).
        return None, None
    try:
        gb = round(n / 2**30, 1)
    except OverflowError:
        return n, None
    if gb != gb or gb in (float("inf"), float("-inf")):
        gb = None
    return n, gb


def _finite_float(raw):
    try:
        # One guard around the gate and the coercion: an ``__eq__``-bomb
        # rebuild percent can otherwise detonate the ``in (None, "")``
        # membership probe itself (not the numeric trio the old except named).
        if _isa(raw, bool) or raw in (None, ""):
            return None
        value = float(raw)
    except _CONTROL_FLOW:
        raise
    except BaseException:
        return None
    if value != value or value in (float("inf"), float("-inf")):
        return None
    return value


def disk_topology() -> dict[str, dict]:
    """Map every physical whole disk to the volumes it actually carries.

    This indirection is the whole reason the naive version of this check was
    wrong.  On an Apple-silicon Mac the boot volume is *not* a partition of the
    boot disk: ``/`` is a sealed snapshot on ``disk3s1``, ``disk3`` is a
    synthesized APFS container, and only that container's
    ``APFSPhysicalStores`` entry (``disk0s2``) ties it back to ``disk0``.  Walking
    partitions alone therefore reports ``disk0`` as carrying no mounted volume,
    which would have offered the boot disk as a RAID member.
    """
    # _plain_map / _row_list at every rank: this module does not own the
    # plist provider (tests and tooling patch it), and a lying-``__class__``
    # impostor at any rank — the document, the disk table, a disk row, a
    # partition/store/volume row — passed the old ``_isa`` gates and blew
    # the bound read behind them, a raw 500 on every POST /api/raid/*
    # through _check_devices' fresh enumeration.
    data = _plain_map(_plist([DISKUTIL, "list", "-plist"], timeout=12)) or {}
    topology: dict[str, dict] = {}

    def slot(whole: str) -> dict:
        return topology.setdefault(whole, {"volumes": [], "system": False, "containers": []})

    entries = [
        plain
        for plain in (_plain_map(d) for d in _row_list(data.get("AllDisksAndPartitions")))
        if plain is not None
    ]

    # Pass 1: plain partition tables — a mount here belongs to this disk directly.
    for disk in entries:
        whole = _ident(disk.get("DeviceIdentifier"))
        if not whole:
            continue
        record = slot(whole)
        for part in _row_list(disk.get("Partitions")):
            part = _plain_map(part)
            if part is None:
                continue
            mount = _ident(part.get("MountPoint"))
            if mount:
                record["volumes"].append({
                    "device": _ident(part.get("DeviceIdentifier")),
                    "mount": mount,
                    "name": _ident(part.get("VolumeName")),
                })

    # Pass 2: APFS containers — attribute their volumes to the physical stores.
    for disk in entries:
        stores = _row_list(disk.get("APFSPhysicalStores"))
        volumes = _row_list(disk.get("APFSVolumes"))
        if not stores:
            continue
        backing: set[str] = set()
        for store in stores:
            plain_store = _plain_map(store)
            if plain_store is not None:
                raw = plain_store.get("DeviceIdentifier") or plain_store.get("APFSPhysicalStore")
            else:
                raw = store
            whole = _whole_disk(raw)
            if whole:
                backing.add(whole)
        container = _ident(disk.get("DeviceIdentifier"))
        container_internal = bool(disk.get("OSInternal"))
        for whole in backing:
            record = slot(whole)
            record["containers"].append(container)
            if container_internal:
                record["system"] = True
            for vol in volumes:
                vol = _plain_map(vol)
                if vol is None:
                    continue
                mounts = [_ident(vol.get("MountPoint"))]
                # A sealed system volume is mounted as a snapshot, so its own
                # MountPoint is empty and `/` only appears under MountedSnapshots.
                for snap in _row_list(vol.get("MountedSnapshots")):
                    snap = _plain_map(snap)
                    if snap is not None:
                        mounts.append(_ident(snap.get("SnapshotMountPoint")))
                for mount in [m for m in mounts if m]:
                    record["volumes"].append({
                        "device": _ident(vol.get("DeviceIdentifier")),
                        "mount": mount,
                        "name": _ident(vol.get("VolumeName")),
                    })
                if bool(vol.get("OSInternal")):
                    record["system"] = True

    # Pass 3: classify by mount point, which is the authoritative signal.
    for record in topology.values():
        for vol in record["volumes"]:
            mount = vol["mount"]
            if mount in ("/", "/System/Volumes/Data") or mount.startswith("/System/"):
                record["system"] = True
    return topology


def _parse_members(raw) -> list[dict]:
    members = []
    # _row_list + _plain_map (the disk_topology rule): a lying-``__class__``
    # member table or row passed the old gates and blew the walk or the
    # bound ``.get`` behind them — raw on the mutation path via _resolve_set.
    for entry in _row_list(raw):
        entry = _plain_map(entry)
        if entry is None:
            continue
        status = _ident(entry.get("MemberStatus") or entry.get("AppleRAIDMemberStatus") or "")
        size_bytes, size_gb = _size_fields(entry.get("Size"))
        members.append({
            "device": _ident(entry.get("AppleRAIDMemberDeviceNode") or entry.get("DeviceIdentifier") or "").replace("/dev/", ""),
            "uuid": _ident(entry.get("AppleRAIDMemberUUID") or ""),
            "status": status,
            "healthy": status.lower() in ("online", "ok"),
            "rebuild_percent": _finite_float(entry.get("AppleRAIDMemberRebuildPercent")),
            "size_bytes": size_bytes,
            "size_gb": size_gb,
        })
    return members


def list_sets() -> list[dict]:
    # _plain_map / _row_list (the disk_topology rule): a lying-``__class__``
    # impostor as the plist document, the set table or a set row passed the
    # old ``_isa`` gates and blew the bound reads behind them — a raw 500 on
    # POST /api/raid/* through _resolve_set, outside the _listing guard.
    data = _plain_map(_plist([DISKUTIL, "appleRAID", "list", "-plist"], timeout=15)) or {}
    sets = []
    for entry in _row_list(data.get("AppleRAIDSets")):
        # _plain_map: a ``__class__``-bomb (or dict-liar) set row can
        # otherwise detonate this gate — or the ``.get`` reads below it — on
        # the mutation path and 500 POST /api/raid/* raw.
        entry = _plain_map(entry)
        if entry is None:
            continue
        members = _parse_members(entry.get("AppleRAIDMembers") or entry.get("Members") or [])
        status = _ident(entry.get("Status") or entry.get("AppleRAIDSetStatus") or "")
        level = _ident(entry.get("Level") or entry.get("AppleRAIDSetLevel") or "").lower()
        size_bytes, size_gb = _size_fields(entry.get("Size"))
        degraded = status.lower() in ("degraded", "failed") or any(not m["healthy"] for m in members)
        sets.append({
            "uuid": _ident(entry.get("AppleRAIDSetUUID") or entry.get("SetUUID") or ""),
            "name": _ident(entry.get("Name") or entry.get("AppleRAIDSetName") or ""),
            "level": level,
            "status": status,
            "degraded": degraded,
            # Only a mirror survives losing a member; say so rather than letting
            # the UI imply that any RAID level is protection.
            "redundant": level == "mirror",
            "device": _ident(entry.get("AppleRAIDSetDeviceNode") or "").replace("/dev/", ""),
            "size_bytes": size_bytes,
            "size_gb": size_gb,
            "members": members,
            "member_count": len(members),
            "rebuilding": any(
                m.get("rebuild_percent") not in (None, "", 100) for m in members
            ),
        })
    return sets


def _member_disks(disks) -> set:
    """Whole disks that already belong to an AppleRAID set.

    From the set listing (every member, whatever its status) and, as a
    backstop when that listing cannot be read, any ``Apple_RAID`` partition.
    """
    found: set = set()
    try:
        for entry in list_sets():
            for member in entry.get("members") or []:
                whole = _whole_disk(member.get("device"))
                if whole:
                    found.add(whole)
    except _CONTROL_FLOW:
        raise
    except BaseException:
        pass
    for device, disk in disks:
        for part in _row_list(disk.get("Partitions")):
            part = _plain_map(part)
            if part is not None and "apple_raid" in _ident(part.get("Content")).lower():
                found.add(device)
    return found


def candidate_devices() -> list[dict]:
    """Whole disks that could join a new set, and why the rest cannot.

    ``diskutil list physical`` is the source, so disk-image and synthesized
    container devices are excluded before this even runs.  A disk that merely
    holds data is still offered, but with its mounted volumes attached so the UI
    can spell out exactly what an erase would destroy — silently hiding it would
    be worse, because the operator would not learn why their disk is missing.
    """
    topology = disk_topology()
    # Same _plain_map / _row_list laundering as disk_topology: this listing
    # also feeds the mutation path (_check_devices re-verifies members here),
    # where a lying-``__class__`` impostor can otherwise raise raw.
    data = _plain_map(_plist([DISKUTIL, "list", "-plist", "physical"], timeout=12)) or {}

    disks = [
        (_ident(plain.get("DeviceIdentifier")), plain)
        for plain in (_plain_map(d) for d in _row_list(data.get("AllDisksAndPartitions")))
        if plain is not None
    ]
    disks = [(device, disk) for device, disk in disks if _DEV_RE.fullmatch(device)]

    # One `diskutil info` per disk, and none of them depends on another.  In series
    # this grew with the number of physical disks -- and the machines this page
    # exists for are the ones with the most of them.  `_disk_info` cannot raise (its
    # `_plist` answers {} on every failure), which is what `fan_out` requires, and
    # `fan_out` keeps `diskutil list` order so the picker does not reorder between
    # refreshes.  Bounded width: concurrent `diskutil info` calls contend inside
    # diskutil, and past 8 the batch measured slower rather than faster.
    infos = fan_out(lambda item: _disk_info(item[0]), disks, max_workers=_INFO_WORKERS)

    # A member of an existing set carries an Apple_RAID partition with no
    # mount point (the set's volume lives on the synthesized set disk), so it
    # looked like an empty disk and was offered for create/add/repair -- each
    # of which erases it out of a live set.
    members = _member_disks(disks)

    out = []
    for (device, disk), info in zip(disks, infos):
        # _plain_map: a dict-liar ``diskutil info`` answer from a patched
        # provider passed the shape check inside _plist's replacement and
        # blew the bound ``.get`` reads below.
        info = _plain_map(info) or {}
        size_bytes, size_gb = _size_fields(info.get("TotalSize") or disk.get("Size"))
        record = topology.get(device) or {"volumes": [], "system": False}
        mounted = [
            {"mount": v["mount"], "name": v["name"], "device": v["device"]}
            for v in record["volumes"]
        ]
        blocked = "system" if record["system"] else ("raid_member" if device in members else "")
        out.append({
            "device": device,
            "name": _ident(info.get("MediaName")) or _ident(info.get("IORegistryEntryName")) or device,
            "size_bytes": size_bytes,
            "size_gb": size_gb,
            "internal": bool(info.get("Internal")),
            "solid_state": bool(info.get("SolidState")),
            "protocol": _ident(info.get("BusProtocol")),
            "mounted_volumes": mounted,
            "has_data": bool(mounted),
            "eligible": not blocked,
            "blocked_reason": blocked,
        })
    return out


def _listing(provider) -> list:
    """A listing provider's answer materialized under its own guard."""
    try:
        rows = provider()
    except _CONTROL_FLOW:
        raise
    except BaseException:
        return []
    # _isa: a ``__class__``-bomb listing would fail on this gate *outside* the
    # trys on either side of it and would otherwise trigger HTTP 500 on GET
    # /api/raid.
    if not _isa(rows, list):
        return []
    try:
        return [r for r in list.__iter__(rows) if _isa(r, dict)]
    except _CONTROL_FLOW:
        raise
    except BaseException:
        return []


def _flagged(rows: list, key: str) -> int:
    """How many rows carry a truthy *key*; a hostile row counts as false."""
    total = 0
    for row in rows:
        try:
            if bool(dict.get(row, key)):
                total += 1
        except _CONTROL_FLOW:
            raise
        except BaseException:
            continue
    return total


@cached_snapshot(_CACHE_TTL)
def overview(force: bool = False) -> dict:
    sets = _listing(list_sets)
    data = {
        "ts": strftime_now("%Y-%m-%d %H:%M:%S"),
        "sets": sets,
        "count": len(sets),
        # dict.get + a guarded bool, not ``s["degraded"]``: a row that lost
        # its own flag KeyError'd the count, and a malformed ``__bool__`` bomb
        # would fail on the truth test itself.
        "degraded": _flagged(sets, "degraded"),
        "rebuilding": _flagged(sets, "rebuilding"),
        "candidates": _listing(candidate_devices),
        "levels": list(LEVELS),
        "filesystems": list(FILESYSTEMS),
    }
    return data


def invalidate() -> None:
    overview.invalidate()


# ── mutations ────────────────────────────────────────────────────────────────

def _check_devices(devices: list[str], *, minimum: int) -> list[str]:
    """Validate and re-verify member devices against a fresh enumeration."""
    cleaned: list[str] = []
    # Guarded unbound walk (the smart_test_svc.set_schedule rule): the routes
    # hand over Pydantic-exact lists, but the service is also called
    # in-process, and a malformed list-subclass ``__bool__``/``__iter__`` bomb
    # can otherwise blow the old ``(devices or [])`` raw — past the router's
    # RaidError catch — where every junk device already earns the coded
    # ``raid.bad_device`` refusal. The unbound ``__iter__`` in a try (the
    # modules9 rule nfs_svc's save_exports already carries): a *lying*
    # ``__class__`` claiming list/tuple passed the ``_isa`` gate with no real
    # sequence storage, and the descriptor's TypeError raised raw past the
    # router's RaidError catch — a raw 500 where an empty table earns the
    # coded ``raid.too_few_members`` refusal.
    try:
        if _isa(devices, list):
            rows = list.__iter__(devices)
        elif _isa(devices, tuple):
            rows = tuple.__iter__(devices)
        else:
            rows = iter(())
    except _CONTROL_FLOW:
        raise
    except BaseException:
        rows = iter(())
    for device in rows:
        # _req_text, not str(): a malformed int already past CPython's
        # int->str digit cap made ``str(device)`` itself ValueError out of the
        # endpoint instead of the coded refusal every other junk device gets
        # (the storage_pool_svc._validate convention).
        value = _req_text(device).strip().replace("/dev/", "")
        if not _DEV_RE.match(value):
            raise RaidError("raid.bad_device", device=value[:40])
        if value in cleaned:
            raise RaidError("raid.duplicate_device", device=value)
        cleaned.append(value)
    if len(cleaned) < minimum:
        raise RaidError("raid.too_few_members", minimum=minimum)

    eligible = {c["device"] for c in candidate_devices() if c["eligible"]}
    for device in cleaned:
        if device not in eligible:
            raise RaidError("raid.device_not_eligible", device=device)
    return cleaned


def create_set(
    *,
    level: str,
    name: str,
    filesystem: str,
    devices: list[str],
    confirm: bool,
    confirm_phrase: str,
) -> dict:
    """Build a new AppleRAID set.  Erases every selected device."""
    # _req_text throughout: ``(level or "").strip()`` AttributeError'd (a 500)
    # on any in-process non-str malformed where the coded refusal below is the
    # contract.
    level = _req_text(level).strip().lower()
    if level not in LEVELS:
        raise RaidError("raid.bad_level", level=level[:20], choices=", ".join(LEVELS))
    filesystem = _req_text(filesystem).strip()
    if filesystem not in FILESYSTEMS:
        raise RaidError("raid.bad_filesystem", fs=filesystem[:20], choices=", ".join(FILESYSTEMS))
    name = _req_text(name).strip()
    if not _NAME_RE.match(name):
        raise RaidError("raid.bad_name")
    if not confirm:
        raise RaidError("raid.confirm_required")
    if _req_text(confirm_phrase).strip() != "ERASE":
        raise RaidError("raid.confirm_phrase_mismatch")

    # A mirror needs two members; a stripe needs two to be a stripe at all; a
    # concat set is meaningful from two upward.
    members = _check_devices(devices, minimum=2)

    result = _run_admin(
        [DISKUTIL, "appleRAID", "create", level, name, filesystem, *members],
        timeout=900,
    )
    invalidate()
    # _isa + guarded reads: a ``__class__``-bomb result — or a subclass
    # whose ``.get``/copy raises — must reach _admin_result's laundering,
    # never 500 POST /api/raid/sets at this enrichment step.
    if _isa(result, dict):
        try:
            enriched = dict(result)
            if enriched.get("ok"):
                enriched.update(level=level, name=name, members=members)
                result = enriched
        except _CONTROL_FLOW:
            raise
        except BaseException:
            pass
    return _admin_result(result)


def delete_set(*, set_uuid: str, confirm: bool, confirm_phrase: str) -> dict:
    """Tear a set down.  Every member is erased."""
    target = _resolve_set(set_uuid)
    if not confirm:
        raise RaidError("raid.confirm_required")
    if _req_text(confirm_phrase).strip() != target["name"]:
        raise RaidError("raid.confirm_name_mismatch", name=target["name"])
    result = _run_admin([DISKUTIL, "appleRAID", "delete", target["uuid"]], timeout=600)
    invalidate()
    return _admin_result(result)


def _resolve_set(set_uuid: str) -> dict:
    """Look a set up by UUID from a fresh enumeration."""
    # _req_text, not str(): an already-int over-cap uuid would otherwise raise
    # ValueError on here instead of the coded ``raid.bad_set`` refusal.
    value = _req_text(set_uuid).strip()
    if not re.fullmatch(r"[0-9A-Fa-f-]{8,64}", value):
        raise RaidError("raid.bad_set")
    for entry in list_sets():
        if entry["uuid"].lower() == value.lower():
            return entry
    raise RaidError("raid.set_not_found", uuid=value[:40])


def repair_mirror(*, set_uuid: str, device: str, confirm: bool) -> dict:
    """Replace a failed mirror member.  Erases the incoming device."""
    target = _resolve_set(set_uuid)
    if target["level"] != "mirror":
        raise RaidError("raid.not_a_mirror")
    if not confirm:
        raise RaidError("raid.confirm_required")
    members = _check_devices([device], minimum=1)
    result = _run_admin(
        [DISKUTIL, "appleRAID", "repairMirror", target["uuid"], members[0]],
        timeout=900,
    )
    invalidate()
    return _admin_result(result)


def add_member(*, set_uuid: str, device: str, confirm: bool) -> dict:
    """Grow a mirror or concat set by one member.  Erases the incoming device."""
    target = _resolve_set(set_uuid)
    if target["level"] == "stripe":
        raise RaidError("raid.stripe_not_growable")
    if not confirm:
        raise RaidError("raid.confirm_required")
    members = _check_devices([device], minimum=1)
    result = _run_admin(
        [DISKUTIL, "appleRAID", "add", "member", members[0], target["uuid"]],
        timeout=900,
    )
    invalidate()
    return _admin_result(result)


def remove_member(*, set_uuid: str, member_uuid: str, confirm: bool) -> dict:
    """Detach one member from a set, leaving the set with fewer copies."""
    target = _resolve_set(set_uuid)
    # Same probe as _resolve_set: str() of an over-cap member uuid was the
    # digit-cap ValueError, not the coded ``raid.member_not_found``.
    value = _req_text(member_uuid).strip()
    known = {m["uuid"].lower() for m in target["members"] if m["uuid"]}
    if value.lower() not in known:
        raise RaidError("raid.member_not_found", uuid=value[:40])
    if not confirm:
        raise RaidError("raid.confirm_required")
    if target["level"] == "mirror" and target["member_count"] <= 2:
        raise RaidError("raid.last_redundant_member")
    # Count healthy copies, not members: a three-way mirror with two failed
    # members passed the count above and let the only online copy go.
    healthy = {m["uuid"].lower() for m in target["members"] if m["uuid"] and m["healthy"]}
    if value.lower() in healthy and len(healthy) <= 1:
        raise RaidError("raid.last_redundant_member")
    result = _run_admin(
        [DISKUTIL, "appleRAID", "remove", value, target["uuid"]],
        timeout=600,
    )
    invalidate()
    return _admin_result(result)
