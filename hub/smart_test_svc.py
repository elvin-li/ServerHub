"""SMART self-tests, schedules and history — Unraid's disk health tab, on macOS.

``hub/storage_svc.py`` already reads SMART *attributes*.  What both Unraid and OMV
add on top, and what actually catches a dying disk before it takes data with it,
is the *self-test*: the drive's own internal scan, run on a schedule, with its
result log kept over time.

Three practical macOS constraints shape this module:

* ``smartctl -t`` writes to the device, so it needs root.  Attribute reads usually
  do not.  Each call therefore tries unprivileged first, then passwordless
  ``sudo -n``, and only falls back to the interactive authorization sheet for
  operator-initiated runs.  A scheduled run has no operator to click the sheet, so
  it requires the passwordless rule from ``deploy/sudoers.d/serverhub`` and reports
  clearly when that rule is missing instead of failing silently.
* Apple NVMe controllers expose no ATA self-test.  Capability is probed per device
  and the UI is told which tests a given disk actually supports.
* Results outlive the process, so history is journalled to ``data/`` rather than
  held in memory.
"""
from __future__ import annotations

import json
import re
import threading
import time
from pathlib import Path

from fastapi import HTTPException

from hub.config import cfg, update_settings
from hub.macos_admin import run_admin
from hub.paths import DATA_DIR, SMARTCTL
from hub.secure_io import file_lock, replace_bytes
from hub.util import (
    cached_snapshot, fan_out, read_text_capped, safe_json_loads, sh, smartctl_readable,
    strftime_now,
)

_CONTROL_FLOW = (KeyboardInterrupt, SystemExit)
_ADDR_REPR_RE = re.compile(r" at 0x[0-9a-fA-F]+>")

HISTORY_PATH = DATA_DIR / "smart-tests.json"
#: Leftover multi-MB smart-tests.json used to OOM GET /api/smart.
_HISTORY_CAP = 256 * 1024

#: ``/dev/disk4`` — the only device shape accepted into any argv here.
_DEV_RE = re.compile(r"^/dev/disk\d{1,3}$")

TEST_KINDS = ("short", "long", "conveyance", "offline")

#: Rough ceilings so the UI can say "come back later" instead of polling forever.
#: Only a fallback: a drive that reports its own polling times overrides these.
_KIND_HINT_MINUTES = {"short": 2, "conveyance": 5, "long": 120, "offline": 30}

#: How ``smartctl -c`` names each kind, which is not how the panel names them.
#:
#: The ATA spec -- and therefore smartctl -- calls the full surface scan the
#: *extended* self-test; ``smartctl -t`` still takes ``long`` as the argument, so
#: the panel uses "long" throughout.  Scanning the output for "long self-test"
#: matched nothing on any real drive, so ``long`` never reached ``supported``:
#: :func:`start_test` answered ``kind_unsupported``, and a schedule configured for
#: it was journalled as ``unsupported`` and skipped on every run, so the disk was
#: never actually scanned.  ``offline`` is keyed off the offline-data-collection
#: block rather than a routine line, which is where smartctl reports it.
_KIND_TOKENS: dict[str, tuple[str, ...]] = {
    "short": ("short self-test",),
    "long": ("extended self-test",),
    "conveyance": ("conveyance self-test",),
    "offline": ("offline data collection",),
}

#: The routine-line label whose recommended polling time gives each kind's duration.
#: ``offline`` is absent: its cost is reported as "Total time to complete Offline
#: data collection" in seconds, not as a polling time in minutes.
_POLLING_LABELS = {"short": "Short", "long": "Extended", "conveyance": "Conveyance"}


def _polling_time_pattern(label: str) -> str:
    """Match *label*'s recommended polling time in minutes.

    Two details that the previous ``(\\d+)\\s*minutes`` got wrong:

    * smartctl parenthesises the number -- ``recommended polling time: (   2)
      minutes.`` -- so the closing paren sits between the digits and the unit and
      nothing ever matched.  Every duration therefore came from
      :data:`_KIND_HINT_MINUTES` instead of from the drive.
    * the gap may not cross into another routine's block.  A drive that names a
      routine but omits its polling line would otherwise borrow the next
      routine's number, reporting a 2-minute conveyance scan as the extended
      test's duration.
    """
    gap = r"(?:(?!self-test routine).){0,80}?"
    return (
        rf"{label} self-test routine{gap}recommended polling time"
        rf".{{0,40}}?\(\s*(\d+)\s*\)\s*minutes"
    )

SCHEDULE_INTERVALS = {
    "off": 0,
    "daily": 86400,
    "weekly": 7 * 86400,
    "biweekly": 14 * 86400,
    "monthly": 30 * 86400,
}


def _parsed_int(text) -> int | None:
    """int() of a regex-captured digit run, or None past CPython's str->int cap.

    ``(\\d+)`` bounds the charset but not the length: ``int()`` of a >4300-digit
    smartctl leftover is ValueError (CPython's str->int cap).  A polling time
    past the cap used to raise out of ``_capabilities`` and 500
    POST /api/smart/test through ``start_test``, and a self-test log row's
    index/hours past it cost the whole disk row (``probe_failed``) on
    GET /api/smart through ``_device_report``.
    """
    try:
        return int(text)
    except (TypeError, ValueError):
        return None

_history_lock = threading.Lock()
_scheduler_stop: threading.Event | None = None
_scheduler_thread: threading.Thread | None = None

_CACHE_TTL = 30.0


# ── smartctl plumbing ────────────────────────────────────────────────────────

#: Device-type flags smartctl needs per transport, tried in order.
#:
#: This list is short on purpose.  macOS does not give userspace a SCSI/ATA
#: passthrough for USB and Thunderbolt bridges the way Linux does: every
#: ``-d sat``, ``-d scsi`` and ``-d usb*`` variant answers "Not a device of type
#: 'scsi'" for an external enclosure, so probing them only burns a process spawn
#: per disk per boot.  In practice ``smartctl --scan`` finds exactly one thing on
#: an Apple-silicon Mac: the internal NVMe controller.  External-disk health is
#: therefore reported as unavailable-by-transport rather than as a drive fault.
_DEVICE_TYPE_CANDIDATES: tuple[tuple[str, ...], ...] = ((), ("-d", "nvme"))

#: device node → the flag tuple that worked, so the probe runs once per process.
_device_type_cache: dict[str, tuple[str, ...]] = {}
_DEVICE_TYPE_CACHE_MAX = 64

#: One lock per device node, guarding that device's transport probe.
_device_type_locks: dict[str, threading.Lock] = {}
_device_type_locks_guard = threading.Lock()

#: Concurrent per-disk SMART reads. Each disk is an independent controller
#: conversation, so the ceiling is about not queueing dozens of smartctl processes
#: on a host with a large enclosure rather than about contention.
_DEVICE_WORKERS = 8


def _rc_int(rc) -> int:
    """Exact exit status for the ``==`` / ``in`` probes; a bomb reads as failure.

    This module does not own ``sh`` (tests and tooling patch it), and an
    rc-*subclass* whose ``__eq__`` raises used to detonate ``rc == 0`` /
    ``rc in (0, 4)`` — out of ``_device_nodes`` and
    ``passwordless_available`` that was a raw 500 on GET /api/smart (both
    run unguarded under ``overview``'s fan-out), and out of
    ``_raw_smartctl`` / ``start_test``'s own spawn a raw 500 on
    POST /api/smart/test where every junk answer already earns a coded
    refusal.  ``-255`` is no honest smartctl exit and never the ``sh``
    spawn sentinel, so a bomb keeps each caller's existing failure branch.
    """
    try:
        if type(rc) is bool:
            return int(rc)
        if _isa(rc, int):
            return int.__index__(rc)
        return int(rc)
    except _CONTROL_FLOW:
        raise
    except BaseException:
        return -255


def _sh3(value) -> tuple:
    """Exact ``(rc, out, err)`` storage from a possibly-poisoned ``sh`` answer.

    A real spawn always answers an exact 3-tuple, but this module does not
    own ``sh`` (tests and tooling patch it), and every spawn unpacked the
    answer bare: a tuple *subclass* whose bound ``__iter__`` bombs — or a
    lying ``__class__`` impostor claiming tuple over no real sequence
    storage, or a wrong-arity answer — detonated ``passwordless_available``
    inside ``overview``'s fan-out (a raw 500 on GET /api/smart) and the
    spawns in ``start_test`` / ``abort_test`` (raw 500s on
    POST /api/smart/test and /api/smart/abort) one seam before the
    ``_rc_int`` guards storage10 built (the vms11/network10 ``_sh3``
    rule).  The unbound base reads see the real C-level storage, so an
    honest answer in a subclass wrapper survives untouched — the
    vanished-spawn sentinel included; junk degrades to ``(-255, "", "")``
    — nonzero, and never ``sh``'s ``-1`` sentinel, so an unusable answer
    cannot forge the confirmed-vanished ``smartctl_missing`` refusal in
    :func:`_spawn_missing` either.
    """
    if type(value) is tuple:
        items = value
    elif _isa(value, tuple):
        try:
            items = tuple(tuple.__iter__(value))
        except _CONTROL_FLOW:
            raise
        except BaseException:
            return (-255, "", "")
    elif _isa(value, list):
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


def _spawn(argv, timeout) -> tuple:
    """One guarded spawn: an ``sh``-laundered 3-tuple even when the runner raises.

    ``hub.util.sh`` itself never raises — every failure is a return code —
    but this module does not own it, and a leftover runner that raises
    instead of answering used to 500 the same three routes ``_sh3``
    launders the answer shape for, plus the scheduler tick's own spawn in
    ``run_due_tests`` (the vms11 runner-seam rule).  A raising runner
    reads as ``(-255, "", "")``: nonzero — a runner that cannot answer is
    not consent to claim a self-test started — with empty streams, so it
    can match no vanished-CLI marker.
    """
    try:
        return _sh3(sh(argv, timeout=timeout))
    except _CONTROL_FLOW:
        raise
    except BaseException:
        return (-255, "", "")


def _raw_smartctl(argv: list[str], *, timeout: int) -> tuple[int, str, str]:
    """Run smartctl unprivileged, retrying under ``sudo -n`` on a denial.

    smartctl uses the exit status as a bitfield: bit 0 (value 1) means the command
    line itself was wrong, and bit 2 (value 4) means a SMART command failed while
    the returned data is still usable.  Only a permission complaint justifies the
    privileged retry.
    """
    rc, out, err = _spawn([SMARTCTL, *argv], timeout)
    rc, out, err = _rc_int(rc), _as_text(out), _as_text(err)
    blob = f"{out}\n{err}".lower()
    if not smartctl_readable(rc) and any(
        token in blob for token in ("permission", "operation not permitted", "access denied")
    ):
        rc, out, err = _spawn(["/usr/bin/sudo", "-n", SMARTCTL, *argv], timeout)
        rc, out, err = _rc_int(rc), _as_text(out), _as_text(err)
    return rc, out, err


def _unsupported(out: str, err: str) -> bool:
    return "not supported by device" in f"{out}\n{err}".lower()


def _device_type_lock(device: str) -> threading.Lock:
    with _device_type_locks_guard:
        if len(_device_type_locks) >= _DEVICE_TYPE_CACHE_MAX and device not in _device_type_locks:
            for k in [k for k, lk in _device_type_locks.items() if not lk.locked()]:
                _device_type_locks.pop(k, None)
        lock = _device_type_locks.get(device)
        if lock is None:
            lock = _device_type_locks[device] = threading.Lock()
        return lock


def _cache_device_type(device: str, flags: tuple[str, ...]) -> None:
    if device not in _device_type_cache and len(_device_type_cache) >= _DEVICE_TYPE_CACHE_MAX:
        _device_type_cache.pop(next(iter(_device_type_cache)), None)
    _device_type_cache[device] = flags


def device_type(device: str) -> tuple[str, ...]:
    """The smartctl ``-d`` flags this device answers to (possibly none).

    Single-flight per device. The probe costs up to two ``smartctl -i`` spawns, and
    now that disks are read concurrently, threads arriving on a cold cache would
    each pay for it and then race to store the same answer. The fast path stays
    lock-free, and the check is repeated inside the lock because the winner fills
    the cache while the others are still waiting on it.
    """
    cached = _device_type_cache.get(device)
    if cached is not None:
        return cached
    with _device_type_lock(device):
        cached = _device_type_cache.get(device)
        if cached is not None:
            return cached
        for flags in _DEVICE_TYPE_CANDIDATES:
            rc, out, err = _raw_smartctl([*flags, "-i", device], timeout=12)
            if smartctl_readable(_rc_int(rc)) and not _unsupported(out, err):
                _cache_device_type(device, flags)
                return flags
        _cache_device_type(device, ())
        return ()


def _type_flags(device) -> tuple[str, ...]:
    """The transport flags as an exact tuple of exact base strs; junk reads auto.

    This module does not own :func:`device_type` at the seam (tests and
    tooling patch it), and every consumer used the raw answer bare: a
    provider that *raises* — or answers a lying ``__class__`` impostor
    claiming tuple, a subclass whose bound ``__iter__`` bombs, or entries
    that are not text — detonated the ``list(device_type(node))`` /
    ``[*flags]`` splats in ``start_test`` / ``abort_test`` / ``_smartctl``
    and the ``" ".join`` in ``_capabilities`` (raw 500s on
    POST /api/smart/test and /api/smart/abort where every junk answer
    already earns a coded refusal; the storage11 runner-seam rule one
    provider up).  The unbound base reads see the real C-level storage, so
    an honest answer in a subclass wrapper survives — ``str.__str__`` base
    copies keep an honest subclass flag's text.  Anything unreadable
    degrades to ``()``: smartctl's auto transport, the same answer an
    unprobeable device already gets — never a torn half of a ``-d nvme``
    pair.
    """
    try:
        raw = device_type(device)
    except _CONTROL_FLOW:
        raise
    except BaseException:
        return ()
    if type(raw) is tuple:
        items = raw
    elif _isa(raw, tuple):
        try:
            items = tuple(tuple.__iter__(raw))
        except _CONTROL_FLOW:
            raise
        except BaseException:
            return ()
    elif _isa(raw, list):
        try:
            items = tuple(list.__getitem__(raw, slice(None)))
        except _CONTROL_FLOW:
            raise
        except BaseException:
            return ()
    else:
        return ()
    flags: list[str] = []
    for flag in items:
        if type(flag) is str:
            flags.append(flag)
            continue
        if not _isa(flag, str):
            return ()
        try:
            flags.append(str.__str__(flag))
        except _CONTROL_FLOW:
            raise
        except BaseException:
            return ()
    return tuple(flags)


def _smartctl(args: list[str], *, timeout: int = 20) -> tuple[int, str, str]:
    """Run smartctl for a device, injecting the transport flags it needs.

    The device node is the last element of *args*, matching smartctl's own usage.
    """
    if args and str(args[-1]).startswith("/dev/"):
        # _type_flags, not the raw provider: a raising / wrong-shape
        # device_type used to blow the splat below — through _caps_raw
        # that was a raw 500 on POST /api/smart/test.
        flags = _type_flags(args[-1])
        argv = [*args[:-1], *flags, args[-1]]
    else:
        argv = list(args)
    return _raw_smartctl(argv, timeout=timeout)


def _spawn_missing(rc: int, out, err) -> bool:
    """True when a smartctl spawn failed like a vanished binary.

    ``sh`` collapses every FileNotFoundError spawn into the exact ``(-1,
    "not found")`` sentinel (the docker_cli.looks_cli_vanished convention),
    and a sudo wrapper whose target is gone relays ``command not found``
    with a real exit code.  Purely a message-pattern gate: callers must
    still confirm with a fresh :func:`_smartctl_installed` disk probe, so a
    permission denial or a genuine smartctl exit keeps its original
    fallback (the authorization sheet), never the tool-absent 503.
    """
    # _rc_int: this predicate takes raw ``sh`` answers, and an rc-subclass
    # ``__eq__`` bomb used to detonate the membership probe itself.
    rc = _rc_int(rc)
    if smartctl_readable(rc):
        return False
    out_t, err_t = _as_text(out), _as_text(err)
    if rc == -1 and (out_t.strip() == "not found" or err_t.strip() == "not found"):
        return True
    blob = f"{out_t}\n{err_t}".lower()
    return "command not found" in blob or "no such file or directory" in blob


def passwordless_available() -> bool:
    """Whether ``sudo -n smartctl`` works, i.e. scheduled tests can run headless."""
    # _spawn as well as _rc_int: this runs unguarded inside overview()'s
    # fan-out, and an rc-subclass ``__eq__`` bomb — or a runner that raises
    # / answers a wrong shape — was a raw 500 on GET /api/smart.
    rc, _, _ = _spawn(["/usr/bin/sudo", "-n", SMARTCTL, "-V"], 6)
    return _rc_int(rc) == 0


#: Bumped each time ``diskutil list physical`` does not answer, so a caller
#: can tell the ``/dev/disk0`` fallback below from a real listing (the
#: disk_power ``_READ_FAILURES`` pattern).  A patched ``_device_nodes`` never
#: bumps it, so its misses stay ``bad_device``.
_LIST_FAILURES = 0
_LIST_FAILURES_LOCK = threading.Lock()


def _device_nodes() -> list[str]:
    """Physical whole disks, as ``/dev/diskN``."""
    global _LIST_FAILURES
    rc, out, _ = _spawn(["/usr/sbin/diskutil", "list", "physical"], 10)
    # _rc_int: overview() reads this listing before any guard, and an
    # rc-subclass ``__eq__`` bomb was a raw 500 on GET /api/smart.
    rc, out = _rc_int(rc), _as_text(out)
    nodes: list[str] = []
    if rc == 0:
        for match in re.finditer(r"/dev/(disk\d+)\s", out):
            node = f"/dev/{match.group(1)}"
            if node not in nodes:
                nodes.append(node)
    if not nodes:
        with _LIST_FAILURES_LOCK:
            _LIST_FAILURES += 1
    return nodes or ["/dev/disk0"]


def _unknown_node_error(node: str) -> str | None:
    """None for a listed node; else ``list_failed`` when the listing itself
    did not answer during this check, ``bad_device`` otherwise."""
    if not _DEV_RE.match(node):
        return "bad_device"
    failures_before = _LIST_FAILURES
    if node in _known_nodes():
        return None
    # A failed listing only names disk0: "unknown disk" would be wrong for
    # every external disk that is still there.
    return "list_failed" if _LIST_FAILURES != failures_before else "bad_device"


def _node_list() -> list[str]:
    """The device list as *exact base strs*, junk entries dropped alone.

    This module does not own the provider (tests and tooling patch
    ``_device_nodes``), and three leftover shapes used to detonate its
    consumers:

    * a *lying* ``__class__`` claiming list (or any non-iterable return)
      raised out of ``overview()``'s probe comprehension — a raw 500 on
      GET /api/smart before any per-disk guard ran;
    * a ``__class__``-property bomb *entry* blew the old per-entry
      ``isinstance`` inside ``_known_nodes`` (every healthy sibling node
      lost), and riding into ``_device_report`` it AttributeError'd the
      except arm's own ``node.rsplit`` — ``fan_out`` re-raised and 500'd
      GET /api/smart;
    * a str-*subclass* entry whose ``__eq__`` raises (the hash-shadowing
      key class) stored fine in the membership set, then the
      ``node in known`` probes in start_test / abort_test / set_schedule
      ran the *stored* entry's own comparison — a raw 500 on
      POST /api/smart/test where junk arguments earn ``bad_device``.

    ``str.__str__`` base copies launder the third shape; non-str entries
    can never match a validated ``/dev/diskN`` node, so they drop.
    """
    try:
        raw = _device_nodes()
    except _CONTROL_FLOW:
        raise
    except BaseException:
        return []
    # Unbound base iteration in a try (the modules9 rule): a lying
    # ``__class__`` claiming list TypeErrors the bound descriptor instead
    # of raising out of the caller's loop header.
    if _isa(raw, list):
        try:
            rows = list(list.__iter__(raw))
        except _CONTROL_FLOW:
            raise
        except BaseException:
            return []
    elif _isa(raw, tuple):
        try:
            rows = list(tuple.__iter__(raw))
        except _CONTROL_FLOW:
            raise
        except BaseException:
            return []
    else:
        return []
    nodes: list[str] = []
    for n in rows:
        if not _isa(n, str):
            continue
        if type(n) is str:
            node = n
        else:
            try:
                # Base copy: bypasses a self-returning ``__str__`` override
                # and rejects a str-liar impostor with a caught TypeError.
                node = str.__str__(n)
            except _CONTROL_FLOW:
                raise
            except BaseException:
                continue
        if node and node not in nodes:
            nodes.append(node)
    return nodes


def _known_nodes() -> set[str]:
    """The device list as a membership set, junk entries dropped.

    A listing carrying an *unhashable* entry (a list, a dict row) made the
    bare ``set(_device_nodes())`` in start_test / abort_test /
    set_schedule TypeError — a 500 on POST /api/smart/test where every
    junk *device argument* already earns the coded ``bad_device`` refusal.
    ``_node_list`` launders every entry to an exact base str, so the
    membership probes cannot run a stored shadow key's ``__eq__`` either.
    """
    return set(_node_list())


def _selftest_raw(device: str) -> tuple[int, str, str]:
    """Raw ``smartctl -l selftest`` output for *device*.

    Split out because two callers need it -- :func:`_capabilities` reads its
    wording to tell "no self-test support" apart from "no controller access", and
    :func:`_selftest_log` parses its rows.  They used to each run the command, so
    building the page cost two identical ~45ms subprocesses per disk.
    """
    return _smartctl(["-l", "selftest", device], timeout=15)


def _caps_raw(device: str) -> tuple[int, str, str]:
    """Raw ``smartctl -c`` output for *device*.

    Shared for the same reason as :func:`_selftest_raw`: :func:`_capabilities` reads
    it for the supported-test list and :func:`_in_progress` reads it for the
    percentage, and running it twice asked one command the same question twice.
    """
    return _smartctl(["-c", device], timeout=15)


def _capabilities(
    device: str,
    selftest: tuple[int, str, str] | None = None,
    caps_raw: tuple[int, str, str] | None = None,
) -> dict:
    """Which self-tests *this* device offers, plus its estimated durations.

    An empty ``supported`` list is a real and common answer, not a parse failure:
    Apple's internal NVMe controllers implement SMART attributes but no self-test
    at all.  ``reason`` carries the drive's own wording so the page can explain
    why there is no button rather than showing an inert one.

    *selftest* and *caps_raw* let a caller that already ran :func:`_selftest_raw` or
    :func:`_caps_raw` pass the output in instead of paying for it again.
    """
    rc, out, err = caps_raw if caps_raw is not None else _caps_raw(device)
    out, err = _as_text(out), _as_text(err)
    text = out or ""
    lowered = text.lower()
    log_rc, log_out, log_err = selftest if selftest is not None else _selftest_raw(device)
    log_blob = f"{_as_text(log_out)}\n{_as_text(log_err)}".lower()

    # Two different failures used to collapse into one message.  "The controller
    # will not talk to us at all" (every external enclosure on macOS) is not the
    # same as "the drive answered and says it has no self-test" (Apple NVMe), and
    # only the second one means the disk is fine but untestable.
    no_access = _unsupported(out, err) or (not smartctl_readable(_rc_int(rc)) and not text)
    selftest_unsupported = (
        "self-tests not supported" in log_blob or "self-test not supported" in lowered
    )

    supported: list[str] = []
    if not no_access and not selftest_unsupported:
        for kind in TEST_KINDS:
            if any(token in lowered for token in _KIND_TOKENS[kind]):
                supported.append(kind)

    minutes: dict[str, int] = {}
    for kind, label in _POLLING_LABELS.items():
        m = re.search(_polling_time_pattern(label), text, re.IGNORECASE | re.DOTALL)
        # An unparseable duration falls back to _KIND_HINT_MINUTES below,
        # exactly like a drive that reports no polling time at all.
        n = _parsed_int(m.group(1)) if m else None
        if n is not None:
            minutes[kind] = n

    if no_access:
        reason = "no_smart_passthrough"
    elif selftest_unsupported:
        reason = "self_tests_unsupported"
    else:
        reason = ""

    del log_rc  # the log is read for its wording, not its exit status
    return {
        "readable": not no_access and smartctl_readable(_rc_int(rc)) and bool(text),
        "available": bool(supported),
        "supported": supported,
        "reason": reason,
        # _type_flags: junk provider entries used to TypeError the join.
        "device_type": " ".join(_type_flags(device)) or "auto",
        "estimated_minutes": minutes or {k: v for k, v in _KIND_HINT_MINUTES.items() if k in supported},
        "detail": (err or log_err or "").strip()[:200],
    }


def _probe_caps(device) -> dict:
    """``_capabilities`` for the mutation gates, as exact shapes only.

    ``start_test`` read the raw answer bare (``caps["available"]``,
    ``caps["reason"] == …``, ``test not in caps["supported"]``), but this
    module does not own the probe at the seam (tests and tooling patch
    ``_capabilities`` / ``_caps_raw``): a probe that *raises*, a
    ``__class__``-property bomb or short mapping (KeyError), a dict
    subclass whose ``.get`` raises, or a str-*subclass* ``supported`` entry
    whose ``__eq__`` fires during the membership walk — each was a raw 500
    on POST /api/smart/test where every junk answer already earns a coded
    refusal.  An unreadable probe answers the ``probe_failed`` shape the
    per-disk report already ships: unavailable, so the route refuses coded
    ``unsupported`` — and ``probe_failed`` is never ``no_smart_passthrough``,
    so a probe that cannot answer can never forge the confirmed-vanished
    ``smartctl_missing`` refusal.  Honest subclass ``supported`` entries
    base-copy their text, so a supported kind still matches.
    """
    failed = {"available": False, "reason": "probe_failed", "supported": []}
    try:
        caps = _capabilities(device)
    except _CONTROL_FLOW:
        raise
    except BaseException:
        return failed
    if not _isa(caps, dict):
        return failed
    # Unbound dict.get, each read in its own try: a stored shadow key's
    # ``__eq__`` runs during the hash probe (the storage9 rule), and a
    # lying ``__class__`` claiming dict TypeErrors the bound descriptor.
    try:
        available = bool(dict.get(caps, "available"))
    except _CONTROL_FLOW:
        raise
    except BaseException:
        return failed
    try:
        reason = dict.get(caps, "reason")
    except _CONTROL_FLOW:
        raise
    except BaseException:
        return failed
    if type(reason) is not str:
        reason = _as_text(reason) or "probe_failed"
    try:
        raw_supported = dict.get(caps, "supported")
    except _CONTROL_FLOW:
        raise
    except BaseException:
        raw_supported = None
    if _isa(raw_supported, list):
        try:
            rows = list(list.__iter__(raw_supported))
        except _CONTROL_FLOW:
            raise
        except BaseException:
            rows = []
    elif _isa(raw_supported, tuple):
        try:
            rows = list(tuple.__iter__(raw_supported))
        except _CONTROL_FLOW:
            raise
        except BaseException:
            rows = []
    else:
        rows = []
    supported: list[str] = []
    for kind in rows:
        if type(kind) is str:
            supported.append(kind)
            continue
        if not _isa(kind, str):
            continue
        try:
            supported.append(str.__str__(kind))
        except _CONTROL_FLOW:
            raise
        except BaseException:
            continue
    return {"available": available, "reason": reason, "supported": supported}


_SELFTEST_ROW = re.compile(
    r"^#\s*(\d+)\s+(.+?)\s{2,}(.+?)\s{2,}(\d+%)\s+(\d+)\s*(.*)$"
)


def _selftest_log(device: str, selftest: tuple[int, str, str] | None = None) -> list[dict]:
    """Parse ``smartctl -l selftest`` into rows, newest first.

    Two output shapes exist: the ATA table (``# 1  Short offline  Completed …``)
    and the NVMe self-test log.  Both are handled; unknown shapes yield nothing
    rather than guessed values.
    """
    rc, out, _ = selftest if selftest is not None else _selftest_raw(device)
    # Bit mask, not ``in (0, 4)``: a log holding a failed test makes smartctl
    # exit with bit 7 (128) set, and that is the log this page must show.
    if not smartctl_readable(_rc_int(rc)) or not out:
        return []
    rows: list[dict] = []
    for line in out.splitlines():
        stripped = line.rstrip()
        m = _SELFTEST_ROW.match(stripped.strip())
        if m:
            num, kind, status, remaining, hours, lba = m.groups()
            # 0 on an over-cap number, matching the NVMe rows below: the row's
            # status text still renders rather than costing the whole disk.
            rows.append({
                "index": _parsed_int(num) or 0,
                "kind": kind.strip(),
                "status": status.strip(),
                "passed": "without error" in status.lower() or "completed" == status.strip().lower(),
                "remaining": remaining,
                "power_on_hours": _parsed_int(hours) or 0,
                "failing_lba": lba.strip() or "",
            })
            continue
        # NVMe: "Self-test status: No self-test in progress" / result table rows
        if stripped.lower().startswith("self-test status"):
            rows.append({
                "index": 0,
                "kind": "nvme",
                "status": stripped.split(":", 1)[1].strip(),
                "passed": "no self-test" in stripped.lower() or "success" in stripped.lower(),
                "remaining": "",
                "power_on_hours": 0,
                "failing_lba": "",
            })
    rows.sort(key=lambda r: r["index"])
    return rows


def _in_progress(device: str, caps_raw: tuple[int, str, str] | None = None) -> dict:
    """Whether a self-test is currently running on *device*, and how far along.

    *caps_raw* lets :func:`_device_report` reuse the ``smartctl -c`` output that
    :func:`_capabilities` also reads, instead of spawning it a second time.
    """
    rc, out, _ = caps_raw if caps_raw is not None else _caps_raw(device)
    out = _as_text(out)
    if not smartctl_readable(_rc_int(rc)) or not out:
        return {"running": False, "percent_remaining": None}
    m = re.search(r"Self-test routine in progress.*?(\d+)%\s*of test remaining", out, re.DOTALL | re.IGNORECASE)
    if not m:
        m2 = re.search(r"of test remaining[.:\s]*(\d+)%", out, re.IGNORECASE)
        if not m2:
            return {"running": False, "percent_remaining": None}
        m = m2
    remaining = _parsed_int(m.group(1))
    if remaining is None or not 0 <= remaining <= 100:
        # smartctl said a test is in progress; an over-cap or out-of-range
        # percentage must not raise (or report a negative percent_done),
        # only leave the progress figure unknown.
        return {"running": True, "percent_remaining": None, "percent_done": None}
    return {"running": True, "percent_remaining": remaining, "percent_done": 100 - remaining}


# ── history journal ──────────────────────────────────────────────────────────

def _isa(value, kinds) -> bool:
    """``isinstance`` that survives a leftover ``__class__``-property bomb.

    ``isinstance`` consults ``value.__class__`` when the exact-type check
    misses, so a leftover whose ``__class__`` is a *raising property*
    detonated the gate itself: ``history()``'s row gate 500'd
    GET /api/smart/history, ``_schedule_cfg``'s cfg gate 500'd
    GET /api/smart (and escaped ``schedule_due()`` inside the scheduler
    tick), and the run_admin gates in ``start_test``/``abort_test`` blew
    their mutations after the operator had already typed the admin
    password.  A real subclass still matches through the C-level type
    check; only a value that cannot answer what it is takes the
    non-matching branch.
    """
    try:
        return isinstance(value, kinds)
    except _CONTROL_FLOW:
        raise
    except BaseException:
        return False


def _decode_bytes(value):
    """Unbound base decode: a leftover subclass ``.decode`` bomb cannot 500."""
    for base in (bytes, bytearray):
        try:
            return base.decode(value, "utf-8", "replace")
        except _CONTROL_FLOW:
            raise
        except BaseException:
            continue
    return None


def _utf8_text(value) -> str:
    """Drop leftover lone surrogates so Starlette's UTF-8 encode cannot 500."""
    if _isa(value, (bytes, bytearray)):
        decoded = _decode_bytes(value)
        if decoded is not None:
            return decoded
    try:
        text = str(value)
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
    try:
        cls = type(value)
        if cls.__str__ is object.__str__ and cls.__repr__ is object.__repr__:
            return ""
    except _CONTROL_FLOW:
        raise
    except BaseException:
        return ""
    try:
        text = str.encode(text, "utf-8", "replace").decode("utf-8")
    except _CONTROL_FLOW:
        raise
    except BaseException:
        return ""
    return "" if _ADDR_REPR_RE.search(text) else text


def _as_text(value) -> str:
    """``sh`` leftovers arrive as bytes/None; parsers and JSON need text."""
    if _isa(value, (bytes, bytearray)):
        decoded = _decode_bytes(value)
        if decoded is not None:
            value = decoded
        # A bytes-liar impostor falls through to the str() probe below, so
        # a legible impostor still renders instead of 500ing the route.
    if value is None:
        return ""
    if type(value) is not str:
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
    try:
        cls = type(value)
        if cls.__str__ is object.__str__ and cls.__repr__ is object.__repr__:
            return ""
    except _CONTROL_FLOW:
        raise
    except BaseException:
        return ""
    try:
        text = str.encode(value, "utf-8", "replace").decode("utf-8")
    except _CONTROL_FLOW:
        raise
    except BaseException:
        return ""
    return "" if _ADDR_REPR_RE.search(text) else text


def _jsonable(value, depth: int = 0):
    """Coerce leftovers so Starlette's ``allow_nan=False`` encoder cannot 500.

    ``last_run: .inf`` in settings was already clamped; a history row with
    ``ts: Infinity`` still 500'd GET /api/smart.  Leftover ``!!binary``,
    a YAML date, a ``!!set``, or ``\\ud800`` still 500'd the same encoder.
    """
    if depth > 16:
        return None
    # _isa at every rank (the nas_common rule): a ``__class__``-property
    # bomb nested in a run_admin payload or a poisoned history row used to
    # detonate the first gate it failed and 500 the SMART routes; it now
    # falls through to the final text probe like any other leftover.
    if value is None:
        return value
    if type(value) is bool:
        # ``bool`` is final, so a value that answers the bool gate while
        # its real type is not bool is a *lying* ``__class__`` impostor
        # (the modules9 rule).  The old arm returned it raw and Starlette's
        # ``allow_nan=False`` encoder 500'd the SMART routes; only a real
        # bool renders, the impostor drops like a lying int.
        if type(value) is bool:
            return value
        return None
    if _isa(value, int):
        if type(value) is not int:
            try:
                # Base coercion to an exact int (the modules._jsonable rule):
                # a subclass ``__str__`` bomb in a run_admin result or a
                # patched-loader history row used to blow the digit-cap
                # probe below and 500 the SMART routes.
                value = int.__index__(value)
            except _CONTROL_FLOW:
                raise
            except BaseException:
                return None
        try:
            str(value)
        except ValueError:
            # Past CPython's int->str digit cap the encoder cannot render
            # the number at all — same drop as its inf float sibling.
            return None
        return value
    if _isa(value, float):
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
    if _isa(value, str):
        return _utf8_text(value)
    if _isa(value, (bytes, bytearray)):
        # A bytes-liar impostor decodes to None and drops (modules9 rule).
        return _decode_bytes(value)
    if _isa(value, dict):
        try:
            # Unpacking inside the same try: a subclass ``items()`` that
            # *answers* but yields non-pairs used to raise out of the loop
            # header below — past the guard — and 500 POST /api/smart/abort
            # exactly like the items bomb this try already absorbed.
            items = [(k, v) for k, v in value.items()]
        except _CONTROL_FLOW:
            raise
        except BaseException:
            # A mapping that refuses iteration (odd dict subclass in a
            # run_admin result or a poisoned history row): nothing to
            # salvage, but its *siblings* must survive — pre-fix this raised
            # out of abort_test/_load_history and 500'd the SMART routes
            # (the ups_svc/nginx_svc._jsonable rule).
            return None
        out = {}
        for k, v in items:
            try:
                # Per-pair guard: a ``__class__``-bomb key used to detonate
                # its own gate and cost the whole mapping — the torn pair
                # drops alone, its sibling keys survive.
                if _isa(k, (bytes, bytearray)):
                    k = _decode_bytes(k)
                    if k is None:
                        # A bytes-liar key: drop just this entry.
                        continue
                elif not _isa(k, str):
                    k = str(k)
                out[_utf8_text(k)] = _jsonable(v, depth + 1)
            except _CONTROL_FLOW:
                raise
            except BaseException:
                continue
        return out
    if _isa(value, (list, tuple, set, frozenset)):
        try:
            return [_jsonable(v, depth + 1) for v in value]
        except _CONTROL_FLOW:
            raise
        except BaseException:
            # Same class as the mapping above, at sequence rank: only this
            # field drops, never the payload or the route.
            return None
    try:
        iso = getattr(value, "isoformat", None)
    except _CONTROL_FLOW:
        raise
    except BaseException:
        # getattr's default only swallows AttributeError; a property or
        # ``__getattr__`` bomb still raised out of the probe itself and
        # 500'd GET /api/smart.
        iso = None
    if callable(iso):
        try:
            # isoformat() is usually a str; a leftover that returns inf
            # used to skip the float sanitizer and 500 GET /api/smart.
            return _jsonable(iso(), depth + 1)
        except _CONTROL_FLOW:
            raise
        except BaseException:
            return None
    try:
        return _utf8_text(value)
    except _CONTROL_FLOW:
        raise
    except BaseException:
        return None


def _capped_json_int(text):
    """``json.loads`` parse_int hook: an over-cap digit run drops to None.

    ``int()`` of a >4300-digit number is ValueError (not JSONDecodeError) for
    the *whole* document: one poisoned row made ``_load_history`` return
    ``[]``, GET /api/smart/history went silently empty, and the next
    ``_append_history`` rewrote the journal with only its own record — every
    prior self-test result silently lost.  Dropping just the number matches
    the ``_jsonable`` rule for an int the encoder cannot render.
    """
    try:
        return int(text)
    except ValueError:
        return None


def _load_history() -> list[dict]:
    try:
        data = safe_json_loads(
            read_text_capped(HISTORY_PATH, _HISTORY_CAP), parse_int=_capped_json_int
        )
    except (OSError, TypeError, ValueError, RecursionError):
        return []
    if not _isa(data, list):
        return []
    try:
        # Unbound base walk in a try (the modules9 rule): a *lying*
        # ``__class__`` claiming list from a patched loader passed the gate
        # and the loop header's TypeError 500'd GET /api/smart/history.
        rows = list(list.__iter__(data))
    except _CONTROL_FLOW:
        raise
    except BaseException:
        return []
    return [_jsonable(row) for row in rows if _isa(row, dict)]


def _append_history(record: dict) -> None:
    # file_lock as well as _history_lock: both panel processes sharing data/
    # journal test results, and this is a whole-file load→append→replace, so
    # a write from a stale snapshot dropped the row the other just recorded.
    with _history_lock, file_lock(HISTORY_PATH):
        history = _load_history()
        history.append(_jsonable(record) if _isa(record, dict) else {})
        # Bounded so a daily schedule cannot grow the file without limit.
        del history[:-500]
        try:
            HISTORY_PATH.parent.mkdir(parents=True, exist_ok=True)
            replace_bytes(
                HISTORY_PATH,
                json.dumps(
                    _jsonable(history) if _isa(history, list) else [],
                    indent=2, ensure_ascii=False, allow_nan=False,
                ).encode("utf-8"),
                fsync=False,
            )
        except (OSError, TypeError, ValueError, RecursionError):
            # RecursionError: leftover nested SMART history after _jsonable is
            # not ValueError; POST /api/smart/test used to 500 the append.
            pass


def history(limit: int = 100) -> list[dict]:
    records = _load_history()
    # Base coercion first: the route hands over a Pydantic-exact int, but the
    # service is also called in-process, and an int-subclass limit whose
    # ``__bool__``/``__int__`` raises used to blow ``limit or 100`` /
    # ``int(limit)`` — a raw 500 on GET /api/smart/history for those callers.
    if _isa(limit, int) and not _isa(limit, bool):
        try:
            limit = int.__index__(limit)
        except _CONTROL_FLOW:
            raise
        except BaseException:
            limit = 100
    try:
        n = max(1, min(int(limit or 100), 500))
    except _CONTROL_FLOW:
        raise
    except BaseException:
        n = 100
    # _isa: a ``__class__``-property bomb row in the journal used to
    # detonate the gate itself and 500 GET /api/smart/history where every
    # other junk row already drops silently.
    return [_jsonable(row) for row in reversed(records[-n:]) if _isa(row, dict)]


# ── schedule ─────────────────────────────────────────────────────────────────

def _schedule_cfg() -> dict:
    # isinstance gate on ``settings`` itself, not just on the stored block:
    # the real cfg() normalizes ``settings: []`` at the top level, but this
    # module does not own the provider (tests and tooling patch it), and a
    # non-mapping used to AttributeError ``.get`` here — through
    # ``get_schedule()`` that 500'd GET /api/smart, and the same raise
    # escaped ``schedule_due()`` inside the scheduler tick.
    # _isa: a ``__class__``-property bomb from a patched-out cfg() used to
    # detonate this very gate — a 500 on GET /api/smart through
    # get_schedule(), and the same raise escaped schedule_due() inside the
    # scheduler tick (the try/except-around-cfg() union rule).
    try:
        data = cfg()
    except _CONTROL_FLOW:
        raise
    except BaseException:
        return {}
    if not _isa(data, dict):
        return {}
    # Unbound ``dict.get`` at every rank, and a plain-dict copy of the
    # answer: a dict *subclass* whose ``.get`` or ``__bool__`` raises (the
    # config.py cfg()-reader rule) passed every isinstance gate here, then
    # 500'd GET /api/smart out of ``get_schedule()``'s own ``stored.get`` —
    # and the same raise escaped ``schedule_due()`` inside the scheduler
    # tick, silently stopping every scheduled self-test.  ``dict(...)``
    # copies the raw storage without calling any overridden method.
    # The whole unbound-read chain in one try: ``dict.get`` is a descriptor
    # bound to the real dict layout, so a *lying* ``__class__`` claiming
    # dict from a patched-out cfg() passed the ``_isa`` gate above and the
    # TypeError raised raw — a 500 on GET /api/smart through get_schedule(),
    # and the same raise escaped schedule_due() inside the scheduler tick
    # (the modules9 rule, one impostor deeper than the raising-property
    # bomb the gate already absorbs).
    try:
        settings = dict.get(data, "settings")
        if not _isa(settings, dict):
            return {}
        stored = dict.get(settings, "smart_schedule")
        if not _isa(stored, dict):
            return {}
        # Exact base-str keys, not a bare ``dict(stored)`` copy: the plain
        # copy kept a str-*subclass* key whose ``__eq__`` raises, and every
        # later ``stored.get("interval")`` / ``_mark_ran``'s
        # ``stored["last_run"] = ...`` probe that hashes to its slot ran
        # the *stored* key's own comparison — a raw 500 on GET /api/smart
        # and PUT /api/smart/schedule, and the same raise escaped
        # ``schedule_due()`` inside the scheduler tick (the storage9
        # hash-shadowing rule at the copy seam).  ``str.__str__`` base
        # copies keep an honest subclass key's text, so its field still
        # reads; a non-str key cannot name a schedule field and drops.
        entries = list(dict.items(stored))
        out: dict = {}
        for k, v in entries:
            if type(k) is not str:
                if not _isa(k, str):
                    continue
                try:
                    k = str.__str__(k)
                except _CONTROL_FLOW:
                    raise
                except BaseException:
                    continue
            out[k] = v
        return out
    except _CONTROL_FLOW:
        raise
    except BaseException:
        return {}


def _schedule_text(value) -> str:
    """str() probe for hand-edited YAML schedule fields.

    ``interval: 0xFFF…`` loads as an over-cap int (``int(x, 16)`` is a
    power-of-two base, so the 4300-digit parse cap never applied) and a bare
    ``str()`` here ValueError'd GET /api/smart through ``overview()`` — and
    the same raise escaped ``schedule_due()`` inside the scheduler tick,
    silently stopping every scheduled self-test.  An unrenderable value
    coerces to "" so the caller's own fallback ("off" / "short" / drop the
    device entry) answers instead; a renderable int still coerces via str()
    rather than being hidden behind an _isa(str) gate.
    """
    if value is None:
        return ""
    if _isa(value, (bytes, bytearray)):
        # Unbound base decode: a bytes-subclass ``.decode`` bomb stored as a
        # schedule field used to raise out of get_schedule() — a 500 on
        # GET /api/smart, and the same raise escaped schedule_due() inside
        # the scheduler tick.  A bytes-liar impostor decodes to None (the
        # modules9 rule) and coerces to "" like any other unrenderable value.
        decoded = _decode_bytes(value)
        return decoded if decoded is not None else ""
    try:
        text = str(value)
    except _CONTROL_FLOW:
        raise
    except BaseException:
        return ""
    # Lone surrogates (a mojibake hand-edit) must not reach Starlette's
    # UTF-8 encode.  Unbound ``str.encode``: ``str(x)`` of a subclass whose
    # ``__str__`` answers *self* skips CPython's exact-str copy, so a bound
    # ``encode`` bomb here used to 500 GET /api/smart the same way.
    return str.encode(text, "utf-8", "replace").decode("utf-8")


def _now() -> int:
    """Finite unix timestamp. Leftover ``time.time() = inf`` OverflowError'd SMART runs."""
    try:
        return int(time.time())
    except (TypeError, ValueError, OverflowError):
        return 0


def _schedule_epoch(raw) -> float:
    # Leftover YAML ``last_run: true`` is a bool subclass of int;
    # ``float(True)`` is 1.0 and made every schedule look overdue.
    if _isa(raw, bool) or raw is None:
        return 0.0
    try:
        # Base coercions before any dispatch (the modules._jsonable rule):
        # an int/float subclass whose ``__bool__``/``__float__`` raises used
        # to blow ``raw or 0`` / ``float(raw)`` — a 500 on GET /api/smart
        # through get_schedule(), and the same raise escaped schedule_due()
        # inside the scheduler tick, silently stopping every scheduled
        # self-test.  Exception, not the numeric trio: these bombs raise
        # whatever they like.
        if _isa(raw, int):
            raw = int.__index__(raw)
        elif _isa(raw, float):
            raw = float.__float__(raw)
        value = float(raw or 0)
    except _CONTROL_FLOW:
        raise
    except BaseException:
        return 0.0
    # ``last_run: .inf`` in settings used to OverflowError ``int(inf)``
    # on GET /api/smart, and Starlette's allow_nan=False encoder 500'd
    # the schedule payload itself.
    if value != value or value in (float("inf"), float("-inf")):
        return 0.0
    return value


_MEDIA_NAME_RE = re.compile(r"^\s*Device / Media Name:\s*(.+?)\s*$", re.M)
_DISK_SIZE_RE = re.compile(r"^\s*Disk Size:.*?\((\d{1,20}) Bytes\)", re.M)


def _media_identity(node: str):
    """``{"name", "size"}`` of the disk behind *node* now, from ``diskutil info``.

    The schedule names disks by BSD node, and macOS hands ``diskN`` out
    again after a replug or a reboot, so a scheduled test could run on
    whichever disk took the number.  Media name + byte size is the identity
    the storage page's power and manage actions compare (L14).  Returns
    ``{}`` when diskutil answered but names no such disk, None when it did
    not answer (timeout, spawn failure) or the text carries neither field.
    """
    rc, out, _err = _spawn(["/usr/sbin/diskutil", "info", node], 10)
    rc, out = _rc_int(rc), _as_text(out)
    if rc < 0:
        return None
    if rc != 0:
        return {}
    name = _MEDIA_NAME_RE.search(out)
    size = _DISK_SIZE_RE.search(out)
    if not name or not size:
        return None
    return {"name": name.group(1)[:200], "size": int(size.group(1))}


def _stored_identities(stored: dict) -> dict:
    """``{node: {"name", "size"}}`` from the saved schedule; junk rows drop."""
    rows = stored.get("identities")
    out: dict = {}
    try:
        rows = list(list.__iter__(rows)) if _isa(rows, list) else []
    except _CONTROL_FLOW:
        raise
    except BaseException:
        rows = []
    for row in rows:
        if type(row) is not dict:
            continue
        node, name, size = row.get("device"), row.get("name"), row.get("size")
        if (type(node) is str and _DEV_RE.match(node) and type(name) is str
                and name and type(size) is int and size > 0):
            out[node] = {"name": name, "size": size}
    return out


def get_schedule() -> dict:
    stored = _schedule_cfg()
    interval = (_schedule_text(stored.get("interval")) or "off").lower()
    if interval not in SCHEDULE_INTERVALS:
        interval = "off"
    kind = (_schedule_text(stored.get("kind")) or "short").lower()
    if kind not in TEST_KINDS:
        kind = "short"
    devices = stored.get("devices")
    cleaned_devices = []
    # list.__iter__ unbound (the backups/auth rule): a list-subclass
    # ``__iter__`` bomb stored as ``devices`` used to raise out of the loop
    # header — a 500 on GET /api/smart through get_schedule(), and the same
    # raise escaped schedule_due() inside the scheduler tick.  The real
    # entries still walk.  In a try (the modules9 rule): a *lying*
    # ``__class__`` claiming list passed the gate and the descriptor's
    # TypeError rode the same two paths; the impostor reads as no devices.
    try:
        device_rows = list(list.__iter__(devices)) if _isa(devices, list) else []
    except _CONTROL_FLOW:
        raise
    except BaseException:
        device_rows = []
    for d in device_rows:
        # An over-cap device entry drops alone; its siblings stay scheduled.
        node = _schedule_text(d)
        if node and _DEV_RE.match(node):
            cleaned_devices.append(node)
    identities = _stored_identities(stored)
    return {
        "interval": interval,
        "kind": kind,
        "last_run": _schedule_epoch(stored.get("last_run")),
        "devices": cleaned_devices,
        "identities": [
            {"device": node, **identities[node]}
            for node in cleaned_devices if node in identities
        ],
        "intervals": list(SCHEDULE_INTERVALS),
        "kinds": list(TEST_KINDS),
    }


def set_schedule(*, interval: str, kind: str, devices: list[str]) -> dict:
    # _schedule_text: a leftover non-str interval/kind AttributeError'd
    # ``.strip()`` (a 500 on PUT /api/smart/schedule for in-process callers)
    # where the coded refusal below is the contract.
    interval = (_schedule_text(interval) or "off").strip().lower()
    if interval not in SCHEDULE_INTERVALS:
        return {"ok": False, "error": "bad_interval"}
    kind = (_schedule_text(kind) or "short").strip().lower()
    if kind not in TEST_KINDS:
        return {"ok": False, "error": "bad_kind"}
    known = _known_nodes()
    # Same unbound walk as get_schedule(): the route hands over a
    # Pydantic-exact list, but the service is also called in-process, and a
    # list-subclass ``__bool__``/``__iter__`` bomb used to blow the old
    # ``(devices or [])`` — a raw 500 on PUT /api/smart/schedule where junk
    # entries already drop silently.  In a try (the modules9 rule): a
    # list-liar impostor passed the gate and the descriptor's TypeError
    # raised raw; it reads as no devices.
    try:
        device_rows = list(list.__iter__(devices)) if _isa(devices, list) else []
    except _CONTROL_FLOW:
        raise
    except BaseException:
        device_rows = []
    current = _schedule_cfg()
    # A node already on the schedule stays when the listing does not name
    # it: ``_device_nodes`` falls back to disk0 alone when diskutil fails,
    # and a save that only changed the interval used to unschedule every
    # external disk (or one briefly unplugged) while answering ok.  The run
    # checks each node's pinned identity before testing it.
    try:
        stored_rows = current.get("devices")
        stored_rows = list(list.__iter__(stored_rows)) if _isa(stored_rows, list) else []
    except _CONTROL_FLOW:
        raise
    except BaseException:
        stored_rows = []
    scheduled = {d for d in stored_rows if type(d) is str}
    cleaned = []
    for node in (_schedule_text(d) for d in device_rows):
        if node and _DEV_RE.match(node) and (node in known or node in scheduled) \
                and node not in cleaned:
            cleaned.append(node)
    # Pin which disk each node means *now*.  A read that does not answer
    # keeps the identity saved before for the same node, if any; with none
    # the node runs unchecked, as every schedule saved before this did.
    previous = _stored_identities(current)
    identities = []
    for node in cleaned:
        ident = _media_identity(node) or previous.get(node)
        if ident:
            identities.append({"device": node, **ident})
    # The write in its own try (the try-around-cfg() union rule at the
    # writer seam): this module does not own update_settings (tests and
    # tooling patch it), and a writer that raises used to unwind out of
    # here bare — a raw 500 on PUT /api/smart/schedule.  A schedule that
    # cannot persist is a failure, and ``failed`` rides the route's funnel
    # into the same coded ``admin.failed`` refusal every other unusable
    # answer earns.  HTTPException re-raises untouched: config.mutate's
    # own coded refusal for a torn services.yaml
    # (``settings.config_unreadable``, a 503 that keeps the file intact)
    # is the stronger, already-pinned answer and must not be laundered
    # down to the generic one (the health6 contract).
    try:
        update_settings({
            "smart_schedule": {
                "interval": interval,
                "kind": kind,
                "devices": cleaned,
                # A list, not a mapping: update_settings deep-merges dicts,
                # which would keep a removed node's stale identity around.
                "identities": identities,
                "last_run": _schedule_epoch(current.get("last_run")),
            }
        })
    except HTTPException:
        raise
    except _CONTROL_FLOW:
        raise
    except BaseException:
        return {"ok": False, "error": "failed"}
    invalidate()
    return {"ok": True, "schedule": get_schedule()}


def _mark_ran() -> None:
    stored = dict(_schedule_cfg())
    stored["last_run"] = _now()
    update_settings({"smart_schedule": stored})


def schedule_due() -> bool:
    schedule = get_schedule()
    period = SCHEDULE_INTERVALS.get(schedule["interval"], 0)
    if not period or not schedule["devices"]:
        return False
    return time.time() - float(schedule["last_run"] or 0) >= period


def run_due_tests() -> dict:
    """Start scheduled self-tests when the interval has elapsed.

    Uses ``sudo -n`` only.  A scheduled run cannot answer an authorization sheet,
    so without the passwordless rule this records a skipped run rather than
    blocking a background thread on a dialog nobody will see.
    """
    if not schedule_due():
        return {"ok": True, "ran": 0, "reason": "not_due"}
    schedule = get_schedule()
    if not passwordless_available():
        _append_history({
            "ts": _now(),
            "device": "",
            "kind": schedule["kind"],
            "origin": "schedule",
            "ok": False,
            "error": "sudo_required",
        })
        _mark_ran()
        return {"ok": False, "ran": 0, "error": "sudo_required"}

    started = 0
    pinned = {row["device"]: {"name": row["name"], "size": row["size"]}
              for row in schedule["identities"]}
    for device in schedule["devices"]:
        expected = pinned.get(device)
        if expected:
            current = _media_identity(device)
            if current != expected:
                # After a replug or reboot diskN can be another disk: never
                # test the wrong one.  Journalled so the page shows why.
                _append_history({
                    "ts": _now(),
                    "device": device,
                    "kind": schedule["kind"],
                    "origin": "schedule",
                    "ok": False,
                    "error": "reread_failed" if current is None else "identity_changed",
                    "message": (
                        f"scheduled for {expected['name']} ({expected['size']} bytes); "
                        + ("diskutil did not answer" if current is None else
                           f"{device} is now "
                           + (f"{current['name']} ({current['size']} bytes)"
                              if current else "absent"))
                    )[:300],
                })
                continue
        # _probe_caps / _type_flags — same wrong-shape provider notes as
        # start_test, on the scheduler tick (a raise here used to silently
        # kill the whole tick through the loop's catch).
        caps = _probe_caps(device)
        if schedule["kind"] not in caps["supported"]:
            _append_history({
                "ts": _now(),
                "device": device,
                "kind": schedule["kind"],
                "origin": "schedule",
                "ok": False,
                "error": "unsupported",
                "message": caps["reason"],
            })
            continue
        flags = list(_type_flags(device))
        rc, out, err = _spawn(
            ["/usr/bin/sudo", "-n", SMARTCTL, "-t", schedule["kind"], *flags, device], 60
        )
        # _spawn + _rc_int — same rc-subclass ``__eq__``-bomb /
        # raising-runner note as _raw_smartctl, on the scheduler tick.
        rc = _rc_int(rc)
        running = _already_running(rc, out, err)
        ok = rc in (0, 4) and not running
        started += 1 if ok else 0
        row = {
            "ts": _now(),
            "device": device,
            "kind": schedule["kind"],
            "origin": "schedule",
            "ok": ok,
            "message": (_as_text(out) or _as_text(err)).strip()[-300:],
        }
        if running:
            row["error"] = "already_running"
        _append_history(row)
    _mark_ran()
    invalidate()
    return {"ok": True, "ran": started}


def start_scheduler(check_interval: int = 900) -> None:
    """Poll for a due schedule in the background.

    Deliberately a coarse poll rather than a timer aimed at a wall-clock instant:
    a laptop-class Mac sleeps, and a missed absolute deadline would silently skip
    a month of tests.  Checking every 15 minutes catches up after any wake.
    """
    global _scheduler_stop, _scheduler_thread
    if _scheduler_thread and _scheduler_thread.is_alive():
        return
    from hub.worker_health import loop_interval
    check_interval = loop_interval(check_interval, 900, minimum=1)
    stop = threading.Event()

    def loop():
        from hub import worker_health
        worker_health.register("smart-schedule", check_interval)
        while not stop.wait(check_interval):
            try:
                worker_health.beat("smart-schedule")
                run_due_tests()
            except _CONTROL_FLOW:
                raise
            except BaseException:
                # A background health task must never take the panel down.
                pass

    _scheduler_stop = stop
    _scheduler_thread = threading.Thread(target=loop, daemon=True, name="smart-schedule")
    _scheduler_thread.start()


def stop_scheduler(timeout: float = 3.0) -> None:
    global _scheduler_stop, _scheduler_thread
    if _scheduler_stop is not None:
        _scheduler_stop.set()
    # A deliberately stopped worker must not be reported as a dead one.
    from hub import worker_health
    worker_health.unregister("smart-schedule")
    thread = _scheduler_thread
    if thread and thread.is_alive() and thread is not threading.current_thread():
        thread.join(timeout=timeout)
    _scheduler_stop = None
    _scheduler_thread = None


# ── operator-initiated runs ──────────────────────────────────────────────────

def _already_running(rc: int, out, err) -> bool:
    """smartctl's refusal to start over a self-test that is still running.

    It exits 4 (bit 2, a SMART command failed) with "Can't start self-test
    without aborting current test", and 4 is otherwise read as started.
    """
    if rc != 4:
        return False
    return "can't start self-test" in f"{_as_text(out)}\n{_as_text(err)}".lower()


def start_test(device: str, kind: str) -> dict:
    """Begin a self-test on *device* now."""
    # _schedule_text, not str(): the route hands these over as str through
    # Pydantic, but the service is also called in-process, and a leftover
    # YAML/plist hex int arrives *already-int* (``int(x, 16)`` is exempt
    # from CPython's 4300-digit parse cap) — the bare ``str()`` here raised
    # the int->str digit-cap ValueError out of POST /api/smart/test where
    # every other junk device earns the coded ``bad_device`` refusal, and a
    # non-str *kind* AttributeError'd ``.strip()`` the same way.  A finite
    # numeric keeps behaving as its string form (the raid_svc._req_text
    # convention).
    node = _schedule_text(device).strip()
    unknown = _unknown_node_error(node)
    if unknown:
        return {"ok": False, "error": unknown}
    test = _schedule_text(kind).strip().lower()
    if test not in TEST_KINDS:
        return {"ok": False, "error": "bad_kind"}

    # _probe_caps, not the raw probe: a raising / wrong-shape capabilities
    # answer used to KeyError (or run a shadow entry's ``__eq__``) right
    # here — a raw 500 on POST /api/smart/test.
    caps = _probe_caps(node)
    if not caps["available"]:
        # sh()'s vanished-binary sentinel and a controller with no SMART
        # passthrough answer identically from the exit code alone; only a
        # FRESH disk probe on this failure path separates "the drive cannot
        # be tested" from "smartctl itself is gone".  Without it, a brew
        # cleanup that removed smartctl was reported as the coded 400 "this
        # disk does not offer SMART self-tests" — a statement about healthy
        # hardware that misdirects the operator (files.fb_missing /
        # photoshub.ctl_missing / backup.tool_missing convention).
        if caps["reason"] == "no_smart_passthrough" and not _smartctl_installed():
            return {"ok": False, "error": "smartctl_missing", "device": node}
        return {"ok": False, "error": "unsupported", "reason": caps["reason"], "device": node}
    if test not in caps["supported"]:
        return {"ok": False, "error": "kind_unsupported", "supported": caps["supported"], "device": node}

    # _type_flags: a raising / wrong-shape device_type used to blow this
    # very list() — a raw 500 on POST /api/smart/test.
    flags = list(_type_flags(node))
    # _spawn: a runner that raises — or answers a wrong shape — used to
    # blow this unpack bare, a raw 500 on POST /api/smart/test.
    rc, out, err = _spawn(["/usr/bin/sudo", "-n", SMARTCTL, "-t", test, *flags, node], 60)
    # _rc_int: an rc-subclass ``__eq__`` bomb detonated this membership
    # probe — a raw 500 on POST /api/smart/test.
    rc = _rc_int(rc)
    if _already_running(rc, out, err):
        return {"ok": False, "error": "already_running", "device": node}
    if rc not in (0, 4):
        # A vanished-looking spawn probes the disk before falling back to the
        # authorization sheet: capabilities may have answered from the
        # pre-vanish cache, and asking macOS for admin rights to run a binary
        # that no longer exists can only fail after the password dance.  A
        # permission denial (binary present) keeps the sheet as before.
        if _spawn_missing(rc, out, err) and not _smartctl_installed():
            return {"ok": False, "error": "smartctl_missing", "device": node}
        # No passwordless rule: ask macOS for one-shot authorization instead.
        # The call in its own try (the storage11 runner-seam rule, one
        # provider up): this module does not own run_admin (tests and
        # tooling patch it), and a sheet that *raises* instead of answering
        # used to unwind out of here bare — a raw 500 on
        # POST /api/smart/test where a denied sheet already earns the coded
        # ``admin.failed`` refusal through the route's funnel.  A sheet
        # that cannot answer reads as the same denial.  A coded refusal
        # (HTTPException) is already a rendered answer and re-raises.
        try:
            admin = run_admin([SMARTCTL, "-t", test, *flags, node], timeout=120)
        except HTTPException:
            raise
        except _CONTROL_FLOW:
            raise
        except BaseException:
            admin = None
        # Unbound ``dict.get`` and a guarded bool: this function does not
        # own the run_admin result (tests and tooling patch it), and a dict
        # subclass whose ``.get``/``__bool__`` raises — or an ``ok`` value
        # with a ``__bool__`` bomb — used to 500 POST /api/smart/test after
        # the operator had already typed the admin password.
        ok = False
        message = ""
        admin_error = ""
        # _isa: a ``__class__``-property bomb result detonated the bare
        # gate itself — a raw 500 on POST /api/smart/test after the
        # operator had already typed the admin password.
        if _isa(admin, dict):
            # The sheet's own outcome (password_required, cancelled, …) must
            # reach the route: dropping it answered admin.failed and the SPA
            # never opened its password dialog for a manual self-test.
            try:
                admin_error = _schedule_text(dict.get(admin, "error")).strip()[:64]
            except _CONTROL_FLOW:
                raise
            except BaseException:
                admin_error = ""
            try:
                ok = bool(dict.get(admin, "ok"))
            except _CONTROL_FLOW:
                raise
            except BaseException:
                ok = False
            # The message read in its own try: ``dict.get`` is a descriptor
            # bound to the real dict layout, so a *lying* ``__class__``
            # claiming dict passed the gate above and this second unbound
            # read raised raw — a 500 on POST /api/smart/test after the
            # operator had already typed the admin password (modules9 rule).
            try:
                message = _as_text(dict.get(admin, "message"))
            except _CONTROL_FLOW:
                raise
            except BaseException:
                message = ""
        if not ok and admin_error == "password_required":
            # Not a test run: the SPA asks for the password and retries.
            return {"ok": False, "error": admin_error, "device": node}
    else:
        ok = True
        admin_error = ""
        message = (_as_text(out) or _as_text(err)).strip()

    _append_history({
        "ts": _now(),
        "device": node,
        "kind": test,
        "origin": "manual",
        "ok": ok,
        "message": message[-300:],
    })
    invalidate()
    answer = {
        "ok": ok,
        "device": node,
        "kind": test,
        "estimated_minutes": _KIND_HINT_MINUTES.get(test),
        "message": message[-300:],
    }
    if not ok:
        answer["error"] = admin_error or "failed"
    return answer


def abort_test(device: str) -> dict:
    """Cancel a running self-test on *device*."""
    # Same probe as start_test: a bare str() of an over-cap already-int
    # device was the digit-cap ValueError, not the coded ``bad_device``.
    node = _schedule_text(device).strip()
    unknown = _unknown_node_error(node)
    if unknown:
        return {"ok": False, "error": unknown}
    # _type_flags — same raising / wrong-shape provider note as start_test,
    # on POST /api/smart/abort.
    flags = list(_type_flags(node))
    # _spawn + _rc_int — same rc-subclass ``__eq__``-bomb / raising-runner
    # note as start_test, on POST /api/smart/abort.
    rc, out, err = _spawn(["/usr/bin/sudo", "-n", SMARTCTL, "-X", *flags, node], 30)
    rc = _rc_int(rc)
    if rc not in (0, 4):
        # Same fresh-probe rule as start_test: only a vanished-looking spawn
        # whose binary a fresh disk probe confirms gone becomes the
        # tool-absent 503; anything else keeps the authorization fallback.
        if _spawn_missing(rc, out, err) and not _smartctl_installed():
            return {"ok": False, "error": "smartctl_missing", "device": node}
        # Guarded sheet — same raising-run_admin note as start_test: a
        # sheet that cannot answer reads as the failed result the junk-
        # result arm below already degrades, never a raw 500 on
        # POST /api/smart/abort.  A coded refusal (HTTPException) is
        # already a rendered answer and re-raises.
        try:
            result = run_admin([SMARTCTL, "-X", *flags, node], timeout=60)
        except HTTPException:
            raise
        except _CONTROL_FLOW:
            raise
        except BaseException:
            result = None
        invalidate()
        # _isa: same ``__class__``-bomb gate as start_test, on
        # POST /api/smart/abort.
        cleaned = _jsonable(result) if _isa(result, dict) else {}
        return cleaned if _isa(cleaned, dict) else {"ok": False, "error": "failed"}
    invalidate()
    return {"ok": True, "message": (_as_text(out) or _as_text(err)).strip()[-300:]}


# ── page payload ─────────────────────────────────────────────────────────────

def _device_report(node: str) -> dict:
    """Everything the page shows for one disk.

    Cannot raise: this runs inside :func:`fan_out`, where an escaping exception is
    re-raised on iteration and would cost every other disk's report as well as this
    one. A disk that fails to answer is reported as unreadable, which is what the
    page already renders for external enclosures.
    """
    try:
        # Resolve the transport flags first. Both reads below need them, and probing
        # from inside the pair would make one of them wait on the other's probe.
        # Deliberately the raw provider, not _type_flags: a raising probe
        # lands in this report's own except arm and keeps its message in
        # the guarded ``probe_failed`` row (the test_disk_storage_leftovers
        # contract) — the launderer guards the *mutation* paths, where a
        # raise used to be a raw 500 instead of a rendered row.
        device_type(node)
        # `smartctl -l selftest` and `smartctl -c` are separate conversations with
        # the drive and neither parses the other's output.
        selftest, caps_raw = fan_out(
            lambda probe: probe(),
            [lambda: _selftest_raw(node), lambda: _caps_raw(node)],
            max_workers=2,
        )
        caps = _capabilities(node, selftest=selftest, caps_raw=caps_raw)
        log = _selftest_log(node, selftest=selftest)
        progress = _in_progress(node, caps_raw=caps_raw)
        failures = [r for r in log if r["index"] and not r["passed"]]
        return {
            "device": node,
            "id": node.rsplit("/", 1)[-1],
            "capabilities": caps,
            "log": log[:20],
            "log_count": len(log),
            "last_result": log[0]["status"] if log else "",
            "failures": len(failures),
            "progress": progress,
        }
    except _CONTROL_FLOW:
        raise
    except BaseException as e:  # noqa: BLE001 -- see docstring
        return {
            "device": node,
            "id": node.rsplit("/", 1)[-1],
            "capabilities": {
                "readable": False,
                "available": False,
                "supported": [],
                "reason": "probe_failed",
                "device_type": "auto",
                "estimated_minutes": {},
                # Leftover ``\\ud800`` in a raised message used to 500 GET /api/smart.
                "detail": _as_text(e)[:200],
            },
            "log": [],
            "log_count": 0,
            "last_result": "",
            "failures": 0,
            "progress": {"running": False, "percent_remaining": None},
        }


def _smartctl_installed() -> bool:
    """``Path.exists()`` raises EIO/ESTALE on a dying mount; pathlib only
    swallows ENOENT/ELOOP.  That used to 500 GET /api/smart."""
    try:
        return Path(SMARTCTL).exists()
    except (OSError, ValueError):
        return False


@cached_snapshot(_CACHE_TTL)
def overview() -> dict:

    # _node_list, not the raw provider: a lying-list return used to raise
    # out of the probe comprehension below, and a class-bomb entry
    # AttributeError'd ``node.rsplit`` inside _device_report's own except
    # arm — each a raw 500 on GET /api/smart (fan_out re-raises).
    nodes = _node_list()
    # One disk's SMART reads tell you nothing about another's, but in series the page
    # cost grew with every attached disk, and each smartctl read is tens of
    # milliseconds at best -- far worse on a drive that is spinning up or already
    # failing, which is the situation this page exists for. `passwordless_available`
    # joins the same wave rather than trailing it. `fan_out` preserves
    # `diskutil list physical` order, so the table does not reshuffle between
    # refreshes, and `_device_report` absorbs its own failures.
    probes = [(lambda n=node: _device_report(n)) for node in nodes]
    results = fan_out(
        lambda probe: probe(),
        probes + [passwordless_available],
        max_workers=min(len(probes) + 1, _DEVICE_WORKERS),
    )
    devices, passwordless = list(results[:-1]), results[-1]

    schedule = get_schedule()
    period = SCHEDULE_INTERVALS.get(schedule["interval"], 0)
    next_due = 0
    if period:
        try:
            next_due = int(_schedule_epoch(schedule.get("last_run")) + period)
        except (TypeError, ValueError, OverflowError):
            next_due = 0
    data = {
        "ts": strftime_now("%Y-%m-%d %H:%M:%S"),
        "devices": devices,
        "schedule": schedule,
        "next_due": next_due,
        "overdue": bool(period) and schedule_due(),
        "passwordless_sudo": passwordless,
        # PATH decodes with surrogateescape, so a mojibake PATH entry gave
        # shutil.which a lone-surrogate path; echoed verbatim it 500'd
        # Starlette's UTF-8 encode of GET /api/smart.
        "smartctl": _as_text(SMARTCTL),
        "smartctl_installed": _smartctl_installed(),
        "history": history(30),
    }
    return data


def invalidate() -> None:
    overview.invalidate()
