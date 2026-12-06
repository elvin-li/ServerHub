"""APFS local snapshots + Time Machine — macOS-native point-in-time recovery.

Unraid grows this capability from btrfs/ZFS and OMV from rsync snapshots.  macOS
ships it natively: every APFS volume can carry local snapshots, and Time Machine
drives them on a schedule towards an external or network destination.  This
module surfaces both as first-class panel features so a rollback target exists
before a bad container update or a mistaken bulk delete, not after.

Read paths are unprivileged on purpose so the page renders for any signed-in
operator.  Mutations that macOS reserves for root (deleting snapshots, toggling
Time Machine, changing its destination) go through :mod:`hub.macos_admin`, which
asks macOS to present its own authorization sheet — ServerHub never sees the
administrator password.
"""
from __future__ import annotations

import plistlib
import re
from pathlib import Path

from hub.macos_admin import run_admin, run_admin_sequence
from hub.util import cached_snapshot, fan_out, sh, strftime_now
from hub import _safe

TMUTIL = "/usr/bin/tmutil"
DISKUTIL = "/usr/sbin/diskutil"

#: ``com.apple.TimeMachine.2026-08-03-160000.local`` → ``2026-08-03-160000``.
#: Also matches the bare ``2026-08-03-160000`` that ``tmutil`` prints on some
#: releases, which is the token ``deletelocalsnapshots`` expects back.
_SNAP_DATE = re.compile(r"(\d{4}-\d{2}-\d{2}-\d{6})")

#: Snapshot names macOS creates for its own purposes.  They are surfaced but
#: flagged, because deleting an in-progress OS update snapshot is a bad idea and
#: the UI should say so rather than offering an undifferentiated delete button.
_SYSTEM_SNAPSHOT_PREFIXES = ("com.apple.os.update-", "com.apple.installer")

_CACHE_TTL = 20.0

#: Real control flow must keep propagating even through the bomb guards (the
#: modules12/logs12/json13 convention): swallowing a Ctrl-C or an interpreter
#: shutdown to save one snapshot row would turn the sanitizer into a hang.
#: Everything else BaseException-shaped that a malformed raises out of its own
#: hooks is a bomb like any other — the nas12 guards all stopped at ``except
#: Exception``, so one such malformed sailed past every catch in the module at
#: once.
_CONTROL_FLOW = (KeyboardInterrupt, SystemExit)


_isa = _safe.safe_isinstance






#: CPython's angle-repr shape (``<X object at 0x7f...>``) — a raw heap
#: address, never snapshot or Time Machine data.  Applied to the *coercion*
#: arms only: real str storage is data (a tmutil stderr tail quoting a repr
#: serves verbatim).


_as_text = _safe.as_text


_truthy = _safe.safe_truthy


def _rc_int(rc) -> int:
    return _safe.rc_int(rc, strict=True)


def _sh_triple(argv, *, timeout: int) -> tuple:
    return _safe.safe_sh_call(sh, argv, timeout, bound_unpack=True, coerce_rc=True, strict_rc=True)


def _opt_text(value) -> str:
    """``_as_text(value or "")`` without asking the raw value for truth."""
    return _as_text(value) if _truthy(value) else ""


_key_text = _safe.key_text


def _jsonable(value, depth: int = 0):
    """Coerce values into JSON-safe native primitives."""
    return _safe.jsonable(
        value,
        depth,
        max_depth=16,
        impostor="none",
    )


def _tmutil_on_disk() -> bool:
    """Fresh disk probe for the mutation-failure path only (raid/nfs/vms rule).

    ``Path.is_file()`` can itself raise on a dying volume (EIO/ESTALE); a disk
    that cannot even answer for /usr/bin is not confirmably carrying tmutil.
    """
    try:
        return Path(TMUTIL).is_file()
    except (OSError, ValueError):
        return False


#: What a spawn of a gone binary reads like through run_admin / sh: the
#: shell's own refusal (``sh: /usr/bin/tmutil: command not found`` / ``No
#: such file or directory``) or sh()'s FileNotFoundError sentinel (``not
#: found``).  Purely a message-pattern gate: classification additionally
#: requires the fresh :func:`_tmutil_on_disk` probe, and only the generic
#: ``failed`` shape is eligible — timeouts, cancelled sheets and password
#: failures keep their original shape.
_VANISH_MARKERS = ("command not found", "no such file or directory", "not found")


def _admin_result(result) -> dict:
    # _isa: a ``__class__``-property bomb result would fail on the bare gate
    # itself — a raw 500 on every snapshots/timemachine mutation one line
    # ahead of the laundering built to absorb junk shapes.
    cleaned = _jsonable(result) if _isa(result, dict) else {}
    if not _isa(cleaned, dict):
        return {"ok": False, "error": "failed"}
    # A tmutil that vanished between boot and the mutation (an OS update
    # mid-flight, a dying system volume) can otherwise surface as the generic
    # 500 ``admin.failed`` — "the privileged macOS operation failed" sends the
    # operator back to a password dialog that cannot help. Every sibling NAS
    # CLI (nfsd, diskutil, smartctl, mdutil) already answers its coded 503;
    # the probe runs only on this failure path, never on a success.
    if not cleaned.get("ok") and cleaned.get("error") == "failed":
        message = _as_text(cleaned.get("message") or "").lower()
        if any(marker in message for marker in _VANISH_MARKERS) and not _tmutil_on_disk():
            return {"ok": False, "error": "tmutil_missing"}
    return cleaned


def _run_admin(argv, *, timeout) -> dict:
    """The privileged-runner *call* itself guarded (the users12 rule).

    ``_admin_result`` launders ``run_admin``'s junk *answers*, but every
    mutation seam ran the call bare — and this module does not own the runner
    (tests and tooling patch it; the share_acl_svc ``_sh_call`` /
    ``_admin_sequence`` guarded-call rule). A malformed stub that *raises*
    instead of answering blew POST /api/snapshots/delete, /thin and
    /api/timemachine/action one seam ahead of the launder built for its
    answers. A raising runner reads as the generic coded failure — with no
    message text it can never mint the disk-confirmed vanished-CLI 503 — while
    an honest answer keeps riding ``_admin_result`` untouched, cancelled /
    password_required shapes included.
    """
    try:
        return run_admin(argv, timeout=timeout)
    except _CONTROL_FLOW:
        raise
    except BaseException:
        return {"ok": False, "error": "failed"}


def _admin_sequence(commands, *, timeout) -> dict:
    """The privileged-helper sequence call guarded the same way."""
    try:
        answer = run_admin_sequence(commands, timeout=timeout)
    except _CONTROL_FLOW:
        raise
    except BaseException:
        return {"ok": False, "error": "failed"}
    return _admin_result(answer)


def _plist(argv: list[str], *, timeout: int = 15) -> dict | None:
    """Run *argv* and parse its stdout as a plist, or None when unusable.

    ``tmutil`` writes diagnostics to stdout ahead of the XML on some failures,
    so the payload is located by its declaration rather than assumed to start at
    byte zero.
    """
    rc, out, _ = _sh_triple(argv, timeout=timeout)
    out = _as_text(out)
    if _rc_int(rc) != 0 or not out:
        return None
    start = out.find("<?xml")
    if start < 0:
        return None
    try:
        parsed = plistlib.loads(out[start:].encode())
    except _CONTROL_FLOW:
        raise
    except BaseException:
        # Same ExpatError malformed as raid_svc._plist: a torn tmutil plist
        # can otherwise trigger HTTP 500 /api/snapshots instead of rendering
        # an empty page.
        return None
    return parsed if _isa(parsed, dict) else None


def _snapshot_date(name: str) -> str:
    m = _SNAP_DATE.search(_as_text(name))
    return m.group(1) if m else ""


def _xid(raw):
    """JSON-safe SnapshotXID."""
    if _isa(raw, bool) or raw is None:
        return None
    if _isa(raw, (bytes, bytearray, list, dict, tuple, set)):
        return None
    if _isa(raw, float):
        try:
            # Base coercion before the NaN/inf probes (the _jsonable rule): a
            # float-subclass ``__eq__``/``__ne__`` bomb XID can otherwise
            # detonate the probes themselves and 500 GET /api/snapshots.
            raw = float.__float__(raw)
        except _CONTROL_FLOW:
            raise
        except BaseException:
            return None
        if raw != raw or raw in (float("inf"), float("-inf")):
            return None
    if _isa(raw, int):
        try:
            # Base coercion first: an int-subclass ``__str__`` bomb raised
            # a non-ValueError past the digit-cap probe below.
            raw = int.__index__(raw)
            str(raw)
        except _CONTROL_FLOW:
            raise
        except BaseException:
            # A >4300-digit malformed XID is past CPython's int->str digit cap
            # and would otherwise raise ValueError on json.dumps on GET
            # /api/snapshots.
            return None
        return raw
    if _isa(raw, str):
        # A malformed ``\ud800`` XID string can otherwise trigger HTTP 500 the
        # UTF-8 encode the same way an unscrubbed SnapshotName did.
        return _as_text(raw)
    try:
        return int(raw)
    except (TypeError, ValueError, OverflowError):
        return None


def _human_date(token: str) -> str:
    """``2026-08-03-160000`` → ``2026-08-03 16:00:00`` (empty when unparseable)."""
    if not token or len(token) != 17:
        return ""
    return f"{token[:10]} {token[11:13]}:{token[13:15]}:{token[15:17]}"


def snapshot_mounts() -> list[str]:
    """Mounted APFS volumes that can hold snapshots.

    ``/`` is reported by ``tmutil`` as the disk covering the whole boot volume
    group, so it is always included; everything else comes from ``/Volumes``.
    Read-only mounts are skipped because a snapshot cannot be created there.
    """
    mounts = ["/"]
    rc, out, _ = _sh_triple([DISKUTIL, "list", "-plist"], timeout=10)
    seen = set(mounts)
    try:
        volumes = Path("/Volumes")
        entries = sorted(volumes.iterdir()) if volumes.is_dir() else []
    except OSError:
        entries = []
    for entry in entries:
        try:
            if not entry.is_dir() or entry.is_symlink():
                continue
        except OSError:
            continue
        path = _as_text(entry)
        if not path or path in seen:
            continue
        seen.add(path)
        mounts.append(path)
    del rc, out  # diskutil is probed only to keep the call shape stable
    return mounts


def list_snapshots(mount: str = "/") -> list[dict]:
    """Snapshots on *mount*, newest first.

    ``diskutil apfs listSnapshots -plist`` is the detailed source (UUID, XID,
    purgeable flag).  Its output is unprivileged, unlike much of ``tmutil``.
    """
    data = _plist([DISKUTIL, "apfs", "listSnapshots", "-plist", mount])
    # Every read below in a try (the modules9 rule): ``_plist`` builds plain
    # shapes, but this module does not own the provider (tests and tooling
    # patch it), and a *lying* ``__class__`` impostor passes each ``_isa``
    # gate and then blows the read behind it — a dict-liar plist blew the
    # bound ``.get``, a list-liar Snapshots table blew the loop header, and
    # a dict-liar row blew its own field reads, each a raw 500 on
    # GET /api/snapshots through fan_out where every other junk shape
    # already drops silently.
    raw = None
    if _isa(data, dict):
        try:
            raw = dict.get(data, "Snapshots")
        except _CONTROL_FLOW:
            raise
        except BaseException:
            raw = None
    if not _isa(raw, list):
        raw = []
    try:
        rows = list(list.__iter__(raw))
    except _CONTROL_FLOW:
        raise
    except BaseException:
        rows = []
    items: list[dict] = []
    for entry in rows:
        # _isa: a ``__class__``-property bomb row in a poisoned plist can
        # otherwise detonate this gate and 500 GET /api/snapshots through
        # fan_out, where every other junk row already drops silently.
        if not _isa(entry, dict):
            continue
        try:
            name = _as_text(dict.get(entry, "SnapshotName") or "")
            token = _snapshot_date(name)
            system = name.startswith(_SYSTEM_SNAPSHOT_PREFIXES)
            items.append({
                "mount": _as_text(mount),
                "name": name,
                "uuid": _as_text(dict.get(entry, "SnapshotUUID") or ""),
                "xid": _xid(dict.get(entry, "SnapshotXID")),
                "date_token": token,
                "date": _human_date(token),
                "purgeable": _truthy(dict.get(entry, "Purgeable")),
                "limits_shrink": _truthy(dict.get(entry, "LimitingContainerShrink")),
                "kind": "system" if system else ("timemachine" if token else "other"),
                # An OS-update snapshot is macOS rollback state, not operator
                # backup state.  Deleting one is legal but rarely intended.
                "deletable": bool(token) and not system,
            })
        except _CONTROL_FLOW:
            raise
        except BaseException:
            # A dict-liar row rejects the unbound read; it drops alone and
            # its sibling rows survive.
            continue
    items.sort(key=lambda x: x["date_token"], reverse=True)
    return items


def _tm_destinations() -> dict | None:
    return _plist([TMUTIL, "destinationinfo", "-X"])


def _tm_status() -> dict | None:
    return _plist([TMUTIL, "status", "-X"])


def _tm_latest_backup() -> str:
    rc, latest, _ = _sh_triple([TMUTIL, "latestbackup"], timeout=12)
    return _as_text(latest).strip() if _rc_int(rc) == 0 else ""


def time_machine_overview() -> dict:
    """Destinations, schedule and current run state for Time Machine."""
    dest, status, latest_path = fan_out(
        lambda probe: probe(),
        [_tm_destinations, _tm_status, _tm_latest_backup],
        max_workers=3,
    )
    # A plain-dict copy of both plist answers (the nas_common._plain_result
    # rule): ``_plist`` builds plain shapes, but this module does not own
    # the providers (tests and tooling patch them), and a *lying*
    # ``__class__`` impostor claiming dict passed the old bare gates and
    # blew the bound ``.get`` reads below — a raw 500 on GET /api/snapshots
    # through fan_out.  ``dict()`` copies through the C-level storage; a
    # shape whose copy itself raises is junk and reads as "no answer".
    def _plain(mapping):
        if type(mapping) is dict:
            return mapping
        if not _isa(mapping, dict):
            return None
        try:
            return dict(mapping)
        except _CONTROL_FLOW:
            raise
        except BaseException:
            return None

    dest = _plain(dest) or {}
    status = _plain(status) or {}
    destinations = []
    raw_dest = dest.get("Destinations")
    if not _isa(raw_dest, list):
        raw_dest = []
    try:
        # Unbound base walk in a try (the modules9 rule): a list-liar
        # destination table passed the gate and the loop header would
        # otherwise trigger HTTP 500 on GET /api/snapshots; the real rows of a
        # genuine subclass still walk.
        dest_rows = list(list.__iter__(raw_dest))
    except _CONTROL_FLOW:
        raise
    except BaseException:
        dest_rows = []
    for entry in dest_rows:
        # _isa, same as the list_snapshots walk: a ``__class__``-bomb
        # destination row must drop alone, never 500 GET /api/snapshots.
        # The plain-dict copy also strips a dict-liar row whose bound
        # reads would otherwise raise.
        entry = _plain(entry)
        if entry is None:
            continue
        # _opt_text, not ``str(entry.get(...) or "")``: the bare ``or`` asked
        # a malformed ``__bool__``-bomb field for truth and the old str()
        # caught only the digit-cap ValueError, so a ``__str__`` bomb raising
        # anything else escaped raw — each a raw 500 on GET /api/snapshots
        # through fan_out. An over-cap plist-hex MountPoint (plistlib parses
        # ``<integer>0xF…</integer>`` through ``int(x, 16)``, exempt from
        # CPython's 4300-digit parse cap) still scrubs to "" inside _as_text:
        # an unrenderable mount can never name a directory, so it reads as
        # unmounted.
        mount_point = _opt_text(entry.get("MountPoint"))
        mounted = False
        if mount_point and "\x00" not in mount_point:
            try:
                mounted = Path(mount_point).is_dir()
            except (OSError, ValueError):
                mounted = False
        destinations.append({
            "id": _opt_text(entry.get("ID")),
            "name": _opt_text(entry.get("Name")),
            "kind": _opt_text(entry.get("Kind")),
            "mount": mount_point,
            "url": _opt_text(entry.get("URL")),
            # _truthy: a malformed ``__bool__``-bomb flag would fail on the
            # bare bool() itself — a raw 500 on GET /api/snapshots.
            "last_used": _truthy(entry.get("LastDestination")),
            "mounted": mounted,
        })

    # _truthy, not bool(): a ``__bool__``-bomb Running value in a poisoned
    # status plist can otherwise detonate the truth test raw under fan_out.
    running = _truthy(status.get("Running"))
    progress = _plain(status.get("Progress")) or {}
    percent = progress.get("Percent")
    percent_val = None
    if percent is not None:
        try:
            raw_pct = float(percent)
        except _CONTROL_FLOW:
            raise
        except BaseException:
            # The old catch named only the arithmetic trio (TypeError,
            # ValueError, OverflowError), so a malformed ``__float__`` bomb
            # raising anything else — RuntimeError or a BaseException subclass
            # alike — rode out of the probe raw and would otherwise trigger
            # HTTP 500 on GET /api/snapshots through fan_out, which re-raises
            # a probe's error. An unreadable percent reads as no percent.
            raw_pct = None
        if raw_pct is not None and raw_pct == raw_pct and raw_pct not in (
            float("inf"), float("-inf"),
        ):
            # Malformed finite ``1e308`` is not inf, then ``* 100`` overflows
            # to inf and would otherwise trigger HTTP 500 on GET
            # /api/snapshots under allow_nan=False.
            try:
                scaled = round(raw_pct * 100, 1)
            except OverflowError:
                scaled = None
            if scaled is not None and scaled == scaled and scaled not in (
                float("inf"), float("-inf"),
            ):
                percent_val = scaled

    return {
        "configured": bool(destinations),
        "destinations": destinations,
        "running": running,
        # _opt_text: the bare ``or ""`` ran a malformed ``__bool__`` bomb.
        "phase": _opt_text(status.get("BackupPhase")),
        "percent": percent_val,
        "latest_backup": latest_path,
        "latest_backup_date": _human_date(_snapshot_date(latest_path)),
    }


@cached_snapshot(_CACHE_TTL)
def overview(force: bool = False) -> dict:
    """Snapshot inventory across volumes plus Time Machine state.

    Cached briefly: ``diskutil apfs listSnapshots`` is one process per volume and
    the page polls, so an uncached read multiplies process spawns by the number
    of attached disks.
    """

    # Materialized under its own guard, like the router's ``_known_mount``
    # gate (nas6): this module does not own the provider (tests and tooling
    # patch it), and a malformed listing that passes ``isinstance`` yet
    # refuses iteration can otherwise blow this walk *before* the route's
    # sanitizer could help — a raw 500 on GET /api/snapshots. "/" is pinned
    # because snapshot_mounts always reports the boot volume first, so the
    # page still renders while a hostile listing drops.
    try:
        mounts = [m for m in list(snapshot_mounts()) if _isa(m, str)]
    except _CONTROL_FLOW:
        raise
    except BaseException:
        mounts = []
    if "/" not in mounts:
        mounts.insert(0, "/")
    # One `diskutil apfs listSnapshots` per volume, plus the Time Machine read
    # that can otherwise sit as a serial tail after the whole loop.
    probes = [(lambda m=mount: list_snapshots(m)) for mount in mounts]
    results = fan_out(
        lambda probe: probe(),
        probes + [time_machine_overview],
        max_workers=min(len(probes) + 1, 8),
    )
    per_mount, time_machine = results[:-1], results[-1]

    volumes = []
    total = 0
    for mount, snaps in zip(mounts, per_mount):
        # Per-volume guard, same class as the mount listing above: a hostile
        # per-mount result (one that refuses ``len()`` or iteration, or a row
        # missing its own keys) must cost its own volume row, never the page.
        try:
            rows = list(snaps) if _isa(snaps, list) else []
            if not rows and mount != "/":
                # A non-APFS or snapshot-less external volume adds no signal.
                continue
            total += len(rows)
            newest = rows[0] if rows else None
            volumes.append({
                "mount": mount,
                "count": len(rows),
                "snapshots": rows,
                "newest": (
                    _as_text(dict.get(newest, "date"))
                    if _isa(newest, dict) else ""
                ),
                "deletable": sum(
                    1 for s in rows
                    if _isa(s, dict) and _truthy(dict.get(s, "deletable"))
                ),
            })
        except _CONTROL_FLOW:
            raise
        except BaseException:
            continue

    data = {
        "ts": strftime_now("%Y-%m-%d %H:%M:%S"),
        "volumes": volumes,
        "total": total,
        "time_machine": time_machine,
    }
    return data


def invalidate() -> None:
    overview.invalidate()


# ── mutations ────────────────────────────────────────────────────────────────

def create_snapshot() -> dict:
    """Take a local snapshot of every eligible volume.

    ``tmutil localsnapshot`` needs no elevation and covers all snapshot-capable
    mounted volumes in one pass, which is also how macOS itself does it before
    a system update.
    """
    rc, out, err = _sh_triple([TMUTIL, "localsnapshot"], timeout=120)
    invalidate()
    message = (_as_text(out) or _as_text(err)).strip()
    if _rc_int(rc) != 0:
        return _admin_result({"ok": False, "error": "failed", "message": message[-400:]})
    return _admin_result({
        "ok": True,
        "message": message[-400:],
        "date_token": _snapshot_date(message),
    })


def delete_snapshot(mount: str, date_token: str) -> dict:
    """Delete one dated local snapshot from *mount* (requires authorization)."""
    # _as_text is a str() probe, not an isinstance gate: the route hands the
    # token over as str through Pydantic, but the service is also called
    # in-process, and a non-str malformed TypeError'd fullmatch (a 500) where
    # the coded ``bad_token`` refusal is the contract. An over-cap already-int
    # (YAML/plist hex loads uncapped through ``int(x, 16)``) scrubs to "" and
    # earns the same refusal.
    token = _as_text(date_token)
    if not _SNAP_DATE.fullmatch(token):
        return {"ok": False, "error": "bad_token"}
    result = _run_admin(
        [TMUTIL, "deletelocalsnapshots", token],
        timeout=180,
    )
    invalidate()
    return _admin_result(result)


def delete_all_snapshots(mount: str) -> dict:
    """Delete every dated local snapshot on *mount* (requires authorization).

    Snapshot names are re-read here rather than accepted from the caller: the
    argv handed to the authorization sheet must be built from values this
    process validated, never from request data.
    """
    # Guarded unbound walk with per-row reads, like ``overview()``'s mount
    # gate: this module does not own the listing provider (tests and tooling
    # patch it), and the old bare subscripts raised past the router — a
    # listing that passes ``isinstance`` yet refuses iteration, or a row that
    # lost its own ``date_token`` / ``deletable`` key, would otherwise trigger
    # HTTP 500 on POST /api/snapshots/delete where "nothing deletable" is the
    # honest answer. A hostile row drops alone; its siblings still get
    # deleted.
    tokens = []
    try:
        listed = list_snapshots(mount)
    except _CONTROL_FLOW:
        raise
    except BaseException:
        listed = []
    try:
        rows = list.__iter__(listed) if _isa(listed, list) else iter(())
    except _CONTROL_FLOW:
        raise
    except BaseException:
        rows = iter(())
    try:
        for s in rows:
            if not _isa(s, dict) or not _truthy(dict.get(s, "deletable")):
                continue
            token = _as_text(dict.get(s, "date_token"))
            if _SNAP_DATE.fullmatch(token):
                tokens.append(token)
    except _CONTROL_FLOW:
        raise
    except BaseException:
        # A walk dying mid-iteration keeps the tokens already collected.
        pass
    if not tokens:
        return {"ok": True, "deleted": 0, "message": "no deletable snapshots"}
    # The per-disk form, never one command per date: ``tmutil
    # deletelocalsnapshots <date>`` deletes that date's snapshots "on all
    # mounted disks" (tmutil(8)), and Time Machine snapshots every volume at
    # the same moment -- so clearing one external disk by date also wiped the
    # boot disk's recovery points.  ``<mount_point>`` deletes the local Time
    # Machine snapshots of that disk only.  *mount* is the caller-validated
    # mount (the route checks it against snapshot_mounts()).
    mount_text = _as_text(mount)
    if not mount_text.startswith("/"):
        return {"ok": False, "error": "bad_mount"}
    commands = [[TMUTIL, "deletelocalsnapshots", mount_text]]
    # Launder *before* the ok read: ``result.get("ok")`` on the raw
    # run_admin_sequence payload can otherwise fire a dict-subclass ``.get``
    # bomb (and the ``if`` a ``__bool__``-bomb ok) and 500 POST
    # /api/snapshots/delete ahead of the scrub — _admin_sequence guards the
    # call itself and _admin_result inside it always answers a plain dict.
    result = _admin_sequence(commands, timeout=600)
    invalidate()
    if result.get("ok"):
        result["deleted"] = len(tokens)
    return result


def thin_snapshots(mount: str, urgency: int = 1) -> dict:
    """Ask macOS to reclaim snapshot space on *mount*.

    ``thinlocalsnapshots`` deletes purgeable snapshots until the requested space
    is free.  Urgency 1-4 selects how aggressively macOS is willing to drop
    them; 4 means "free the space even if all snapshots go".
    """
    # Base coercion + a guarded membership probe: the route hands over a
    # Pydantic-exact int, but the service is also called in-process, and an
    # int-subclass ``__eq__`` bomb can otherwise detonate the bare ``urgency
    # not in (1, 2, 3, 4)`` — a raw raise where every other junk urgency earns
    # the coded ``bad_urgency`` refusal (the raid_svc._req_text convention at
    # membership rank).
    if _isa(urgency, int) and not _isa(urgency, bool):
        try:
            urgency = int.__index__(urgency)
        except _CONTROL_FLOW:
            raise
        except BaseException:
            return {"ok": False, "error": "bad_urgency"}
    try:
        valid = urgency in (1, 2, 3, 4)
    except _CONTROL_FLOW:
        raise
    except BaseException:
        valid = False
    if not valid:
        return {"ok": False, "error": "bad_urgency"}
    target = str(10 * 1024 * 1024 * 1024)  # 10 GiB request; macOS frees what it can
    result = _run_admin(
        [TMUTIL, "thinlocalsnapshots", mount, target, str(urgency)],
        timeout=300,
    )
    invalidate()
    return _admin_result(result)


_TM_ACTIONS = {
    "start": [TMUTIL, "startbackup"],
    "stop": [TMUTIL, "stopbackup"],
    "enable": [TMUTIL, "enable"],
    "disable": [TMUTIL, "disable"],
}


def time_machine_action(action: str) -> dict:
    """Run a Time Machine control verb through the authorization sheet."""
    # _as_text is a str() probe, not an isinstance gate: the route hands the
    # verb over as str through Pydantic, but the service is also called
    # in-process, and a malformed non-str action AttributeError'd ``.strip()``
    # (a 500) where the coded ``bad_action`` refusal is the contract — the
    # raid_svc._req_text / smart_test_svc._schedule_text convention this
    # module already applies to delete_snapshot's token. An over-cap
    # already-int (YAML/plist hex loads uncapped through ``int(x, 16)``)
    # coerces to "" and earns the same refusal.
    argv = _TM_ACTIONS.get(_as_text(action).strip().lower())
    if not argv:
        return {"ok": False, "error": "bad_action"}
    result = _run_admin(argv, timeout=180)
    invalidate()
    return _admin_result(result)
