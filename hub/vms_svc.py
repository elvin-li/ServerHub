"""VM management: UTM (utmctl) + OrbStack Linux machines (orbctl)."""
from __future__ import annotations

import re
import threading
import time
from typing import Any

from fastapi import HTTPException

from hub import cli_args, vm_console
from hub.config import override
from hub.errors import api_error
from hub.paths import ORBCTL, UTMCTL
from hub.util import cached_snapshot, fan_out, port_open, safe_json_loads, sh
from hub import _safe

_CONTROL_FLOW = (KeyboardInterrupt, SystemExit)


# Short TTL shared by status feed, bookmarks, and /api/vms (dedupe utmctl/orbctl).
# Must stay LONGER than hub.status._STATUS_TTL (35s): the status feed is polled
# on that cadence, so a shorter TTL here guaranteed a miss on every refresh and
# paid ~390ms for utmctl+orbctl every single time.  Correctness after a VM
# start/stop comes from invalidate_vm_lists(), not from the TTL lapsing.
_LIST_TTL = 45.0

#: A listing that failed (timeout, non-zero exit) can otherwise answer ``[]``,
#: and the snapshot kept that for the whole TTL: every VM vanished from the
#: VMs page and the status feed for 45 s. A failed read now serves the last
#: good rows while they are this recent; older than that, the empty answer
#: stands.
_LAST_GOOD_MAX_AGE = 3 * _LIST_TTL
#: backend -> (time of the good read, its rows).
_last_good: dict[str, tuple[float, list]] = {}
#: backend -> True while the build in flight hit a failed listing.  Each
#: backend's build is single-flight (cached_snapshot), so one flag each.
_listing_failed: dict[str, bool] = {}


def _now() -> float:
    return time.monotonic()


def _keep_last_good(backend: str, rows: list) -> list:
    if _listing_failed.pop(backend, False):
        good = _last_good.get(backend)
        if good is not None and _now() - good[0] <= _LAST_GOOD_MAX_AGE:
            return list(good[1])
        return rows
    _last_good[backend] = (_now(), list(rows))
    return rows



def invalidate_vm_lists():
    """Bust UTM/Orb list caches only (no status re-entry).

    The last good listings go too: after a start/stop/delete they describe
    the machines as they were, and must not stand in for a failed re-read.
    """
    _last_good.clear()
    _utm_snapshot.invalidate()
    _orb_snapshot.invalidate()


def _invalidate():
    invalidate_vm_lists()
    try:
        from hub.status import invalidate_status
        invalidate_status()
    except _CONTROL_FLOW:
        raise
    except BaseException:
        pass

# Common OrbStack distros for create UI
ORB_DISTROS = [
    "ubuntu", "debian", "fedora", "arch", "alpine", "centos",
    "rocky", "alma", "opensuse", "kali", "nixos",
]


_isa = _safe.safe_isinstance


_mapping_get = _safe.mapping_get


def _override(sid) -> dict:
    """Per-row override read that a malformed config bomb cannot cost rows.

    ``config.override`` reads ``cfg()`` bare, so a snapshot provider that
    raises took the *whole* UTM/Orb listing with it (``_listing_rows``
    swallowed the raise into ``[]``), and the laundering ``dict(val)`` copy
    keeps hostile hash-shadowing keys — a bombing ``ov.get("hide")`` also
    cost every row.  Here the read degrades to ``{}`` and each field is
    fetched via :func:`_mapping_get`, so only the poisoned override is lost.
    
    """
    try:
        ov = override(sid)
    except _CONTROL_FLOW:
        raise
    except BaseException:
        return {}
    if type(ov) is dict:
        return ov
    if not _isa(ov, dict):
        return {}
    try:
        return dict(ov)
    except _CONTROL_FLOW:
        raise
    except BaseException:
        return {}


_truthy = _safe.safe_truthy


_rc_int = _safe.rc_int


_sh3 = _safe.sh_triple


def _spawn(argv, timeout) -> tuple:
    return _safe.safe_sh_call(sh, argv, timeout)


def _bin_present(path) -> bool:
    if not path:
        return False
    try:
        return __import__("pathlib").Path(path).exists()
    except (OSError, TypeError, ValueError):
        # Dying FUSE/SMB mounts raise EIO; a NUL malformed raises ValueError.
        return False


def _utm_available() -> bool:
    return _bin_present(UTMCTL)


def _orb_available() -> bool:
    return _bin_present(ORBCTL)


def _cli_missing(rc, err, binary) -> bool:
    """Whether an ``sh()`` result means the hypervisor CLI itself is gone."""
    # _rc_int, not bare ``rc != -1``: a malformed int-subclass rc whose
    # ``__ne__`` raises would fail on the classifier itself, one line ahead of
    # the disk re-check. Junk reads -255 there, never -1 — so a poisoned rc
    # beside a malformed value "not found" stderr can no longer forge the
    # vanished-CLI 503; only the real spawn sentinel reaches the disk confirm
    # below.
    if _rc_int(rc) != -1 or _as_text(err).strip() != "not found":
        return False
    return not _bin_present(binary)


_decode_bytes = _safe.decode_bytes_or_none


_as_text = _safe.as_text


def _display_text(value, fallback: str = "") -> str:
    """JSON-safe display string for a malformed YAML/JSON field."""
    if value is None or _isa(value, bool):
        return fallback
    if _isa(value, float):
        if type(value) is not float:
            try:
                # Base coercion to an exact float: a subclass ``__eq__`` bomb
                # can otherwise blow the NaN/inf probes below.
                value = float.__float__(value)
            except _CONTROL_FLOW:
                raise
            except BaseException:
                return fallback
        if value != value or value in (float("inf"), float("-inf")):
            return fallback
        return str(value)
    if _isa(value, int):
        if type(value) is not int:
            try:
                # Base coercion to an exact int: a subclass ``__float__`` bomb
                # can otherwise blow the overflow probe, and one *lying* about
                # a >4300-digit value smuggled it into ``str()``, whose
                # digit-cap ValueError would otherwise trigger HTTP 500 on the
                # caller.
                value = int.__index__(value)
            except _CONTROL_FLOW:
                raise
            except BaseException:
                return fallback
        try:
            float(value)
        except OverflowError:
            return fallback
        return str(value)
    if _isa(value, str):
        # Unbound exact-str copy through the C storage: a lying
        # ``__class__`` impostor claiming str TypeErrors here and takes
        # the fallback instead of detonating ``_as_text``'s encode (the
        # shares10 ``str.__str__`` launder).
        try:
            value = str.__str__(value)
        except _CONTROL_FLOW:
            raise
        except BaseException:
            return fallback
        return _as_text(value)
    if _isa(value, (bytes, bytearray)):
        text = _decode_bytes(value)
        return text if text is not None else fallback
    if _isa(value, (dict, list, tuple, set, frozenset)):
        return fallback
    try:
        text = str(value)
    except _CONTROL_FLOW:
        raise
    except BaseException:
        return fallback
    # Scrub before the truthiness test: ``str()`` may hand back a subclass
    # (a ``__str__`` answering *self*) whose ``__bool__`` raises.
    text = _as_text(text)
    return text if text else fallback


def _optional_text(value) -> str | None:
    text = _display_text(value, "")
    return text or None


def _id_text(value, fallback: str) -> str:
    """Machine id/uuid from malformed orbctl JSON: Infinity/objects are not ids."""
    if _isa(value, str):
        # Unbound exact-str copy first: a lying ``__class__`` impostor
        # claiming str can otherwise detonate ``_as_text``'s encode; it reads
        # as no id at all, never as its repr.
        try:
            value = str.__str__(value)
        except _CONTROL_FLOW:
            raise
        except BaseException:
            return fallback
        # Scrub before the truthiness test: a str-subclass ``__bool__`` bomb
        # can otherwise raise out of ``_orb_item`` and cost the whole listing.
        text = _as_text(value)
        return text if text else fallback
    if _isa(value, int) and not _isa(value, bool):
        if type(value) is not int:
            try:
                # Base coercion to an exact int: a subclass ``__float__`` bomb
                # (or one lying about a >4300-digit value, whose ``str()``
                # then would otherwise raise ValueError on on the digit cap)
                # cannot 500.
                value = int.__index__(value)
            except _CONTROL_FLOW:
                raise
            except BaseException:
                return fallback
        try:
            float(value)
        except OverflowError:
            return fallback
        return str(value)
    return fallback


def _jsonable(value, depth: int = 0):
    """Coerce values into JSON-safe native primitives."""
    return _safe.jsonable(value, depth, unknown="none", str_liar_as_text=True)


def _rows_list(value) -> list:
    """Exact list from a possibly-poisoned listing/pool answer; junk reads [].

    The laundering half of :func:`_listing_rows`, split out because the
    *pool* answers need it too: this module does not own ``fan_out`` (tests
    and tooling patch it, the same seam :func:`_spawn` launders for the
    runner), and the batch it hands back rode into bare unpacks and ``+``
    concatenation with no gate of its own.  ``_isa`` on the gates and
    unbound base iteration, for the same reasons as everywhere else: a
    ``__class__``-property bomb, a subclass ``__iter__`` bomb, or a lying
    impostor claiming list/tuple each degrade to [] instead of raising.
    """
    for base in (list, tuple):
        if _isa(value, base):
            try:
                return list(base.__iter__(value))
            except _CONTROL_FLOW:
                raise
            except BaseException:
                return []
    return []


def _listing_rows(probe) -> list:
    """One hypervisor's inventory, or [] if that listing malformed is/broken."""
    try:
        rows = probe()
    except _CONTROL_FLOW:
        raise
    except BaseException:
        return []
    return _rows_list(rows)


def _listing_pair(answers) -> tuple[list, list]:
    """Exactly two laundered inventories from a possibly-poisoned pool answer."""
    items = _rows_list(answers)
    if len(items) != 2:
        return [], []
    return _rows_list(items[0]), _rows_list(items[1])


def _probe_port(port) -> bool | None:
    """Port reachability that never raises, so one VM cannot cost the listing.

    ``fan_out`` re-raises on iteration, which would turn a single unreachable
    host into an empty VM list rather than one row reading "warn".
    """
    try:
        return port_open(port)
    except _CONTROL_FLOW:
        raise
    except BaseException:
        return False


def _list_utm_vms_uncached() -> list[dict]:
    if not _utm_available():
        return []
    rc, out, err = _spawn([UTMCTL, "list"], 10)
    if _rc_int(rc) != 0:
        _listing_failed["utm"] = True
        return []
    out = _as_text(out)
    # Parsed first, probed second, assembled third.  The per-VM work in the old
    # single loop was a TCP connect against the VM's configured port, which costs
    # the full 0.6s timeout whenever the guest is not listening yet -- so a host
    # with several port-mapped VMs paid that serially on every refresh.  Parsing
    # and override lookups stay on this thread; only the socket waits fan out.
    rows = []
    for line in out.splitlines()[1:]:
        # UUID Status Name (name may have spaces)
        parts = line.split(None, 2)
        if len(parts) < 3:
            continue
        uuid, status, name = _as_text(parts[0]), _as_text(parts[1]), _as_text(parts[2])
        # _override / _mapping_get: a raising ``config.override`` (a cfg
        # snapshot provider bomb) or a laundered override that kept a
        # hash-shadowing key bomb can otherwise raise out of this per-row loop
        # and cost the *whole* UTM inventory via the ``_listing_rows`` catch.
        ov = _override(name) or _override(uuid) or {}
        if _truthy(_mapping_get(ov, "hide")):
            continue
        rows.append({"uuid": uuid, "status": status, "name": name, "ov": ov})

    # None where no port is configured, matching the previous conditional.
    try:
        probes = fan_out(
            lambda port: _probe_port(port) if _truthy(port) else None,
            [_mapping_get(row["ov"], "port") for row in rows],
        )
    except _CONTROL_FLOW:
        raise
    except BaseException:
        probes = []
    probes = _rows_list(probes)
    if len(probes) != len(rows):
        probes = [None] * len(rows)

    items = []
    for row, p in zip(rows, probes):
        uuid, status, name, ov = row["uuid"], row["status"], row["name"], row["ov"]
        started = status in ("started", "running")
        suspended = status in ("paused", "suspended")
        stopped = status in ("stopped", "stop", "shutdown")
        # ok=运行 / warn=挂起或端口异常 / stopped=主动停止(灰) / down=意外异常(红)
        if started and p is False:
            state = "warn"
        elif started:
            state = "ok"
        elif suspended:
            state = "warn"
        elif stopped:
            state = "stopped"
        else:
            state = "down"
        actions = []
        if started:
            actions = ["stop", "restart", "suspend", "ip", "rename"]
        elif suspended:
            actions = ["start", "stop", "delete", "rename"]
        else:
            actions = ["start", "clone", "delete", "rename"]
        items.append({
            "id": name,
            "uuid": uuid,
            # Console authorisation is keyed by UUID, never by the display name:
            # renaming a VM must not move an allowlist entry to another machine.
            "console_id": vm_console.console_id_for_utm(uuid),
            "console": vm_console.capability(backend="utm", vm_uuid=uuid, running=started),
            "name": _display_text(_mapping_get(ov, "name"), name) or name,
            "backend": "utm",
            "status": status,
            "state": state,
            "detail": f"UTM · {status}",
            "url": _optional_text(_mapping_get(ov, "url")),
            "group": _display_text(_mapping_get(ov, "group"), "UTM") or "UTM",
            "actions": actions,
            "ips": [],
        })
    return items


@cached_snapshot(_LIST_TTL)
def _utm_snapshot() -> list[dict]:
    _listing_failed.pop("utm", None)
    return _keep_last_good("utm", _list_utm_vms_uncached())


def list_utm_vms(force: bool = False) -> list[dict]:
    """UTM inventory, cached for _LIST_TTL with one in-flight refresh.

    The copy is deliberate and predates the shared helper: callers concatenate and
    sort these lists, and handing out the cached object would let one of them mutate
    what every later reader sees.
    """
    return list(_utm_snapshot(force))


_capped_json_int = _safe.capped_json_int


def _list_orb_machines_uncached() -> list[dict]:
    if not _orb_available():
        return []
    # orbctl list -f json if available, else text
    rc, out, err = _spawn([ORBCTL, "list", "-f", "json"], 15)
    items: list[dict] = []
    out = _as_text(out)
    if _rc_int(rc) == 0 and out.strip().startswith(("[", "{")):
        try:
            data = safe_json_loads(out, parse_int=_capped_json_int)
        except (TypeError, ValueError, RecursionError):
            # RecursionError: deeply-nested ``orbctl list -f json`` is not
            # ValueError; GET /api/vms can otherwise trigger HTTP 500.
            data = None
        except _CONTROL_FLOW:
            raise
        except BaseException:
            # This module does not own the loader either (the _spawn /
            # _listing_pair seam rule): one that raises outside the typed set
            # above can otherwise skip the degraded ``orbctl list`` text
            # fallback below and throw the whole OrbStack inventory away
            # through the ``_listing_rows`` catch. An unusable JSON parse
            # loses the JSON rows, never the text listing.
            data = None
        if type(data) is list and not data:
            # OrbStack's answer when it has no machines.  The text listing
            # below would say the same, so skip that second spawn (~95 ms of
            # CPU on every inventory refresh of a host with no machines).
            return []
        try:
            if data is not None:
                if _isa(data, dict):
                    data = data.get("machines") or data.get("items") or []
                if not _isa(data, list):
                    data = []
                for m in data:
                    if not _isa(m, dict):
                        continue
                    # orbctl JSON names must be strings. Coercing ``name: 1``
                    # can otherwise invent a machine called "1" on GET
                    # /api/vms.
                    raw_name = m.get("name")
                    if raw_name is None:
                        raw_name = m.get("Name")
                    if raw_name is None:
                        raw_name = m.get("id")
                    if not _isa(raw_name, str):
                        continue
                    name = _as_text(raw_name).strip()
                    if not name:
                        continue
                    raw_status = m.get("state") or m.get("status") or m.get("Status") or ""
                    if not _isa(raw_status, str):
                        raw_status = str(raw_status) if raw_status is not None else ""
                    status = _as_text(raw_status).lower()
                    item = _orb_item(name, status, m)
                    if item:
                        items.append(item)
                if items:
                    return items
        except _CONTROL_FLOW:
            raise
        except BaseException:
            pass
    rc, out, err = _spawn([ORBCTL, "list"], 15)
    if _rc_int(rc) != 0:
        _listing_failed["orb"] = True
        return []
    # parse table: NAME  STATE  ...
    lines = [ln for ln in _as_text(out).splitlines() if ln.strip()]
    if not lines:
        return []
    # skip header if present
    start = 1 if re.search(r"name|state|status", lines[0], re.I) else 0
    for line in lines[start:]:
        parts = line.split()
        if len(parts) < 2:
            continue
        name, status = _as_text(parts[0]), _as_text(parts[1]).lower()
        if name.lower() in ("name", "id"):
            continue
        item = _orb_item(name, status, {})
        if item:
            items.append(item)
    return items


@cached_snapshot(_LIST_TTL)
def _orb_snapshot() -> list[dict]:
    _listing_failed.pop("orb", None)
    return _keep_last_good("orb", _list_orb_machines_uncached())


def list_orb_machines(force: bool = False) -> list[dict]:
    """OrbStack inventory. Copied and single-flight for the same reasons as above."""
    return list(_orb_snapshot(force))


def _orb_item(name: str, status: str, raw: dict) -> dict | None:
    name, status = _as_text(name), _as_text(status)
    # _override / _mapping_get: same per-row degrade as the UTM builder — a
    # raising override read or a hash-shadowing key bomb loses only this
    # row's override, never the whole OrbStack inventory.
    ov = _override(f"orb-{name}") or _override(name) or {}
    if _truthy(_mapping_get(ov, "hide")):
        return None
    running = status in ("running", "started", "up")
    stopped = status in ("stopped", "stop", "exited", "created", "shutdown")
    if running:
        state = "ok"
    elif stopped or not status:
        state = "stopped"
    else:
        state = "down"
    if running:
        actions = ["stop", "restart", "shell", "delete", "rename"]
    else:
        actions = ["start", "delete", "clone", "rename"]
    uuid = _id_text(_mapping_get(raw, "id"), name)
    distro = _mapping_get(raw, "distro") or _mapping_get(raw, "image") or ""
    return {
        "id": f"orb:{name}",
        "uuid": uuid,
        "name": _display_text(_mapping_get(ov, "name"), name) or name,
        "orb_name": name,
        "backend": "orb",
        "status": status or "unknown",
        "state": state,
        "detail": f"OrbStack · {status or 'unknown'}",
        "url": _optional_text(_mapping_get(ov, "url")),
        "group": _display_text(_mapping_get(ov, "group"), "OrbStack Linux") or "OrbStack Linux",
        "actions": actions,
        "distro": _display_text(distro, ""),
        "ips": [],
        # OrbStack Linux machines are headless by design.  Reporting the reason
        # (rather than omitting the key) lets the UI explain why there is no
        # console button instead of rendering one that could never connect.
        "console_id": None,
        "console": vm_console.capability(backend="orb", vm_uuid=uuid, running=running),
    }


def list_all_vms() -> dict:
    """Both hypervisors' inventories.

    UTM and OrbStack are separate binaries that know nothing about each other, so
    one listing does not inform the other. `fan_out` keeps them in order, which is
    what puts UTM's rows ahead of OrbStack's in the combined list.
    """
    # Guarded pool call + _listing_pair, not a bare 2-way unpack: the pool
    # seam is not this module's to trust (see _listing_pair) and this is
    # the one fan_out whose answer rode straight into the route.
    try:
        answers = fan_out(
            _listing_rows, [list_utm_vms, list_orb_machines], max_workers=2
        )
    except _CONTROL_FLOW:
        raise
    except BaseException:
        answers = ([], [])
    utm, orb = _listing_pair(answers)
    return _jsonable({
        "vms": utm + orb,
        "utm_count": len(utm),
        "orb_count": len(orb),
        "utm_available": _utm_available(),
        "orb_available": _orb_available(),
        "utmctl": UTMCTL,
        "orbctl": ORBCTL,
        "orb_distros": ORB_DISTROS,
    })


def discover_vms() -> list:
    """Status feed format for services dashboard."""
    items = []
    for v in _listing_rows(list_utm_vms) + _listing_rows(list_orb_machines):
        if not _isa(v, dict):
            continue
        # _mapping_get, and laundered text for the ``==`` / ``or`` probes: a
        # malformed dict-subclass row with a bombing ``.get`` (unbound
        # ``dict.get`` bypasses it), a hash-shadowing key bomb (the unbound
        # builtin's probe still ran the stored key's ``__eq__``), a row whose
        # ``__class__`` is a raising property (the bare ``isinstance`` gate
        # would fail on), or a state/group whose reflected ``__eq__`` /
        # ``__bool__`` raises each can otherwise take the whole status feed
        # with it. The emitted values are sealed by the final ``_jsonable``
        # pass.
        state = _display_text(_mapping_get(v, "state"), "")
        if state == "ok":
            actions = ["restart", "stop"]
        else:
            actions = ["start"]
        group = _display_text(_mapping_get(v, "group"), "")
        items.append({
            "id": _mapping_get(v, "id"),
            "kind": "vm",
            "name": _mapping_get(v, "name"),
            "state": _mapping_get(v, "state"),  # ok | warn | stopped | down
            "detail": _mapping_get(v, "detail"),
            "url": _mapping_get(v, "url"),
            "group": group or "Virtual Machines",
            "actions": actions,
            "backend": _mapping_get(v, "backend"),
        })
    return _jsonable(items) or []


def rename_vm_display(vm_id: str, new_name: str) -> dict:
    """Rename display name via services.yaml overrides (utmctl has no rename)."""
    from hub.config import set_override

    if not _isa(new_name, str) or not new_name.strip():
        raise api_error("vms.name_required")
    # _as_text: a JSON ``"\ud800"`` name (a lone surrogate — json.loads
    # accepts the escape, Starlette's UTF-8 response encode does not) can
    # otherwise be stored verbatim in the override and echoed back, so the
    # rename was already applied when the response render raised a bare 500.
    new_name = _as_text(new_name).strip()
    if not new_name:
        raise api_error("vms.name_required")
    # Bounded because it is *persisted*: the override lands in services.yaml,
    # and an unbounded name (one 2MB rename was enough) grew the file past
    # config._YAML_CAP — after which every cfg() read answered {} and the next
    # mutate() rewrote the config from that emptiness, wiping the admin
    # account and every sibling key.  64 matches accounts/apikeys/disk names.
    if len(new_name) > 64:
        raise api_error("vms.name_too_long")
    backend, name = _parse_id(vm_id)
    name = (name or "").strip()
    if not name:
        raise api_error("vms.name_required")
    # key used by list_* for overrides
    if backend == "orb":
        key = name  # override(name) or override(orb-name)
        # prefer existing key.
        if _override(f"orb-{name}"):
            key = f"orb-{name}"
        else:
            key = name
    else:
        key = name
    try:
        set_override(key, {"name": new_name})
    except HTTPException:
        # mutate() already answers coded refusals (settings.config_unreadable
        # for an unparseable services.yaml) — keep them.
        raise
    except _CONTROL_FLOW:
        raise
    except BaseException:
        # The write funnels through cfg()/mutate(); a malformed snapshot
        # provider bomb or an unwritable services.yaml can otherwise answer a
        # raw 500.
        raise api_error("settings.save_failed")
    _invalidate()
    return {"ok": True, "action": "rename", "id": vm_id, "name": new_name, "message": f"Display name changed to {new_name}"}


def _argv_name(value: str, *, code: str = "vms.bad_id") -> str:
    """A VM name that cannot be read as a utmctl/orbctl option.

    UTM display names may contain spaces (``Windows 11``), so this is not
    :func:`cli_args.require_positional`.  A leading hyphen is enough to turn
    ``utmctl start --help`` / ``orbctl clone src --all``.
    """
    text = str(value or "").strip()
    if (
        not text
        or len(text) > 255
        or text.startswith("-")
        or any(ord(c) < 0x20 or ord(c) == 0x7F for c in text)
    ):
        # 255: cli_args.MAX_POSITIONAL_LEN.  No listed machine has a longer
        # name, and an unbounded one rode into utmctl/orbctl argv (and, via
        # rename, into the services.yaml override key).
        raise api_error(code)
    try:
        text.encode("utf-8")
    except UnicodeEncodeError:
        # A lone surrogate (JSON ``"\ud800"`` body, a services.yaml malformed
        # routed through actions.py) can never name a listed machine — the
        # listings are UTF-8-cleaned — and echoing it back in ``id`` or the
        # ``orb -m {name}`` shell hint can otherwise trigger HTTP 500
        # Starlette's UTF-8 encode.
        raise api_error(code)
    try:
        text.encode("utf-8")
    except UnicodeEncodeError:
        # A lone surrogate (JSON ``"\ud800"`` body, a services.yaml malformed
        # routed through actions.py) can never name a listed machine — the
        # listings are UTF-8-cleaned — and echoing it back in ``id`` or the
        # ``orb -m {name}`` shell hint can otherwise trigger HTTP 500
        # Starlette's UTF-8 encode.
        raise api_error(code)
    return text


def _parse_id(vm_id: str) -> tuple[str, str]:
    """Return (backend, name)."""
    raw = str(vm_id or "").strip()
    if not raw or any(ord(c) < 0x20 or ord(c) == 0x7F for c in raw):
        raise api_error("vms.bad_id")
    if raw.startswith("orb:"):
        return "orb", _argv_name(raw[4:])
    # Refused before the UUID shape, not after it: ``-`` is inside the class,
    # so a 36-char dash-led id (``-…`` / all dashes) *matched* the uuid branch
    # and rode into ``utmctl start {ident}`` argv as an option — the exact
    # injection ``_argv_name`` closes for every non-uuid name.  A real UUID
    # starts with a hex digit, never a hyphen.
    if raw.startswith("-"):
        raise api_error("vms.bad_id")
    # uuid style → utm
    if re.match(r"^[0-9A-Fa-f-]{36}$", raw):
        return "utm", raw
    # check orb first by listing
    try:
        machines = list_orb_machines()
    except _CONTROL_FLOW:
        raise
    except BaseException:
        machines = []
    # _isa: a listing return whose ``__class__`` is a raising property would
    # fail on the bare gate and would otherwise trigger HTTP 500 on the action
    # ahead of the walk below.
    if _isa(machines, list):
        try:
            machines = list(list.__iter__(machines))
        except _CONTROL_FLOW:
            raise
        except BaseException:
            machines = []
    else:
        machines = []
    for m in machines:
        if not _isa(m, dict):
            continue
        # _mapping_get and str.__eq__ against the exact request text: a
        # malformed dict-subclass row (bombing ``.get``), a hash-shadowing key
        # bomb (the unbound ``dict.get`` probe still ran the stored key's
        # ``__eq__``), or a str-subclass value (reflected ``__eq__`` /
        # ``__bool__`` bomb) can otherwise trigger HTTP 500 the action instead
        # of answering the coded vms.bad_id.
        orb_name = _mapping_get(m, "orb_name")
        row_id = _mapping_get(m, "id")
        if (_isa(orb_name, str) and str.__eq__(raw, orb_name) is True) or (
            _isa(row_id, str) and str.__eq__(raw, row_id) is True
        ):
            # Unbound exact-str copy: a lying ``__class__`` impostor riding
            # ``orb_name`` beside a healthy matching ``id`` can otherwise
            # detonate ``_as_text``'s encode (vms10); it now falls back to the
            # exact request text that matched.
            name_text = ""
            if _isa(orb_name, str):
                try:
                    name_text = _as_text(str.__str__(orb_name))
                except _CONTROL_FLOW:
                    raise
                except BaseException:
                    name_text = ""
            return "orb", _argv_name(name_text or raw)
    return "utm", _argv_name(raw)


def vm_action(vm_id: str, action: str, **kwargs) -> dict[str, Any]:
    backend, ident = _parse_id(vm_id)
    action = (action or "").strip().lower()

    if backend == "utm":
        return _utm_action(ident, action, **kwargs)
    if backend == "orb":
        return _orb_action(ident, action, **kwargs)
    raise api_error("vms.unknown_backend", vm=vm_id)


def _utm_action(ident: str, action: str, **kwargs) -> dict:
    if not _utm_available():
        raise api_error("vms.utm_unavailable")
    if action == "start":
        rc, out, err = _spawn([UTMCTL, "start", ident], 90)
    elif action == "stop":
        force = kwargs.get("force", True)
        args = [UTMCTL, "stop", ident]
        if force:
            args.append("--force")
        else:
            args.append("--request")
        rc, out, err = _spawn(args, 180)
    elif action == "kill":
        rc, out, err = _spawn([UTMCTL, "stop", ident, "--kill"], 60)
    elif action == "suspend":
        rc, out, err = _spawn([UTMCTL, "suspend", ident], 120)
    elif action == "restart":
        return _utm_restart_async(ident)
    elif action == "delete":
        # must be stopped
        st = _utm_status(ident)
        if st in ("started", "running"):
            # _spawn even though the answer is discarded: a raising runner can
            # otherwise trigger HTTP 500 the delete here, after the status
            # probe had already answered through the guarded path.
            _spawn([UTMCTL, "stop", ident, "--force"], 120)
            time.sleep(2)
        rc, out, err = _spawn([UTMCTL, "delete", ident], 60)
    elif action == "clone":
        new_name = kwargs.get("name")
        args = [UTMCTL, "clone", ident]
        if new_name is not None and new_name != "":
            if not _isa(new_name, str):
                raise api_error("vms.bad_machine_name")
            args += ["--name", _argv_name(new_name, code="vms.bad_machine_name")]
        rc, out, err = _spawn(args, 300)
    elif action == "ip":
        rc, out, err = _spawn([UTMCTL, "ip-address", ident], 15)
        if _cli_missing(rc, err, UTMCTL):
            raise api_error("vms.utm_unavailable")
        text = _as_text(out)
        ips = [ln.strip() for ln in text.splitlines() if ln.strip()]
        _invalidate()
        return {
            "ok": _rc_int(rc) == 0, "action": action, "id": ident, "ips": ips,
            "message": text or _as_text(err),
        }
    elif action == "rename":
        return rename_vm_display(ident, kwargs.get("name") or "")
    elif action == "status":
        st = _utm_status(ident)
        return {"ok": True, "action": action, "id": ident, "status": st}
    else:
        raise api_error("vms.utm_unsupported_action", action=action)
    if _cli_missing(rc, err, UTMCTL):
        raise api_error("vms.utm_unavailable")
    _invalidate()
    return {
        "ok": _rc_int(rc) == 0, "action": action, "id": ident,
        "message": _as_text(out) if _rc_int(rc) == 0 else (_as_text(err) or _as_text(out)),
    }


def _utm_status(name: str) -> str:
    rc, out, _ = _spawn([UTMCTL, "status", name], 10)
    return _as_text(out).strip() if _rc_int(rc) == 0 else "unknown"


def utm_vm_running(vm_uuid: str) -> bool:
    """True when the UTM VM with *vm_uuid* is currently started.

    Looked up by UUID and re-queried live rather than trusting a cached list or
    a display name: console authorisation must not follow a renamed VM, and a
    machine that stopped since the page loaded must not accept a bridge.
    """
    uuid = str(vm_uuid or "").strip().lower()
    if not uuid or not _utm_available():
        return False
    try:
        vms = list_utm_vms(force=True)
    except _CONTROL_FLOW:
        raise
    except BaseException:
        return False
    # _isa: a listing return whose ``__class__`` is a raising property would
    # fail on this bare gate and would otherwise trigger HTTP 500 on the
    # console-session mint (and the WebSocket upgrade's running re-check)
    # instead of reading as absent.
    if _isa(vms, list):
        try:
            vms = list(list.__iter__(vms))
        except _CONTROL_FLOW:
            raise
        except BaseException:
            return False
    else:
        return False
    for vm in vms:
        if not _isa(vm, dict):
            continue
        # _mapping_get + _as_text: a malformed dict-subclass row (bombing
        # ``.get``) or a hash-shadowing key bomb riding the unbound
        # ``dict.get`` probe can otherwise raise out of the console-session
        # mint instead of the coded 404.
        if _as_text(_mapping_get(vm, "uuid")).strip().lower() != uuid:
            continue
        return _utm_status(_as_text(_mapping_get(vm, "id"))) in ("started", "running")
    return False


#: VMs with a restart worker running.
_restarting: set[str] = set()
_restart_lock = threading.Lock()


def claim_restart(name: str) -> bool:
    """True when the caller may start a restart worker for *name*."""
    with _restart_lock:
        if name in _restarting:
            return False
        _restarting.add(name)
        return True


def release_restart(name: str) -> None:
    with _restart_lock:
        _restarting.discard(name)


def _utm_restart_async(name: str) -> dict:
    if not claim_restart(name):
        return {"ok": True, "action": "restart", "id": name, "message": "Restart already in progress (takes about 1–2 minutes)"}

    def job():
        try:
            # _spawn over sh(), not bare subprocess.run: a TimeoutExpired from
            # stop/start escaped this worker thread, abandoning the restart
            # halfway with the VM left stopped. sh() bounds every call and
            # reports failure as a return code instead of raising — and _spawn
            # keeps a malformed raising runner from crashing the worker
            # between the stop and the start for the same abandoned-halfway
            # result.
            _spawn([UTMCTL, "stop", name, "--force"], 180)
            for _ in range(40):
                _, out, _ = _spawn([UTMCTL, "status", name], 10)
                if _as_text(out).strip() == "stopped":
                    break
                time.sleep(2)
            _spawn([UTMCTL, "start", name], 90)
            _invalidate()
        finally:
            release_restart(name)

    try:
        threading.Thread(target=job, daemon=True).start()
    except BaseException:
        # Out of threads: free the slot, or this VM could never restart again.
        release_restart(name)
        raise
    return {"ok": True, "action": "restart", "id": name, "message": "Restart started (takes about 1–2 minutes)"}


def _orb_action(ident: str, action: str, **kwargs) -> dict:
    if not _orb_available():
        raise api_error("vms.orb_unavailable")
    if action == "start":
        rc, out, err = _spawn([ORBCTL, "start", ident], 120)
    elif action == "stop":
        rc, out, err = _spawn([ORBCTL, "stop", ident], 120)
    elif action == "restart":
        rc, out, err = _spawn([ORBCTL, "restart", ident], 180)
    elif action == "delete":
        # orbctl delete NAME -y if exists
        rc, out, err = _spawn([ORBCTL, "delete", ident, "-f"], 180)
        if _rc_int(rc) != 0:
            rc, out, err = _spawn([ORBCTL, "delete", ident], 180)
    elif action == "clone":
        new_name = kwargs.get("name")
        if new_name is None or new_name == "":
            new_name = f"{ident}-clone"
        elif not _isa(new_name, str):
            raise api_error("vms.bad_machine_name")
        new_name = _argv_name(new_name, code="vms.bad_machine_name")
        rc, out, err = _spawn([ORBCTL, "clone", ident, new_name], 600)
    elif action == "shell":
        # Hint only. ``orbctl ssh`` is an interactive session and can
        # otherwise sit on the request thread until the 10s sh() timeout.
        return {
            "ok": True,
            "action": "shell",
            "id": ident,
            "message": f"Run in a terminal: orb -m {ident}",
            "command": f"orb -m {ident}",
        }
    elif action == "info":
        rc, out, err = _spawn([ORBCTL, "info", ident], 15)
        if _cli_missing(rc, err, ORBCTL):
            raise api_error("vms.orb_unavailable")
        return {
            "ok": _rc_int(rc) == 0, "action": "info", "id": ident,
            "message": _as_text(out) or _as_text(err),
        }
    elif action == "rename":
        return rename_vm_display(f"orb:{ident}", kwargs.get("name") or "")
    else:
        raise api_error("vms.orb_unsupported_action", action=action)
    if _cli_missing(rc, err, ORBCTL):
        raise api_error("vms.orb_unavailable")
    _invalidate()
    return {
        "ok": _rc_int(rc) == 0, "action": action, "id": ident,
        "message": _as_text(out) if _rc_int(rc) == 0 else (_as_text(err) or _as_text(out)),
    }


def create_orb_machine(distro: str, name: str | None = None, arch: str | None = None) -> dict:
    """orbctl create DISTRO[:VERSION] [NAME]"""
    if not _orb_available():
        raise api_error("vms.orb_unavailable")
    distro = (distro or "").strip()
    if not distro:
        raise api_error("vms.distro_required")
    # ``^[a-zA-Z0-9._:-]+$`` matched ``--help`` because ``-`` is in the class
    # with no first-character anchor — ``orbctl create --help``.
    if not cli_args.is_safe_positional(distro):
        raise api_error("vms.bad_distro")
    args = [ORBCTL, "create", distro]
    if name:
        if not _isa(name, str):
            raise api_error("vms.bad_machine_name")
        name = name.strip()
        if not re.match(r"^[a-zA-Z0-9][a-zA-Z0-9._-]{0,62}$", name):
            raise api_error("vms.bad_machine_name")
        args.append(name)
    if arch in ("arm64", "amd64"):
        args += ["--arch", arch]
    rc, out, err = _spawn(args, 600)
    if _cli_missing(rc, err, ORBCTL):
        raise api_error("vms.orb_unavailable")
    _invalidate()
    return {
        "ok": _rc_int(rc) == 0,
        "action": "create",
        "distro": distro,
        "name": name,
        "message": _as_text(out) if _rc_int(rc) == 0 else (_as_text(err) or _as_text(out)),
    }
